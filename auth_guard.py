"""
auth_guard.py
=============
Login + role authorization for the Onbie Packing System (OWNER / PACKER).

Two login paths, one session model
----------------------------------
* OWNER  = Supabase Auth (email + password). Passwords are only ever sent to
  Supabase Auth; this app never stores, logs or caches them. Sign-in uses a
  THROWAWAY client built from SUPABASE_ANON_KEY, never the shared data
  client from shopee_auth.get_supabase_client(): supabase-py swaps a
  client's Authorization header to the signed-in user's JWT on sign-in,
  which on the shared, process-wide data client would silently change the
  credentials used by every other session. Authorization = `profiles`.
* PACKER = 2-digit ID + 6-digit PIN (IDs assigned automatically, never
  reused). PACKERs are NOT Supabase Auth users (no synthetic emails): the
  app never uses a Supabase session for them, so Supabase Auth would add
  nothing but an extra internet-facing endpoint. Instead the app sends
  HMAC-SHA256(PIN_PEPPER, "id:pin") to the Postgres function
  public.packer_login(), which verifies it against a bcrypt hash AND does
  the lockout bookkeeping atomically under a row lock (durable, shared by
  every process, restart-proof). The raw PIN is never stored, logged or sent
  to Supabase; the app role cannot even read pin_hash (see
  supabase_auth_setup.sql).
* OWNER PIN mode (OPTIONAL, OFF by default): when AUTH_OWNER_PIN_ENABLED is
  true, OWNER = username + system-generated 6-digit PIN, verified by the
  Postgres function public.owner_login() (supabase_owner_pin_setup.sql) with
  HMAC-SHA256(OWNER_PIN_PEPPER, "onbie-owner-pin-v1:<username>:<pin>").
  While the flag is on, the legacy email/password OWNER login is REFUSED (no
  silent fallback), legacy OWNER sessions are dropped, OWNER_PIN_PEPPER is
  mandatory and must differ from PIN_PEPPER and every Supabase key (fail
  closed: only the OWNER login closes, PACKER login is unaffected), and OWNER PIN
  logins are rate limited per source and globally.
  While the flag is off, nothing here changes: the legacy path is untouched.
* Authorization for both = rows read server-side with the service-role data
  client. Role is NEVER taken from anything the user can edit or from the
  browser.
* The session keeps only {user_id, role, kind, label, epoch, timestamps} in
  st.session_state (server memory). No token, password or PIN is kept.
* There is no "auth disabled" mode and no fake login: if the auth
  configuration is incomplete, the app shows an error and stops (fail
  closed).

Enforcement points (see app.py / pages/tiktok_callback.py)
-----------------------------------------------------------
* gate()            - top of every page script: login form or st.stop().
* fragment_guard()  - first line of every @st.fragment body. A fragment
                      rerun does NOT re-execute the page-level gate, so each
                      fragment re-checks the session itself.
* require_role()    - inside every privileged function (pack, OAuth, sync,
                      account management), so authorization does not depend
                      on which UI element happened to be rendered.

Everything here except the small Streamlit UI helpers is Streamlit-free and
unit-testable with fake clients (see test_auth.py).
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time

logger = logging.getLogger(__name__)

ROLE_OWNER = "OWNER"
ROLE_PACKER = "PACKER"
VALID_ROLES = (ROLE_OWNER, ROLE_PACKER)

PROFILES_TABLE = "profiles"          # OWNER accounts (Supabase Auth users)
PACKER_TABLE = "packer_accounts"     # PACKER accounts (ID + PIN)
OWNER_PIN_TABLE = "owner_accounts"   # OWNER accounts (username + PIN); only used when AUTH_OWNER_PIN_ENABLED
SESSION_KEY = "_auth_user"
STEP_UP_GRANT_KEY = "_owner_step_up_grant"   # single-use step-up grant (ids + timestamps only; see step_up.py)
TOTP_ENROLL_KEY = "_owner_totp_enroll"       # half-finished TOTP enrolment (ids + timestamps only; see totp_enrollment.py)
PENDING_OAUTH_KEY = "_owner_pending_oauth"   # OAuth code waiting for step-up (server-side only; see step_up.py)

KIND_OWNER = "owner"
KIND_PACKER = "packer"
KIND_OWNER_PIN = "owner_pin"
_KIND_ROLE = {KIND_OWNER: ROLE_OWNER, KIND_PACKER: ROLE_PACKER, KIND_OWNER_PIN: ROLE_OWNER}

# Secrets/env names. SUPABASE_URL / SUPABASE_KEY already exist (data client,
# service-role). SUPABASE_ANON_KEY is used ONLY for OWNER sign-in; PIN_PEPPER
# only for deriving the PACKER PIN secret. Neither value is ever logged.
REQUIRED_ENV = ("SUPABASE_URL", "SUPABASE_KEY", "SUPABASE_ANON_KEY", "PIN_PEPPER")
MIN_PEPPER_LENGTH = 32

# OWNER PIN mode (optional; see the module docstring). Not in REQUIRED_ENV:
# with the flag off nothing about them is needed or checked.
OWNER_PIN_FLAG = "AUTH_OWNER_PIN_ENABLED"
OWNER_PIN_PEPPER_ENV = "OWNER_PIN_PEPPER"
OWNER_RL_TRUST_ENV = "OWNER_RL_TRUST_FORWARDED"   # default OFF: X-Forwarded-For is unverified on Streamlit Cloud
OPTIONAL_ENV = (OWNER_PIN_FLAG, OWNER_PIN_PEPPER_ENV, OWNER_RL_TRUST_ENV)
_FLAG_TRUE = ("true", "1", "yes", "on")
_FLAG_FALSE = ("", "false", "0", "no", "off")

# Session policy
REVALIDATE_SECONDS = 60            # re-read profiles (role / is_active) this often
IDLE_TIMEOUT_SECONDS = 4 * 3600    # no user activity -> login again
MAX_SESSION_SECONDS = 12 * 3600    # absolute session lifetime

# OWNER PIN login soft limits (in-process, best effort: lost on restart, per
# process). The ONLY durable, authoritative brute-force control is the
# per-account lockout inside Postgres (owner_login: 5 / 10 / 15 failures); these
# limits sit in front of it and are deliberately DoS-safe:
#   * keyed by (source, username) - a burst can only ever block THAT pair, never
#     every OWNER, never every source. The window (5 min) is not longer than the
#     first Postgres lock (5 min), so this layer cannot lock anybody out for
#     longer than the database already would.
#   * no global hard block (an unauthenticated caller must not be able to switch
#     OWNER login off for everybody);
#   * a cap on concurrent owner_login calls protects the database (each
#     verification is a bcrypt-12 hash) and fails fast with "busy" without
#     touching any counter.
# `source` is NOT trusted unless OWNER_RL_TRUST_FORWARDED=true (see _login_source).
OWNER_RL_WINDOW_SECONDS = 5 * 60
OWNER_RL_PAIR_MAX = 5              # failed attempts per (source, username) per window
OWNER_RL_MAX_INFLIGHT = 4          # concurrent owner_login calls in this process
OWNER_RL_MAX_PAIRS = 5000          # memory bound; beyond it new pairs are simply not tracked

# In-process brute-force throttle for the OWNER email/password path ONLY.
# It is best-effort (lost on restart, per process). The PACKER path does NOT
# use it: PACKER lockout is durable and atomic inside Postgres.
MAX_FAILED_ATTEMPTS = 5
FAILURE_WINDOW_SECONDS = 15 * 60
LOCKOUT_SECONDS = 5 * 60

_CODE_RE = re.compile(r"^[0-9]{2}$")
_PIN_RE = re.compile(r"^[0-9]{6}$")
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}")

_clock = time.time  # replaced in tests


class AuthError(Exception):
    """Base class. str(e) is always safe to show to the user."""


class AuthConfigError(AuthError):
    """Auth configuration incomplete/invalid (fail closed)."""


class NotAuthenticated(AuthError):
    """No valid login session."""


class StepUpRequired(AuthError):
    """A sensitive action needs a fresh step-up (Supabase Auth password + TOTP)."""


class OAuthAwaitingStepUp(StepUpRequired):
    """An OAuth authorization is stored server-side and waits for the OWNER's step-up."""


class PermissionDenied(AuthError):
    """Logged in, but the role is not allowed to do this."""


# --------------------------------------------------------------------------
# Session access (server-side st.session_state; tests monkeypatch _session)
# --------------------------------------------------------------------------
def _session():
    import streamlit as st
    return st.session_state


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
def bridge_secrets():
    """st.secrets -> os.environ for the three Supabase values (same bridge
    pattern as app.py). Missing secrets (or no secrets file) are skipped;
    check_config() then fails closed and names what is missing."""
    import streamlit as st
    for name in REQUIRED_ENV + OPTIONAL_ENV:
        try:
            value = str(st.secrets[name]).strip()
        except Exception:
            continue
        if value:
            os.environ[name] = value


def _jwt_role(key):
    """Role claim of a legacy JWT-style Supabase key (anon / service_role),
    or None if the key is not a decodable JWT (e.g. new sb_* keys). The
    payload is only inspected, never trusted for authorization."""
    try:
        parts = key.split(".")
        if len(parts) != 3:
            return None
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(payload.encode())).get("role")
    except Exception:
        return None


def check_config():
    """Raise AuthConfigError (names only, never values) unless auth is fully
    and sanely configured."""
    env = {n: os.environ.get(n, "").strip() for n in REQUIRED_ENV}
    missing = [n for n, v in env.items() if not v]
    if missing:
        raise AuthConfigError(
            "Login belum bisa dipakai: secret berikut belum diset - " + ", ".join(missing) + "."
        )
    if env["SUPABASE_ANON_KEY"] == env["SUPABASE_KEY"]:
        raise AuthConfigError(
            "SUPABASE_ANON_KEY tidak boleh sama dengan SUPABASE_KEY (service-role)."
        )
    if _jwt_role(env["SUPABASE_ANON_KEY"]) == "service_role":
        raise AuthConfigError(
            "SUPABASE_ANON_KEY berisi key service-role. Pakai key anon/publishable untuk login."
        )
    if _jwt_role(env["SUPABASE_KEY"]) == "anon":
        raise AuthConfigError(
            "SUPABASE_KEY harus key service-role (server), bukan key anon."
        )
    if len(env["PIN_PEPPER"]) < MIN_PEPPER_LENGTH:
        raise AuthConfigError(f"PIN_PEPPER terlalu pendek (minimal {MIN_PEPPER_LENGTH} karakter acak).")
    if env["PIN_PEPPER"] in (env["SUPABASE_KEY"], env["SUPABASE_ANON_KEY"]):
        raise AuthConfigError("PIN_PEPPER tidak boleh sama dengan key Supabase.")


def check_owner_pin_config():
    """OWNER PIN mode only: raise AuthConfigError unless the mode is cleanly
    enabled AND the base config is valid AND OWNER_PIN_PEPPER is present, long
    enough and distinct from PIN_PEPPER and every Supabase key. Deliberately
    NOT part of check_config(): a mistake in the OWNER PIN settings closes the
    OWNER login (fail closed) but must never take PACKER login down."""
    if not owner_pin_enabled():
        raise AuthConfigError("Login OWNER dengan PIN belum diaktifkan.")
    check_config()
    _owner_pin_pepper()


def owner_pin_enabled():
    """True only when AUTH_OWNER_PIN_ENABLED is explicitly true. Unset / empty /
    false = off (default). Any other value raises AuthConfigError instead of
    guessing (fail closed: a typo must not silently pick a login mode)."""
    raw = os.environ.get(OWNER_PIN_FLAG, "").strip().lower()
    if raw in _FLAG_FALSE:
        return False
    if raw in _FLAG_TRUE:
        return True
    raise AuthConfigError(f"{OWNER_PIN_FLAG} tidak valid (pakai true atau false).")


def _owner_pin_pepper():
    """The OWNER PIN pepper, validated EVERY time it is used. There is no
    default and no fallback: never PIN_PEPPER, never a Supabase key."""
    pepper = os.environ.get(OWNER_PIN_PEPPER_ENV, "").strip()
    if not pepper:
        raise AuthConfigError(f"{OWNER_PIN_PEPPER_ENV} wajib diset saat login OWNER dengan PIN aktif.")
    if len(pepper) < MIN_PEPPER_LENGTH:
        raise AuthConfigError(f"{OWNER_PIN_PEPPER_ENV} terlalu pendek (minimal {MIN_PEPPER_LENGTH} karakter acak).")
    others = [os.environ.get(n, "").strip() for n in ("PIN_PEPPER", "SUPABASE_KEY", "SUPABASE_ANON_KEY")]
    if pepper in [o for o in others if o]:
        raise AuthConfigError(f"{OWNER_PIN_PEPPER_ENV} tidak boleh sama dengan PIN_PEPPER atau key Supabase.")
    return pepper


# --------------------------------------------------------------------------
# Clients
# --------------------------------------------------------------------------
def _new_auth_client():
    """A fresh, throwaway client for ONE sign-in (anon key, no session
    persistence, no refresh timer). Never cached, never shared."""
    from supabase import create_client
    url = os.environ.get("SUPABASE_URL", "").strip()
    anon = os.environ.get("SUPABASE_ANON_KEY", "").strip()
    try:
        from supabase import ClientOptions
        options = ClientOptions(auto_refresh_token=False, persist_session=False)
        return create_client(url, anon, options=options)
    except (ImportError, TypeError):
        return create_client(url, anon)


def _data_client():
    """The shared service-role client (profiles lookups, admin API). Never
    used for sign-in."""
    import shopee_auth
    client = shopee_auth.get_supabase_client()
    if client is None:
        raise AuthError("Supabase tidak tersedia atau belum dikonfigurasi.")
    return client


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def normalize_email(email):
    return str(email or "").strip().lower()


def scrub(text):
    """Remove anything that looks like a derived PIN secret (64 hex chars)
    from text that may be shown or logged."""
    return _HEX64_RE.sub("[redacted]", str(text))


def valid_code(code):
    return isinstance(code, str) and bool(_CODE_RE.match(code)) and code != "00"


def valid_pin(pin):
    return isinstance(pin, str) and bool(_PIN_RE.match(pin))


def derive_pin_secret(code, pin):
    """HMAC-SHA256(PIN_PEPPER, "onbie-pin-v1:<id>:<pin>") as 64 hex chars.
    This - never the raw PIN - is what leaves the app and what Postgres
    bcrypt-hashes. Without the pepper (server secret) the value cannot be
    produced or guessed, so a database dump or a direct call to any Supabase
    endpoint is useless for brute-forcing the 10^6 PIN space."""
    pepper = os.environ.get("PIN_PEPPER", "").strip()
    if len(pepper) < MIN_PEPPER_LENGTH:
        raise AuthConfigError("PIN_PEPPER belum diset dengan benar.")
    return hmac.new(
        pepper.encode(), f"onbie-pin-v1:{code}:{pin}".encode(), hashlib.sha256
    ).hexdigest()


_OWNER_USERNAME_RE = re.compile(r"[a-z][a-z0-9_.]{7,31}")


def normalize_owner_username(username):
    return str(username or "").strip().lower()


def valid_owner_username(username):
    return isinstance(username, str) and _OWNER_USERNAME_RE.fullmatch(username) is not None


def derive_owner_pin_secret(username, pin):
    """HMAC-SHA256(OWNER_PIN_PEPPER, "onbie-owner-pin-v1:<username>:<pin>") as
    64 hex chars. Separate pepper AND separate domain prefix from PACKER, so a
    PACKER secret can never verify as an OWNER secret or the other way round.
    `username` must already be normalized (lowercase)."""
    return hmac.new(
        _owner_pin_pepper().encode(), f"onbie-owner-pin-v1:{username}:{pin}".encode(), hashlib.sha256
    ).hexdigest()


def _call_rpc(name, params):
    """Call a Postgres function through the service-role data client. Never
    logs params (they contain the derived secret); errors are scrubbed."""
    client = _data_client()
    try:
        return client.rpc(name, params).execute().data
    except Exception as e:
        logger.warning("rpc %s failed: %s", name, type(e).__name__)
        raise AuthError("Layanan login tidak tersedia saat ini. Coba lagi nanti.") from None


# --------------------------------------------------------------------------
# OWNER PIN rate limit (in-process; per source and global)
# --------------------------------------------------------------------------
_owner_rl = {"pairs": {}}
_owner_rl_lock = threading.Lock()
_owner_inflight = threading.BoundedSemaphore(OWNER_RL_MAX_INFLIGHT)
_OWNER_RL_MESSAGE = "Terlalu banyak percobaan login OWNER. Coba lagi dalam beberapa menit."
_OWNER_BUSY_MESSAGE = "Server sedang sibuk. Coba lagi sebentar lagi."


def _owner_rl_reserve(source, username):
    """Atomically check the (source, username) limit and take one slot (so
    concurrent bursts cannot overshoot). Returns a token for
    _owner_rl_release(); the token is None when the pair is not tracked
    (memory bound reached - this soft layer then fails open, the Postgres
    lockout still applies)."""
    now = _clock()
    cutoff = now - OWNER_RL_WINDOW_SECONDS
    key = f"{str(source or 'unknown')[:64]}|{username}"
    with _owner_rl_lock:
        pairs = _owner_rl["pairs"]
        for k in list(pairs):
            pairs[k] = [t for t in pairs[k] if t > cutoff]
            if not pairs[k]:
                del pairs[k]
        stamps = pairs.get(key)
        if stamps is None and len(pairs) >= OWNER_RL_MAX_PAIRS:
            return None
        stamps = stamps or []
        if len(stamps) >= OWNER_RL_PAIR_MAX:
            raise AuthError(_OWNER_RL_MESSAGE)
        stamps.append(now)
        pairs[key] = stamps
    return key, now


def _owner_rl_release(token):
    if token is None:
        return
    key, stamp = token
    with _owner_rl_lock:
        bucket = _owner_rl["pairs"].get(key)
        if bucket is not None:
            if stamp in bucket:
                bucket.remove(stamp)
            if not bucket:
                del _owner_rl["pairs"][key]


# --------------------------------------------------------------------------
# Brute-force throttle (in-process, per email)
# --------------------------------------------------------------------------
_failures = {}
_failures_lock = threading.Lock()


def _throttle_check(email):
    now = _clock()
    with _failures_lock:
        stamps = [t for t in _failures.get(email, []) if now - t < FAILURE_WINDOW_SECONDS]
        if stamps:
            _failures[email] = stamps
        else:
            _failures.pop(email, None)
        if len(stamps) >= MAX_FAILED_ATTEMPTS and now - stamps[-1] < LOCKOUT_SECONDS:
            raise AuthError("Terlalu banyak percobaan login gagal. Coba lagi dalam beberapa menit.")


def _record_failure(email):
    with _failures_lock:
        _failures.setdefault(email, []).append(_clock())


def _clear_failures(email):
    with _failures_lock:
        _failures.pop(email, None)


def _reset_throttle_for_tests():
    with _failures_lock:
        _failures.clear()
    with _owner_rl_lock:
        _owner_rl["pairs"] = {}


# --------------------------------------------------------------------------
# Profiles (authorization source of truth)
# --------------------------------------------------------------------------
def _load_profile(user_id):
    """profiles row for this auth user id, or None if there is none. A
    database failure raises AuthError (fail closed - never 'no profile' and
    never 'allowed')."""
    client = _data_client()
    try:
        rows = (
            client.table(PROFILES_TABLE)
            .select("user_id,email,role,is_active")
            .eq("user_id", str(user_id))
            .execute().data
        ) or []
    except Exception as e:
        logger.warning("profiles lookup failed: %s", type(e).__name__)
        raise AuthError("Tidak dapat memverifikasi akun saat ini (database tidak tersedia).") from e
    return rows[0] if rows else None


def _profile_is_usable(profile):
    """OWNER profiles only: PACKERs authenticate with ID + PIN, never email."""
    return (
        isinstance(profile, dict)
        and profile.get("role") == ROLE_OWNER
        and profile.get("is_active") is True
    )


def _load_packer(user_id):
    """Status columns of a PACKER account (never pin_hash), or None. A
    database failure raises AuthError (fail closed)."""
    client = _data_client()
    try:
        rows = (
            client.table(PACKER_TABLE)
            .select("user_id,user_code,is_active,session_epoch")
            .eq("user_id", str(user_id))
            .execute().data
        ) or []
    except Exception as e:
        logger.warning("packer lookup failed: %s", type(e).__name__)
        raise AuthError("Tidak dapat memverifikasi akun saat ini (database tidak tersedia).") from e
    return rows[0] if rows else None


def _load_owner_pin(user_id):
    """Status columns of an OWNER PIN account (never pin_hash), or None. A
    database failure raises AuthError (fail closed)."""
    client = _data_client()
    try:
        rows = (
            client.table(OWNER_PIN_TABLE)
            .select("user_id,username,is_active,session_epoch")
            .eq("user_id", str(user_id))
            .execute().data
        ) or []
    except Exception as e:
        logger.warning("owner lookup failed: %s", type(e).__name__)
        raise AuthError("Tidak dapat memverifikasi akun saat ini (database tidak tersedia).") from e
    return rows[0] if rows else None


def _owner_pin_is_usable(row, epoch):
    """Same rule as PACKER: active AND same session_epoch (disable / PIN reset
    bump the epoch and kill every live session)."""
    return _packer_is_usable(row, epoch)


def _packer_is_usable(row, epoch):
    return (
        isinstance(row, dict)
        and row.get("is_active") is True
        and isinstance(row.get("session_epoch"), int)
        and row.get("session_epoch") == epoch
    )


def _start_session(user_id, kind, label, epoch=0):
    now = _clock()
    session = {
        "user_id": str(user_id),
        "role": _KIND_ROLE[kind],
        "kind": kind,
        "label": str(label),
        "epoch": int(epoch),
        "login_at": now,
        "last_active": now,
        "last_check": now,
    }
    _session().pop(STEP_UP_GRANT_KEY, None)      # a new login never inherits a grant ...
    _session().pop(PENDING_OAUTH_KEY, None)      # ... or a pending OAuth authorization
    _session().pop(TOTP_ENROLL_KEY, None)        # ... or a half-finished TOTP enrolment
    _session()[SESSION_KEY] = session
    return dict(session)


# --------------------------------------------------------------------------
# Login / session
# --------------------------------------------------------------------------
_GENERIC_LOGIN_ERROR = "Email atau password salah."


def _is_credential_error(exc):
    name = type(exc).__name__
    status = getattr(exc, "status", None)
    if name == "AuthInvalidCredentialsError":
        return True
    return name == "AuthApiError" and status in (400, 401, 403, 422)


def authenticate(email, password):
    """OWNER login: verify email/password with Supabase Auth, then authorize
    against `profiles` (OWNER only). On success stores the (token-free)
    session and returns it. Raises AuthError with a user-safe message
    otherwise."""
    email = normalize_email(email)
    password = str(password or "")
    if not email or not password:
        raise AuthError("Email dan password wajib diisi.")
    if owner_pin_enabled():
        # No silent fallback: with OWNER PIN mode on, the email/password path is closed.
        raise AuthError("Login OWNER dengan email dinonaktifkan. Gunakan username dan PIN.")
    check_config()
    _throttle_check(email)

    try:
        client = _new_auth_client()
        response = client.auth.sign_in_with_password({"email": email, "password": password})
    except Exception as e:
        status = getattr(e, "status", None)
        if type(e).__name__ == "AuthApiError" and status == 429:
            raise AuthError("Terlalu banyak percobaan login. Coba lagi dalam beberapa menit.") from None
        if _is_credential_error(e):
            _record_failure(email)
            raise AuthError(_GENERIC_LOGIN_ERROR) from None
        # Outage/network/unknown: not the user's fault, not counted as a failed attempt.
        logger.warning("login service error: %s", type(e).__name__)
        raise AuthError("Layanan login tidak tersedia saat ini. Coba lagi nanti.") from None
    finally:
        password = None  # do not keep the plaintext around

    user = getattr(response, "user", None)
    user_id = str(getattr(user, "id", "") or "")
    if not user_id:
        _record_failure(email)
        raise AuthError(_GENERIC_LOGIN_ERROR)

    profile = _load_profile(user_id)  # raises AuthError on DB failure (fail closed)
    if not _profile_is_usable(profile):
        raise AuthError("Akun ini tidak aktif atau bukan akun OWNER. PACKER login dengan ID dan PIN.")

    _clear_failures(email)
    return _start_session(user_id, KIND_OWNER, profile.get("email") or email)


_OWNER_PIN_ERROR = (
    "Username atau PIN salah, atau akun tidak dapat dipakai saat ini. "
    "Jika berlanjut, hubungi OWNER lain."
)


def authenticate_owner_pin(username, pin, source=None):
    """OWNER login (username + 6-digit PIN), only while AUTH_OWNER_PIN_ENABLED.

    The decision - including lockout counting - is made atomically by Postgres
    (owner_login). Wrong PIN, unknown username, locked and disabled accounts
    ALL give the same generic message (no account enumeration). `source` is the
    caller's network identity for the (source, username) soft limit (see
    _login_source); None / unknown share one bucket per username. Any unexpected response
    is a failure (fail closed)."""
    if not owner_pin_enabled():
        raise AuthError("Login OWNER dengan PIN belum diaktifkan.")
    check_owner_pin_config()             # pepper mandatory + sane; raises AuthConfigError otherwise (fail closed)
    username = normalize_owner_username(username)
    pin = str(pin or "").strip()
    if not valid_owner_username(username) or not valid_pin(pin):
        raise AuthError(_OWNER_PIN_ERROR)          # same text as a wrong PIN; nothing is sent anywhere
    secret = derive_owner_pin_secret(username, pin)
    pin = None

    token = _owner_rl_reserve(source, username)   # AuthError if this (source, username) pair is over its limit
    if not _owner_inflight.acquire(blocking=False):
        _owner_rl_release(token)                  # "busy" is not a failed attempt
        raise AuthError(_OWNER_BUSY_MESSAGE)
    try:
        result = _call_rpc("owner_login", {"p_username": username, "p_secret": secret})
    except AuthError:
        _owner_rl_release(token)                  # an outage is not the user's failed attempt
        raise
    finally:
        _owner_inflight.release()
    status = result.get("status") if isinstance(result, dict) else None

    if (
        status == "ok"
        and isinstance(result.get("user_id"), str) and result["user_id"]
        and result.get("username") == username
        and isinstance(result.get("session_epoch"), int) and not isinstance(result.get("session_epoch"), bool)
    ):
        _owner_rl_release(token)                  # successes do not count against the limit
        return _start_session(result["user_id"], KIND_OWNER_PIN, username, result["session_epoch"])
    if status in ("invalid", "locked", "inactive"):
        raise AuthError(_OWNER_PIN_ERROR)         # slot stays used; message identical for all three
    _owner_rl_release(token)
    logger.warning("owner_login returned an unexpected response")
    raise AuthError("Layanan login tidak tersedia saat ini. Coba lagi nanti.")


_PIN_ERROR_FORMAT = "ID harus 2 digit dan PIN harus 6 digit."
_PIN_ERROR_INVALID = "ID atau PIN salah."


def authenticate_pin(code, pin):
    """PACKER login (2-digit ID + 6-digit PIN). The decision - including
    lockout counting - is made atomically by Postgres (packer_login); this
    function only derives the secret, calls it and maps the status. Any
    unexpected response is treated as a failure (fail closed)."""
    code = str(code or "").strip()
    pin = str(pin or "").strip()
    if not valid_code(code) or not valid_pin(pin):
        raise AuthError(_PIN_ERROR_FORMAT)
    check_config()
    secret = derive_pin_secret(code, pin)
    pin = None  # the raw PIN is not needed (or kept) beyond this point

    result = _call_rpc("packer_login", {"p_code": code, "p_secret": secret})
    status = result.get("status") if isinstance(result, dict) else None

    if status == "invalid":
        raise AuthError(_PIN_ERROR_INVALID)
    if status == "locked":
        wait = result.get("retry_after_seconds")
        minutes = max(1, -(-int(wait) // 60)) if isinstance(wait, int) and wait > 0 else 5
        if minutes >= 120:
            # 12 h lock (15 failures): say so, and that an OWNER can open it sooner.
            raise AuthError(
                f"Akun terkunci karena terlalu banyak percobaan gagal. Coba lagi dalam {-(-minutes // 60)} jam, "
                "atau hubungi OWNER untuk membukanya sekarang."
            )
        raise AuthError(f"Akun terkunci sementara. Coba lagi dalam {minutes} menit.")
    if status == "inactive":
        raise AuthError("Akun ini tidak aktif. Hubungi OWNER.")
    if (
        status == "ok"
        and isinstance(result.get("user_id"), str) and result["user_id"]
        and result.get("user_code") == code
        and isinstance(result.get("session_epoch"), int)
    ):
        return _start_session(result["user_id"], KIND_PACKER, f"ID {code}", result["session_epoch"])
    logger.warning("packer_login returned an unexpected response")
    raise AuthError("Layanan login tidak tersedia saat ini. Coba lagi nanti.")


def logout(clear_all=False):
    s = _session()
    if clear_all:
        s.clear()
    else:
        s.pop(SESSION_KEY, None)
        s.pop(STEP_UP_GRANT_KEY, None)
        s.pop(PENDING_OAUTH_KEY, None)
        s.pop(TOTP_ENROLL_KEY, None)


def _session_is_well_formed(sess):
    return (
        isinstance(sess, dict)
        and sess.get("user_id")
        and sess.get("kind") in _KIND_ROLE
        and sess.get("role") == _KIND_ROLE[sess.get("kind")]   # a PACKER session can never claim OWNER
        and isinstance(sess.get("label"), str)
        and isinstance(sess.get("epoch"), int) and not isinstance(sess.get("epoch"), bool)
        and all(isinstance(sess.get(k), (int, float)) for k in ("login_at", "last_active", "last_check"))
    )


def current_user(touch=False, fresh=False):
    """The validated logged-in user (dict) or None.

    None = not logged in / expired / disabled / tampered (the stored session
    is dropped). Raises AuthError if the account status cannot be verified
    right now (database down): callers must treat that as 'not allowed',
    never as 'allowed'.

    fresh=True ignores the 60 s revalidation interval and re-reads the account
    NOW (role / active flag / session_epoch); used before destructive actions."""
    s = _session()
    sess = s.get(SESSION_KEY)
    if sess is None:
        return None
    if not _session_is_well_formed(sess):
        s.pop(SESSION_KEY, None)
        return None

    if sess["kind"] in (KIND_OWNER, KIND_OWNER_PIN):
        # A session minted under the other OWNER login mode never survives a mode switch
        # (turning the flag on, or rolling it back, forces a fresh login). Raises AuthConfigError
        # on an invalid flag value: fail closed. PACKER sessions never read the flag.
        if (sess["kind"] == KIND_OWNER_PIN) != owner_pin_enabled():
            s.pop(SESSION_KEY, None)
            return None

    now = _clock()
    if now - sess["login_at"] > MAX_SESSION_SECONDS or now - sess["last_active"] > IDLE_TIMEOUT_SECONDS:
        s.pop(SESSION_KEY, None)
        return None

    if fresh or now - sess["last_check"] >= REVALIDATE_SECONDS:
        if sess["kind"] == KIND_OWNER:
            usable = _profile_is_usable(_load_profile(sess["user_id"]))
        elif sess["kind"] == KIND_OWNER_PIN:
            usable = _owner_pin_is_usable(_load_owner_pin(sess["user_id"]), sess["epoch"])
        else:
            # disable / PIN reset bump session_epoch -> every live session dies here
            usable = _packer_is_usable(_load_packer(sess["user_id"]), sess["epoch"])
        # (AuthError from the lookups propagates: fail closed, session kept)
        if not usable:
            s.pop(SESSION_KEY, None)
            return None
        sess = dict(sess, last_check=now)
        s[SESSION_KEY] = sess

    if touch:
        sess = dict(sess, last_active=now)
        s[SESSION_KEY] = sess
    return dict(sess)


def require_role(*roles, touch=True, fresh=False):
    """Server-side authorization check. Returns the user dict, or raises
    NotAuthenticated / PermissionDenied (both AuthError). Call this inside
    every privileged function. No roles given = any logged-in user."""
    for r in roles:
        if r not in VALID_ROLES:
            raise ValueError(f"unknown role: {r!r}")
    user = current_user(touch=touch, fresh=fresh)
    if user is None:
        raise NotAuthenticated("Sesi login tidak valid atau sudah berakhir. Silakan login ulang.")
    allowed = roles or VALID_ROLES
    if user["role"] not in allowed:
        raise PermissionDenied("Akses ditolak: fitur ini hanya untuk " + " / ".join(allowed) + ".")
    return user


def require_step_up(user):
    """Spend the OWNER's step-up grant (Supabase Auth password + TOTP, see step_up.py)
    for ONE sensitive action. Raises StepUpRequired unless a valid single-use grant
    exists; fails closed on any error. `user` is the freshly revalidated session."""
    import step_up
    step_up.consume_step_up(user)


def oauth_authorize(provider, code=None, shop_id=None):
    """Shopee / TikTok callback gate: returns the (code, shop_id) to exchange now, or
    raises OAuthAwaitingStepUp / AuthError (see step_up.oauth_authorize). Legacy OWNER
    sessions pass through unchanged."""
    import step_up
    return step_up.oauth_authorize(provider, code, shop_id)


def oauth_pending(provider):
    """True while an OAuth authorization of this provider waits for step-up (cheap)."""
    import step_up
    return step_up.has_pending_oauth(provider)


def is_owner():
    """UI helper (hiding controls). NOT an authorization check - privileged
    functions call require_role() themselves."""
    try:
        user = current_user(touch=False)
    except AuthError:
        return False
    return bool(user) and user["role"] == ROLE_OWNER


def is_owner_pin_session():
    """UI helper (hiding controls): the current session is an OWNER PIN session."""
    try:
        user = current_user(touch=False)
    except AuthError:
        return False
    return bool(user) and user["role"] == ROLE_OWNER and user.get("kind") == KIND_OWNER_PIN


# --------------------------------------------------------------------------
# Streamlit UI helpers
# --------------------------------------------------------------------------
def _login_source(st):
    """Network identity for the OWNER PIN soft limit.

    DEFAULT: "unknown" - X-Forwarded-For is NOT trusted. Whether Streamlit
    Community Cloud appends the real client IP, adds a trailing internal proxy
    hop, or passes client-supplied values through is unverified, and a wrong
    guess either lets an attacker mint fresh sources or lumps everybody into one.
    Only when OWNER_RL_TRUST_FORWARDED is explicitly true (after verifying the
    header in staging) is the LAST X-Forwarded-For entry used (the one appended
    by the nearest proxy; earlier entries are client-controlled)."""
    if os.environ.get(OWNER_RL_TRUST_ENV, "").strip().lower() not in _FLAG_TRUE:
        return "unknown"
    try:
        parts = [p.strip() for p in str(st.context.headers.get("X-Forwarded-For", "")).split(",") if p.strip()]
        return parts[-1] if parts else "unknown"
    except Exception:
        return "unknown"


def _render_login(st):
    st.subheader("🔐 Login")
    try:
        owner_pin, owner_mode_error = owner_pin_enabled(), None
    except AuthConfigError as e:        # invalid flag value: the OWNER tab is closed, PACKER login is not affected
        owner_pin, owner_mode_error = False, str(e)
    tab_packer, tab_owner = st.tabs(["PACKER (ID + PIN)", "OWNER (username + PIN)" if owner_pin else "OWNER (email)"])

    with tab_packer:
        with st.form("auth_pin_form"):
            code = st.text_input("ID (2 digit)", max_chars=2)
            pin = st.text_input("PIN (6 digit)", type="password", max_chars=6)
            submitted_pin = st.form_submit_button("Masuk")
        if submitted_pin:
            try:
                authenticate_pin(code, pin)
            except AuthError as e:
                st.error(f"❌ {e}")
            else:
                st.rerun()

    with tab_owner:
        if owner_mode_error:
            st.error(f"❌ {owner_mode_error}")
            return
        if owner_pin:
            with st.form("auth_owner_pin_form"):
                username = st.text_input("Username OWNER")
                owner_pin_value = st.text_input("PIN (6 digit)", type="password", max_chars=6, key="auth_owner_pin_value")
                submitted_owner_pin = st.form_submit_button("Masuk sebagai OWNER")
            if submitted_owner_pin:
                try:
                    authenticate_owner_pin(username, owner_pin_value, source=_login_source(st))
                except AuthError as e:
                    st.error(f"❌ {e}")
                else:
                    st.rerun()
            return
        with st.form("auth_login_form"):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Masuk sebagai OWNER")
        if submitted:
            try:
                authenticate(email, password)
            except AuthError as e:
                st.error(f"❌ {e}")
            else:
                st.rerun()


def gate(roles=None):
    """Page-level gate: returns the user dict, or renders the login /
    error screen and calls st.stop(). `roles` restricts the page to those
    roles (default: any logged-in user). Call after bridge_secrets()."""
    import streamlit as st

    try:
        check_config()
    except AuthConfigError as e:
        st.error(f"❌ {e}")
        st.stop()

    try:
        user = current_user(touch=True)
    except AuthError as e:
        st.error(f"❌ {e}")
        st.button("🔄 Coba lagi", key="btn_auth_retry")
        st.stop()

    if user is None:
        _render_login(st)
        st.stop()

    allowed = roles or VALID_ROLES
    if user["role"] not in allowed:
        # Drop any OAuth ?code= still in the URL: it must not outlive a denied visit.
        st.query_params.clear()
        st.error("❌ Akses ditolak: halaman ini hanya untuk " + " / ".join(allowed) + ".")
        if st.button("Logout", key="btn_auth_denied_logout"):
            logout(clear_all=True)
            st.rerun()
        st.stop()
    return user


def fragment_guard(touch=False):
    """First line of every @st.fragment body. A fragment rerun skips the
    page-level gate, so re-check here; if the session is gone (expired,
    disabled, logged out) trigger a full-app rerun so gate() takes over."""
    import streamlit as st
    try:
        user = current_user(touch=touch)
    except AuthError:
        user = None
    if user is None:
        st.rerun()  # scope="app": gate() renders login / error
    return user


def render_user_box():
    """Sidebar: who is logged in + Logout."""
    import streamlit as st
    try:
        user = current_user(touch=False)
    except AuthError:
        user = None
    if not user:
        return
    st.caption(f"👤 {user['label']} · {user['role']}")
    if st.button("Logout", key="btn_logout"):
        logout(clear_all=True)
        st.rerun()
