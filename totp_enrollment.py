"""OWNER TOTP enrolment (primitives only; the UI is owner_security_ui.py).

Enrolment is possible ONLY inside an enrolment window that an audited third party opened in
Postgres (operator break-glass = first factor, another OWNER's reset, or a recovery code; see
OWNER_TOTP_BOOTSTRAP.md). The application can neither claim the first factor nor replace a
registered one: owner_totp_register (SQL) refuses without a window, and this module also
refuses before touching Supabase Auth.

  enrollment_status()                 read-only: registered / window_open / linked
  begin_enrollment(email, password)   password check, removes stale Supabase factors of this user
                                      (only while NO factor is registered and the window is open),
                                      enrols a new factor and returns the QR ONCE. The secret/QR is
                                      never kept in session state (only the factor id + binding).
  complete_enrollment(email, password, code)
                                      verifies the first code, then registers the factor in Postgres.
                                      If registration is refused the Supabase factor is deleted.
  cancel_enrollment()                 drop the half-finished enrolment (and its unverified factor).

Supabase calls use a throwaway client that signs out with scope "local" only. Errors are generic;
passwords, codes, QR, secrets and tokens are never logged or put into an exception text.
"""
import logging
import re
import secrets

import account_admin
import auth_guard
import owner_recovery
import step_up
from auth_guard import AuthError, KIND_OWNER_PIN

logger = logging.getLogger("onbie.auth")

ENROLL_TTL_SECONDS = 10 * 60
MAX_CODE_ATTEMPTS = 5
_THROTTLE_PREFIX = "totpenroll:"
_TOTP_RE = re.compile(r"[0-9]{6}")
KEY = auth_guard.TOTP_ENROLL_KEY

_FAILED = "Pendaftaran TOTP gagal. Periksa password dan kode, lalu coba lagi."
_CLOSED = "Pendaftaran TOTP tidak dibuka. Minta operator membuka jendela pendaftaran atau OWNER lain mereset faktor Anda."
_EXPIRED = "Pendaftaran TOTP kedaluwarsa. Mulai lagi dari awal."
_NONE = "Belum ada pendaftaran TOTP yang sedang berjalan. Mulai dari awal."


def _owner():
    user = account_admin._owner_fresh()
    if user.get("kind") != KIND_OWNER_PIN:
        raise AuthError("Fitur ini hanya untuk OWNER yang login dengan username dan PIN.")
    return user


def _row(user):
    client = auth_guard._data_client()
    try:
        rows = (client.table(auth_guard.OWNER_PIN_TABLE)
                .select("user_id,is_active,session_epoch,auth_user_id,totp_factor_id")
                .eq("user_id", str(user["user_id"])).execute().data) or []
    except Exception as e:
        logger.warning("enrolment lookup failed: %s", type(e).__name__)
        raise AuthError("Tidak dapat memverifikasi akun saat ini (database tidak tersedia).") from e
    return rows[0] if rows else None


def _window_open(user):
    try:
        data = auth_guard._data_client().rpc("owner_totp_enrollment_open", {"p_owner": str(user["user_id"])}).execute().data
    except Exception as e:
        logger.warning("enrolment window lookup failed: %s", type(e).__name__)
        raise AuthError("Tidak dapat memverifikasi akun saat ini (database tidak tersedia).") from e
    return data is True


def enrollment_status():
    """{"registered", "window_open", "linked", "in_progress"} for the current OWNER PIN session."""
    user = _owner()
    row = _row(user)
    if not row or not auth_guard._owner_pin_is_usable(row, user["epoch"]):
        raise AuthError("Sesi OWNER tidak valid. Login ulang.")
    registered = bool(row.get("totp_factor_id"))
    return {"registered": registered,
            "linked": bool(row.get("auth_user_id")),
            "window_open": (not registered) and _window_open(user),
            "in_progress": enrollment_in_progress()}


def _state():
    st = auth_guard._session().get(KEY)
    return st if isinstance(st, dict) else None


def enrollment_in_progress():
    """True while a live, session-bound half-finished enrolment exists. Cheap (session state only)."""
    st = _state()
    if st is None:
        return False
    try:
        user = auth_guard.current_user(touch=False, fresh=True)
        live = user is not None and user.get("kind") == KIND_OWNER_PIN \
            and (st.get("owner_id"), st.get("epoch"), st.get("login_at")) == (str(user["user_id"]), int(user["epoch"]), user["login_at"]) \
            and auth_guard._clock() < st.get("expires_at", 0)
    except Exception:
        return False
    if not live:
        auth_guard._session().pop(KEY, None)
    return bool(live)


def _admin_mfa():
    return auth_guard._data_client().auth.admin.mfa


def _delete_factor(auth_user_id, factor_id):
    try:
        _admin_mfa().delete_factor({"id": str(factor_id), "user_id": auth_user_id})
    except Exception as e:
        logger.warning("factor cleanup failed: %s", type(e).__name__)


def _purge_factors(auth_user_id):
    """Remove every Supabase factor of this user. Only called while Postgres says NO factor is
    registered and the window is open, so nothing that protects the account is lost."""
    mfa = _admin_mfa()
    listing = mfa.list_factors({"user_id": auth_user_id})
    factors = getattr(listing, "factors", listing)
    for f in factors or []:
        mfa.delete_factor({"id": str(getattr(f, "id", "")), "user_id": auth_user_id})


def _sign_in(client, email, password, link):
    signed = client.auth.sign_in_with_password({"email": email, "password": password})
    if str(getattr(getattr(signed, "user", None), "id", "")).lower() != link:
        raise ValueError("identity mismatch")


def _local_sign_out(client):
    if client is not None:
        try:
            client.auth.sign_out({"scope": "local"})
        except Exception:
            pass


def _inputs(email, password):
    email = auth_guard.normalize_email(email)
    if not email or not isinstance(password, str) or not password:
        raise AuthError(_FAILED)
    return email


def begin_enrollment(email, password):
    """Start enrolment; returns {"qr_svg", "secret", "uri"} to be SHOWN ONCE by the caller."""
    user = _owner()
    email = _inputs(email, password)
    row = _row(user)
    if not row or not auth_guard._owner_pin_is_usable(row, user["epoch"]) or not row.get("auth_user_id"):
        raise AuthError(_FAILED)
    if row.get("totp_factor_id") or not _window_open(user):
        auth_guard._session().pop(KEY, None)
        raise AuthError(_CLOSED)
    link = str(row["auth_user_id"]).strip().lower()
    key = _THROTTLE_PREFIX + str(user["user_id"])
    auth_guard._throttle_check(key)
    auth_guard._session().pop(KEY, None)
    client = None
    try:
        client = auth_guard._new_auth_client()
        _sign_in(client, email, password, link)               # password + identity checked BEFORE anything is deleted
        _local_sign_out(client)
        _purge_factors(link)                                  # stale factors would break "exactly one verified factor"
        client = auth_guard._new_auth_client()
        _sign_in(client, email, password, link)
        res = client.auth.mfa.enroll({"factor_type": "totp", "issuer": "Onbie Packing",
                                      "friendly_name": "onbie-" + secrets.token_hex(4)})
        totp = getattr(res, "totp", None)
        factor_id = str(getattr(res, "id", "") or "")
        qr, sec, uri = (getattr(totp, "qr_code", None), getattr(totp, "secret", None), getattr(totp, "uri", None))
        if str(getattr(res, "type", "totp")) != "totp" or not factor_id or not qr or not sec:
            raise ValueError("unexpected enrol response")
    except AuthError:
        raise
    except Exception as e:
        auth_guard._record_failure(key)
        logger.warning("totp enrolment start failed: %s", type(e).__name__)
        raise AuthError(_FAILED) from None
    finally:
        _local_sign_out(client)
    again = _owner()                                          # the session may have died while we talked to Supabase
    if (str(again["user_id"]), again["epoch"], again["login_at"]) != (str(user["user_id"]), user["epoch"], user["login_at"]):
        _delete_factor(link, factor_id)
        raise AuthError(_FAILED)
    now = auth_guard._clock()
    auth_guard._session()[KEY] = {          # NO secret, QR, password or token is stored
        "factor_id": factor_id, "auth_user_id": link, "owner_id": str(user["user_id"]),
        "epoch": int(user["epoch"]), "login_at": user["login_at"],
        "created_at": now, "expires_at": now + ENROLL_TTL_SECONDS, "attempts": 0,
    }
    auth_guard._clear_failures(key)
    return {"qr_svg": qr, "secret": sec, "uri": uri}


def cancel_enrollment():
    st = auth_guard._session().pop(KEY, None)
    if isinstance(st, dict) and st.get("factor_id") and st.get("auth_user_id"):
        _delete_factor(st["auth_user_id"], st["factor_id"])


def complete_enrollment(email, password, code):
    """Verify the first TOTP code of the pending factor and register it. Raises AuthError."""
    user = _owner()
    st = _state()
    if st is None:
        raise AuthError(_NONE)
    if not enrollment_in_progress():
        auth_guard._session().pop(KEY, None)
        raise AuthError(_EXPIRED)
    email = _inputs(email, password)
    code = str(code or "").strip().replace(" ", "")
    if not _TOTP_RE.fullmatch(code):
        raise AuthError("Kode TOTP harus 6 digit.")
    st["attempts"] = st.get("attempts", 0) + 1
    if st["attempts"] > MAX_CODE_ATTEMPTS:
        cancel_enrollment()
        raise AuthError("Terlalu banyak percobaan. Mulai pendaftaran dari awal.")
    key = _THROTTLE_PREFIX + str(user["user_id"])
    auth_guard._throttle_check(key)
    link, factor_id = st["auth_user_id"], st["factor_id"]
    row = _row(user)
    if not row or not auth_guard._owner_pin_is_usable(row, user["epoch"]) \
            or str(row.get("auth_user_id") or "").lower() != link or row.get("totp_factor_id") or not _window_open(user):
        cancel_enrollment()
        raise AuthError(_CLOSED)
    client = None
    try:
        client = auth_guard._new_auth_client()
        _sign_in(client, email, password, link)
        listing = client.auth.mfa.list_factors()
        every = list(getattr(listing, "all", None) or [])
        if len(every) != 1 or str(getattr(every[0], "id", "")).lower() != factor_id.lower() \
                or str(getattr(every[0], "status", "")) != "unverified":
            raise ValueError("unexpected factors")
        verified = client.auth.mfa.challenge_and_verify({"factor_id": factor_id, "code": code})
        if step_up._aal2_user_id(client, getattr(verified, "access_token", None), auth_guard._clock()) != link:
            raise ValueError("token user mismatch")
    except AuthError:
        raise
    except Exception as e:
        auth_guard._record_failure(key)
        logger.warning("totp enrolment verification failed: %s", type(e).__name__)
        raise AuthError(_FAILED) from None
    finally:
        _local_sign_out(client)
    try:
        owner_recovery.register_totp_factor(factor_id)        # Postgres decides: window open AND no factor
    except AuthError:
        cancel_enrollment()                                   # also removes the now-verified Supabase factor
        raise
    auth_guard._session().pop(KEY, None)
    auth_guard._clear_failures(key)
