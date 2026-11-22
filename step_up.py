"""OWNER step-up: Supabase Auth password + TOTP (AAL2) -> a short, single-use grant.

Daily login stays username + PIN (auth_guard). Sensitive actions additionally need
a step-up that is SEPARATE from the PIN:

    verify_step_up(email, password, totp_code)   # call from a (later) step-up form
        -> stores ONE grant in server-side session state
    consume_step_up(user)                        # called by auth_guard.require_step_up
        -> pops the grant (single use) and re-validates everything, or raises

Properties (all enforced here, all covered by test_step_up.py):
  * The Supabase Auth user must be the one linked to THIS OWNER account
    (owner_accounts.auth_user_id); no link / a different user -> refused.
  * AAL2 is verified server-side: the AAL2 token is validated by Supabase
    (auth.get_user) and its aal / sub / amr claims are checked; the app never
    trusts a client-side flag.
  * Grant lifetime <= STEP_UP_TTL_SECONDS (5 min), bound to the OWNER id, the
    Supabase user id, the session_epoch and the session's login_at.
  * Every sensitive action consumes the grant ONCE (popped before any check, so
    a failing check still burns it; replay is impossible).
  * The OWNER session is re-read from the database immediately before the
    action (fresh) and again when the grant is issued.
  * Step-up is bound to ONE registered factor (owner_accounts.totp_factor_id): a missing,
    unverified, unexpected or additional verified factor fails closed.
  * No Supabase access/refresh token is ever stored: the throwaway client lives
    inside verify_step_up and is signed out in `finally`; the grant holds ids and
    timestamps only.
  * Any verification or database error fails closed with a generic message.
"""
import base64
import json
import logging
import re
import secrets

import auth_guard
from auth_guard import AuthError, StepUpRequired

logger = logging.getLogger(__name__)

STEP_UP_TTL_SECONDS = 5 * 60          # hard maximum, also re-checked at consume time
MAX_TOKEN_AGE_SECONDS = 120           # the AAL2 token must have been issued just now
GRANT_KEY = auth_guard.STEP_UP_GRANT_KEY
_THROTTLE_PREFIX = "stepup:"
_TOTP_RE = re.compile(r"[0-9]{6}")

_FAILED = "Verifikasi tambahan gagal."
_REQUIRED = "Verifikasi tambahan (password + TOTP) diperlukan. Aksi ini ditolak."


def _fail():
    return StepUpRequired(_FAILED)


# --------------------------------------------------------------------------
# Database lookups (service_role, status columns only)
# --------------------------------------------------------------------------
def _load_link(owner_id):
    """(is_active, session_epoch, auth_user_id, totp_factor_id) row of this OWNER, or None.
    A database failure raises AuthError (fail closed)."""
    client = auth_guard._data_client()
    try:
        rows = (
            client.table(auth_guard.OWNER_PIN_TABLE)
            .select("user_id,is_active,session_epoch,auth_user_id,totp_factor_id")
            .eq("user_id", str(owner_id))
            .execute().data
        ) or []
    except Exception as e:
        logger.warning("step-up lookup failed: %s", type(e).__name__)
        raise AuthError("Tidak dapat memverifikasi akun saat ini (database tidak tersedia).") from e
    return rows[0] if rows else None


def _linked_identity(row, epoch):
    """(Supabase user id, registered TOTP factor id) of a usable OWNER row, else None.
    BOTH must be present: no link or no registered factor means no step-up."""
    if not row or not auth_guard._owner_pin_is_usable(row, epoch):
        return None
    link = str(row.get("auth_user_id") or "").strip().lower()
    factor = str(row.get("totp_factor_id") or "").strip().lower()
    return (link, factor) if link and factor else None


# --------------------------------------------------------------------------
# JWT claims (read only AFTER Supabase has validated the token server-side)
# --------------------------------------------------------------------------
def _claims(jwt):
    try:
        payload = str(jwt).split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode()))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _has_totp_amr(claims):
    amr = claims.get("amr")
    if not isinstance(amr, list):
        return False
    for entry in amr:
        method = entry.get("method") if isinstance(entry, dict) else entry
        if method == "totp":
            return True
    return False


def _check_registered_factor(client, expected):
    """The user's factor list must contain the REGISTERED factor as a verified TOTP factor
    and no other verified factor of any type (an extra verified factor, e.g. one added from
    a password-only session, is refused, never silently accepted). Unverified factors cannot
    satisfy AAL2 and are ignored. Raises ValueError otherwise."""
    listing = client.auth.mfa.list_factors()
    by_id = {}
    for attr in ("all", "totp", "phone"):
        for factor in getattr(listing, attr, None) or []:
            by_id[str(getattr(factor, "id", "")).lower()] = factor
    verified = [f for f in by_id.values() if str(getattr(f, "status", "")) == "verified"]
    if len(verified) != 1:
        raise ValueError("expected exactly one verified factor")
    only = verified[0]
    if str(getattr(only, "id", "")).lower() != expected or str(getattr(only, "factor_type", "")) != "totp":
        raise ValueError("verified factor is not the registered TOTP factor")


def _aal2_user_id(client, access_token, now):
    """Ask Supabase to validate the AAL2 token, then check its claims. Returns the
    token's user id (lower case) or raises."""
    if not isinstance(access_token, str) or not access_token:
        raise ValueError("no token")
    resp = client.auth.get_user(access_token)           # server-side validation (network call to Supabase Auth)
    server_user = getattr(resp, "user", None)
    claims = _claims(access_token)
    if server_user is None or claims is None:
        raise ValueError("token rejected")
    sub = str(claims.get("sub") or "").lower()
    if claims.get("aal") != "aal2" or not _has_totp_amr(claims):
        raise ValueError("not aal2")
    if not sub or str(getattr(server_user, "id", "")).lower() != sub:
        raise ValueError("subject mismatch")
    iat = claims.get("iat")
    if not isinstance(iat, (int, float)) or isinstance(iat, bool) or not (0 <= now - iat <= MAX_TOKEN_AGE_SECONDS):
        raise ValueError("stale token")
    return sub


# --------------------------------------------------------------------------
# Issue a grant
# --------------------------------------------------------------------------
def verify_step_up(email, password, totp_code):
    """Verify Supabase Auth password + TOTP for the CURRENT OWNER PIN session and
    store a single-use grant. Raises StepUpRequired (generic text) on every failure.
    Returns None: the caller learns nothing beyond 'it worked' / 'it did not'."""
    session = auth_guard._session()
    session.pop(GRANT_KEY, None)                          # never keep an older grant around

    user = auth_guard.require_role(auth_guard.ROLE_OWNER, fresh=True)
    if user.get("kind") != auth_guard.KIND_OWNER_PIN:
        raise StepUpRequired(_REQUIRED)

    email = auth_guard.normalize_email(email)
    if not email or not isinstance(password, str) or not password or not isinstance(totp_code, str):
        raise _fail()
    code = totp_code.strip().replace(" ", "")
    if not _TOTP_RE.fullmatch(code):
        raise _fail()

    identity = _linked_identity(_load_link(user["user_id"]), user["epoch"])
    if identity is None:
        raise _fail()                                     # no link / no registered factor / inactive / stale epoch
    link, factor_id = identity

    key = _THROTTLE_PREFIX + str(user["user_id"])
    auth_guard._throttle_check(key)

    client = None
    try:
        client = auth_guard._new_auth_client()
        signed = client.auth.sign_in_with_password({"email": email, "password": password})
        if str(getattr(getattr(signed, "user", None), "id", "")).lower() != link:
            raise ValueError("identity mismatch")          # a valid Supabase user, but NOT this OWNER's
        _check_registered_factor(client, factor_id)
        verified = client.auth.mfa.challenge_and_verify({"factor_id": factor_id, "code": code})
        token = getattr(verified, "access_token", None)
        if _aal2_user_id(client, token, auth_guard._clock()) != link:
            raise ValueError("token user mismatch")
    except AuthError:
        raise
    except Exception as e:                                # wrong password / TOTP / network: all the same to the caller
        auth_guard._record_failure(key)
        logger.warning("step-up verification failed: %s", type(e).__name__)
        raise _fail() from None
    finally:
        if client is not None:
            try:
                client.auth.sign_out({"scope": "local"})       # THIS throwaway session only: never revoke the user's other sessions
            except Exception:
                pass

    # The session may have been killed (PIN reset, deactivation) while we talked to Supabase.
    again = auth_guard.require_role(auth_guard.ROLE_OWNER, touch=False, fresh=True)
    if (again.get("user_id"), again.get("epoch"), again.get("login_at")) != \
            (user["user_id"], user["epoch"], user["login_at"]):
        raise _fail()
    if _linked_identity(_load_link(user["user_id"]), user["epoch"]) != identity:
        raise _fail()

    now = auth_guard._clock()
    session[GRANT_KEY] = {
        "owner_id": str(user["user_id"]),
        "auth_user_id": link,
        "factor_id": factor_id,
        "epoch": int(user["epoch"]),
        "login_at": user["login_at"],
        "issued_at": now,
        "expires_at": now + STEP_UP_TTL_SECONDS,
        "nonce": secrets.token_hex(8),
    }
    auth_guard._clear_failures(key)


# --------------------------------------------------------------------------
# Consume a grant (once per sensitive action)
# --------------------------------------------------------------------------
def consume_step_up(user):
    """Spend the grant for ONE sensitive action. Raises StepUpRequired unless every
    check passes; the grant is gone either way (replay-proof)."""
    grant = auth_guard._session().pop(GRANT_KEY, None)    # first: a failing check still burns it
    if not isinstance(grant, dict) or not isinstance(user, dict):
        raise StepUpRequired(_REQUIRED)
    try:
        now = auth_guard._clock()
        issued, expires = grant["issued_at"], grant["expires_at"]
        if not (issued <= now < expires) or now - issued >= STEP_UP_TTL_SECONDS or expires - issued > STEP_UP_TTL_SECONDS:
            raise StepUpRequired(_REQUIRED)
        if user.get("kind") != auth_guard.KIND_OWNER_PIN:
            raise _fail()
        if (grant["owner_id"], grant["epoch"], grant["login_at"]) != \
                (str(user.get("user_id")), user.get("epoch"), user.get("login_at")):
            raise _fail()
        current = auth_guard.current_user(fresh=True)     # the OWNER session, re-read from the database now
        if current is None or (str(current["user_id"]), current["epoch"], current["login_at"]) != \
                (grant["owner_id"], grant["epoch"], grant["login_at"]):
            raise _fail()
        if _linked_identity(_load_link(grant["owner_id"]), grant["epoch"]) != (grant["auth_user_id"], grant["factor_id"]):
            raise _fail()                                  # unlinked, re-linked, factor reset / replaced, deactivated or epoch bumped
    except StepUpRequired:
        raise
    except Exception as e:                                # incl. AuthError (database down), KeyError, TypeError
        logger.warning("step-up consume failed: %s", type(e).__name__)
        raise _fail() from None


# --------------------------------------------------------------------------
# Pending OAuth (the redirect back from Shopee / TikTok starts a NEW Streamlit
# session, so the step-up has to happen AFTER the redirect: the one-time code
# waits server-side, bound to the OWNER session, until a single-use grant exists)
# --------------------------------------------------------------------------
PENDING_OAUTH_TTL_SECONDS = 5 * 60
PENDING_KEY = auth_guard.PENDING_OAUTH_KEY
OAUTH_PROVIDERS = ("shopee", "tiktok")
_OAUTH_CODE_RE = re.compile(r"[\x21-\x7e]{1,2048}")      # printable ASCII, no whitespace
_SHOP_ID_RE = re.compile(r"[0-9]{1,20}")
_AWAITING = ("Verifikasi tambahan (password + TOTP) diperlukan sebelum koneksi dilanjutkan. "
             "Otorisasi menunggu maksimal 5 menit. Isi formulir verifikasi (sidebar: 🔐 Keamanan OWNER).")
_NO_PENDING = "Tidak ada otorisasi OAuth yang menunggu. Ulangi koneksi dari awal."


def _pending_dict(create=False):
    session = auth_guard._session()
    store = session.get(PENDING_KEY)
    if not isinstance(store, dict):
        store = {}
        if create:
            session[PENDING_KEY] = store
    return store


def _drop_pending(provider=None):
    session = auth_guard._session()
    store = session.get(PENDING_KEY)
    if provider is None or not isinstance(store, dict):
        session.pop(PENDING_KEY, None)
        return
    store.pop(provider, None)
    if not store:
        session.pop(PENDING_KEY, None)


def _in_time(record, now):
    issued, expires = record.get("created_at", record.get("issued_at")), record["expires_at"]
    return issued <= now < expires and expires - issued <= PENDING_OAUTH_TTL_SECONDS


def _bound(record, user):
    return (record["owner_id"], record["epoch"], record["login_at"]) == \
        (str(user.get("user_id")), user.get("epoch"), user.get("login_at"))


def stash_pending_oauth(provider, code, shop_id=None):
    """Keep ONE pending authorization (code + shop_id) server-side for an OWNER PIN
    session. Replaces any earlier pending entry of the same provider. Nothing is stored
    when the input is malformed. The values are never logged or put in an error text."""
    if provider not in OAUTH_PROVIDERS:
        raise AuthError("Provider OAuth tidak dikenal.")
    user = auth_guard.require_role(auth_guard.ROLE_OWNER, fresh=True)
    if user.get("kind") != auth_guard.KIND_OWNER_PIN:
        raise AuthError("Hanya OWNER yang login dengan username dan PIN yang bisa menunda otorisasi.")
    _drop_pending(provider)
    # A provider redirect ALWAYS needs a step-up performed AFTER it: any grant that exists
    # right now (e.g. spent earlier for another action) is burned here, so it cannot carry
    # the new authorization code through.
    auth_guard._session().pop(GRANT_KEY, None)
    shop_id = "" if shop_id is None else shop_id
    if not isinstance(code, str) or not _OAUTH_CODE_RE.fullmatch(code):
        raise AuthError("Parameter otorisasi tidak valid. Tidak ada token yang disimpan.")
    if not isinstance(shop_id, str) or (provider == "shopee" and not _SHOP_ID_RE.fullmatch(shop_id)) \
            or (provider != "shopee" and shop_id != ""):
        raise AuthError("Parameter otorisasi tidak lengkap atau tidak valid (shop_id). Tidak ada token yang disimpan.")
    now = auth_guard._clock()
    _pending_dict(create=True)[provider] = {
        "code": code,
        "shop_id": shop_id,
        "owner_id": str(user["user_id"]),
        "epoch": int(user["epoch"]),
        "login_at": user["login_at"],
        "created_at": now,
        "expires_at": now + PENDING_OAUTH_TTL_SECONDS,
    }


def has_pending_oauth(provider):
    """True while a live pending authorization of this provider belongs to the current
    session. Reads session state only (cheap); expired / foreign entries are dropped."""
    entry = _pending_dict().get(provider)
    if entry is None:
        return False
    try:
        user = auth_guard.current_user()
        live = isinstance(entry, dict) and user is not None and user.get("kind") == auth_guard.KIND_OWNER_PIN \
            and _in_time(entry, auth_guard._clock()) and _bound(entry, user)
    except AuthError:
        return False                                      # cannot verify right now: not usable, left to expire
    except Exception:
        live = False
    if not live:
        _drop_pending(provider)
    return bool(live)


def grant_ready(not_before=None):
    """True when an unexpired step-up grant bound to the CURRENT session exists (and, when
    not_before is given, was issued at or after that time). Does not consume it
    (consume_step_up does, once)."""
    grant = auth_guard._session().get(GRANT_KEY)
    try:
        user = auth_guard.current_user()
        return isinstance(grant, dict) and user is not None and user.get("kind") == auth_guard.KIND_OWNER_PIN \
            and _in_time(grant, auth_guard._clock()) and _bound(grant, user) \
            and (not_before is None or grant["issued_at"] >= not_before)
    except Exception:
        return False


def complete_pending_oauth(provider):
    """Spend the pending authorization AND one step-up grant; returns (code, shop_id).
    The pending entry is popped first, so success, failure and expiry all clear it."""
    store = _pending_dict()
    entry = store.get(provider)
    _drop_pending(provider)
    if not isinstance(entry, dict):
        raise AuthError(_NO_PENDING)
    try:
        if not _in_time(entry, auth_guard._clock()):
            raise AuthError("Otorisasi OAuth kedaluwarsa. Ulangi koneksi dari awal.")
        user = auth_guard.require_role(auth_guard.ROLE_OWNER, touch=False, fresh=True)
        if user.get("kind") != auth_guard.KIND_OWNER_PIN or not _bound(entry, user):
            raise _fail()
        code, shop_id = entry["code"], entry["shop_id"]
        if not grant_ready(entry["created_at"]):          # step-up must come AFTER the redirect
            auth_guard._session().pop(GRANT_KEY, None)
            raise _fail()
    except AuthError:
        raise
    except Exception:
        raise _fail() from None
    consume_step_up(user)                                 # single-use grant, re-validated against the database
    return code, shop_id


def oauth_authorize(provider, code=None, shop_id=None):
    """The single entry point for the Shopee / TikTok callback handlers. Returns the
    (code, shop_id) to exchange NOW, or raises:
      OAuthAwaitingStepUp - stored server-side; do the step-up, call again (no URL params needed)
      AuthError           - refused; nothing was kept
    Legacy OWNER sessions (flag off) are returned unchanged: no step-up, no pending state."""
    if provider not in OAUTH_PROVIDERS:
        raise AuthError("Provider OAuth tidak dikenal.")
    try:
        user = auth_guard.require_role(auth_guard.ROLE_OWNER)
    except AuthError:
        _drop_pending(provider)
        raise
    if user.get("kind") != auth_guard.KIND_OWNER_PIN:
        return code, shop_id
    if code or shop_id:
        stash_pending_oauth(provider, code, shop_id)
    if not has_pending_oauth(provider):
        raise AuthError(_NO_PENDING)
    entry = _pending_dict().get(provider)
    if not grant_ready(entry["created_at"]):
        raise auth_guard.OAuthAwaitingStepUp(_AWAITING)
    return complete_pending_oauth(provider)
