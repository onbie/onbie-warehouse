"""OWNER TOTP factor registration + one-time recovery codes (primitives only, no UI).

SQL side: supabase_owner_totp_setup.sql. This module is the only Python caller of
owner_totp_register / owner_recovery_generate / owner_recovery_consume.

  register_totp_factor(factor_id)  pin the Supabase Auth TOTP factor to the OWNER. SQL refuses
                                   it unless the OWNER has no factor AND has never enrolled one
                                   (first enrolment) or a replacement window is open (opened only
                                   by recovery / another OWNER's reset / break-glass). A password-only
                                   (AAL1) session can therefore never replace a registered factor.
  generate_recovery_codes()        STEP-UP REQUIRED. Returns 10 plaintext codes, shown ONCE by the
                                   caller; only bcrypt hashes of an HMAC are stored in Postgres.
  redeem_recovery_code(code)       lost authenticator: spends one code (atomic in SQL), which clears
                                   the registered factor, ends every session of this OWNER and
                                   opens the replacement window. Wrong attempts are rate-limited and
                                   audited in SQL; errors never contain the code.

Codes are never logged, never kept in session state and never put in an exception text.
"""
import hmac
import hashlib
import re
import secrets
import uuid

import account_admin
import auth_guard
from auth_guard import AuthError, KIND_OWNER_PIN

RECOVERY_CODE_COUNT = 10
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"        # 32 symbols (no I, O, 0, 1): 16 chars = 80 bits
_BODY_LEN = 16
_CODE_RE = re.compile(r"(0[1-9]|10)([A-HJ-NP-Z2-9]{16})")
_DOMAIN = "onbie-owner-recovery-v1"

_INVALID = "Kode pemulihan tidak valid atau sudah dipakai."
_LOCKED = "Terlalu banyak percobaan kode pemulihan. Coba lagi nanti."
_UNAVAILABLE = "Kode pemulihan tidak dapat diproses saat ini. Coba lagi."


def format_recovery_code(slot, body):
    """'NN-XXXX-XXXX-XXXX-XXXX' (slot 01..10)."""
    return f"{slot:02d}-" + "-".join(body[i:i + 4] for i in range(0, _BODY_LEN, 4))


def normalize_recovery_code(text):
    """(slot, body) for a well-formed code (case, spaces and dashes are ignored), else None."""
    if not isinstance(text, str) or len(text) > 64:
        return None
    m = _CODE_RE.fullmatch(re.sub(r"[\s-]+", "", text).upper())
    return (int(m.group(1)), m.group(2)) if m else None


def derive_recovery_secret(owner_id, slot, body):
    """64-hex secret sent to Postgres: HMAC-SHA256(OWNER_PIN_PEPPER, domain:owner:slot:body).
    Fails closed (AuthConfigError) when the OWNER pepper is missing / weak."""
    pepper = auth_guard._owner_pin_pepper()
    msg = f"{_DOMAIN}:{owner_id}:{slot}:{body}".encode()
    return hmac.new(pepper.encode(), msg, hashlib.sha256).hexdigest()


def _owner_pin_session():
    user = account_admin._owner_fresh()
    if user.get("kind") != KIND_OWNER_PIN:
        raise AuthError("Fitur ini hanya untuk OWNER yang login dengan username dan PIN.")
    return user


def register_totp_factor(factor_id):
    """Pin the OWNER's Supabase Auth TOTP factor (see the module docstring for what SQL allows)."""
    user = _owner_pin_session()
    try:
        factor = str(uuid.UUID(str(factor_id)))
    except (ValueError, AttributeError, TypeError):
        raise AuthError("ID faktor TOTP tidak valid.") from None
    account_admin._rpc_status("mendaftarkan faktor TOTP", "owner_totp_register",
                              {"p_owner": user["user_id"], "p_factor": factor})


def generate_recovery_codes():
    """Replace this OWNER's recovery codes with 10 new ones and return them (plaintext, once).
    Requires a fresh session AND a single-use step-up grant. Nothing is returned unless
    Postgres confirmed {"status": "ok"}."""
    auth_guard._owner_pin_pepper()                      # configuration problems must not burn the step-up grant
    user = account_admin._owner_admin_actor()           # fresh session + owner_pin + require_step_up
    codes, secrets_hex = [], []
    for slot in range(1, RECOVERY_CODE_COUNT + 1):
        body = "".join(secrets.choice(_ALPHABET) for _ in range(_BODY_LEN))
        codes.append(format_recovery_code(slot, body))
        secrets_hex.append(derive_recovery_secret(user["user_id"], slot, body))
    account_admin._rpc_status("membuat kode pemulihan", "owner_recovery_generate",
                              {"p_owner": user["user_id"], "p_secrets": secrets_hex})
    return codes


def redeem_recovery_code(code):
    """Spend one recovery code (lost authenticator). On success this session is ended
    (the OWNER must log in again, then register a new factor within the 15-minute window)."""
    user = _owner_pin_session()
    parsed = normalize_recovery_code(code)
    if parsed is None:
        raise AuthError(_INVALID)                       # no database round trip for malformed input
    slot, body = parsed
    secret = derive_recovery_secret(user["user_id"], slot, body)
    try:
        data = account_admin._rpc("memakai kode pemulihan", "owner_recovery_consume",
                                  {"p_owner": user["user_id"], "p_slot": slot, "p_secret": secret})
    except AuthError:
        raise AuthError(_UNAVAILABLE) from None         # never forward a database error text
    status = data.get("status") if isinstance(data, dict) else None
    if status == "ok":
        auth_guard.logout()
        return
    if status == "locked":
        raise AuthError(_LOCKED)
    if status == "invalid":
        raise AuthError(_INVALID)
    raise AuthError(_UNAVAILABLE)                       # malformed / unknown response: fail closed
