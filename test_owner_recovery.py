"""
Python tests for owner_recovery.py (TOTP factor registration + one-time recovery codes) and
account_admin.reset_owner_totp. Fake Postgres RPCs: what is checked here is the application
side (step-up, fresh session, status handling, secrecy, input validation). The SQL semantics
(atomic single use, lockout, audit, window rules) are proven against real PostgreSQL in
test_owner_totp_sql.py, which also cross-checks the Python derivation.

    python3 test_owner_recovery.py
"""
import ast
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.abspath(__file__))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
import test_auth as ta  # noqa: E402
import test_owner_pin_auth as to  # noqa: E402
import test_step_up as tsu  # noqa: E402
import auth_guard  # noqa: E402
import account_admin  # noqa: E402
import owner_recovery as rec  # noqa: E402
import step_up  # noqa: E402

raises = ta.raises
FACTOR_NEW = "33333333-3333-3333-3333-333333333333"
RPCS = ("owner_totp_register", "owner_recovery_generate", "owner_recovery_consume", "owner_totp_reset")


class REnv(tsu.SEnv):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.mode = {}
        for n in RPCS:
            self.db.rpc_override[n] = (lambda name: lambda p: self._rpc(name, p))(n)

    def _rpc(self, name, p):
        v = self.mode.get(name, {"status": "ok"})
        return v(p) if callable(v) else v

    def calls(self, name=None):
        return [(n, p) for n, p in self.db.rpc_log if n in RPCS and (name is None or n == name)]


def with_env(**kw):
    def deco(fn):
        def wrapper():
            env = REnv(**kw)
            try:
                env.login()
                fn(env)
            finally:
                env.close()
        wrapper.__name__ = fn.__name__
        return wrapper
    return deco


OWNER_ID = "00000000-0000-0000-0000-0000000000a1"


# ======================================================================
# A. Code format and derivation
# ======================================================================
def test_code_format_normalization_and_derivation():
    code = rec.format_recovery_code(3, "ABCDEFGHJKLMNPQR")
    assert code == "03-ABCD-EFGH-JKLM-NPQR"
    for variant in (code, code.lower(), code.replace("-", ""), " 03 abcd efgh jklm npqr ", code.replace("-", "  ")):
        assert rec.normalize_recovery_code(variant) == (3, "ABCDEFGHJKLMNPQR"), variant
    assert rec.normalize_recovery_code("10-ABCD-EFGH-JKLM-NPQR") == (10, "ABCDEFGHJKLMNPQR")
    for bad in ("00-ABCD-EFGH-JKLM-NPQR", "11-ABCD-EFGH-JKLM-NPQR", "03-ABCD-EFGH-JKLM-NPQ", "03-ABCD-EFGH-JKLM-NPQRS",
                "03-ABCD-EFGH-JKLM-NPQ0", "03-ABCD-EFGH-JKLM-NPQ1", "03-ABCD-EFGH-JKLM-NPQO", "03-ABCD-EFGH-JKLM-NPQI",
                "", None, 123, "x" * 100, "03-ABCD-EFGH-JKLM-NPQÉ"):
        assert rec.normalize_recovery_code(bad) is None, bad


@with_env()
def test_derivation_is_hmac_with_the_owner_pepper_and_is_domain_separated(env):
    import hashlib
    import hmac
    s = rec.derive_recovery_secret(OWNER_ID, 3, "ABCDEFGHJKLMNPQR")
    assert s == hmac.new(to.OWNER_PEPPER.encode(), f"onbie-owner-recovery-v1:{OWNER_ID}:3:ABCDEFGHJKLMNPQR".encode(), hashlib.sha256).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", s)
    assert len({s, rec.derive_recovery_secret(OWNER_ID, 4, "ABCDEFGHJKLMNPQR"), rec.derive_recovery_secret(OWNER_ID, 3, "ABCDEFGHJKLMNPQS"),
                rec.derive_recovery_secret("00000000-0000-0000-0000-0000000000a2", 3, "ABCDEFGHJKLMNPQR")}) == 4


@with_env()
def test_derivation_fails_closed_without_a_valid_owner_pepper(env):
    saved = os.environ.get("OWNER_PIN_PEPPER")
    try:
        for bad in ("", "short", os.environ.get("SUPABASE_KEY", "k") or "k"):
            os.environ["OWNER_PIN_PEPPER"] = bad
            raises(auth_guard.AuthConfigError, rec.derive_recovery_secret, OWNER_ID, 1, "ABCDEFGHJKLMNPQR")
        os.environ.pop("OWNER_PIN_PEPPER")
        raises(auth_guard.AuthConfigError, rec.derive_recovery_secret, OWNER_ID, 1, "ABCDEFGHJKLMNPQR")
    finally:
        os.environ["OWNER_PIN_PEPPER"] = saved


# ======================================================================
# B. register_totp_factor
# ======================================================================
@with_env()
def test_register_calls_sql_with_the_session_owner_and_a_normalized_uuid(env):
    rec.register_totp_factor(FACTOR_NEW.upper())
    (name, p), = env.calls("owner_totp_register")
    assert p == {"p_owner": str(auth_guard.current_user()["user_id"]), "p_factor": FACTOR_NEW}


@with_env()
def test_register_rejects_bad_ids_without_calling_postgres(env):
    for bad in (None, "", "abc", 123, "33333333-3333-3333-3333-33333333333", "{}", FACTOR_NEW + "0"):
        raises(auth_guard.AuthError, rec.register_totp_factor, bad)
    assert env.calls() == []


@with_env()
def test_register_surfaces_every_refusal_with_a_fixed_message_and_never_reports_success(env):
    for reason in ("exists", "window", "inactive", "no_auth_link", "factor_in_use", "weird"):
        env.mode["owner_totp_register"] = {"status": "denied", "reason": reason}
        e = raises(auth_guard.AuthError, rec.register_totp_factor, FACTOR_NEW)
        assert "database" not in str(e).lower() and FACTOR_NEW not in str(e)
    for bad in (None, [], "ok", {"status": True}, {"status": "OK"}, {}, {"status": "oops"}):
        env.mode["owner_totp_register"] = bad
        raises(auth_guard.AuthError, rec.register_totp_factor, FACTOR_NEW)
    env.mode["owner_totp_register"] = lambda p: (_ for _ in ()).throw(RuntimeError("db down"))
    raises(auth_guard.AuthError, rec.register_totp_factor, FACTOR_NEW)


@with_env()
def test_register_needs_a_live_owner_pin_session(env):
    env.row()["session_epoch"] += 1
    raises(auth_guard.AuthError, rec.register_totp_factor, FACTOR_NEW)
    assert env.calls() == []
    auth_guard.logout()
    raises(auth_guard.NotAuthenticated, rec.register_totp_factor, FACTOR_NEW)
    env.login("packer")
    raises(auth_guard.PermissionDenied, rec.register_totp_factor, FACTOR_NEW)
    assert env.calls() == []


def test_register_is_refused_for_legacy_owner_sessions():
    env = to.OEnv(enabled="false")
    try:
        env.login_owner()
        raises(auth_guard.AuthError, rec.register_totp_factor, FACTOR_NEW)
        raises(auth_guard.AuthError, rec.generate_recovery_codes)
        raises(auth_guard.AuthError, rec.redeem_recovery_code, "03-ABCD-EFGH-JKLM-NPQR")
        assert [c for c in env.db.rpc_log if c[0] in RPCS] == []
    finally:
        env.close()


# ======================================================================
# C. generate_recovery_codes (step-up required)
# ======================================================================
@with_env()
def test_generate_requires_step_up_and_a_grant_is_spent_exactly_once(env):
    raises(auth_guard.StepUpRequired, rec.generate_recovery_codes)
    assert env.calls() == []
    env.verify()
    codes = rec.generate_recovery_codes()
    assert len(codes) == 10 and env.grant() is None
    raises(auth_guard.StepUpRequired, rec.generate_recovery_codes)          # replay
    assert len(env.calls("owner_recovery_generate")) == 1


@with_env()
def test_generate_sends_only_derived_secrets_and_returns_matching_distinct_plaintext_codes(env):
    env.verify()
    codes = rec.generate_recovery_codes()
    (name, p), = env.calls("owner_recovery_generate")
    assert set(p) == {"p_owner", "p_secrets"} and p["p_owner"] == OWNER_ID
    assert len(p["p_secrets"]) == 10 and len(set(p["p_secrets"])) == 10 and all(re.fullmatch(r"[0-9a-f]{64}", x) for x in p["p_secrets"])
    assert len(set(codes)) == 10
    for slot, (code, secret) in enumerate(zip(codes, p["p_secrets"]), start=1):
        assert re.fullmatch(rf"{slot:02d}-[A-HJ-NP-Z2-9]{{4}}-[A-HJ-NP-Z2-9]{{4}}-[A-HJ-NP-Z2-9]{{4}}-[A-HJ-NP-Z2-9]{{4}}", code), code
        s, body = rec.normalize_recovery_code(code)
        assert s == slot and rec.derive_recovery_secret(OWNER_ID, slot, body) == secret
        assert body not in secret and code not in json.dumps(p)              # the plaintext itself never goes to Postgres
    env.verify()
    assert set(rec.generate_recovery_codes()).isdisjoint(codes)              # fresh randomness every time


@with_env()
def test_generate_returns_nothing_unless_postgres_says_ok(env):
    leaked = []
    for resp in ({"status": "denied", "reason": "no_factor"}, {"status": "denied", "reason": "inactive"}, None, [], "ok",
                 {"status": True}, {"status": "OK"}, {}, lambda p: (_ for _ in ()).throw(RuntimeError(f"db down {p['p_secrets'][0]}"))):
        env.mode["owner_recovery_generate"] = resp
        env.verify()
        try:
            out = rec.generate_recovery_codes()
        except auth_guard.AuthError as e:
            for sec in env.calls("owner_recovery_generate")[-1][1]["p_secrets"]:
                assert sec not in str(e)                                    # not even the HMAC value leaks through an error
        else:
            leaked.append(out)
    assert leaked == []


@with_env()
def test_generate_does_not_burn_the_grant_when_the_pepper_is_misconfigured(env):
    env.verify()
    saved = os.environ.pop("OWNER_PIN_PEPPER")
    try:
        raises(auth_guard.AuthConfigError, rec.generate_recovery_codes)
    finally:
        os.environ["OWNER_PIN_PEPPER"] = saved
    assert env.grant() is not None and env.calls() == []
    assert len(rec.generate_recovery_codes()) == 10


@with_env()
def test_generate_rechecks_session_epoch_factor_and_owner_after_the_grant(env):
    env.verify()
    env.row()["totp_factor_id"] = None                                       # factor reset between grant and use
    raises(auth_guard.StepUpRequired, rec.generate_recovery_codes)
    env.row()["totp_factor_id"] = tsu.FACTOR
    env.verify()
    env.row()["session_epoch"] += 1
    raises(auth_guard.AuthError, rec.generate_recovery_codes)
    assert env.calls() == []


@with_env()
def test_plaintext_codes_are_never_stored_or_logged(env):
    env.verify()
    codes = rec.generate_recovery_codes()
    blob = json.dumps(env.store, default=str) + "\n".join(env.logs.lines) + json.dumps(env.db.rpc_log, default=str)
    for c in codes:
        assert c not in blob and c.replace("-", "") not in blob and c.split("-", 1)[1].replace("-", "") not in blob


# ======================================================================
# D. redeem_recovery_code (lost authenticator)
# ======================================================================
GOOD = "03-ABCD-EFGH-JKLM-NPQR"


@with_env()
def test_redeem_sends_slot_and_derived_secret_and_ends_the_session_on_success(env):
    rec.redeem_recovery_code(GOOD.lower().replace("-", " "))
    (name, p), = env.calls("owner_recovery_consume")
    assert p == {"p_owner": OWNER_ID, "p_slot": 3, "p_secret": rec.derive_recovery_secret(OWNER_ID, 3, "ABCDEFGHJKLMNPQR")}
    assert auth_guard.current_user() is None                                 # logged out: the OWNER logs in again with a fresh session
    assert env.store.get(step_up.GRANT_KEY) is None and env.store.get(step_up.PENDING_KEY) is None


@with_env()
def test_redeem_malformed_codes_never_reach_postgres(env):
    for bad in ("", None, "abc", GOOD[:-1], GOOD + "A", "00" + GOOD[2:], 5):
        e = raises(auth_guard.AuthError, rec.redeem_recovery_code, bad)
        assert str(e) == rec._INVALID
    assert env.calls() == [] and auth_guard.current_user() is not None


@with_env()
def test_redeem_invalid_and_locked_are_generic_and_keep_the_session(env):
    env.mode["owner_recovery_consume"] = {"status": "invalid"}
    assert str(raises(auth_guard.AuthError, rec.redeem_recovery_code, GOOD)) == rec._INVALID
    env.mode["owner_recovery_consume"] = {"status": "locked", "retry_after_seconds": 900}
    assert str(raises(auth_guard.AuthError, rec.redeem_recovery_code, GOOD)) == rec._LOCKED
    assert auth_guard.current_user() is not None


@with_env()
def test_redeem_fails_closed_on_malformed_responses_and_database_errors_without_leaking(env):
    secret = rec.derive_recovery_secret(OWNER_ID, 3, "ABCDEFGHJKLMNPQR")
    for resp in (None, [], "ok", {"status": True}, {"status": "OK"}, {}, {"status": "denied"}, {"status": "weird"}, {"ok": True},
                 lambda p: (_ for _ in ()).throw(RuntimeError(f"db down {p['p_secret']} {GOOD}"))):
        env.mode["owner_recovery_consume"] = resp
        e = raises(auth_guard.AuthError, rec.redeem_recovery_code, GOOD)
        assert secret not in str(e) and GOOD not in str(e) and "ABCDEFGH" not in str(e)
        assert auth_guard.current_user() is not None                         # nothing counted as success
    assert secret not in "\n".join(env.logs.lines) and "ABCDEFGH" not in "\n".join(env.logs.lines)


@with_env()
def test_redeem_needs_a_live_owner_pin_session(env):
    env.row()["session_epoch"] += 1
    raises(auth_guard.AuthError, rec.redeem_recovery_code, GOOD)
    assert env.calls() == []
    auth_guard.logout()
    raises(auth_guard.NotAuthenticated, rec.redeem_recovery_code, GOOD)
    env.login("packer")
    raises(auth_guard.PermissionDenied, rec.redeem_recovery_code, GOOD)
    assert env.calls() == []


@with_env()
def test_redeem_does_not_require_step_up_because_the_authenticator_is_what_was_lost(env):
    assert env.grant() is None
    rec.redeem_recovery_code(GOOD)
    assert len(env.calls("owner_recovery_consume")) == 1


# ======================================================================
# E. Admin reset of ANOTHER owner's factor
# ======================================================================
@with_env()
def test_reset_owner_totp_needs_step_up_checks_status_and_targets_another_owner(env):
    target = "00000000-0000-0000-0000-0000000000a2"
    raises(auth_guard.StepUpRequired, account_admin.reset_owner_totp, target)
    assert env.calls("owner_totp_reset") == []
    env.verify()
    account_admin.reset_owner_totp(target)
    (name, p), = env.calls("owner_totp_reset")
    assert p == {"p_actor": OWNER_ID, "p_target": target}
    raises(auth_guard.StepUpRequired, account_admin.reset_owner_totp, target)    # one grant, one action
    for resp in ({"status": "denied", "reason": "self"}, {"status": "denied", "reason": "actor"}, None, {"status": True}):
        env.mode["owner_totp_reset"] = resp
        env.verify()
        raises(auth_guard.AuthError, account_admin.reset_owner_totp, target)
    raises(auth_guard.AuthError, account_admin.reset_owner_totp, "not-a-uuid")


# ======================================================================
# F. Structure
# ======================================================================
def test_rpc_names_are_called_only_through_the_status_checked_helpers_and_nothing_logs_codes():
    src = open(os.path.join(REPO, "owner_recovery.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    names = lambda n: n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None)
    assert not [c for c in calls if names(c) == "rpc"]                                   # no direct client.rpc
    status_checked = {c.args[1].value for c in calls if names(c) == "_rpc_status" and isinstance(c.args[1], ast.Constant)}
    assert status_checked == {"owner_totp_register", "owner_recovery_generate"}
    consume = [c for c in calls if names(c) == "_rpc"]
    assert len(consume) == 1 and consume[0].args[1].value == "owner_recovery_consume"
    assert "logger" not in src and "logging" not in src and "print(" not in src
    gen = src.split("def generate_recovery_codes")[1].split("def redeem_recovery_code")[0]
    assert gen.index("_owner_pin_pepper()") < gen.index("_owner_admin_actor()")          # config check before the grant is spent
    assert src.count("require_step_up(") == 0 and "_owner_admin_actor" in gen              # step-up comes from the shared admin gate


def _collect():
    return [(n, f) for n, f in globals().items() if n.startswith("test_") and callable(f)]


if __name__ == "__main__":
    failed = []
    tests = _collect()
    for name, fn in tests:
        try:
            fn(); print(f"PASS {name}")
        except Exception as e:  # noqa: BLE001
            failed.append(name)
            import traceback
            print(f"FAIL {name}: {type(e).__name__}: {e}")
            traceback.print_exc(limit=5)
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
