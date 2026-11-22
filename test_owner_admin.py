"""
Phase 3 foundation tests: account_admin._rpc_status, forced session
revalidation (fresh=True) before destructive actions, the fail-closed step-up
seam and the OWNER-account admin functions. Fake clients only (no Supabase);
the SQL behind owner_* is tested on a real PostgreSQL in test_owner_sql.py.

    python3 test_owner_admin.py
"""
import ast
import glob
import inspect
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.abspath(__file__))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
import test_auth as ta  # noqa: E402
import test_owner_pin_auth as to  # noqa: E402
import auth_guard  # noqa: E402
import account_admin  # noqa: E402

TARGET_UUID = "00000000-0000-0000-0000-0000000000a2"        # LOCKED_NAME in the fixture: another active OWNER
OWNER_RPCS = ("owner_create", "owner_set_pin", "owner_set_active", "owner_unlock", "owner_totp_reset")
OWNER_FUNCS = ("create_owner", "reset_owner_pin", "set_owner_active", "unlock_owner", "reset_owner_totp")
PACKER_MUTATING = ("create_packer", "reset_packer_pin", "set_packer_active", "unlock_packer", "unlock_all_packers")
PACKER_RPCS = ("packer_reserve_code", "packer_create", "packer_set_pin", "packer_set_active", "packer_unlock", "packer_unlock_all")
ORIG_STEP_UP = auth_guard.require_step_up
raises = ta.raises


class AEnv(to.OEnv):
    """OWNER PIN mode on, logged in as the first owner, fake owner_* RPCs, step-up auto-approved
    (recorded) unless `step_up=False`."""

    def __init__(self, step_up=True, **kw):
        super().__init__(**kw)
        self.step_up_calls = []
        if step_up:
            auth_guard.require_step_up = lambda user: self.step_up_calls.append(dict(user))
        self.mode = {}
        for n in OWNER_RPCS:
            self.db.rpc_override[n] = (lambda name: lambda p: self._fake(name, p))(n)

    def _fake(self, name, p):
        if name in self.mode:
            v = self.mode[name]
            return v(p) if callable(v) else v
        if name == "owner_create":
            assert re.fullmatch(r"[0-9a-f]{64}", p["p_secret"]), "secret must be a 64-hex HMAC"
            return {"status": "ok", "user_id": "00000000-0000-0000-0000-0000000000b1", "username": p["p_username"]}
        return {"status": "ok"}

    def admin_rpcs(self):
        return [c for c in self.db.rpc_log if c[0] in OWNER_RPCS + PACKER_RPCS]

    def close(self):
        auth_guard.require_step_up = ORIG_STEP_UP
        super().close()


def with_aenv(**kw):
    def deco(fn):
        def wrapper():
            env = AEnv(**kw)
            try:
                env.login()
                fn(env)
            finally:
                env.close()
        wrapper.__name__ = fn.__name__
        return wrapper
    return deco


CALLS = {
    "create_owner": lambda: account_admin.create_owner("new.owner01"),
    "reset_owner_pin": lambda: account_admin.reset_owner_pin(TARGET_UUID),
    "set_owner_active": lambda: account_admin.set_owner_active(TARGET_UUID, False),
    "unlock_owner": lambda: account_admin.unlock_owner(TARGET_UUID),
    "reset_owner_totp": lambda: account_admin.reset_owner_totp(TARGET_UUID),
}
PACKER_CALLS = {
    "create_packer": lambda: account_admin.create_packer(),
    "reset_packer_pin": lambda: account_admin.reset_packer_pin(ta.PACKER_UUID),
    "set_packer_active": lambda: account_admin.set_packer_active(ta.PACKER_UUID, False),
    "unlock_packer": lambda: account_admin.unlock_packer(ta.PACKER_UUID),
    "unlock_all_packers": lambda: account_admin.unlock_all_packers(confirm=True),
}
ALL_CALLS = {**CALLS, **PACKER_CALLS}


# ======================================================================
# A. _rpc_status: only an explicit {"status": "ok"} is success
# ======================================================================
@with_aenv()
def test_rpc_status_accepts_only_an_explicit_ok_status(env):
    env.mode["owner_unlock"] = {"status": "ok"}
    assert account_admin._rpc_status("x", "owner_unlock", {}) == {"status": "ok"}
    env.mode["owner_unlock"] = {"status": "ok", "user_id": "u", "username": "n"}           # extra payload fields are fine
    assert account_admin._rpc_status("x", "owner_unlock", {})["user_id"] == "u"


@with_aenv()
def test_rpc_status_treats_denied_missing_null_malformed_and_unknown_as_failures(env):
    bad = [None, [], "", "ok", "OK", True, 1, {}, {"ok": True}, {"status": None}, {"status": True}, {"status": 1}, {"status": "OK"},
           {"status": "okay"}, {"status": "ok "}, {"status": " ok"}, {"status": ["ok"]}, {"status": {"ok": 1}}, {"status": "error"},
           {"status": "weird"}, {"status": "denied"}, {"status": "denied", "reason": None}, {"status": "denied", "reason": 5},
           {"status": "denied", "reason": "<script>alert(1)</script>"}, [{"status": "ok"}], ({"status": "ok"},), {"Status": "ok"}]
    for resp in bad:
        env.mode["owner_unlock"] = resp
        e = raises(auth_guard.AuthError, account_admin._rpc_status, "membuka", "owner_unlock", {})
        assert "<script>" not in str(e), resp
    for reason, text in account_admin._DENIED_TEXT.items():
        env.mode["owner_unlock"] = {"status": "denied", "reason": reason}
        assert str(raises(auth_guard.AuthError, account_admin._rpc_status, "x", "owner_unlock", {})) == text
    env.mode["owner_unlock"] = {"status": "denied", "reason": "minimum", "extra": "ignored"}
    assert "minimal 2 OWNER" in str(raises(auth_guard.AuthError, account_admin._rpc_status, "x", "owner_unlock", {}))


@with_aenv()
def test_rpc_status_transport_errors_are_failures_and_secrets_never_leak(env):
    env.db.rpc_fail = lambda name: name == "owner_unlock"
    e = raises(auth_guard.AuthError, account_admin._rpc_status, "membuka kunci", "owner_unlock", {"p_secret": "x" * 64})
    assert not re.search(r"[0-9a-f]{64}", str(e))
    blob = "\n".join(env.logs.lines)
    assert to.owner_secret(to.OWNER_NAME, to.OWNER_PIN) not in blob and to.OWNER_PEPPER not in blob


# ======================================================================
# B. OWNER-account functions: never report success unless status == ok
# ======================================================================
@with_aenv()
def test_owner_admin_functions_succeed_only_on_ok_and_send_verified_actor_and_derived_secret(env):
    out = account_admin.create_owner("  New.Owner01 ")
    assert (out["username"], out["user_id"]) == ("new.owner01", "00000000-0000-0000-0000-0000000000b1") and re.fullmatch(r"\d{6}", out["pin"])
    r = account_admin.reset_owner_pin(TARGET_UUID)
    assert r["username"] == to.LOCKED_NAME and re.fullmatch(r"\d{6}", r["pin"])
    assert account_admin.set_owner_active(TARGET_UUID, False) is None and account_admin.unlock_owner(TARGET_UUID) is None
    calls = {n: p for n, p in env.db.rpc_log if n in OWNER_RPCS}
    assert all(p["p_actor"] == to.OWNER_UUID for p in calls.values())                          # actor = verified session, never a parameter
    assert calls["owner_create"]["p_secret"] == auth_guard.derive_owner_pin_secret("new.owner01", out["pin"])
    assert calls["owner_set_pin"]["p_secret"] == auth_guard.derive_owner_pin_secret(to.LOCKED_NAME, r["pin"])
    assert calls["owner_set_active"] == {"p_actor": to.OWNER_UUID, "p_target": TARGET_UUID, "p_active": False}
    assert calls["owner_unlock"] == {"p_actor": to.OWNER_UUID, "p_target": TARGET_UUID}
    blob = json.dumps(env.db.rpc_log) + "\n".join(env.logs.lines) + json.dumps(env.store)
    assert out["pin"] not in blob and r["pin"] not in blob                                     # PINs only live in the return value
    assert len(env.step_up_calls) == 4 and all(c["user_id"] == to.OWNER_UUID for c in env.step_up_calls)


@with_aenv()
def test_denied_or_malformed_results_raise_and_never_look_like_success(env):
    responses = [{"status": "denied", "reason": "minimum"}, {"status": "denied", "reason": "self"}, {"status": "denied", "reason": "actor"},
                 None, {}, "ok", {"status": True}, {"status": "OK"}, [], {"status": "weird"}]
    for name, fn in CALLS.items():
        rpc = {"create_owner": "owner_create", "reset_owner_pin": "owner_set_pin", "set_owner_active": "owner_set_active", "unlock_owner": "owner_unlock", "reset_owner_totp": "owner_totp_reset"}[name]
        for resp in responses:
            env.mode[rpc] = resp
            e = raises(auth_guard.AuthError, fn)                                               # an exception, never a return value
            assert not isinstance(e, auth_guard.StepUpRequired)
        env.mode.pop(rpc)
    # owner_create "ok" with a wrong / missing echo is still a failure (no PIN handed out)
    for bad in ({"status": "ok"}, {"status": "ok", "user_id": "", "username": "new.owner01"},
                {"status": "ok", "user_id": "u", "username": "someone.else1"}, {"status": "ok", "user_id": 7, "username": "new.owner01"}):
        env.mode["owner_create"] = bad
        raises(auth_guard.AuthError, account_admin.create_owner, "new.owner01")


@with_aenv(step_up=False)
def test_step_up_seam_fails_closed_by_default_before_any_owner_rpc(env):
    assert issubclass(auth_guard.StepUpRequired, auth_guard.AuthError)
    for name, fn in CALLS.items():
        e = raises(auth_guard.StepUpRequired, fn)
        assert "diperlukan" in str(e), name
    assert [c for c in env.db.rpc_log if c[0] in OWNER_RPCS] == []


@with_aenv()
def test_owner_admin_requires_an_owner_pin_session_packer_legacy_and_anonymous_are_refused(env):
    auth_guard.logout()
    for fn in CALLS.values():
        raises(auth_guard.NotAuthenticated, fn)                                                # anonymous
    env.login_packer()
    for fn in CALLS.values():
        raises(auth_guard.PermissionDenied, fn)                                                # PACKER
    auth_guard.logout()
    os.environ[auth_guard.OWNER_PIN_FLAG] = "false"
    auth_guard.authenticate(ta.OWNER_EMAIL, ta.OWNER_PW)                                       # legacy OWNER: has no owner_accounts id
    for fn in CALLS.values():
        raises(auth_guard.AuthError, fn)
    assert env.admin_rpcs() == [] and env.step_up_calls == []
    auth_guard.logout()
    os.environ[auth_guard.OWNER_PIN_FLAG] = "true"; env.login()
    os.environ[auth_guard.OWNER_PIN_FLAG] = "false"                                            # mode rolled back: PIN session is dropped
    for fn in CALLS.values():
        raises(auth_guard.NotAuthenticated, fn)
    assert env.admin_rpcs() == []


@with_aenv()
def test_inputs_are_validated_before_postgres(env):
    for bad in ("short", "has space 1", "", None, "1numeric1", "a" * 33, "bad-dash-name", "naïve.owner1"):
        raises(auth_guard.AuthError, account_admin.create_owner, bad)
    for bad_id in ("not-a-uuid", "", None, "00000000-0000-0000-0000-000000000099"):
        raises(auth_guard.AuthError, account_admin.reset_owner_pin, bad_id)
        raises(auth_guard.AuthError, account_admin.set_owner_active, bad_id, True)
        raises(auth_guard.AuthError, account_admin.unlock_owner, bad_id)
    assert [c for c in env.db.rpc_log if c[0] in OWNER_RPCS] == []


# ======================================================================
# C. Forced revalidation before destructive actions
# ======================================================================
def _stale_variants(env):
    """Ways the session's own account can be invalid RIGHT NOW (inside the 60 s revalidation interval)."""
    row = env.db.tables["owner_accounts"][0]
    return {
        "epoch bumped (PIN reset elsewhere)": lambda: row.update(session_epoch=row["session_epoch"] + 1),
        "account deactivated": lambda: row.update(is_active=False),
        "account removed": lambda: env.db.tables["owner_accounts"].clear(),
    }


@with_aenv()
def test_every_destructive_function_refuses_stale_inactive_or_invalidated_sessions_immediately(env):
    for label in ("epoch bumped (PIN reset elsewhere)", "account deactivated", "account removed"):
        for name, fn in ALL_CALLS.items():
            env.db.tables["owner_accounts"][:] = [dict(r) for r in OEnvRows]
            env.login()
            env.db.rpc_log.clear()
            _stale_variants(env)[label]()
            env.now[0] += 5                                                                    # well inside the 60 s revalidation interval
            raises(auth_guard.NotAuthenticated, fn)
            assert env.admin_rpcs() == [], (label, name)                                       # nothing destructive was attempted
            assert env.store == {}, (label, name)                                              # and the dead session is gone
    env.db.tables["owner_accounts"][:] = [dict(r) for r in OEnvRows]


@with_aenv()
def test_without_fresh_the_same_stale_session_would_still_have_been_accepted_inside_the_interval(env):
    env.db.tables["owner_accounts"][0]["is_active"] = False
    env.now[0] += 5
    assert auth_guard.require_role("OWNER")["user_id"] == to.OWNER_UUID                        # normal check: 60 s lag (known, accepted for reads)
    raises(auth_guard.NotAuthenticated, auth_guard.require_role, "OWNER", fresh=True)           # destructive paths close the lag


@with_aenv()
def test_fresh_revalidation_fails_closed_when_the_database_is_unavailable(env):
    env.db.fail = lambda op, name: name == "owner_accounts"
    for name, fn in ALL_CALLS.items():
        e = raises(auth_guard.AuthError, fn)
        assert env.admin_rpcs() == [], name
    env.db.fail = None
    assert auth_guard.SESSION_KEY in env.store                                                 # an outage does not log anybody out
    assert account_admin.unlock_owner(TARGET_UUID) is None                                     # and recovery works


@with_aenv()
def test_expired_sessions_are_refused_idle_and_absolute(env):
    env.now[0] += auth_guard.IDLE_TIMEOUT_SECONDS + 1
    for fn in ALL_CALLS.values():
        raises(auth_guard.NotAuthenticated, fn)
    env.login(); env.now[0] += auth_guard.MAX_SESSION_SECONDS + 1
    env.store[auth_guard.SESSION_KEY]["last_active"] = env.now[0]
    for fn in ALL_CALLS.values():
        raises(auth_guard.NotAuthenticated, fn)
    assert env.admin_rpcs() == []


@with_aenv()
def test_fresh_reads_the_account_on_every_destructive_call_not_just_every_60_seconds(env):
    reads = lambda: len([x for x in env.db.log if x == ("select", "owner_accounts")])
    env.db.log.clear()
    account_admin.unlock_owner(TARGET_UUID)
    first = reads()
    account_admin.unlock_owner(TARGET_UUID)
    assert reads() > first >= 2                                                                # own-account re-read + target lookup, every time


def test_packer_and_legacy_owner_destructive_paths_use_fresh_too():
    env = to.OEnv(enabled=None, pepper=None)
    try:
        env.login_owner()
        env.db.tables["profiles"][0]["is_active"] = False                                      # OWNER disabled in profiles, 5 s ago
        env.now[0] += 5
        for name, fn in PACKER_CALLS.items():
            raises(auth_guard.NotAuthenticated, fn)
        assert [c for c in env.db.rpc_log if c[0] in PACKER_RPCS] == []
        env.db.tables["profiles"][0]["is_active"] = True
        env.login_owner()
        out = account_admin.create_packer()                                                    # legacy OWNER still works while the flag is off
        assert re.fullmatch(r"\d{6}", out["pin"])
    finally:
        env.close()


@with_aenv()
def test_fresh_parameter_semantics_in_auth_guard(env):
    sess = env.store[auth_guard.SESSION_KEY]
    env.db.log.clear()
    auth_guard.current_user()
    assert env.db.log == []                                                                    # default: no lookup inside the interval
    auth_guard.current_user(fresh=True)
    assert ("select", "owner_accounts") in env.db.log                                          # fresh: lookup now
    assert sess["last_check"] == env.now[0]
    assert inspect.signature(auth_guard.require_role).parameters["fresh"].default is False
    assert inspect.signature(auth_guard.current_user).parameters["fresh"].default is False


# ======================================================================
# D. AST guarantees (structure that must not regress)
# ======================================================================
SRC = open(os.path.join(REPO, "account_admin.py")).read()
TREE = ast.parse(SRC)
FUNCS = {n.name: n for n in ast.walk(TREE) if isinstance(n, ast.FunctionDef)}


def _calls(node):
    return [c for c in ast.walk(node) if isinstance(c, ast.Call)]


def _name(c):
    f = c.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def test_every_owner_rpc_name_appears_only_as_the_rpc_argument_of__rpc_status():
    consts = [n for n in ast.walk(TREE) if isinstance(n, ast.Constant) and isinstance(n.value, str)
              and n.value in OWNER_RPCS]
    assert {c.value for c in consts} == set(OWNER_RPCS)
    allowed = {id(c.args[1]) for c in _calls(TREE) if _name(c) == "_rpc_status" and len(c.args) >= 3
               and isinstance(c.args[1], ast.Constant)}
    assert {id(c) for c in consts} <= allowed, "an owner_* RPC is called without going through _rpc_status"
    for c in _calls(TREE):
        assert _name(c) != "_rpc" or not (len(c.args) > 1 and isinstance(c.args[1], ast.Constant) and c.args[1].value in OWNER_RPCS)


def test_raw_client_rpc_is_called_only_inside__rpc_and_no_other_module_touches_owner_admin_rpcs():
    for fn in FUNCS.values():
        for c in _calls(fn):
            if isinstance(c.func, ast.Attribute) and c.func.attr == "rpc":
                assert fn.name == "_rpc", f"{fn.name} calls .rpc() directly"
    for path in glob.glob(os.path.join(REPO, "*.py")) + glob.glob(os.path.join(REPO, "pages", "*.py")):
        base = os.path.basename(path)
        if base.startswith("test_") or base == "account_admin.py":
            continue
        text = open(path).read()
        assert not re.search(r"owner_(create|set_pin|set_active|unlock)\b", text.replace("owner_set_pin_", "")) \
            or base == "auth_guard.py", base                                                  # (auth_guard only names them in docs)
    guard_calls = [c for c in _calls(ast.parse(open(os.path.join(REPO, "auth_guard.py")).read()))
                   if isinstance(c.func, ast.Name) and c.func.id == "_call_rpc" and c.args and isinstance(c.args[0], ast.Constant)]
    assert {c.args[0].value for c in guard_calls} == {"packer_login", "owner_login"}


def test_owner_functions_call_the_actor_gate_first_and_return_only_after__rpc_status():
    for name in OWNER_FUNCS:
        fn = FUNCS[name]
        calls = sorted(_calls(fn), key=lambda c: (c.lineno, c.col_offset))
        names = [_name(c) for c in calls]
        assert names[0] == "_owner_admin_actor", (name, names[:3])                              # first call of the function
        status_line = min(c.lineno for c in calls if _name(c) == "_rpc_status")
        assert all(r.lineno > status_line for r in ast.walk(fn) if isinstance(r, ast.Return)), name
        assert names.count("_rpc_status") == 1, name


def test_every_destructive_function_starts_with_the_fresh_gate():
    for name in PACKER_MUTATING + OWNER_FUNCS:
        fn = FUNCS[name]
        first = sorted(_calls(fn), key=lambda c: (c.lineno, c.col_offset))[0]
        expected = "_owner_admin_actor" if name in OWNER_FUNCS else "_owner_sensitive"      # PACKER mutators need step-up too
        if name == "unlock_all_packers":                       # confirm is checked first, but behind the cheap fresh OWNER gate
            names = [_name(c) for c in sorted(_calls(fn), key=lambda c: (c.lineno, c.col_offset))]
            assert names[0] == "_owner_fresh" and "_owner_sensitive" in names, names
            src = inspect.getsource(account_admin.unlock_all_packers)
            assert src.index("confirm is not True") < src.index("_owner_sensitive()") < src.index("_rpc(")
            continue
        assert _name(first) == expected, (name, _name(first))
    actor = FUNCS["_owner_admin_actor"]
    order = [_name(c) for c in sorted(_calls(actor), key=lambda c: (c.lineno, c.col_offset))]
    assert order.index("_owner_fresh") < order.index("require_step_up")
    sens = [_name(c) for c in sorted(_calls(FUNCS["_owner_sensitive"]), key=lambda c: (c.lineno, c.col_offset))]
    assert sens.index("_owner_fresh") < sens.index("require_step_up")
    fresh = FUNCS["_owner_fresh"]
    kw = [k for c in _calls(fresh) if _name(c) == "require_role" for k in c.keywords]
    assert any(k.arg == "fresh" and isinstance(k.value, ast.Constant) and k.value.value is True for k in kw)
    for name in ("list_packers", "render_owner_panel"):                                         # reads / rendering stay cheap
        assert "_owner_fresh" not in [_name(c) for c in _calls(FUNCS[name])]


def test_no_admin_ui_exists_yet_for_owner_accounts():
    panel = ast.get_source_segment(SRC, FUNCS["render_owner_panel"])
    assert not any(n in panel for n in OWNER_FUNCS)
    app = open(os.path.join(REPO, "app.py")).read()
    assert not any(n in app for n in OWNER_FUNCS)


# ======================================================================
# F. list_owner_security(): read-only, independently gated, no secrets
# ======================================================================
SECURITY_KEYS = {"user_id", "username", "is_active", "has_factor", "window_until"}
FACTOR_ID = "99999999-9999-9999-9999-999999999999"
AUTH_ID = "88888888-8888-8888-8888-888888888888"


def _decorate_owner_rows(env):
    """Give the fake owner_accounts rows the TOTP columns and some values that must never leak."""
    rows = env.db.tables["owner_accounts"]
    rows[0].update(totp_factor_id=FACTOR_ID, auth_user_id=AUTH_ID, pin_hash="$2a$12$PINHASHLEAK", totp_registration_until=None)
    rows[1].update(totp_factor_id=None, auth_user_id=AUTH_ID, pin_hash="$2a$12$PINHASHLEAK2", totp_registration_until="2026-11-21T10:15:00+00:00")
    rows[2].update(totp_factor_id=FACTOR_ID, auth_user_id=None, pin_hash="$2a$12$PINHASHLEAK3", totp_registration_until=None)


@with_aenv()
def test_list_owner_security_requires_an_owner_pin_session(env):
    _decorate_owner_rows(env)
    auth_guard.logout()
    raises(auth_guard.NotAuthenticated, account_admin.list_owner_security)                     # anonymous
    env.login_packer()
    raises(auth_guard.PermissionDenied, account_admin.list_owner_security)                     # PACKER
    assert ("select", "owner_accounts") not in env.db.log
    auth_guard.logout()
    os.environ[auth_guard.OWNER_PIN_FLAG] = "false"
    auth_guard.authenticate(ta.OWNER_EMAIL, ta.OWNER_PW)                                       # legacy OWNER (no owner_accounts id)
    env.db.log.clear()
    e = raises(auth_guard.AuthError, account_admin.list_owner_security)
    assert "username dan PIN" in str(e) and ("select", "owner_accounts") not in env.db.log      # refused before the owner table is read
    auth_guard.logout()
    os.environ[auth_guard.OWNER_PIN_FLAG] = "true"
    env.login()
    os.environ[auth_guard.OWNER_PIN_FLAG] = "false"                                            # mode rolled back: PIN session is dropped
    raises(auth_guard.NotAuthenticated, account_admin.list_owner_security)
    assert env.step_up_calls == []


@with_aenv()
def test_list_owner_security_revalidates_the_session_on_every_call(env):
    _decorate_owner_rows(env)
    for label in ("epoch bumped (PIN reset elsewhere)", "account deactivated", "account removed"):
        env.db.tables["owner_accounts"][:] = [dict(r) for r in OEnvRows]
        _decorate_owner_rows(env)
        env.login()
        _stale_variants(env)[label]()
        env.now[0] += 5                                                                        # inside the 60 s revalidation interval
        raises(auth_guard.NotAuthenticated, account_admin.list_owner_security)
        assert env.store == {}, label                                                          # and the dead session is gone
    env.db.tables["owner_accounts"][:] = [dict(r) for r in OEnvRows]
    _decorate_owner_rows(env)
    env.login()
    env.db.log.clear()
    account_admin.list_owner_security(); first = len(env.db.log)
    account_admin.list_owner_security()
    assert len(env.db.log) == 2 * first and first >= 2                                         # re-read the own account every call
    env.now[0] += auth_guard.IDLE_TIMEOUT_SECONDS + 1
    raises(auth_guard.NotAuthenticated, account_admin.list_owner_security)                     # expired


@with_aenv()
def test_list_owner_security_exposes_only_the_whitelisted_non_secret_fields(env):
    _decorate_owner_rows(env)
    seen = []
    orig = ta.Query.select
    ta.Query.select = lambda self, cols="*": (seen.append((self.name, cols)) or orig(self, cols))
    try:
        out = account_admin.list_owner_security()
    finally:
        ta.Query.select = orig
    (name, cols), = [x for x in seen if x[0] == "owner_accounts" and "totp_factor_id" in x[1]]
    assert set(cols.split(",")) == {"user_id", "username", "is_active", "totp_factor_id", "totp_registration_until"}
    for forbidden in ("pin_hash", "auth_user_id", "recovery", "code_hash", "*"):
        assert forbidden not in cols
    assert [set(r) for r in out] == [SECURITY_KEYS, SECURITY_KEYS]
    blob = json.dumps(out)
    for leak in ("PINHASHLEAK", FACTOR_ID, AUTH_ID, "_secret", "$2a$"):
        assert leak not in blob, leak
    assert all(isinstance(r["has_factor"], bool) and isinstance(r["is_active"], bool) for r in out)


@with_aenv()
def test_list_owner_security_lists_the_others_with_their_state_and_never_the_caller(env):
    _decorate_owner_rows(env)
    out = account_admin.list_owner_security()
    assert {r["user_id"] for r in out} == {TARGET_UUID, "00000000-0000-0000-0000-0000000000a3"}
    assert to.OWNER_UUID not in json.dumps(out)
    by = {r["user_id"]: r for r in out}
    assert by[TARGET_UUID] == {"user_id": TARGET_UUID, "username": to.LOCKED_NAME, "is_active": True, "has_factor": False,
                               "window_until": "2026-11-21T10:15:00+00:00"}
    assert by["00000000-0000-0000-0000-0000000000a3"]["is_active"] is False and by["00000000-0000-0000-0000-0000000000a3"]["has_factor"] is True


@with_aenv()
def test_list_owner_security_is_read_only_needs_no_step_up_and_changes_nothing(env):
    _decorate_owner_rows(env)
    before = json.dumps(env.db.tables["owner_accounts"], sort_keys=True)
    env.db.rpc_log.clear()
    account_admin.list_owner_security()
    assert env.step_up_calls == [] and env.db.rpc_log == []                                   # no grant spent, no RPC
    assert json.dumps(env.db.tables["owner_accounts"], sort_keys=True) == before
    assert not [x for x in env.db.log if x[0] not in ("select",) and x[1] == "owner_accounts"]


@with_aenv()
def test_list_owner_security_fails_closed_with_a_generic_message_and_skips_malformed_rows(env):
    _decorate_owner_rows(env)
    env.db.fail = lambda op, name: name == "owner_accounts"
    raises(auth_guard.AuthError, account_admin.list_owner_security)                            # fresh check fails first (database down)
    env.db.fail = None
    rows = env.db.tables["owner_accounts"]
    rows.extend([{"user_id": None, "username": "x"}, {"username": "no.id.owner"},
                 {"user_id": "00000000-0000-0000-0000-0000000000a9", "username": None}])
    out = account_admin.list_owner_security()
    assert {r["user_id"] for r in out} == {TARGET_UUID, "00000000-0000-0000-0000-0000000000a3"}
    # the listing query itself failing (after the fresh check passed): generic text, no database detail
    orig = ta.Query.execute

    def boom(self):
        if self.cols and "totp_factor_id" in self.cols:
            raise RuntimeError("relation owner_accounts denied pin_hash=SECRETLEAK")
        return orig(self)
    ta.Query.execute = boom
    try:
        e = raises(auth_guard.AuthError, account_admin.list_owner_security)
    finally:
        ta.Query.execute = orig
    assert "SECRETLEAK" not in str(e) and "pin_hash" not in str(e) and "Gagal membaca" in str(e)


def test_list_owner_security_source_has_the_gate_first_and_no_secret_columns():
    fn = FUNCS["list_owner_security"]
    names = [_name(c) for c in sorted(_calls(fn), key=lambda c: (c.lineno, c.col_offset))]
    assert names[0] == "_owner_fresh"
    src = inspect.getsource(account_admin.list_owner_security)
    assert "KIND_OWNER_PIN" in src and src.index("_owner_fresh()") < src.index("KIND_OWNER_PIN") < src.index("_data_client()")
    for bad in ("pin_hash", "code_hash", "select(\"*\")", "totp_factor_id\"]", "auth_user_id\"]"):
        assert bad not in src, bad


# ======================================================================
def _collect():
    return [(n, f) for n, f in globals().items() if n.startswith("test_") and callable(f)]


OEnvRows = None
if __name__ == "__main__":
    _probe = to.OEnv()
    OEnvRows = [dict(r) for r in _probe.db.tables["owner_accounts"]]
    _probe.close()
    failed = []
    tests = _collect()
    for name, fn in tests:
        try:
            fn(); print(f"PASS {name}")
        except Exception as e:  # noqa: BLE001
            failed.append(name)
            import traceback
            print(f"FAIL {name}: {type(e).__name__}: {e}")
            traceback.print_exc(limit=4)
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
