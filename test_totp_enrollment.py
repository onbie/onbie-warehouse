"""
totp_enrollment.py tests (controlled first-factor enrolment). Fake Supabase Auth + fake Postgres
RPCs: proves the application side (no enrolment without an open window, nothing deleted before the
password is proven, one-time QR never kept, cleanup on every failure path, binding, expiry).
The window rules themselves are proven against real PostgreSQL in test_owner_totp_sql.py; real
Supabase Auth behaviour (enroll / admin API shapes) still needs a staging check.

    python3 test_totp_enrollment.py
"""
import json
import os
import sys
import types

REPO = os.path.dirname(os.path.abspath(__file__))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
import test_auth as ta  # noqa: E402
import test_step_up as tsu  # noqa: E402
import test_owner_recovery as tor  # noqa: E402
import auth_guard  # noqa: E402
import totp_enrollment as te  # noqa: E402

raises = ta.raises
NEWF = "44444444-4444-4444-4444-444444444444"
QR, SECRET = "<svg>QR-MARKER</svg>", "JBSWY3DPEHPK3PXP-SECRET"
EMAIL, PASSWORD, CODE = tsu.EMAIL, tsu.PASSWORD, tsu.CODE


class EnrollEnv(tor.REnv):
    """OWNER PIN session whose row has NO registered factor; Postgres window is a flag."""

    def __init__(self, window=True, **kw):
        super().__init__(factor=None, **kw)
        self.window = window
        self.fx = {"deleted": [], "listed": 0, "stale": [], "enrolled": [], "verified": False,
                   "sessions": {"other-1", "other-2"}, "events": [], "verify_error": None, "sign_in_user": tsu.AUTH_UUID}
        self.user_factors = []                   # what Supabase currently holds for the user
        self.db.rpc_override["owner_totp_enrollment_open"] = lambda p: self.window and self.row().get("totp_factor_id") is None
        self.mode["owner_totp_register"] = self._register
        mfa = types.SimpleNamespace(list_factors=self._admin_list, delete_factor=self._admin_delete)
        self.db.auth = types.SimpleNamespace(admin=types.SimpleNamespace(mfa=mfa), sign_in_with_password=self.db.auth.sign_in_with_password)
        self.sup.client = self._client

    # --- fake Postgres ------------------------------------------------
    def _register(self, p):
        if self.row().get("totp_factor_id") is not None:
            return {"status": "denied", "reason": "exists"}
        if not self.window:
            return {"status": "denied", "reason": "window"}
        self.row()["totp_factor_id"] = p["p_factor"]
        self.window = False
        return {"status": "ok"}

    # --- fake Supabase admin API --------------------------------------
    def _admin_list(self, params):
        assert params == {"user_id": tsu.AUTH_UUID}
        self.fx["events"].append("admin_list")
        return types.SimpleNamespace(factors=list(self.user_factors))

    def _admin_delete(self, params):
        assert params["user_id"] == tsu.AUTH_UUID
        self.fx["events"].append("admin_delete")
        self.fx["deleted"].append(params["id"])
        self.user_factors = [f for f in self.user_factors if f.id != params["id"]]

    # --- fake throwaway client ----------------------------------------
    def _client(self):
        env, fx = self, self.fx
        a = types.SimpleNamespace()

        def sign_in(c):
            fx["events"].append("sign_in")
            if c["email"] != EMAIL or c["password"] != PASSWORD:
                raise ta.AuthApiError("Invalid login credentials", status=400)
            return types.SimpleNamespace(user=types.SimpleNamespace(id=fx["sign_in_user"]))

        def enroll(p):
            fx["events"].append("enroll")
            assert p["factor_type"] == "totp"
            f = types.SimpleNamespace(id=NEWF, factor_type="totp", status="unverified")
            env.user_factors.append(f)
            fx["enrolled"].append(NEWF)
            return types.SimpleNamespace(id=NEWF, type="totp", totp=types.SimpleNamespace(qr_code=QR, secret=SECRET, uri="otpauth://x"))

        def list_factors():
            fx["events"].append("list")
            return types.SimpleNamespace(all=list(env.user_factors), totp=list(env.user_factors), phone=[])

        def cv(p):
            fx["events"].append("verify")
            if fx["verify_error"]:
                raise fx["verify_error"]
            assert p["factor_id"] == NEWF
            if p["code"] != CODE:
                raise ta.AuthApiError("Invalid TOTP code entered", status=400)
            for f in env.user_factors:
                f.status = "verified"
            c = {"sub": tsu.AUTH_UUID, "aal": "aal2", "amr": [{"method": "totp"}], "iat": int(env.now[0]), "exp": int(env.now[0]) + 3600}
            return types.SimpleNamespace(access_token=tsu.jwt(c))

        def get_user(token):
            return types.SimpleNamespace(user=types.SimpleNamespace(id=tsu.step_up._claims(token)["sub"]))

        def sign_out(o=None):
            fx["events"].append("sign_out:" + (o or {"scope": "global"})["scope"])
        a.sign_in_with_password, a.get_user, a.sign_out = sign_in, get_user, sign_out
        a.mfa = types.SimpleNamespace(enroll=enroll, list_factors=list_factors, challenge_and_verify=cv)
        return types.SimpleNamespace(auth=a)

    def begin(self, **kw):
        a = dict(email=EMAIL, password=PASSWORD); a.update(kw)
        return te.begin_enrollment(a["email"], a["password"])

    def complete(self, **kw):
        a = dict(email=EMAIL, password=PASSWORD, code=CODE); a.update(kw)
        return te.complete_enrollment(a["email"], a["password"], a["code"])

    def state(self):
        return self.store.get(te.KEY)

    def supabase_touched(self):
        return bool(self.fx["events"]) or self.tracker["clients_made"] > 0


def with_env(**kw):
    def deco(fn):
        def wrapper():
            env = EnrollEnv(**kw)
            try:
                env.login()
                fn(env)
            finally:
                env.close()
        wrapper.__name__ = fn.__name__
        return wrapper
    return deco


# ======================================================================
@with_env()
def test_status_reports_window_registration_and_progress(env):
    assert te.enrollment_status() == {"registered": False, "linked": True, "window_open": True, "in_progress": False}
    env.window = False
    assert te.enrollment_status()["window_open"] is False
    env.row()["totp_factor_id"] = tsu.FACTOR
    env.window = True
    s = te.enrollment_status()
    assert s["registered"] is True and s["window_open"] is False


@with_env(window=False)
def test_unauthorized_first_enrollment_is_refused_before_supabase_is_touched(env):
    e = raises(auth_guard.AuthError, env.begin)
    assert "tidak dibuka" in str(e)
    assert not env.supabase_touched() and env.state() is None and env.fx["deleted"] == []
    raises(auth_guard.AuthError, env.complete)                                   # nothing in progress
    assert env.calls("owner_totp_register") == []


@with_env()
def test_a_registered_factor_cannot_be_replaced_through_enrollment(env):
    env.row()["totp_factor_id"] = tsu.FACTOR
    env.user_factors.append(types.SimpleNamespace(id=tsu.FACTOR, factor_type="totp", status="verified"))
    raises(auth_guard.AuthError, env.begin)
    assert not env.supabase_touched() and [f.id for f in env.user_factors] == [tsu.FACTOR] and env.fx["deleted"] == []


@with_env()
def test_begin_proves_the_password_before_deleting_anything_then_enrols_and_returns_the_qr_once(env):
    env.user_factors = [types.SimpleNamespace(id="stale-verified", factor_type="totp", status="verified"),
                        types.SimpleNamespace(id="stale-unverified", factor_type="totp", status="unverified")]
    out = env.begin()
    assert out["qr_svg"] == QR and out["secret"] == SECRET
    ev = env.fx["events"]
    assert ev.index("sign_in") < ev.index("admin_delete") < len(ev) - ev[::-1].index("sign_in") - 1 < ev.index("enroll")
    assert env.fx["deleted"] == ["stale-verified", "stale-unverified"]
    assert [f.id for f in env.user_factors] == [NEWF]
    assert all(e == "sign_out:local" for e in ev if e.startswith("sign_out")) and ev.count("sign_out:local") == 2
    blob = json.dumps(env.store, default=str)
    for secret in (QR, SECRET, PASSWORD, "otpauth", "QR-MARKER"):
        assert secret not in blob, secret                                         # nothing secret in session state
    st = env.state()
    assert st["factor_id"] == NEWF and st["attempts"] == 0 and st["expires_at"] - st["created_at"] == 600
    assert te.enrollment_in_progress() is True
    assert env.calls("owner_totp_register") == []                                 # begin never registers


@with_env()
def test_wrong_password_or_foreign_identity_deletes_nothing_and_keeps_no_state(env):
    env.user_factors = [types.SimpleNamespace(id="existing", factor_type="totp", status="verified")]
    e = raises(auth_guard.AuthError, env.begin, password="wrong")
    assert PASSWORD not in str(e) and "wrong" not in str(e)
    assert env.fx["deleted"] == [] and env.state() is None and not env.fx["enrolled"]
    env.fx["sign_in_user"] = tsu.OTHER_AUTH_UUID                                  # valid Supabase user, but not this OWNER's
    raises(auth_guard.AuthError, env.begin)
    assert env.fx["deleted"] == [] and env.state() is None and not env.fx["enrolled"]


@with_env()
def test_begin_failure_paths_leave_no_state(env):
    for bad in (dict(email=""), dict(password=""), dict(password=None)):
        raises(auth_guard.AuthError, env.begin, **bad)
        assert env.state() is None
    env.db.fail = lambda op, name: name == "owner_accounts"
    raises(auth_guard.AuthError, env.begin)
    env.db.fail = None
    assert env.state() is None and not env.supabase_touched()


@with_env()
def test_complete_verifies_then_registers_once_and_clears_the_state(env):
    env.begin()
    env.complete()
    (name, p), = env.calls("owner_totp_register")
    assert p["p_factor"] == NEWF and p["p_owner"] == str(auth_guard.current_user()["user_id"])
    assert env.row()["totp_factor_id"] == NEWF and env.state() is None
    assert env.fx["deleted"] == []                                                # the new factor stays
    raises(auth_guard.AuthError, env.complete)                                    # single use
    assert len(env.calls("owner_totp_register")) == 1


@with_env()
def test_wrong_code_keeps_the_enrolment_for_retries_but_only_five_times(env):
    env.begin()
    for i in range(5):
        raises(auth_guard.AuthError, env.complete, code="000000")
        assert env.state() is not None and env.state()["attempts"] == i + 1
    raises(auth_guard.AuthError, env.complete, code="000000")                     # 6th: cancelled
    assert env.state() is None and NEWF in env.fx["deleted"]
    assert env.calls("owner_totp_register") == [] and env.row()["totp_factor_id"] is None


@with_env()
def test_malformed_code_is_rejected_locally(env):
    env.begin()
    n = len(env.fx["events"])
    for bad in ("", "12345", "1234567", "abcdef", None):
        raises(auth_guard.AuthError, env.complete, code=bad)
    assert len(env.fx["events"]) == n                                             # no Supabase call for a malformed code


@with_env()
def test_window_closed_before_completion_cancels_and_deletes_the_new_factor(env):
    env.begin()
    env.window = False
    raises(auth_guard.AuthError, env.complete)
    assert env.state() is None and NEWF in env.fx["deleted"] and env.calls("owner_totp_register") == []


@with_env()
def test_postgres_refusal_at_registration_deletes_the_verified_factor_and_clears_state(env):
    env.begin()
    env.mode["owner_totp_register"] = {"status": "denied", "reason": "window"}
    raises(auth_guard.AuthError, env.complete)
    assert env.state() is None and NEWF in env.fx["deleted"] and env.row()["totp_factor_id"] is None
    env.begin()
    env.mode["owner_totp_register"] = lambda p: (_ for _ in ()).throw(RuntimeError("db down"))
    raises(auth_guard.AuthError, env.complete)
    assert env.state() is None and env.row()["totp_factor_id"] is None


@with_env()
def test_an_extra_factor_added_meanwhile_blocks_completion(env):
    env.begin()
    env.user_factors.append(types.SimpleNamespace(id="sneaky", factor_type="totp", status="verified"))
    raises(auth_guard.AuthError, env.complete)
    assert env.calls("owner_totp_register") == [] and env.row()["totp_factor_id"] is None


@with_env()
def test_enrolment_expires_after_ten_minutes_and_is_cleared(env):
    env.begin()
    env.now[0] += 599
    assert te.enrollment_in_progress() is True
    env.now[0] += 1
    assert te.enrollment_in_progress() is False and env.state() is None
    raises(auth_guard.AuthError, env.complete)


@with_env()
def test_state_is_bound_to_the_session_and_cleared_by_logout_and_new_login(env):
    env.begin()
    auth_guard.logout()
    assert env.state() is None
    env.login()
    env.begin()
    env.login()                                                                    # new login without logout
    assert env.state() is None
    env.begin()
    env.row()["session_epoch"] += 1                                                # sessions killed (PIN reset / recovery)
    assert te.enrollment_in_progress() is False
    raises(auth_guard.AuthError, env.complete)


@with_env()
def test_cancel_removes_the_half_finished_factor_and_state(env):
    env.begin()
    te.cancel_enrollment()
    assert env.state() is None and NEWF in env.fx["deleted"]
    te.cancel_enrollment()                                                         # idempotent


def test_packer_anonymous_and_legacy_owner_cannot_enrol():
    env = EnrollEnv()
    try:
        env.login("packer")
        raises(auth_guard.AuthError, env.begin)
        assert not env.supabase_touched()
        auth_guard.logout()
        raises(auth_guard.NotAuthenticated, env.begin)
    finally:
        env.close()
    env = to_legacy()
    try:
        raises(auth_guard.AuthError, te.begin_enrollment, EMAIL, PASSWORD)
    finally:
        env.close()


def to_legacy():
    import test_owner_pin_auth as to
    env = to.OEnv(enabled="false")
    env.login_owner()
    return env


def test_the_module_is_the_only_place_that_calls_the_admin_factor_api_and_never_logs_secrets():
    src = open(os.path.join(REPO, "totp_enrollment.py"), encoding="utf-8").read()
    assert src.count(".delete_factor(") == 2 and "list_factors({" in src
    assert "print(" not in src
    for line in src.splitlines():
        if "logger." in line:
            assert not any(w in line for w in ("password", "code", "secret", "qr", "factor_id")), line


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
            traceback.print_exc(limit=6)
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
