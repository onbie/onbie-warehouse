"""
UI tests for owner_security_ui.py with a scriptable fake Streamlit. The real primitives run
(totp_enrollment, owner_recovery, account_admin) against the fake Supabase / Postgres of
test_totp_enrollment.py; what is checked here is what the OWNER sees and what is (not) kept.

    python3 test_owner_security_ui.py
"""
import contextlib
import json
import os
import sys
import types

REPO = os.path.dirname(os.path.abspath(__file__))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
import test_auth as ta  # noqa: E402
import test_totp_enrollment as tte  # noqa: E402
import test_step_up as tsu  # noqa: E402
import auth_guard  # noqa: E402
import account_admin  # noqa: E402
import owner_recovery  # noqa: E402
import owner_security_ui as ui  # noqa: E402
import step_up  # noqa: E402

raises = ta.raises


class Rerun(BaseException):
    pass


class Stop(BaseException):
    pass


class UiSt:
    """Widget values come from `values[key]`; buttons / submit buttons are 'clicked' when listed in `clicks`."""

    def __init__(self, store, values=None, clicks=()):
        self.session_state = store
        self.values, self.clicks, self.out = dict(values or {}), set(clicks), []

    def _rec(self, kind, *a, **k):
        self.out.append((kind, " ".join(str(x) for x in a), k))

    def __getattr__(self, kind):
        if kind.startswith("_"):
            raise AttributeError(kind)
        return lambda *a, **k: self._rec(kind, *a, **k)

    def text_input(self, label, key=None, **k):
        return self.values.get(key, "")

    def button(self, label, key=None, **k):
        return key in self.clicks

    form_submit_button = lambda self, label, **k: label in self.clicks

    @contextlib.contextmanager
    def form(self, *a, **k):
        yield

    @contextlib.contextmanager
    def expander(self, *a, **k):
        yield

    def columns(self, n):
        return [self] * (n if isinstance(n, int) else len(n))

    def rerun(self):
        raise Rerun()

    def stop(self):
        raise Stop()

    def text(self):
        return "\n".join(f"{k}: {t}" for k, t, _ in self.out)

    def kinds(self, kind):
        return [t for k, t, _ in self.out if k == kind]


class UIEnv(tte.EnrollEnv):
    pass


def with_env(**kw):
    def deco(fn):
        def wrapper():
            env = UIEnv(**kw)
            try:
                env.login()
                fn(env)
            finally:
                env.close()
        wrapper.__name__ = fn.__name__
        return wrapper
    return deco


def render(env, values=None, clicks=()):
    st = UiSt(env.store, values, clicks)
    try:
        ui.render_owner_security_panel(st)
    except Rerun:
        st.rerun_called = True
    else:
        st.rerun_called = False
    return st


def register_factor(env):
    env.row()["totp_factor_id"] = tsu.FACTOR


# ======================================================================
@with_env()
def test_panel_is_empty_for_packers_anonymous_and_legacy_owner(env):
    auth_guard.logout()
    assert render(env).out == []
    env.login("packer")
    assert render(env).out == []
    import test_owner_pin_auth as to
    legacy = to.OEnv(enabled="false")
    try:
        legacy.login_owner()
        st = UiSt(legacy.store)
        ui.render_owner_security_panel(st)
        assert st.out == [] and ui.auth_guard.is_owner_pin_session() is False
    finally:
        legacy.close()


@with_env(window=False)
def test_without_an_open_window_the_ui_offers_no_enrolment_and_points_to_the_operator(env):
    st = render(env)
    assert "operator" in st.text() and "OWNER_TOTP_BOOTSTRAP.md" in st.text()
    assert "Tampilkan QR" not in st.text() and not env.supabase_touched()
    st = render(env, {"en_email": tte.EMAIL, "en_password": tte.PASSWORD}, clicks={"Tampilkan QR"})
    assert env.state() is None and not env.supabase_touched()                   # even a forged click does nothing


@with_env()
def test_qr_and_secret_are_shown_exactly_once_and_never_kept(env):
    st = render(env, {"en_email": tte.EMAIL, "en_password": tte.PASSWORD}, clicks={"Tampilkan QR"})
    assert tte.QR in [t for k, t, _ in st.out if k == "image"] and tte.SECRET in st.kinds("code")
    assert "sekali" in st.text()
    assert env.state() is not None
    again = render(env)                                                          # the next rerun
    assert tte.QR not in again.text() and tte.SECRET not in again.text()
    assert "kode 6 digit pertama" in again.text()                                # the completion form is still offered
    blob = json.dumps(env.store, default=str)
    assert tte.QR not in blob and tte.SECRET not in blob and tte.PASSWORD not in blob


@with_env()
def test_enrolment_failure_success_and_cancel_states(env):
    render(env, {"en_email": tte.EMAIL, "en_password": tte.PASSWORD}, clicks={"Tampilkan QR"})
    st = render(env, {"ec_email": tte.EMAIL, "ec_password": "wrong", "ec_code": tte.CODE}, clicks={"✅ Selesaikan"})
    assert "❌" in st.text() and "wrong" not in st.text() and env.row()["totp_factor_id"] is None
    st = render(env, {"ec_email": tte.EMAIL, "ec_password": tte.PASSWORD, "ec_code": tte.CODE}, clicks={"✅ Selesaikan"})
    assert st.rerun_called and env.row()["totp_factor_id"] == tte.NEWF
    st = render(env)                                                             # next run: success notice, now registered
    assert "Faktor TOTP terdaftar" in st.text() and "Verifikasi tambahan" in st.text() and "Tampilkan QR" not in st.text()
    assert "Faktor TOTP terdaftar" not in render(env).text()                      # notice shown once


@with_env()
def test_cancel_and_expiry_return_to_the_start(env):
    render(env, {"en_email": tte.EMAIL, "en_password": tte.PASSWORD}, clicks={"Tampilkan QR"})
    st = render(env, clicks={"Batal"})
    assert st.rerun_called and env.state() is None and tte.NEWF in env.fx["deleted"]
    render(env, {"en_email": tte.EMAIL, "en_password": tte.PASSWORD}, clicks={"Tampilkan QR"})
    env.now[0] += 601
    st = render(env, {"ec_email": tte.EMAIL, "ec_password": tte.PASSWORD, "ec_code": tte.CODE}, clicks={"✅ Selesaikan"})
    assert env.state() is None and env.row()["totp_factor_id"] is None
    assert "kode 6 digit pertama" not in st.text()


@with_env()
def test_step_up_form_calls_the_primitive_and_reports_failure_generically(env):
    register_factor(env)
    calls = []
    saved = step_up.verify_step_up
    try:
        step_up.verify_step_up = lambda e, p, c: calls.append((e, p, c))
        st = render(env, {"su_email": "a@b.co", "su_password": "pw", "su_code": "123456"}, clicks={"🔐 Verifikasi"})
        assert calls == [("a@b.co", "pw", "123456")] and st.rerun_called
        assert "Belum ada verifikasi" in render(env).text()

        def boom(e, p, c):
            raise auth_guard.StepUpRequired("Verifikasi tambahan gagal.")
        step_up.verify_step_up = boom
        st = render(env, {"su_email": "a@b.co", "su_password": "pw", "su_code": "123456"}, clicks={"🔐 Verifikasi"})
        assert "Verifikasi tambahan gagal." in st.text() and "pw" not in st.text() and not st.rerun_called
    finally:
        step_up.verify_step_up = saved


@with_env()
def test_active_grant_is_shown_with_remaining_time(env):
    register_factor(env)
    env.store[step_up.GRANT_KEY] = {"owner_id": str(auth_guard.current_user()["user_id"]), "auth_user_id": tsu.AUTH_UUID,
                                    "factor_id": tsu.FACTOR, "epoch": auth_guard.current_user()["epoch"],
                                    "login_at": auth_guard.current_user()["login_at"],
                                    "issued_at": env.now[0], "expires_at": env.now[0] + 300, "nonce": "n"}
    assert "300 detik" in render(env).text() or "299 detik" in render(env).text()
    env.now[0] += 400
    assert "Belum ada verifikasi" in render(env).text()


@with_env()
def test_recovery_codes_are_shown_once_in_the_generating_run_only(env):
    register_factor(env)
    saved = auth_guard.require_step_up
    auth_guard.require_step_up = lambda u: None                                  # step-up itself is covered in test_owner_recovery.py
    try:
        st = render(env, clicks={"btn_recovery_generate"})
    finally:
        auth_guard.require_step_up = saved
    (p,) = [p for n, p in env.calls("owner_recovery_generate")]
    shown = [t for k, t, _ in st.out if k == "code"][0].splitlines()
    assert len(shown) == 10 and shown[0].startswith("01-") and shown[9].startswith("10-") and "SEKALI" in st.text()
    assert len(p["p_secrets"]) == 10
    blob = json.dumps(env.store, default=str)
    assert not any(c in blob for c in shown)                                     # never kept in session state
    nxt = render(env)
    assert not any(c in nxt.text() for c in shown)                               # gone on the next rerun


@with_env()
def test_recovery_generation_without_step_up_is_refused_and_shows_no_codes(env):
    register_factor(env)
    st = render(env, clicks={"btn_recovery_generate"})
    assert "⚠️" in st.text() or "❌" in st.text()
    assert env.calls("owner_recovery_generate") == []
    assert "01-" not in st.text()


@with_env()
def test_recovery_redemption_success_ends_the_session_and_failures_are_generic(env):
    register_factor(env)
    code = "03-ABCD-EFGH-JKLM-NPQR"
    env.mode["owner_recovery_consume"] = {"status": "invalid"}
    st = render(env, {"rc_code": code}, clicks={"Pakai kode"})
    assert "tidak valid" in st.text() and "ABCD" not in st.text() and auth_guard.is_owner_pin_session()
    env.mode["owner_recovery_consume"] = {"status": "locked"}
    assert "Terlalu banyak" in render(env, {"rc_code": code}, clicks={"Pakai kode"}).text()
    st = render(env, {"rc_code": "garbage"}, clicks={"Pakai kode"})
    assert "tidak valid" in st.text()
    env.mode["owner_recovery_consume"] = {"status": "ok"}
    st = UiSt(env.store, {"rc_code": code}, {"Pakai kode"})
    try:
        ui.render_owner_security_panel(st)
        raise AssertionError("expected st.stop()")
    except Stop:
        pass
    assert "Login ulang" in st.text() and "15 menit" in st.text()
    assert not auth_guard.is_owner_pin_session()                                 # session is gone
    assert code not in st.text()


@with_env()
def test_reset_other_owner_needs_a_second_click_and_a_step_up(env):
    register_factor(env)
    env.db.tables["owner_accounts"].append({"user_id": "00000000-0000-0000-0000-0000000000b2", "username": "second.owner",
                                            "is_active": True, "session_epoch": 0, "locked_until": None, "created_at": "x",
                                            "totp_factor_id": "f2", "totp_registration_until": None, "auth_user_id": None})
    uid = "00000000-0000-0000-0000-0000000000b2"
    st = render(env)
    assert "second.owner" in st.text() and "TOTP terdaftar" in st.text() and tte.EMAIL not in st.text()
    st = render(env, clicks={f"btn_totp_reset_{uid}"})
    assert st.rerun_called and env.store[ui._CONFIRM_KEY] == uid and env.calls("owner_totp_reset") == []
    st = render(env, clicks={f"btn_totp_reset_yes_{uid}"})                       # confirmed, but NO step-up grant
    assert env.calls("owner_totp_reset") == [] and ("⚠️" in st.text() or "❌" in st.text())
    saved = auth_guard.require_step_up
    auth_guard.require_step_up = lambda u: None
    try:
        env.store[ui._CONFIRM_KEY] = uid
        st = render(env, clicks={f"btn_totp_reset_yes_{uid}"})
    finally:
        auth_guard.require_step_up = saved
    (n, p), = env.calls("owner_totp_reset")
    assert p["p_target"] == uid and "direset" in st.text() and ui._CONFIRM_KEY not in env.store
    st = render(env)                                                             # the actor never sees itself in the list
    assert "owner.example" not in st.text()


@with_env()
def test_needs_attention_when_oauth_or_enrolment_is_waiting(env):
    assert ui.needs_attention() is False
    render(env, {"en_email": tte.EMAIL, "en_password": tte.PASSWORD}, clicks={"Tampilkan QR"})
    assert ui.needs_attention() is True


def test_qr_value_is_normalised_to_raw_svg_or_not_rendered_at_all():
    svg = "<svg xmlns='http://www.w3.org/2000/svg'><rect/></svg>"
    assert ui._qr_svg(svg) == svg and ui._qr_svg("  " + svg + "\n") == svg
    import urllib.parse as up
    assert ui._qr_svg("data:image/svg+xml;utf-8," + up.quote(svg)) == svg
    assert ui._qr_svg("data:image/svg+xml;utf-8," + svg) == svg
    for bad in (None, 5, "", "http://evil.example/x.svg", "data:text/html,<script>alert(1)</script>", "<img src=x>", "javascript:alert(1)",
                "data:image/svg+xml;utf-8,not-svg", "<svg>" + "x" * 200_000):
        assert ui._qr_svg(bad) is None, bad


@with_env()
def test_an_unrenderable_qr_falls_back_to_the_manual_key_only(env):
    orig = tte.QR
    tte.QR = "http://evil.example/qr.svg"
    try:
        st = render(env, {"en_email": tte.EMAIL, "en_password": tte.PASSWORD}, clicks={"Tampilkan QR"})
    finally:
        tte.QR = orig
    assert not [1 for k, *_ in st.out if k == "image"] and "QR tidak dapat ditampilkan" in st.text() and tte.SECRET in st.kinds("code")


def test_shopee_redirect_url_defaults_to_production_and_staging_can_override_it():
    import ast
    src = open(os.path.join(REPO, "app.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    keep = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name == "_app_base_url")
            or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "_PRODUCTION_BASE_URL")]
    assert len(keep) == 2

    def run(secrets):
        ns = {"st": types.SimpleNamespace(secrets=secrets)}
        exec(compile(ast.Module(keep, []), "app.py", "exec"), ns)
        return ns["_app_base_url"]()
    assert run({}) == "https://onbie-packing.streamlit.app"                              # production unchanged
    assert run({"APP_BASE_URL": " https://onbie-packing-staging.streamlit.app/ "}) == "https://onbie-packing-staging.streamlit.app"
    for bad in ("http://x.streamlit.app", "https://", "onbie.streamlit.app", "https://a b.app", ""):
        raises(ValueError, run, {"APP_BASE_URL": bad})
    assert src.count("= _app_base_url()") == 2 and 'onbie-packing.streamlit.app"' in src
    assert src.count("onbie-packing.streamlit.app") == 1                                  # only the default constant remains


def test_app_and_tiktok_page_wire_the_ui_without_replacing_anything():
    app = open(os.path.join(REPO, "app.py"), encoding="utf-8").read()
    assert "owner_security_ui.render_owner_security_panel(st)" in app and "auth_guard.is_owner_pin_session()" in app
    assert app.index("render_owner_panel()") < app.index("render_owner_security_panel")   # PACKER panel is untouched and first
    page = open(os.path.join(REPO, "pages", "tiktok_callback.py"), encoding="utf-8").read()
    assert "owner_security_ui.render_step_up_form(st)" in page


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
