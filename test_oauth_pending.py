"""
Pending-OAuth tests: the REAL Shopee handler (app.py::_handle_shopee_oauth) and the REAL
TikTok callback page (pages/tiktok_callback.py) are executed against fake Streamlit /
provider modules, with the real auth_guard + step_up + fake Supabase (see test_step_up.py).

Flow under test (a provider redirect starts a NEW Streamlit session):
    redirect (?code=...) -> PIN login -> code kept server-side, URL cleared -> step-up
    -> next run exchanges the code, once.

    python3 test_oauth_pending.py
"""
import ast
import contextlib
import json
import os
import sys
import types

REPO = os.path.dirname(os.path.abspath(__file__))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
import test_auth as ta  # noqa: E402
import test_owner_pin_auth as to  # noqa: E402
import test_step_up as tsu  # noqa: E402
import auth_guard  # noqa: E402
import step_up  # noqa: E402

raises = ta.raises
CODE, SHOP = "SHOPEE-CODE-abc123XYZ", "12345"
TT_CODE = "TT.auth_code-0987654321"


class Rerun(BaseException):          # like streamlit's RerunException: NOT an Exception, so `except Exception` handlers cannot swallow it
    pass


class FakeSt:
    def __init__(self, params=None):
        self.query_params = dict(params or {})
        self.out = []
        self.session_state = {}

    def __getattr__(self, kind):                     # info / error / success / warning / write / json / ... : just record
        if kind.startswith("_"):
            raise AttributeError(kind)

        def record(*a, **k):
            self.out.append((kind, a, k))
        return record

    @contextlib.contextmanager
    def form(self, *a, **k):
        yield

    @contextlib.contextmanager
    def spinner(self, *a, **k):
        yield

    def rerun(self):
        raise Rerun()

    def text(self):
        return " | ".join(str(x) for x in self.out)


class FakeShopeeAuth:
    def __init__(self, env=None):
        self.calls = []
        self.env = env
        self.fail = None

    def handle_oauth_callback(self, code, shop_id):
        if self.env is not None:
            assert self.env.store.get(step_up.GRANT_KEY) is None, "the grant must be spent BEFORE the exchange"
            assert self.env.store.get(step_up.PENDING_KEY) in (None, {}), "the pending code must be cleared BEFORE the exchange"
        self.calls.append((code, shop_id))
        if self.fail:
            raise self.fail
        return {"access_token": "AT-SECRET", "refresh_token": "RT-SECRET", "expire_in": 1, "fetch_time": 2, "shop_id": shop_id}

    def mask_token(self, t):
        return "***"


def _handler_source():
    src = open(os.path.join(REPO, "app.py"), encoding="utf-8").read()
    for n in ast.parse(src).body:
        if isinstance(n, ast.FunctionDef) and n.name == "_handle_shopee_oauth":
            return ast.get_source_segment(src, n)
    raise AssertionError("handler not found")


HANDLER_SRC = _handler_source()


def run_shopee(env, params=None, shopee=None):
    st = FakeSt(params)
    st.session_state = env.store
    shopee = shopee or env.shopee
    ns = {"st": st, "auth_guard": auth_guard, "_shopee_auth": shopee, "SHOPEE_SHOPS": {"Onbie": int(SHOP)}}
    exec(HANDLER_SRC, ns)
    rerun = False
    try:
        ns["_handle_shopee_oauth"]()
    except Rerun:
        rerun = True
    st.rerun_called = rerun
    return st


class Env(tsu.SEnv):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.shopee = FakeShopeeAuth(self)

    def pending(self, provider="shopee"):
        return (self.store.get(step_up.PENDING_KEY) or {}).get(provider)


def with_env(**kw):
    def deco(fn):
        def wrapper():
            env = Env(**kw)
            try:
                env.login()
                fn(env)
            finally:
                env.close()
        wrapper.__name__ = fn.__name__
        return wrapper
    return deco


def redirect(env, code=CODE, shop=SHOP):
    return run_shopee(env, {"code": code, "shop_id": shop})


# ======================================================================
# A. Shopee: the full cross-redirect flow
# ======================================================================
@with_env()
def test_redirect_keeps_the_code_server_side_clears_the_url_and_exchanges_nothing_without_step_up(env):
    st = redirect(env)
    assert st.query_params == {}                                    # the one-time code is gone from the URL
    assert env.shopee.calls == []                                   # NOT exchanged
    p = env.pending()
    assert p["code"] == CODE and p["shop_id"] == SHOP
    assert any(k == "info" for k, *_ in st.out) and not any(k == "error" for k, *_ in st.out)
    assert CODE not in st.text() and SHOP not in st.text()          # never displayed


@with_env()
def test_after_step_up_the_next_run_exchanges_exactly_once_and_clears_everything(env):
    redirect(env)
    env.verify()
    st = run_shopee(env, {})                                        # a rerun after the step-up form: no URL parameters
    assert env.shopee.calls == [(CODE, int(SHOP))] and st.rerun_called
    assert env.pending() is None and env.grant() is None
    assert env.store.get("_shopee_oauth_notice", (None,))[0] == "success"
    assert CODE not in json.dumps(env.store, default=str)           # the code is not kept anywhere after use


@with_env()
def test_replay_after_success_does_nothing(env):
    redirect(env)
    env.verify()
    run_shopee(env, {})
    run_shopee(env, {})
    run_shopee(env, {})
    assert len(env.shopee.calls) == 1
    env.verify()                                                    # even with a NEW grant there is no pending code to spend
    run_shopee(env, {})
    assert len(env.shopee.calls) == 1 and env.grant() is not None   # the grant was not burned by a no-op


@with_env()
def test_replaying_the_same_redirect_url_needs_a_new_step_up(env):
    redirect(env)
    env.verify()
    run_shopee(env, {})
    st = redirect(env)                                              # provider/user replays the callback URL
    assert len(env.shopee.calls) == 1 and env.pending() is not None and env.grant() is None
    assert any(k == "info" for k, *_ in st.out)


@with_env()
def test_the_grant_is_spent_before_the_exchange_even_when_the_exchange_fails(env):
    redirect(env)
    env.verify()
    env.shopee.fail = RuntimeError("provider said no")
    st = run_shopee(env, {})
    assert len(env.shopee.calls) == 1 and env.grant() is None and env.pending() is None
    run_shopee(env, {})
    assert len(env.shopee.calls) == 1                               # no retry with the burned code


@with_env()
def test_one_grant_completes_only_one_provider_exchange(env):
    run_shopee(env, {"code": CODE, "shop_id": SHOP})
    try:
        auth_guard.oauth_authorize("tiktok", TT_CODE)
    except auth_guard.OAuthAwaitingStepUp:
        pass
    assert env.pending("shopee") and env.pending("tiktok")
    env.verify()
    assert auth_guard.oauth_authorize("tiktok", None) == (TT_CODE, "")
    raises(auth_guard.OAuthAwaitingStepUp, auth_guard.oauth_authorize, "shopee", None, None)   # needs its own grant
    assert env.pending("shopee")["code"] == CODE                    # still waiting, untouched


# ======================================================================
# B. Expiry
# ======================================================================
@with_env()
def test_pending_code_expires_after_five_minutes_even_if_a_fresh_grant_exists(env):
    redirect(env)
    env.now[0] += 200
    env.verify()
    env.now[0] += 150                                               # t = 350 s: pending dead (300), grant alive (until 500)
    st = run_shopee(env, {})
    assert env.shopee.calls == [] and env.pending() is None
    assert env.grant() is not None                                  # a no-op run does not burn the grant


@with_env()
def test_pending_ttl_is_capped_at_300_seconds_and_a_tampered_expiry_is_ignored(env):
    redirect(env)
    p = env.pending()
    assert p["expires_at"] - p["created_at"] == step_up.PENDING_OAUTH_TTL_SECONDS == 300
    p["expires_at"] += 100_000                                      # tampering with the stored entry
    env.verify()
    run_shopee(env, {})
    assert env.shopee.calls == [] and env.pending() is None


@with_env()
def test_an_expired_grant_leaves_the_pending_code_waiting(env):
    env.verify()                                                    # grant first (valid until t+300)
    env.now[0] += 100
    step_up.stash_pending_oauth("shopee", CODE, SHOP)               # pending until t+400 (no handler run yet)
    env.now[0] += 250                                               # t+350: grant expired, pending alive
    st = run_shopee(env, {})
    assert env.shopee.calls == [] and env.pending() is not None
    assert any(k == "info" for k, *_ in st.out)
    env.verify()
    run_shopee(env, {})
    assert env.shopee.calls == [(CODE, int(SHOP))]


@with_env()
def test_exactly_300_seconds_is_already_expired(env):
    redirect(env)
    env.verify()
    env.now[0] += 300
    run_shopee(env, {})
    assert env.shopee.calls == []


# ======================================================================
# C. Binding to the initiating OWNER session
# ======================================================================
@with_env()
def test_logout_and_new_login_clear_the_pending_code(env):
    redirect(env)
    auth_guard.logout()
    assert env.pending() is None
    env.login()
    assert env.pending() is None
    redirect(env)
    env.login()                                                     # a NEW login (without logout) also clears it
    assert env.pending() is None


@with_env()
def test_pending_code_cannot_be_completed_by_another_session_of_the_same_owner(env):
    redirect(env)
    entry = dict(env.pending())
    env.now[0] += 1
    env.login()                                                     # new login_at
    env.store.setdefault(step_up.PENDING_KEY, {})["shopee"] = entry   # attacker re-injects the old entry
    env.verify()
    run_shopee(env, {})
    assert env.shopee.calls == [] and env.pending() is None


@with_env()
def test_pending_entry_bound_to_another_owner_or_epoch_is_dropped(env):
    for field, value in (("owner_id", "00000000-0000-0000-0000-0000000000a2"), ("epoch", 99), ("login_at", env.now[0] - 7)):
        env.store.pop(step_up.GRANT_KEY, None)
        redirect(env)
        env.pending()[field] = value
        env.verify()
        run_shopee(env, {})
        assert env.shopee.calls == [] and env.pending() is None, field


@with_env()
def test_stale_session_epoch_clears_the_pending_code_and_exchanges_nothing(env):
    redirect(env)
    env.verify()
    env.row()["session_epoch"] += 1                                 # PIN reset elsewhere
    st = run_shopee(env, {})
    assert env.shopee.calls == [] and env.pending() is None
    assert any(k == "error" for k, *_ in st.out) and CODE not in st.text()


@with_env()
def test_deactivated_owner_cannot_complete_a_pending_code(env):
    redirect(env)
    env.verify()
    env.row()["is_active"] = False
    run_shopee(env, {})
    assert env.shopee.calls == [] and env.pending() is None


@with_env()
def test_factor_reset_after_the_redirect_blocks_the_exchange(env):
    redirect(env)
    env.verify()
    env.row()["totp_factor_id"] = None
    run_shopee(env, {})
    assert env.shopee.calls == [] and env.pending() is None and env.grant() is None


@with_env()
def test_database_error_when_completing_fails_closed_and_clears_the_pending_code(env):
    redirect(env)
    env.verify()
    env.db.fail = lambda op, name: name == "owner_accounts"
    st = run_shopee(env, {})
    env.db.fail = None
    assert env.shopee.calls == [] and env.pending() is None
    assert CODE not in st.text()


@with_env()
def test_packer_and_anonymous_sessions_are_refused_and_keep_nothing(env):
    auth_guard.logout()
    st = redirect(env)
    assert env.shopee.calls == [] and env.pending() is None and any(k == "error" for k, *_ in st.out) and st.query_params == {}
    env.login("packer")
    st = redirect(env)
    assert env.shopee.calls == [] and env.pending() is None and any(k == "error" for k, *_ in st.out) and st.query_params == {}


# ======================================================================
# D. Input validation, secrecy
# ======================================================================
@with_env()
def test_malformed_codes_and_shop_ids_are_refused_without_storing_anything(env):
    bad = [("", SHOP), ("has space", SHOP), ("line\nbreak", SHOP), ("x" * 2049, SHOP), ("é-code", SHOP),
           (CODE, "abc"), (CODE, "12 3"), (CODE, "1" * 21), (CODE, "")]
    for code, shop in bad:
        st = run_shopee(env, {"code": code, "shop_id": shop})
        assert env.pending() is None and env.shopee.calls == [], (code[:10], shop)
        assert st.query_params == {}
    raises(auth_guard.AuthError, step_up.stash_pending_oauth, "shopee", None, SHOP)
    raises(auth_guard.AuthError, step_up.stash_pending_oauth, "shopee", 123, SHOP)
    raises(auth_guard.AuthError, step_up.stash_pending_oauth, "other", CODE, SHOP)
    raises(auth_guard.AuthError, step_up.stash_pending_oauth, "tiktok", TT_CODE, "99")          # TikTok has no shop_id


@with_env()
def test_codes_and_tokens_never_reach_logs_messages_or_session_state(env):
    st1 = redirect(env)
    env.db.fail = lambda op, name: name == "owner_accounts"
    st2 = run_shopee(env, {})                                       # error path
    env.db.fail = None
    redirect(env)
    env.verify()
    st3 = run_shopee(env, {})
    blob = st1.text() + st2.text() + st3.text() + "\n".join(env.logs.lines)
    for secret in (CODE, "AT-SECRET", "RT-SECRET"):
        assert secret not in blob, secret
    assert CODE not in json.dumps(env.store, default=str) and "AT-SECRET" not in json.dumps(env.store, default=str)
    src = open(os.path.join(REPO, "step_up.py"), encoding="utf-8").read().split("# Pending OAuth")[1]
    import re
    for call in re.findall(r"logger\.\w+\(([^)]*)\)", src):
        assert "code" not in call.lower().replace("type(e)", ""), call            # logger calls never format the code


@with_env()
def test_only_the_pending_container_holds_the_code_and_it_holds_nothing_else_secret(env):
    redirect(env)
    assert set(env.pending()) == {"code", "shop_id", "owner_id", "epoch", "login_at", "created_at", "expires_at"}


# ======================================================================
# E. Legacy OWNER behaviour is preserved
# ======================================================================
def test_legacy_owner_exchange_is_immediate_with_no_pending_state_and_no_step_up():
    env = to.OEnv(enabled="false")
    try:
        env.login_owner()
        shopee = FakeShopeeAuth()
        st = run_shopee(env, {"code": CODE, "shop_id": SHOP}, shopee=shopee)
        assert shopee.calls == [(CODE, int(SHOP))] and st.rerun_called
        assert st.query_params == {} and env.store.get(step_up.PENDING_KEY) is None and env.store.get(step_up.GRANT_KEY) is None
        st = run_shopee(env, {"code": CODE}, shopee=shopee)             # code without shop_id: the existing message, nothing exchanged
        assert len(shopee.calls) == 1 and any("tanpa `shop_id`" in str(a) for k, a, _ in st.out)
        st = run_shopee(env, {}, shopee=shopee)                         # normal page load
        assert st.out == [] and len(shopee.calls) == 1
    finally:
        env.close()


def test_legacy_packer_is_still_refused_and_the_url_is_cleared():
    env = to.OEnv(enabled="false")
    try:
        env.login_packer() if hasattr(env, "login_packer") else env.login("packer")
        shopee = FakeShopeeAuth()
        st = run_shopee(env, {"code": CODE, "shop_id": SHOP}, shopee=shopee)
        assert shopee.calls == [] and st.query_params == {} and any(k == "error" for k, *_ in st.out)
    finally:
        env.close()


# ======================================================================
# F. The TikTok callback page
# ======================================================================
PAGE_PATH = os.path.join(REPO, "pages", "tiktok_callback.py")


class FakeTikTokAuth(types.ModuleType):
    class TikTokAuthError(Exception):
        pass

    def __init__(self, env=None):
        super().__init__("tiktok_auth")
        self.calls = []
        self.env = env

    def handle_oauth_callback(self, code):
        if self.env is not None:
            assert self.env.store.get(step_up.GRANT_KEY) is None and self.env.store.get(step_up.PENDING_KEY) in (None, {})
        self.calls.append(code)
        return {"seller_name": "S", "seller_base_region": "ID", "shops": [{"name": "n"}], "granted_scopes": [], "missing_scopes": []}


class AuthProxy:
    """The real auth_guard, except gate()/bridge_secrets() (Streamlit login UI) which the test replaces by the role check."""

    def __getattr__(self, name):
        return getattr(auth_guard, name)

    def bridge_secrets(self):
        pass

    def gate(self, roles=None):
        return auth_guard.require_role(*roles)


def run_tiktok(env, params, tt=None):
    st = FakeSt(params)
    st.session_state = env.store
    tt = tt or env.tiktok
    saved = {k: sys.modules.get(k) for k in ("streamlit", "tiktok_auth", "auth_guard")}
    sys.modules.update({"streamlit": st, "tiktok_auth": tt, "auth_guard": AuthProxy()})
    try:
        ns = {"__file__": PAGE_PATH, "__name__": "tiktok_page"}
        exec(compile(open(PAGE_PATH, encoding="utf-8").read(), PAGE_PATH, "exec"), ns)
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return st


def _tt_env(env):
    env.tiktok = FakeTikTokAuth(env)
    return env


@with_env()
def test_tiktok_redirect_waits_for_step_up_then_exchanges_once(env):
    _tt_env(env)
    st = run_tiktok(env, {"code": TT_CODE})
    assert st.query_params == {} and env.tiktok.calls == [] and env.pending("tiktok")["code"] == TT_CODE
    assert any("diperlukan" in str(a) for k, a, _ in st.out if k == "info") and TT_CODE not in st.text()
    env.verify()
    st = run_tiktok(env, {})
    assert env.tiktok.calls == [TT_CODE] and env.pending("tiktok") is None and env.grant() is None
    assert any(k == "success" for k, *_ in st.out)
    st = run_tiktok(env, {})                                        # replay
    assert env.tiktok.calls == [TT_CODE]
    st = run_tiktok(env, {"code": TT_CODE})                         # replayed redirect needs a new step-up
    assert env.tiktok.calls == [TT_CODE] and env.pending("tiktok")


@with_env()
def test_tiktok_expired_stale_and_refused_cases_exchange_nothing(env):
    _tt_env(env)
    run_tiktok(env, {"code": TT_CODE})
    env.verify()
    env.now[0] += 301
    run_tiktok(env, {})
    assert env.tiktok.calls == [] and env.pending("tiktok") is None
    run_tiktok(env, {"code": TT_CODE})
    env.verify()
    env.row()["session_epoch"] += 1
    st = run_tiktok(env, {})
    assert env.tiktok.calls == [] and env.pending("tiktok") is None and TT_CODE not in st.text()
    result = env.store["_tiktok_oauth_result"]
    assert result["ok"] is False and result["message"].startswith("Koneksi TikTok ditolak") and TT_CODE not in result["message"]


@with_env()
def test_tiktok_provider_error_path_clears_the_code(env):
    _tt_env(env)
    run_tiktok(env, {"code": TT_CODE})
    env.verify()

    class Boom(FakeTikTokAuth):
        def handle_oauth_callback(self, code):
            self.calls.append(code)
            raise self.TikTokAuthError("provider refused")
    env.tiktok = Boom(env)
    st = run_tiktok(env, {})
    assert env.tiktok.calls == [TT_CODE] and env.pending("tiktok") is None and env.grant() is None
    assert env.store["_tiktok_oauth_result"] == {"ok": False, "message": "provider refused"}


def test_tiktok_legacy_owner_is_unchanged():
    env = to.OEnv(enabled="false")
    try:
        env.login_owner()
        env.tiktok = FakeTikTokAuth(None)
        st = run_tiktok(env, {"code": TT_CODE})
        assert env.tiktok.calls == [TT_CODE] and st.query_params == {}
        assert env.store.get(step_up.PENDING_KEY) is None and env.store.get(step_up.GRANT_KEY) is None
        st = run_tiktok(env, {})
        assert env.tiktok.calls == [TT_CODE]
    finally:
        env.close()


# ======================================================================
# H. Final decision: a provider redirect ALWAYS needs a fresh step-up AFTER it
# ======================================================================
@with_env()
def test_existing_grant_cannot_bypass_the_oauth_callback_step_up_shopee(env):
    env.verify()                                                    # a valid, unspent grant exists BEFORE the redirect
    assert env.grant() is not None
    st = redirect(env)
    assert env.shopee.calls == [] and env.grant() is None           # burned by the redirect, nothing exchanged
    assert env.pending() is not None and any(k == "info" for k, *_ in st.out)
    run_shopee(env, {})
    assert env.shopee.calls == []                                   # still waiting
    env.verify()                                                    # a step-up performed AFTER the redirect
    run_shopee(env, {})
    assert env.shopee.calls == [(CODE, int(SHOP))] and env.grant() is None and env.pending() is None


@with_env()
def test_existing_grant_cannot_bypass_the_oauth_callback_step_up_tiktok(env):
    _tt_env(env)
    env.verify()
    st = run_tiktok(env, {"code": TT_CODE})
    assert env.tiktok.calls == [] and env.grant() is None and env.pending("tiktok") is not None
    env.verify()
    run_tiktok(env, {})
    assert env.tiktok.calls == [TT_CODE]


@with_env()
def test_a_grant_issued_before_the_pending_entry_is_never_accepted_even_if_reinjected(env):
    env.verify()
    old_grant = dict(env.grant())
    env.now[0] += 5
    redirect(env)                                                   # burns the grant ...
    env.store[step_up.GRANT_KEY] = old_grant                        # ... and an attacker puts the older one back
    assert step_up.grant_ready() is True                            # it is a valid grant in general
    assert step_up.grant_ready(env.pending()["created_at"]) is False
    st = run_shopee(env, {})
    assert env.shopee.calls == [] and env.pending() is not None
    # defence in depth: calling the completion step directly fails closed and clears both
    raises(auth_guard.AuthError, step_up.complete_pending_oauth, "shopee")
    assert env.pending() is None and env.grant() is None and env.shopee.calls == []


@with_env()
def test_a_grant_from_the_same_second_or_later_than_the_redirect_is_accepted(env):
    redirect(env)
    env.verify()                                                    # same fake clock value as created_at
    run_shopee(env, {})
    assert env.shopee.calls == [(CODE, int(SHOP))]


@with_env()
def test_a_redirect_with_malformed_parameters_still_burns_the_existing_grant(env):
    env.verify()
    st = run_shopee(env, {"code": "bad code with spaces", "shop_id": SHOP})
    assert env.grant() is None and env.pending() is None and env.shopee.calls == []
    assert any(k == "error" for k, *_ in st.out)


@with_env()
def test_oauth_pending_is_cleared_on_every_failure_path(env):
    """Each failure leaves NO pending code behind and exchanges nothing (Shopee + TikTok share the code path)."""
    def after(label, mutate=None, wait=0, step_up_first=True):
        env.store.pop(step_up.GRANT_KEY, None)
        env.store.pop(step_up.PENDING_KEY, None)
        redirect(env)
        assert env.pending() is not None, label
        if step_up_first:
            env.verify()
        if mutate:
            mutate()
        env.now[0] += wait
        run_shopee(env, {})
        assert env.shopee.calls == [] and env.pending() is None, label

    after("expired", wait=300)
    after("tampered owner", lambda: env.pending().__setitem__("owner_id", "x"))
    after("tampered epoch", lambda: env.pending().__setitem__("epoch", 99))
    after("tampered login_at", lambda: env.pending().__setitem__("login_at", -1))
    after("malformed entry", lambda: env.store[step_up.PENDING_KEY].__setitem__("shopee", "not-a-dict"))
    after("stale epoch", lambda: env.row().__setitem__("session_epoch", env.row()["session_epoch"] + 1))
    env.login()
    after("deactivated", lambda: env.row().__setitem__("is_active", False))
    env.row()["is_active"] = True
    env.login()
    after("factor cleared", lambda: env.row().__setitem__("totp_factor_id", None))
    env.row()["totp_factor_id"] = tsu.FACTOR
    env.login()
    after("auth link removed", lambda: env.row().__setitem__("auth_user_id", None))
    env.row()["auth_user_id"] = tsu.AUTH_UUID
    env.login()
    try:
        after("database error", lambda: setattr(env.db, "fail", lambda op, name: name == "owner_accounts"))
    finally:
        env.db.fail = None
    env.login()
    env.shopee.fail = RuntimeError("provider said no")             # exchange itself fails: code and grant are already spent
    env.store.pop(step_up.GRANT_KEY, None); env.store.pop(step_up.PENDING_KEY, None)
    redirect(env); env.verify()
    run_shopee(env, {})
    assert len(env.shopee.calls) == 1 and env.pending() is None and env.grant() is None
    env.shopee.fail = None
    n = len(env.shopee.calls)
    redirect(env)
    auth_guard.logout()                                            # logout
    assert env.pending() is None
    env.login()
    redirect(env); env.login()                                     # new login
    assert env.pending() is None
    run_shopee(env, {})
    assert len(env.shopee.calls) == n


@with_env()
def test_tiktok_pending_is_cleared_on_failure_paths(env):
    _tt_env(env)
    run_tiktok(env, {"code": TT_CODE}); env.verify()
    env.row()["session_epoch"] += 1
    run_tiktok(env, {})
    assert env.tiktok.calls == [] and env.pending("tiktok") is None
    env.login()
    run_tiktok(env, {"code": TT_CODE}); env.verify()
    env.now[0] += 300
    run_tiktok(env, {})
    assert env.tiktok.calls == [] and env.pending("tiktok") is None
    env.login()
    run_tiktok(env, {"code": TT_CODE}); env.verify()
    env.row()["totp_factor_id"] = None
    run_tiktok(env, {})
    assert env.tiktok.calls == [] and env.pending("tiktok") is None and env.grant() is None


# ======================================================================
# G. Structure
# ======================================================================
def test_handlers_use_the_oauth_gate_and_no_longer_call_the_old_one_or_touch_the_url_late():
    assert "auth_guard.oauth_authorize(\"shopee\"" in HANDLER_SRC and HANDLER_SRC.index("oauth_authorize(") < HANDLER_SRC.index("handle_oauth_callback(")
    assert "require_sensitive_owner" not in HANDLER_SRC and "require_role" not in HANDLER_SRC
    page = open(PAGE_PATH, encoding="utf-8").read()
    assert page.index("oauth_authorize(") < page.index("_summary = tiktok_auth.handle_oauth_callback(")
    assert "require_sensitive_owner" not in page
    assert not hasattr(auth_guard, "require_sensitive_owner")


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
