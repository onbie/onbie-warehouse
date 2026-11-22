"""
Phase 3 step-up tests (step_up.py + auth_guard.require_step_up / require_sensitive_owner
+ the gates in account_admin.py, app.py and pages/tiktok_callback.py).

Fake clients only: NO real Supabase Auth / MFA is contacted. What is proven here is the
app-side logic (identity binding, AAL2 claim checks, single use, TTL, revalidation,
fail-closed behaviour). The real Supabase Auth / TOTP behaviour (claim shapes, supabase-py
MFA API) still needs a staging check.

    python3 test_step_up.py
"""
import base64
import json
import os
import re
import sys
import types

REPO = os.path.dirname(os.path.abspath(__file__))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
import test_auth as ta  # noqa: E402
import test_owner_pin_auth as to  # noqa: E402
import test_owner_admin as tadm  # noqa: E402
import auth_guard  # noqa: E402
import account_admin  # noqa: E402
import step_up  # noqa: E402

raises = ta.raises
AUTH_UUID = "11111111-1111-1111-1111-111111111111"
OTHER_AUTH_UUID = "22222222-2222-2222-2222-222222222222"
EMAIL, PASSWORD, CODE = "owner@example.com", "correct horse battery", "123456"
FACTOR = "factor-1"
ORIG_REQUIRE_STEP_UP = auth_guard.require_step_up


def jwt(claims):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b({'alg': 'ES256'})}.{b(claims)}.signature-not-checked-here"


class Sup:
    """Fake Supabase Auth: knobs are plain attributes, every call is logged."""

    def __init__(self, env):
        self.env = env
        self.calls = []
        self.sign_in_user = AUTH_UUID
        self.sign_in_error = None
        self.factors = [types.SimpleNamespace(id=FACTOR, factor_type="totp", status="verified")]
        self.verify_error = None
        self.claims = {}                      # overrides merged into the default AAL2 claims
        self.drop_claims = ()
        self.get_user_id = None               # None -> same as sub
        self.get_user_error = None
        self.token_override = None
        self.on_sign_in = None
        self.signed_out = 0
        self.sign_out_args = []
        self.sessions = {"other-device-1", "other-device-2"}      # the OWNER's OTHER live Supabase sessions
        self.mine = None

    def now(self):
        return self.env.now[0]

    def client(self):
        sup = self
        a = types.SimpleNamespace()

        def sign_in(creds):
            sup.calls.append("sign_in")
            if sup.on_sign_in:
                sup.on_sign_in()
            if sup.sign_in_error:
                raise sup.sign_in_error
            if creds["email"] != EMAIL or creds["password"] != PASSWORD:
                raise ta.AuthApiError("Invalid login credentials", status=400)
            sup.mine = f"throwaway-{len(sup.calls)}"
            sup.sessions.add(sup.mine)
            return types.SimpleNamespace(user=types.SimpleNamespace(id=sup.sign_in_user),
                                         session=types.SimpleNamespace(access_token=jwt({"aal": "aal1"})))

        def list_factors():
            sup.calls.append("list_factors")
            return types.SimpleNamespace(totp=[f for f in sup.factors if getattr(f, "factor_type", "") == "totp"],
                                         phone=[f for f in sup.factors if getattr(f, "factor_type", "") == "phone"],
                                         all=list(sup.factors))

        def challenge_and_verify(p):
            sup.calls.append("challenge_and_verify")
            assert p == {"factor_id": FACTOR, "code": CODE}, p
            if sup.verify_error:
                raise sup.verify_error
            claims = {"sub": AUTH_UUID, "aal": "aal2", "amr": [{"method": "password", "timestamp": 1}, {"method": "totp", "timestamp": 2}],
                      "iat": int(sup.now()), "exp": int(sup.now()) + 3600}
            claims.update(sup.claims)
            for k in sup.drop_claims:
                claims.pop(k, None)
            token = sup.token_override if sup.token_override is not None else jwt(claims)
            return types.SimpleNamespace(access_token=token, refresh_token="REFRESH-TOKEN-SECRET", token_type="bearer")

        def get_user(token):
            sup.calls.append("get_user")
            if sup.get_user_error:
                raise sup.get_user_error
            sub = step_up._claims(token)["sub"] if step_up._claims(token) else ""
            return types.SimpleNamespace(user=types.SimpleNamespace(id=sup.get_user_id or sub))

        def sign_out(options=None):
            # supabase-py: sign_out(options={"scope": "global"}) is the DEFAULT and revokes every session of the user;
            # "local" revokes only the current one, "others" every session except the current one.
            sup.calls.append("sign_out")
            sup.signed_out += 1
            sup.sign_out_args.append(options)
            scope = (options or {"scope": "global"}).get("scope", "global")
            if scope == "global":
                sup.sessions.clear()
            elif scope == "local":
                sup.sessions.discard(sup.mine)
            elif scope == "others":
                sup.sessions.intersection_update({sup.mine})

        a.sign_in_with_password = sign_in
        a.get_user = get_user
        a.sign_out = sign_out
        a.mfa = types.SimpleNamespace(list_factors=list_factors, challenge_and_verify=challenge_and_verify)
        return types.SimpleNamespace(auth=a)


class SEnv(tadm.AEnv):
    """OWNER PIN session, step-up NOT stubbed, owner row linked to a Supabase Auth user."""

    def __init__(self, link=AUTH_UUID, factor=FACTOR, **kw):
        super().__init__(step_up=False, **kw)
        auth_guard.require_step_up = ORIG_REQUIRE_STEP_UP
        self.db.tables["owner_accounts"][0]["auth_user_id"] = link
        self.db.tables["owner_accounts"][0]["totp_factor_id"] = factor
        self.sup = Sup(self)
        self._prev_client = auth_guard._new_auth_client
        auth_guard._new_auth_client = lambda: (self.tracker.__setitem__("clients_made", self.tracker["clients_made"] + 1)
                                               or self.sup.client())

    def row(self):
        return self.db.tables["owner_accounts"][0]

    def verify(self, **kw):
        args = dict(email=EMAIL, password=PASSWORD, totp_code=CODE)
        args.update(kw)
        return step_up.verify_step_up(args["email"], args["password"], args["totp_code"])

    def grant(self):
        return self.store.get(step_up.GRANT_KEY)

    def user(self):
        return auth_guard.require_role(auth_guard.ROLE_OWNER, fresh=True)

    def close(self):
        auth_guard._new_auth_client = self._prev_client
        super().close()


def with_senv(**kw):
    def deco(fn):
        def wrapper():
            env = SEnv(**kw)
            try:
                env.login()
                fn(env)
            finally:
                env.close()
        wrapper.__name__ = fn.__name__
        return wrapper
    return deco


def refused(env, user=None):
    user = user or env.user()
    return raises(auth_guard.StepUpRequired, step_up.consume_step_up, user)


# ======================================================================
# A. Happy path, single use, TTL
# ======================================================================
@with_senv()
def test_verify_then_one_consume_then_replay_is_refused(env):
    env.verify()
    assert env.grant() is not None
    step_up.consume_step_up(env.user())                      # first use: ok
    assert env.grant() is None
    refused(env)                                              # replay: refused
    refused(env)


@with_senv()
def test_verify_talks_to_supabase_in_the_expected_order_and_always_signs_out(env):
    env.verify()
    assert env.sup.calls == ["sign_in", "list_factors", "challenge_and_verify", "get_user", "sign_out"], env.sup.calls
    assert env.tracker["clients_made"] == 1


@with_senv()
def test_grant_lifetime_is_at_most_five_minutes_and_expired_grants_are_refused(env):
    assert step_up.STEP_UP_TTL_SECONDS == 300
    env.verify()
    g = env.grant()
    assert g["expires_at"] - g["issued_at"] <= 300
    env.now[0] += 299
    step_up.consume_step_up(env.user())                      # still valid at 299 s
    env.verify()
    env.now[0] += 300
    refused(env)                                              # exactly 300 s: expired
    assert env.grant() is None                                # and burned
    env.verify()
    env.now[0] += 3600
    refused(env)


@with_senv()
def test_a_tampered_grant_cannot_extend_its_own_lifetime_or_go_back_in_time(env):
    env.verify()
    env.store[step_up.GRANT_KEY]["expires_at"] += 10_000
    refused(env)
    env.verify()
    env.now[0] -= 5                                           # clock before issued_at
    refused(env)


@with_senv()
def test_no_grant_means_no_action(env):
    refused(env)
    assert str(refused(env)) == step_up._REQUIRED


# ======================================================================
# B. Identity binding
# ======================================================================
@with_senv(link=None)
def test_owner_without_a_linked_supabase_user_cannot_step_up_and_supabase_is_not_contacted(env):
    raises(auth_guard.StepUpRequired, env.verify)
    assert env.sup.calls == [] and env.tracker["clients_made"] == 0 and env.grant() is None


@with_senv()
def test_a_valid_supabase_user_that_is_not_this_owners_is_refused(env):
    env.sup.sign_in_user = OTHER_AUTH_UUID
    raises(auth_guard.StepUpRequired, env.verify)
    assert "challenge_and_verify" not in env.sup.calls and env.grant() is None and env.sup.signed_out == 1


@with_senv()
def test_aal2_token_for_another_subject_is_refused(env):
    env.sup.claims = {"sub": OTHER_AUTH_UUID}
    raises(auth_guard.StepUpRequired, env.verify)
    assert env.grant() is None


@with_senv()
def test_server_side_user_must_match_the_token_subject(env):
    env.sup.get_user_id = OTHER_AUTH_UUID
    raises(auth_guard.StepUpRequired, env.verify)
    assert env.grant() is None


@with_senv()
def test_relinking_the_owner_after_the_grant_invalidates_it(env):
    env.verify()
    u = env.user()
    env.row()["auth_user_id"] = OTHER_AUTH_UUID
    refused(env, u)
    env.row()["auth_user_id"] = AUTH_UUID
    env.verify()
    env.row()["auth_user_id"] = None
    refused(env, u)


@with_senv()
def test_grant_issued_to_another_owner_or_session_is_refused(env):
    for field, value in (("owner_id", "00000000-0000-0000-0000-0000000000a2"), ("auth_user_id", OTHER_AUTH_UUID),
                         ("epoch", 99), ("login_at", env.now[0] - 1)):
        env.verify()
        env.store[step_up.GRANT_KEY][field] = value
        refused(env)
    env.verify()
    env.store[step_up.GRANT_KEY].pop("nonce")                 # shape changes are not required for validity
    step_up.consume_step_up(env.user())
    env.verify()
    env.store[step_up.GRANT_KEY].pop("owner_id")              # missing field -> KeyError -> fail closed
    refused(env)


@with_senv()
def test_a_grant_cannot_be_spent_by_a_different_session_object(env):
    env.verify()
    other = dict(env.user(), user_id="00000000-0000-0000-0000-0000000000a2")
    raises(auth_guard.StepUpRequired, step_up.consume_step_up, other)
    assert env.grant() is None


@with_senv()
def test_non_owner_pin_sessions_cannot_step_up_or_spend(env):
    auth_guard.logout()
    env.login("packer")
    raises(auth_guard.PermissionDenied, env.verify)
    assert env.sup.calls == []
    raises(auth_guard.StepUpRequired, step_up.consume_step_up, {"kind": "owner", "user_id": "x"})
    raises(auth_guard.StepUpRequired, step_up.consume_step_up, None)


# ======================================================================
# C. Failed verification
# ======================================================================
@with_senv()
def test_wrong_password_wrong_totp_and_supabase_outage_are_one_generic_failure(env):
    messages = set()
    env.sup.calls.clear()
    e = raises(auth_guard.StepUpRequired, env.verify, password="wrong")
    messages.add(str(e))
    env.sup.verify_error = ta.AuthApiError("Invalid TOTP code entered", status=400)
    messages.add(str(raises(auth_guard.StepUpRequired, env.verify)))
    env.sup.verify_error = None
    env.sup.sign_in_error = ta.AuthRetryableError("network down")
    messages.add(str(raises(auth_guard.StepUpRequired, env.verify)))
    assert messages == {step_up._FAILED}
    assert env.grant() is None


@with_senv()
def test_failed_totp_leaves_no_grant_and_still_signs_out(env):
    env.sup.verify_error = ta.AuthApiError("Invalid TOTP code entered", status=400)
    raises(auth_guard.StepUpRequired, env.verify)
    assert env.grant() is None and env.sup.calls[-1] == "sign_out" and "get_user" not in env.sup.calls


@with_senv()
def test_malformed_inputs_never_reach_supabase(env):
    for kw in ({"totp_code": "12345"}, {"totp_code": "1234567"}, {"totp_code": "abcdef"}, {"totp_code": 123456},
               {"totp_code": None}, {"password": ""}, {"password": None}, {"email": ""}, {"email": None}):
        raises(auth_guard.StepUpRequired, env.verify, **kw)
    assert env.sup.calls == []
    env.verify(totp_code=" 123 456 ")                          # spaces typed by humans are tolerated


@with_senv()
def test_no_verified_totp_factor_is_a_failure(env):
    env.sup.factors = []
    raises(auth_guard.StepUpRequired, env.verify)
    env.sup.factors = [types.SimpleNamespace(id=FACTOR, factor_type="totp", status="unverified")]
    raises(auth_guard.StepUpRequired, env.verify)
    assert env.grant() is None and "challenge_and_verify" not in env.sup.calls


@with_senv()
def test_only_a_fresh_aal2_totp_token_is_accepted(env):
    cases = [
        {"claims": {"aal": "aal1"}},
        {"drop_claims": ("aal",)},
        {"claims": {"aal": "AAL2"}},
        {"claims": {"amr": [{"method": "password"}]}},
        {"claims": {"amr": "totp"}},
        {"drop_claims": ("amr",)},
        {"drop_claims": ("sub",)},
        {"claims": {"iat": 1}},
        {"claims": {"iat": int(env.now[0]) + 500}},
        {"claims": {"iat": "now"}},
        {"claims": {"iat": True}},
        {"drop_claims": ("iat",)},
        {"token_override": "not-a-jwt"},
        {"token_override": ""},
        {"token_override": None, "claims": {}, "get_user_error": ta.AuthApiError("bad jwt", status=401)},
    ]
    for case in cases:
        env.sup.claims, env.sup.drop_claims, env.sup.token_override, env.sup.get_user_error = {}, (), None, None
        for k, v in case.items():
            setattr(env.sup, k, v)
        auth_guard._reset_throttle_for_tests()
        raises(auth_guard.StepUpRequired, env.verify)
        assert env.grant() is None, case
    env.sup.claims, env.sup.drop_claims, env.sup.token_override, env.sup.get_user_error = {}, (), None, None
    env.verify()                                               # and the plain case still works


@with_senv()
def test_failures_are_throttled_per_owner_and_success_resets_the_counter(env):
    for _ in range(auth_guard.MAX_FAILED_ATTEMPTS):
        raises(auth_guard.StepUpRequired, env.verify, password="wrong")
    calls = len(env.sup.calls)
    e = raises(auth_guard.AuthError, env.verify)               # even the CORRECT password is refused now
    assert "Terlalu banyak" in str(e) and len(env.sup.calls) == calls
    env.now[0] += auth_guard.LOCKOUT_SECONDS + 1
    env.verify()
    for _ in range(auth_guard.MAX_FAILED_ATTEMPTS - 1):
        raises(auth_guard.StepUpRequired, env.verify, password="wrong")
    env.verify()                                               # success cleared the counter
    raises(auth_guard.StepUpRequired, env.verify, password="wrong")


# ======================================================================
# D. Session validity around the grant
# ======================================================================
@with_senv()
def test_stale_session_epoch_between_grant_and_use_is_refused_and_ends_the_session(env):
    env.verify()
    u = env.user()
    env.row()["session_epoch"] += 1                            # PIN reset by another OWNER
    refused(env, u)
    assert env.grant() is None and auth_guard.current_user() is None


@with_senv()
def test_deactivated_owner_between_grant_and_use_is_refused(env):
    env.verify()
    u = env.user()
    env.row()["is_active"] = False
    refused(env, u)
    assert auth_guard.current_user() is None


@with_senv()
def test_session_killed_while_supabase_is_being_called_issues_no_grant(env):
    env.sup.on_sign_in = lambda: env.row().__setitem__("session_epoch", 6)
    raises(auth_guard.AuthError, env.verify)
    assert env.grant() is None


@with_senv()
def test_verify_requires_a_session_that_is_valid_right_now(env):
    env.row()["session_epoch"] += 1
    raises(auth_guard.AuthError, env.verify)                   # NotAuthenticated
    assert env.sup.calls == [] and env.grant() is None


@with_senv()
def test_session_that_outlives_the_grant_login_cannot_reuse_it(env):
    env.verify()
    auth_guard.logout()
    env.now[0] += 1
    env.login()                                                # a NEW session of the same owner
    refused(env)


@with_senv()
def test_logout_drops_the_grant_with_the_session(env):
    env.verify()
    auth_guard.logout()
    assert env.grant() is None                                 # logout drops the grant
    env.login()
    refused(env)
    env.login()
    env.verify()
    env.login()                                                # a new login drops an unspent grant too
    assert env.grant() is None


# ======================================================================
# E. Database errors fail closed
# ======================================================================
@with_senv()
def test_database_error_when_spending_fails_closed_and_burns_the_grant(env):
    env.verify()
    env.db.fail = lambda op, name: name == "owner_accounts"
    raises(auth_guard.StepUpRequired, step_up.consume_step_up, dict(env.store[auth_guard.SESSION_KEY]))
    env.db.fail = None
    refused(env)                                               # nothing left to replay


@with_senv()
def test_database_error_when_issuing_fails_closed(env):
    env.db.fail = lambda op, name: name == "owner_accounts"
    raises(auth_guard.AuthError, env.verify)
    env.db.fail = None
    assert env.grant() is None


@with_senv()
def test_database_error_between_supabase_and_grant_issue_fails_closed(env):
    count = {"n": 0}

    def fail(op, name):
        if name == "owner_accounts":
            count["n"] += 1
            return count["n"] >= 3                              # let the first lookups pass, fail the post-check
        return False
    env.db.fail = fail
    raises(auth_guard.AuthError, env.verify)
    assert env.grant() is None


@with_senv()
def test_unexpected_exceptions_while_spending_fail_closed(env):
    env.verify()
    orig = step_up._load_link
    step_up._load_link = lambda owner: (_ for _ in ()).throw(ValueError("boom"))
    try:
        raises(auth_guard.StepUpRequired, step_up.consume_step_up, env.user())
    finally:
        step_up._load_link = orig
    refused(env)


# ======================================================================
# F. No secrets kept or logged
# ======================================================================
@with_senv()
def test_no_token_password_or_code_is_stored_in_session_state_or_logged(env):
    env.sup.verify_error = ta.AuthApiError(f"bad {PASSWORD} {CODE}", status=400)
    raises(auth_guard.StepUpRequired, env.verify)
    env.sup.verify_error = None
    env.verify()
    blob = json.dumps(env.store, default=str)
    for needle in ("REFRESH-TOKEN-SECRET", PASSWORD, CODE, EMAIL, "signature-not-checked-here", "access_token", "refresh_token", "aal2"):
        assert needle not in blob, needle
    assert set(env.grant()) == {"owner_id", "auth_user_id", "factor_id", "epoch", "login_at", "issued_at", "expires_at", "nonce"}
    logs = "\n".join(env.logs.lines)
    for needle in ("REFRESH-TOKEN-SECRET", PASSWORD, CODE, "signature-not-checked-here"):
        assert needle not in logs, needle


# ======================================================================
# G. Every sensitive action spends one grant
# ======================================================================
@with_senv()
def test_each_owner_and_packer_admin_function_needs_and_burns_exactly_one_grant(env):
    for name, fn in tadm.ALL_CALLS.items():
        env.db.rpc_log.clear()
        raises(auth_guard.StepUpRequired, fn)                  # no grant: refused before any RPC
        assert tadm_rpcs(env) == [], name
        env.verify()
        fn()                                                    # with a grant: runs
        assert len(tadm_rpcs(env)) >= 1, name
        before = len(tadm_rpcs(env))
        raises(auth_guard.StepUpRequired, fn)                  # replay: refused, no new RPC
        assert len(tadm_rpcs(env)) == before, name


def tadm_rpcs(env):
    return [c for c in env.db.rpc_log if c[0] in tadm.OWNER_RPCS + tadm.PACKER_RPCS]


@with_senv()
def test_unlock_all_packers_checks_confirmation_before_spending_the_grant(env):
    env.verify()
    for bad in (False, None, 1, "yes", 0):
        raises(auth_guard.AuthError, account_admin.unlock_all_packers, bad)
    raises(auth_guard.AuthError, account_admin.unlock_all_packers)
    assert env.grant() is not None and tadm_rpcs(env) == []     # grant NOT burned, no RPC
    account_admin.unlock_all_packers(confirm=True)              # the same grant still works once
    assert env.grant() is None and [c[0] for c in tadm_rpcs(env)] == ["packer_unlock_all"]
    raises(auth_guard.StepUpRequired, account_admin.unlock_all_packers, True)
    auth_guard.logout()
    env.login("packer")
    raises(auth_guard.PermissionDenied, account_admin.unlock_all_packers)                     # even without confirm: OWNER only
    raises(auth_guard.PermissionDenied, account_admin.unlock_all_packers, True)


@with_senv()
def test_one_grant_cannot_cover_two_different_actions(env):
    env.verify()
    tadm.CALLS["unlock_owner"]()
    raises(auth_guard.StepUpRequired, tadm.PACKER_CALLS["unlock_packer"])


@with_senv()
def test_admin_function_with_a_failing_step_up_never_reaches_postgres(env):
    env.verify()
    env.row()["session_epoch"] += 1
    for name, fn in tadm.ALL_CALLS.items():
        raises(auth_guard.AuthError, fn)
    assert tadm_rpcs(env) == []


@with_senv()
def test_packer_session_is_still_refused_by_every_admin_function(env):
    auth_guard.logout()
    env.login("packer")
    for name, fn in tadm.ALL_CALLS.items():
        raises(auth_guard.PermissionDenied, fn)
    assert tadm_rpcs(env) == []


def test_legacy_owner_sessions_keep_working_without_step_up_when_the_flag_is_off():
    env = to.OEnv(enabled="false")
    try:
        env.login_owner()
        assert auth_guard.oauth_authorize("shopee", "CODE1", "123")[:2] == ("CODE1", "123")    # no grant needed, nothing kept
        assert auth_guard.oauth_authorize("tiktok", "CODE2") == ("CODE2", None)
        assert env.store.get(step_up.PENDING_KEY) is None and env.store.get(step_up.GRANT_KEY) is None
        env.db.rpc_override["packer_set_active"] = lambda p: None
        account_admin.set_packer_active(ta.PACKER_UUID, False)                              # PACKER admin unchanged for legacy OWNER
    finally:
        env.close()


# ======================================================================
# H. Registered factor (totp_factor_id) binding
# ======================================================================
def _vf(fid, ftype="totp", status="verified"):
    return types.SimpleNamespace(id=fid, factor_type=ftype, status=status)


OTHER_FACTOR = "factor-2"


@with_senv(factor=None)
def test_no_registered_factor_means_no_step_up_and_supabase_is_not_contacted(env):
    raises(auth_guard.StepUpRequired, env.verify)
    assert env.sup.calls == [] and env.tracker["clients_made"] == 0 and env.grant() is None


@with_senv()
def test_the_challenge_uses_the_registered_factor_only(env):
    env.verify()                                                 # the fake asserts the factor id inside challenge_and_verify
    assert "challenge_and_verify" in env.sup.calls and env.grant()["factor_id"] == FACTOR


@with_senv()
def test_missing_unverified_unexpected_and_additional_verified_factors_are_refused(env):
    cases = {
        "registered factor missing": [_vf(OTHER_FACTOR)],
        "no factors": [],
        "registered but unverified": [_vf(FACTOR, status="unverified")],
        "a different verified factor only": [_vf(OTHER_FACTOR), _vf(FACTOR, status="unverified")],
        "extra verified totp (AAL1-enrolled)": [_vf(FACTOR), _vf(OTHER_FACTOR)],
        "extra verified phone": [_vf(FACTOR), _vf("phone-1", "phone")],
        "registered factor is not totp": [_vf(FACTOR, "phone")],
        "type missing": [types.SimpleNamespace(id=FACTOR, status="verified")],
    }
    for name, factors in cases.items():
        auth_guard._reset_throttle_for_tests()
        env.sup.factors = factors
        raises(auth_guard.StepUpRequired, env.verify)
        assert env.grant() is None, name
        assert env.sup.calls[-1] == "sign_out" and "challenge_and_verify" not in env.sup.calls[-3:], name
    auth_guard._reset_throttle_for_tests()
    env.sup.factors = [_vf(FACTOR), _vf(OTHER_FACTOR, status="unverified")]     # an unverified extra factor cannot satisfy AAL2: harmless
    env.verify()


@with_senv()
def test_a_factor_enrolled_from_a_password_only_session_never_replaces_the_registered_one(env):
    env.verify()
    step_up.consume_step_up(env.user())
    env.sup.factors.append(_vf(OTHER_FACTOR))                    # attacker with only the password enrols + verifies a second factor
    auth_guard._reset_throttle_for_tests()
    raises(auth_guard.StepUpRequired, env.verify)                # the legitimate OWNER is locked out of step-up (fail closed) ...
    env.sup.factors = [_vf(OTHER_FACTOR)]                        # ... and even if the original factor is removed, the attacker's does not match
    raises(auth_guard.StepUpRequired, env.verify)
    assert env.grant() is None


@with_senv()
def test_resetting_or_replacing_the_registered_factor_after_the_grant_invalidates_it(env):
    env.verify()
    u = env.user()
    env.row()["totp_factor_id"] = None                           # reset by another OWNER / recovery
    refused(env, u)
    env.row()["totp_factor_id"] = FACTOR
    env.verify()
    env.row()["totp_factor_id"] = OTHER_FACTOR
    refused(env, u)
    env.row()["totp_factor_id"] = FACTOR
    env.verify()
    env.row()["totp_factor_id"] = FACTOR.upper()                 # same id, different case: still the same factor
    step_up.consume_step_up(env.user())


@with_senv()
def test_factor_removed_between_sign_in_and_grant_issue_fails_closed(env):
    env.sup.on_sign_in = lambda: env.row().__setitem__("totp_factor_id", None)
    raises(auth_guard.StepUpRequired, env.verify)
    assert env.grant() is None


# ======================================================================
# H2. Temporary Supabase session: LOCAL sign-out only
# ======================================================================
@with_senv()
def test_sign_out_is_local_so_the_owners_other_supabase_sessions_survive(env):
    env.verify()
    assert env.sup.sign_out_args == [{"scope": "local"}]
    assert env.sup.sessions == {"other-device-1", "other-device-2"}      # only the throwaway session was revoked
    for kind in ("wrong password", "failed totp", "no factor"):          # failure paths sign out locally too
        auth_guard._reset_throttle_for_tests()
        if kind == "wrong password":
            env.sup.sign_in_error = ta.AuthApiError("Invalid login credentials", status=400)
        elif kind == "failed totp":
            env.sup.sign_in_error = None
            env.sup.verify_error = ta.AuthApiError("bad code", status=400)
        else:
            env.sup.verify_error = None
            env.sup.factors = []
        try:
            env.verify()
        except auth_guard.StepUpRequired:
            pass
    assert all(a == {"scope": "local"} for a in env.sup.sign_out_args)
    assert env.sup.sessions >= {"other-device-1", "other-device-2"}


def test_the_source_has_exactly_one_sign_out_and_it_is_local():
    import ast
    tree = ast.parse(open(os.path.join(REPO, "step_up.py"), encoding="utf-8").read())
    outs = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "sign_out"]
    assert len(outs) == 1
    arg = outs[0].args[0]
    assert isinstance(arg, ast.Dict) and [k.value for k in arg.keys] == ["scope"] and [v.value for v in arg.values] == ["local"]


@with_senv()
def test_a_global_sign_out_would_have_revoked_the_other_sessions(env):
    orig = step_up.auth_guard._new_auth_client
    real = env.sup.client

    def client_with_global_signout():
        c = real()
        local = c.auth.sign_out
        c.auth.sign_out = lambda options=None: local(None)         # simulate the bug: default (global) scope
        return c
    step_up.auth_guard._new_auth_client = client_with_global_signout
    try:
        env.verify()
    finally:
        step_up.auth_guard._new_auth_client = orig
    assert env.sup.sessions == set()                                # proves the regression test above can fail


# ======================================================================
# I. Structure
# ======================================================================
def test_require_step_up_delegates_to_the_step_up_module_and_the_module_stores_no_tokens():
    import inspect
    assert "consume_step_up" in inspect.getsource(ORIG_REQUIRE_STEP_UP)
    src = open(os.path.join(REPO, "step_up.py"), encoding="utf-8").read()
    stores = re.findall(r"session\[[^\]]+\]\s*=", src)
    assert stores == ["session[GRANT_KEY] =", "session[PENDING_KEY] ="], stores     # grant (ids + timestamps) / pending OAuth container
    assert "st.session_state" not in src and "refresh_token" not in src
    assert "pop(GRANT_KEY" in src.split("def consume_step_up")[1].split("try:")[0]            # popped BEFORE any check
    assert "finally" in src.split("def verify_step_up")[1] and "sign_out" in src


def test_step_up_is_the_only_new_surface_account_admin_needs():
    import ast
    tree = ast.parse(open(os.path.join(REPO, "account_admin.py"), encoding="utf-8").read())
    uses = [n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "require_step_up"]
    assert len(uses) == 2                                                                      # _owner_sensitive + _owner_admin_actor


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
            traceback.print_exc(limit=4)
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
