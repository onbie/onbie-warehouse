"""
Phase 2 tests: OWNER PIN login in auth_guard.py (behind AUTH_OWNER_PIN_ENABLED,
OFF by default). Same approach as test_auth.py: in-memory FAKE clients, no live
Supabase, no fallback in production code. The SQL (lockout, privileges, audit)
is tested on a real PostgreSQL in test_owner_sql.py.

    python3 test_owner_pin_auth.py
"""
import hashlib
import hmac
import inspect
import os
import re
import sys
import threading

REPO = os.path.dirname(os.path.abspath(__file__))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
import test_auth as ta  # noqa: E402  (fakes + fixtures; importing runs no tests)
import auth_guard  # noqa: E402

OWNER_PEPPER = "owner-pin-pepper-" + "o" * 40
OWNER_UUID = "00000000-0000-0000-0000-0000000000a1"
OWNER_NAME, OWNER_PIN = "first.owner", "482913"
LOCKED_NAME, LOCKED_PIN = "locked.owner", "135792"
OFF_NAME, OFF_PIN = "disabled.owner", "246802"
OWNER_ENV = (auth_guard.OWNER_PIN_FLAG, auth_guard.OWNER_PIN_PEPPER_ENV)
GENERIC = auth_guard._OWNER_PIN_ERROR
HEX64 = re.compile(r"[0-9a-f]{64}")


def owner_secret(username, pin, pepper=OWNER_PEPPER, domain="onbie-owner-pin-v1"):
    return hmac.new(pepper.encode(), f"{domain}:{username}:{pin}".encode(), hashlib.sha256).hexdigest()


class OEnv(ta.Env):
    """test_auth.Env + OWNER PIN mode switched on, a fake owner_accounts table
    and a fake owner_login RPC that mimics the PLUMBING (statuses/shapes)."""

    def __init__(self, enabled="true", pepper=OWNER_PEPPER):
        super().__init__()
        for n in OWNER_ENV:
            os.environ.pop(n, None)
        if enabled is not None:
            os.environ[auth_guard.OWNER_PIN_FLAG] = enabled
        if pepper is not None:
            os.environ[auth_guard.OWNER_PIN_PEPPER_ENV] = pepper
        self.db.tables["owner_accounts"] = [
            {"user_id": OWNER_UUID, "username": OWNER_NAME, "is_active": True, "session_epoch": 5, "_secret": owner_secret(OWNER_NAME, OWNER_PIN)},
            {"user_id": "00000000-0000-0000-0000-0000000000a2", "username": LOCKED_NAME, "is_active": True, "session_epoch": 0,
             "_secret": owner_secret(LOCKED_NAME, LOCKED_PIN), "_locked": True},
            {"user_id": "00000000-0000-0000-0000-0000000000a3", "username": OFF_NAME, "is_active": False, "session_epoch": 0,
             "_secret": owner_secret(OFF_NAME, OFF_PIN)},
        ]
        self.db.rpc_override["owner_login"] = self._owner_login

    def _owner_login(self, p):
        assert set(p) == {"p_username", "p_secret"} and HEX64.fullmatch(p["p_secret"]), p
        a = next((x for x in self.db.tables["owner_accounts"] if x["username"] == p["p_username"]), None)
        if not a:
            return {"status": "invalid"}
        if a.get("_locked"):
            return {"status": "locked", "retry_after_seconds": 300}
        if a["_secret"] != p["p_secret"]:
            return {"status": "invalid"}
        if not a["is_active"]:
            return {"status": "inactive"}
        return {"status": "ok", "user_id": a["user_id"], "username": a["username"], "session_epoch": a["session_epoch"]}

    def owner_rpcs(self):
        return [c for c in self.db.rpc_log if c[0] == "owner_login"]

    def login(self, who="owner_pin", **kw):
        if who == "packer":
            return self.login_packer()
        return auth_guard.authenticate_owner_pin(kw.get("u", OWNER_NAME), kw.get("p", OWNER_PIN), source=kw.get("source", "1.1.1.1"))

    def close(self):
        super().close()
        for n in OWNER_ENV:
            os.environ.pop(n, None)


def with_oenv(**kwargs):
    def deco(fn):
        def wrapper():
            env = OEnv(**kwargs)
            try:
                fn(env)
            finally:
                env.close()
        wrapper.__name__ = fn.__name__
        return wrapper
    return deco


raises = ta.raises


def msg_of(fn, *a, **k):
    return str(raises(auth_guard.AuthError, fn, *a, **k))


# ======================================================================
# A. Flag: off by default; strict parsing
# ======================================================================
@with_oenv(enabled=None, pepper=None)
def test_disabled_by_default_owner_pin_login_refused_and_nothing_extra_required(env):
    assert auth_guard.owner_pin_enabled() is False
    assert auth_guard.OWNER_PIN_FLAG not in auth_guard.REQUIRED_ENV and auth_guard.OWNER_PIN_PEPPER_ENV not in auth_guard.REQUIRED_ENV
    auth_guard.check_config()                                           # no OWNER_PIN_PEPPER needed while off
    assert "belum diaktifkan" in msg_of(auth_guard.authenticate_owner_pin, OWNER_NAME, OWNER_PIN, source="1.1.1.1")
    assert env.owner_rpcs() == [] and env.store == {}


@with_oenv(enabled=None, pepper=None)
def test_legacy_owner_login_and_packer_login_work_unchanged_while_disabled(env):
    s = env.login_owner()
    assert s["kind"] == "owner" and s["role"] == "OWNER" and env.tracker["sign_ins"] == 1
    auth_guard.logout()
    assert env.login_packer()["kind"] == "packer"
    for off in ("false", "0", "no", "off", " FALSE ", ""):
        os.environ[auth_guard.OWNER_PIN_FLAG] = off
        assert auth_guard.owner_pin_enabled() is False
        auth_guard.logout(); assert env.login_owner()["kind"] == "owner"


@with_oenv()
def test_flag_parsing_is_strict_and_a_typo_fails_closed_instead_of_guessing(env):
    for on in ("true", "TRUE", " True ", "1", "yes", "on"):
        os.environ[auth_guard.OWNER_PIN_FLAG] = on
        assert auth_guard.owner_pin_enabled() is True
    for bad in ("ture", "enabled", "2", "y", "tru e", "null"):
        os.environ[auth_guard.OWNER_PIN_FLAG] = bad
        raises(auth_guard.AuthConfigError, auth_guard.owner_pin_enabled)
        raises(auth_guard.AuthConfigError, auth_guard.check_owner_pin_config)
        raises(auth_guard.AuthConfigError, auth_guard.authenticate_owner_pin, OWNER_NAME, OWNER_PIN, "1.1.1.1")
        raises(auth_guard.AuthConfigError, auth_guard.authenticate, ta.OWNER_EMAIL, ta.OWNER_PW)     # legacy: no fallback either
    assert env.owner_rpcs() == [] and env.tracker["sign_ins"] == 0


# ======================================================================
# B. Pepper: mandatory, fail closed, never a fallback
# ======================================================================
@with_oenv(pepper=None)
def test_missing_pepper_fails_closed_for_owner_but_packer_login_still_works(env):
    for blank in (None, "", "   "):
        os.environ.pop(auth_guard.OWNER_PIN_PEPPER_ENV, None)
        if blank is not None:
            os.environ[auth_guard.OWNER_PIN_PEPPER_ENV] = blank
        e = raises(auth_guard.AuthConfigError, auth_guard.authenticate_owner_pin, OWNER_NAME, OWNER_PIN, "1.1.1.1")
        assert auth_guard.OWNER_PIN_PEPPER_ENV in str(e)
        raises(auth_guard.AuthConfigError, auth_guard.check_owner_pin_config)
        raises(auth_guard.AuthConfigError, auth_guard.derive_owner_pin_secret, OWNER_NAME, OWNER_PIN)
    assert env.owner_rpcs() == [] and env.store == {} and env.tracker["sign_ins"] == 0
    auth_guard.check_config()                                           # PACKER / base config is NOT broken by the OWNER settings
    assert env.login_packer()["kind"] == "packer"


@with_oenv()
def test_short_or_reused_pepper_is_rejected_pin_pepper_and_every_supabase_key(env):
    cases = {
        "too short": "short-pepper-123",
        "just under the minimum": "p" * (auth_guard.MIN_PEPPER_LENGTH - 1),
        "equals PIN_PEPPER": ta.PEPPER,
        "equals PIN_PEPPER (padded with spaces)": "  " + ta.PEPPER + "  ",
        "equals SUPABASE_KEY": ta.SERVICE_KEY,
        "equals SUPABASE_ANON_KEY": ta.ANON_KEY,
    }
    for label, value in cases.items():
        os.environ[auth_guard.OWNER_PIN_PEPPER_ENV] = value
        raises(auth_guard.AuthConfigError, auth_guard.check_owner_pin_config)
        raises(auth_guard.AuthConfigError, auth_guard.derive_owner_pin_secret, OWNER_NAME, OWNER_PIN)
        e = raises(auth_guard.AuthConfigError, auth_guard.authenticate_owner_pin, OWNER_NAME, OWNER_PIN, "1.1.1.1")
        assert value.strip() not in str(e), label                       # config errors name variables, never values
        assert env.owner_rpcs() == [], label
    os.environ[auth_guard.OWNER_PIN_PEPPER_ENV] = "p" * auth_guard.MIN_PEPPER_LENGTH + "x"
    auth_guard.check_owner_pin_config()                                 # a long distinct one passes


@with_oenv()
def test_owner_secret_uses_only_the_owner_pepper_and_domain_never_the_packer_ones(env):
    expected = owner_secret(OWNER_NAME, OWNER_PIN)
    assert auth_guard.derive_owner_pin_secret(OWNER_NAME, OWNER_PIN) == expected and HEX64.fullmatch(expected)
    assert expected != auth_guard.derive_pin_secret(OWNER_NAME, OWNER_PIN)                       # vs the PACKER derivation
    assert expected != owner_secret(OWNER_NAME, OWNER_PIN, pepper=ta.PEPPER)                      # PACKER pepper gives something else
    assert expected != owner_secret(OWNER_NAME, OWNER_PIN, domain="onbie-pin-v1")                 # PACKER domain gives something else
    os.environ["PIN_PEPPER"] = "another-valid-pin-pepper-" + "q" * 30                             # changing PIN_PEPPER changes nothing
    assert auth_guard.derive_owner_pin_secret(OWNER_NAME, OWNER_PIN) == expected
    os.environ[auth_guard.OWNER_PIN_PEPPER_ENV] = "a-different-owner-pepper-" + "z" * 30           # changing the owner pepper does
    assert auth_guard.derive_owner_pin_secret(OWNER_NAME, OWNER_PIN) != expected
    src = inspect.getsource(auth_guard.derive_owner_pin_secret)
    assert "PIN_PEPPER" not in src.replace("OWNER_PIN_PEPPER", "") and "_owner_pin_pepper()" in src


def test_no_fallback_paths_exist_in_the_source():
    src = open(os.path.join(REPO, "auth_guard.py")).read()
    fn = inspect.getsource(auth_guard._owner_pin_pepper)
    assert 'os.environ.get(OWNER_PIN_PEPPER_ENV, "")' in fn and "or os.environ" not in fn
    assert fn.count("os.environ.get(") == 2 and '"PIN_PEPPER"' in fn           # the only other reads are the "must differ from" checks
    assert 'environ.get("OWNER_PIN_PEPPER", os.environ' not in src
    login = inspect.getsource(auth_guard.authenticate_owner_pin)
    assert "authenticate(" not in login and "authenticate_pin(" not in login and "derive_pin_secret(" not in login
    assert "check_owner_pin_config()" in login


# ======================================================================
# C. Login behaviour
# ======================================================================
@with_oenv()
def test_successful_owner_pin_login_creates_a_tokenless_owner_session(env):
    s = env.login(u="  First.Owner  ", p=" 482913 ")                      # username normalised, PIN trimmed
    assert (s["kind"], s["role"], s["label"], s["user_id"], s["epoch"]) == ("owner_pin", "OWNER", OWNER_NAME, OWNER_UUID, 5)
    assert env.store[auth_guard.SESSION_KEY]["role"] == "OWNER"
    assert auth_guard.require_role("OWNER")["user_id"] == OWNER_UUID
    raises(auth_guard.PermissionDenied, auth_guard.require_role, "PACKER")
    [(name, params)] = env.owner_rpcs()
    assert params == {"p_username": OWNER_NAME, "p_secret": owner_secret(OWNER_NAME, OWNER_PIN)}
    assert OWNER_PIN not in " ".join(map(str, params.values()))          # the raw PIN never leaves the app
    assert env.tracker["sign_ins"] == 0 and env.tracker["clients_made"] == 0   # Supabase Auth is not involved
    assert not any(OWNER_PIN in x or OWNER_PEPPER in x for x in ta.all_strings(env.store))


@with_oenv()
def test_wrong_pin_unknown_locked_and_disabled_accounts_all_give_the_same_generic_error(env):
    msgs = set()
    for u, p in ((OWNER_NAME, "000001"), ("nobody.here1", "482913"), (LOCKED_NAME, LOCKED_PIN),
                 (LOCKED_NAME, "000001"), (OFF_NAME, OFF_PIN), (OFF_NAME, "000001")):
        msgs.add(msg_of(env.login, u=u, p=p, source=f"src-{u}-{p}"))
    assert msgs == {GENERIC}, msgs
    assert "terkunci" not in GENERIC.lower().replace("tidak dapat dipakai", "") and not re.search(r"\d+ menit", GENERIC)
    assert env.store == {}
    # input that never reaches Postgres gets the same text
    before = len(env.owner_rpcs())
    for u, p in (("short", "482913"), (OWNER_NAME, "12345"), (OWNER_NAME, "abcdef"), ("", ""), (None, None), ("7" * 40, "482913"),
                 ("Has Space.1", "482913"), ("1firstowner", "482913"), (OWNER_NAME + "\n", "48291\n3")):
        assert msg_of(auth_guard.authenticate_owner_pin, u, p, "1.1.1.1") == GENERIC, (u, p)
    assert len(env.owner_rpcs()) == before


@with_oenv()
def test_malformed_input_never_consumes_rate_limit_slots_or_reaches_postgres(env):
    for _ in range(80):
        msg_of(auth_guard.authenticate_owner_pin, "short", "1", "9.9.9.9")
    assert env.owner_rpcs() == []
    assert env.login(source="9.9.9.9")["kind"] == "owner_pin"           # still not rate limited


@with_oenv()
def test_unexpected_postgres_responses_fail_closed_and_release_their_slot(env):
    bad = [None, "ok", [], {}, {"status": "weird"}, {"status": "ok"}, {"status": "ok", "user_id": "", "username": OWNER_NAME, "session_epoch": 1},
           {"status": "ok", "user_id": OWNER_UUID, "username": "someone.else1", "session_epoch": 1},
           {"status": "ok", "user_id": OWNER_UUID, "username": OWNER_NAME},
           {"status": "ok", "user_id": OWNER_UUID, "username": OWNER_NAME, "session_epoch": True},
           {"status": "ok", "user_id": OWNER_UUID, "username": OWNER_NAME, "session_epoch": "5"},
           {"status": "ok", "user_id": 7, "username": OWNER_NAME, "session_epoch": 1}]
    for resp in bad:
        env.db.rpc_override["owner_login"] = resp
        e = msg_of(env.login, source="2.2.2.2")
        assert "tidak tersedia" in e and e != GENERIC, resp
        assert env.store == {}, resp
    assert len(env.owner_rpcs()) == len(bad) > auth_guard.OWNER_RL_PAIR_MAX     # slots were released: never rate limited
    assert not any("owner_login returned" in l and OWNER_PIN in l for l in env.logs.lines)


@with_oenv()
def test_database_outage_is_reported_not_counted_and_never_logs_secrets(env):
    env.db.rpc_fail = lambda name: name == "owner_login"
    for _ in range(auth_guard.OWNER_RL_PAIR_MAX + 3):
        assert "tidak tersedia" in msg_of(env.login, source="3.3.3.3")
    env.db.rpc_fail = None
    assert env.login(source="3.3.3.3")["kind"] == "owner_pin"          # outages never used up the budget
    blob = "\n".join(env.logs.lines)
    assert owner_secret(OWNER_NAME, OWNER_PIN) not in blob and OWNER_PIN not in blob and OWNER_PEPPER not in blob


@with_oenv()
def test_legacy_email_login_is_refused_while_owner_pin_mode_is_on_no_silent_fallback(env):
    e = msg_of(auth_guard.authenticate, ta.OWNER_EMAIL, ta.OWNER_PW)
    assert "username dan PIN" in e
    assert env.tracker["sign_ins"] == 0 and env.tracker["clients_made"] == 0 and env.store == {}
    assert msg_of(auth_guard.authenticate, "", "") == "Email dan password wajib diisi."      # input check unchanged
    # a failed OWNER PIN login never falls through to the legacy path or to PACKER
    msg_of(env.login, u=OWNER_NAME, p="000001")
    assert env.tracker["sign_ins"] == 0 and env.db.rpc_log and all(n == "owner_login" for n, _ in env.db.rpc_log)


@with_oenv()
def test_packer_login_is_unchanged_and_packer_secrets_do_not_open_owner_accounts(env):
    assert env.login_packer()["kind"] == "packer"
    assert [n for n, _ in env.db.rpc_log] == ["packer_login"] and env.owner_rpcs() == []
    packer_style = auth_guard.derive_pin_secret(OWNER_NAME, OWNER_PIN)
    assert packer_style != owner_secret(OWNER_NAME, OWNER_PIN)
    assert env._owner_login({"p_username": OWNER_NAME, "p_secret": packer_style}) == {"status": "invalid"}
    assert env.db._rpc_packer_login({"p_code": ta.PACKER_CODE, "p_secret": owner_secret(ta.PACKER_CODE, ta.PACKER_PIN)}) == {"status": "invalid"}


# ======================================================================
# D. Sessions
# ======================================================================
@with_oenv()
def test_owner_pin_session_is_revalidated_and_dies_on_epoch_bump_disable_or_removal(env):
    env.login()
    env.now[0] += 61
    assert auth_guard.current_user()["user_id"] == OWNER_UUID
    row = env.db.tables["owner_accounts"][0]
    row["session_epoch"] = 6                                            # PIN reset / disable bumps the epoch
    env.now[0] += 61
    assert auth_guard.current_user() is None and env.store == {}
    row["session_epoch"] = 5; env.login(); row["is_active"] = False; env.now[0] += 61
    assert auth_guard.current_user() is None
    row["is_active"] = True; env.login(); env.db.tables["owner_accounts"].clear(); env.now[0] += 61
    assert auth_guard.current_user() is None


@with_oenv()
def test_owner_pin_session_database_failure_fails_closed_and_keeps_the_session(env):
    env.login(); env.now[0] += 61
    env.db.fail = lambda op, name: name == "owner_accounts"
    raises(auth_guard.AuthError, auth_guard.current_user)
    assert auth_guard.SESSION_KEY in env.store
    env.db.fail = None
    assert auth_guard.current_user() is not None


@with_oenv()
def test_sessions_never_survive_a_login_mode_switch_in_either_direction(env):
    env.login()                                                         # owner_pin session while ON
    os.environ[auth_guard.OWNER_PIN_FLAG] = "false"                     # rollback
    assert auth_guard.current_user() is None and env.store == {}
    auth_guard.authenticate(ta.OWNER_EMAIL, ta.OWNER_PW)                # legacy session while OFF
    os.environ[auth_guard.OWNER_PIN_FLAG] = "true"                      # switch on
    assert auth_guard.current_user() is None and env.store == {}


@with_oenv()
def test_packer_sessions_ignore_the_flag_even_when_it_is_invalid_owner_sessions_fail_closed(env):
    env.login_packer()
    for v in ("true", "false", "garbage"):
        os.environ[auth_guard.OWNER_PIN_FLAG] = v
        assert auth_guard.current_user()["role"] == "PACKER"
    auth_guard.logout()
    os.environ[auth_guard.OWNER_PIN_FLAG] = "true"; env.login()
    os.environ[auth_guard.OWNER_PIN_FLAG] = "garbage"
    raises(auth_guard.AuthConfigError, auth_guard.current_user)         # unverifiable mode: not 'allowed'
    assert auth_guard.is_owner() is False


@with_oenv()
def test_tampered_owner_pin_sessions_are_dropped(env):
    env.login()
    env.store[auth_guard.SESSION_KEY]["role"] = "PACKER"
    assert auth_guard.current_user() is None
    env.login(); env.store[auth_guard.SESSION_KEY]["kind"] = "owner_pin2"
    assert auth_guard.current_user() is None
    env.login(); env.store[auth_guard.SESSION_KEY]["epoch"] = True
    assert auth_guard.current_user() is None


# ======================================================================
# E. Soft limits in front of Postgres: (source, username) pairs + in-flight cap.
#    The authoritative brute-force control stays the per-account lockout in
#    Postgres (test_owner_sql.py). These must never become a way to switch OWNER
#    login off for everybody.
# ======================================================================
@with_oenv()
def test_pair_limit_blocks_only_that_source_and_username_before_postgres_and_recovers(env):
    n = auth_guard.OWNER_RL_PAIR_MAX
    assert auth_guard.OWNER_RL_WINDOW_SECONDS <= 300                    # never longer than the FIRST Postgres lock (5 min)
    for _ in range(n):
        assert msg_of(env.login, p="000001", source="5.5.5.5") == GENERIC
    assert len(env.owner_rpcs()) == n
    for _ in range(10):                                                 # over the limit: blocked, even with the CORRECT pin
        assert msg_of(env.login, source="5.5.5.5") == auth_guard._OWNER_RL_MESSAGE
    assert len(env.owner_rpcs()) == n                                   # blocked attempts never reach Postgres (cannot add DB failures)
    other_user_ok = False
    try:
        env.login(u=OFF_NAME, p=OFF_PIN, source="5.5.5.5")              # other username, same source: not blocked by the pair limit
    except auth_guard.AuthError as e:
        other_user_ok = str(e) == GENERIC                               # reached Postgres (disabled account -> generic)
    assert other_user_ok
    assert env.login(source="6.6.6.6")["kind"] == "owner_pin"           # same username, other source: unaffected
    env.now[0] += auth_guard.OWNER_RL_WINDOW_SECONDS + 1
    auth_guard.logout()
    assert env.login(source="5.5.5.5")["kind"] == "owner_pin"           # window slid


@with_oenv()
def test_one_source_cannot_cheaply_lock_out_all_owner_accounts_there_is_no_global_or_source_wide_block(env):
    assert not hasattr(auth_guard, "OWNER_RL_GLOBAL_MAX") and not hasattr(auth_guard, "OWNER_RL_PER_SOURCE_MAX")
    for i in range(150):                                                # an attacker sprays 150 distinct usernames from ONE source
        msg_of(auth_guard.authenticate_owner_pin, f"spray.user{i:03d}", "000001", "9.9.9.9")
    assert len(env.owner_rpcs()) == 150                                 # all reached Postgres (no source-wide block)...
    assert env.login(source="9.9.9.9")["kind"] == "owner_pin"           # ...and the real owner still logs in from that very source
    auth_guard.logout()
    for _ in range(auth_guard.OWNER_RL_PAIR_MAX):                       # even burning the owner's own pair affects only that pair
        msg_of(env.login, p="000001", source="9.9.9.9")
    assert msg_of(env.login, source="9.9.9.9") == auth_guard._OWNER_RL_MESSAGE
    assert msg_of(auth_guard.authenticate_owner_pin, LOCKED_NAME, LOCKED_PIN, "9.9.9.9") == GENERIC    # a different account: still reaches Postgres


@with_oenv()
def test_successes_do_not_count_but_failures_after_a_success_still_do(env):
    for _ in range(30):
        env.login(source="7.7.7.7"); auth_guard.logout()
    for _ in range(auth_guard.OWNER_RL_PAIR_MAX):
        msg_of(env.login, p="000001", source="7.7.7.7")
    assert msg_of(env.login, source="7.7.7.7") == auth_guard._OWNER_RL_MESSAGE


@with_oenv()
def test_unknown_or_missing_source_shares_one_bucket_per_username_never_unlimited(env):
    for src in (None, "", "unknown", None, ""):
        msg_of(env.login, p="000001", source=src)
    assert msg_of(env.login, source=None) == auth_guard._OWNER_RL_MESSAGE and len(env.owner_rpcs()) == auth_guard.OWNER_RL_PAIR_MAX
    token = auth_guard._owner_rl_reserve("x" * 500, "some.username1")   # source part truncated: bounded key size
    assert len(token[0]) <= 64 + 1 + 32
    auth_guard._owner_rl_release(token)


@with_oenv()
def test_inflight_cap_protects_the_database_fails_fast_and_never_touches_counters(env):
    gate, entered = threading.Event(), threading.Semaphore(0)
    base = env._owner_login

    def slow(p):
        entered.release(); gate.wait(10)
        return base(p)
    env.db.rpc_override["owner_login"] = slow
    out = []

    def attempt(i):
        try:
            auth_guard.authenticate_owner_pin(OWNER_NAME, OWNER_PIN, source=f"s{i}"); out.append("ok")
        except auth_guard.AuthError as e:
            out.append(str(e))

    cap = auth_guard.OWNER_RL_MAX_INFLIGHT
    ts = [threading.Thread(target=attempt, args=(i,)) for i in range(cap)]
    [t.start() for t in ts]
    for _ in range(cap):
        assert entered.acquire(timeout=5)                               # all slots are now occupied by in-flight calls
    before = {k: list(v) for k, v in auth_guard._owner_rl["pairs"].items()}
    assert msg_of(auth_guard.authenticate_owner_pin, "someone.else1", "482913", "late") == auth_guard._OWNER_BUSY_MESSAGE
    assert {k: list(v) for k, v in auth_guard._owner_rl["pairs"].items()} == before        # "busy" consumed nothing
    gate.set(); [t.join() for t in ts]
    assert out.count("ok") == cap
    env.db.rpc_override["owner_login"] = env._owner_login
    auth_guard.logout()
    assert env.login(source="after")["kind"] == "owner_pin"             # slots were released
    env.db.rpc_fail = lambda name: name == "owner_login"
    for _ in range(3 * cap):                                            # errors must release the slot too
        assert "tidak tersedia" in msg_of(env.login, source="err")
    env.db.rpc_fail = None
    auth_guard.logout()
    assert env.login(source="after2")["kind"] == "owner_pin"


@with_oenv()
def test_concurrent_attempts_on_one_pair_cannot_overshoot_the_limit(env):
    out = []

    def attempt():
        try:
            auth_guard.authenticate_owner_pin(OWNER_NAME, "000001", source="8.8.8.8")
        except auth_guard.AuthError as e:
            out.append(str(e))

    ts = [threading.Thread(target=attempt) for _ in range(60)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert 1 <= len(env.owner_rpcs()) <= auth_guard.OWNER_RL_PAIR_MAX, len(env.owner_rpcs())
    assert set(out) <= {GENERIC, auth_guard._OWNER_RL_MESSAGE, auth_guard._OWNER_BUSY_MESSAGE} and len(out) == 60
    assert sum(len(v) for v in auth_guard._owner_rl["pairs"].values()) <= auth_guard.OWNER_RL_PAIR_MAX


@with_oenv()
def test_soft_limit_memory_is_bounded_and_fails_open_never_closed(env):
    old = auth_guard.OWNER_RL_MAX_PAIRS
    auth_guard.OWNER_RL_MAX_PAIRS = 3
    try:
        for i in range(10):
            msg_of(auth_guard.authenticate_owner_pin, f"flood.user{i:02d}", "000001", "f")
        assert len(auth_guard._owner_rl["pairs"]) == 3                  # no unbounded growth
        assert len(env.owner_rpcs()) == 10                              # untracked pairs still reach Postgres (its lockout is the control)
        assert env.login(source="f")["kind"] == "owner_pin"             # a legitimate login is never refused because of the cap
    finally:
        auth_guard.OWNER_RL_MAX_PAIRS = old
    env.now[0] += auth_guard.OWNER_RL_WINDOW_SECONDS + 1
    tok = auth_guard._owner_rl_reserve("fresh", "fresh.user01")
    assert set(auth_guard._owner_rl["pairs"]) == {"fresh|fresh.user01"} and tok is not None   # expired entries pruned


# ======================================================================
# F. UI wiring (fake streamlit; no real Streamlit in this container)
# ======================================================================
class _Ctx:
    def __enter__(self): return self
    def __exit__(self, *a): return False


class FakeSt:
    def __init__(self, submit=None, values=None, headers=None):
        self.submit, self.values = submit, values or {}
        self.forms, self.errors, self.tabs_labels, self.reruns = [], [], None, 0
        self.context = type("C", (), {"headers": headers if headers is not None else {}})()

    def subheader(self, *a): pass
    def tabs(self, labels): self.tabs_labels = labels; return [_Ctx() for _ in labels]
    def form(self, key): self.forms.append(key); self._form = key; return _Ctx()
    def text_input(self, label, **k): return self.values.get(label, "")
    def form_submit_button(self, label): return self.submit == self._form
    def error(self, text): self.errors.append(text)
    def rerun(self): self.reruns += 1


@with_oenv()
def test_login_screen_shows_username_pin_form_not_the_email_form_when_enabled(env):
    st = FakeSt(submit="auth_owner_pin_form", values={"Username OWNER": OWNER_NAME, "PIN (6 digit)": OWNER_PIN},
                headers={"X-Forwarded-For": "203.0.113.9, 198.51.100.4"})
    auth_guard._render_login(st)
    assert st.tabs_labels[1] == "OWNER (username + PIN)" and "auth_login_form" not in st.forms and "auth_owner_pin_form" in st.forms
    assert st.reruns == 1 and st.errors == [] and auth_guard.current_user()["kind"] == "owner_pin"
    assert auth_guard._owner_rl["pairs"] == {}                          # a success releases its slot


@with_oenv()
def test_login_screen_errors_are_generic_and_misconfiguration_closes_only_the_owner_tab(env):
    st = FakeSt(submit="auth_owner_pin_form", values={"Username OWNER": OWNER_NAME, "PIN (6 digit)": "000001"})
    auth_guard._render_login(st)
    assert st.errors == [f"❌ {GENERIC}"] and st.reruns == 0 and env.store == {}
    calls = len(env.owner_rpcs())
    os.environ[auth_guard.OWNER_PIN_FLAG] = "garbage"
    st = FakeSt()
    auth_guard._render_login(st)
    assert "auth_pin_form" in st.forms and not any(f in st.forms for f in ("auth_login_form", "auth_owner_pin_form"))
    assert len(st.errors) == 1 and "AUTH_OWNER_PIN_ENABLED" in st.errors[0]
    os.environ[auth_guard.OWNER_PIN_FLAG] = "true"; os.environ.pop(auth_guard.OWNER_PIN_PEPPER_ENV)
    st = FakeSt(submit="auth_owner_pin_form", values={"Username OWNER": OWNER_NAME, "PIN (6 digit)": OWNER_PIN})
    auth_guard._render_login(st)
    assert len(st.errors) == 1 and "OWNER_PIN_PEPPER" in st.errors[0] and env.store == {} and len(env.owner_rpcs()) == calls


@with_oenv(enabled=None, pepper=None)
def test_login_screen_is_unchanged_while_disabled(env):
    st = FakeSt(submit="auth_login_form", values={"Email": ta.OWNER_EMAIL, "Password": ta.OWNER_PW})
    auth_guard._render_login(st)
    assert st.tabs_labels == ["PACKER (ID + PIN)", "OWNER (email)"] and st.forms == ["auth_pin_form", "auth_login_form"]
    assert auth_guard.current_user()["kind"] == "owner" and env.owner_rpcs() == []


def test_login_source_ignores_x_forwarded_for_unless_explicitly_trusted_after_staging_verification():
    f = auth_guard._login_source
    hdr = {"X-Forwarded-For": "1.1.1.1, 2.2.2.2, 3.3.3.3"}
    os.environ.pop(auth_guard.OWNER_RL_TRUST_ENV, None)
    try:
        assert f(FakeSt(headers=hdr)) == "unknown"                     # DEFAULT: not trusted
        for off in ("false", "0", "", "maybe", "enabled"):
            os.environ[auth_guard.OWNER_RL_TRUST_ENV] = off
            assert f(FakeSt(headers=hdr)) == "unknown", off             # anything but an explicit true stays untrusted
        os.environ[auth_guard.OWNER_RL_TRUST_ENV] = "true"
        assert f(FakeSt(headers=hdr)) == "3.3.3.3"                      # trusted: LAST entry, never the forgeable first
        assert f(FakeSt(headers={"X-Forwarded-For": " 9.9.9.9 "})) == "9.9.9.9"
        assert f(FakeSt(headers={})) == "unknown" and f(FakeSt(headers={"X-Forwarded-For": " , "})) == "unknown"
        broken = FakeSt(); broken.context = None
        assert f(broken) == "unknown"
    finally:
        os.environ.pop(auth_guard.OWNER_RL_TRUST_ENV, None)


@with_oenv()
def test_forged_forwarded_headers_cannot_mint_fresh_rate_limit_sources_by_default(env):
    for i in range(auth_guard.OWNER_RL_PAIR_MAX):
        st = FakeSt(submit="auth_owner_pin_form", values={"Username OWNER": OWNER_NAME, "PIN (6 digit)": "000001"},
                    headers={"X-Forwarded-For": f"203.0.113.{i}, 198.51.100.{i}"})   # a different forged address every attempt
        auth_guard._render_login(st)
    st = FakeSt(submit="auth_owner_pin_form", values={"Username OWNER": OWNER_NAME, "PIN (6 digit)": OWNER_PIN},
                headers={"X-Forwarded-For": "192.0.2.77"})
    auth_guard._render_login(st)
    assert st.errors == [f"❌ {auth_guard._OWNER_RL_MESSAGE}"] and len(env.owner_rpcs()) == auth_guard.OWNER_RL_PAIR_MAX
    assert set(auth_guard._owner_rl["pairs"]) == {f"unknown|{OWNER_NAME}"}


def test_bridge_secrets_carries_the_two_optional_names_and_required_env_is_unchanged():
    assert auth_guard.REQUIRED_ENV == ("SUPABASE_URL", "SUPABASE_KEY", "SUPABASE_ANON_KEY", "PIN_PEPPER")
    assert set(auth_guard.OPTIONAL_ENV) == {"AUTH_OWNER_PIN_ENABLED", "OWNER_PIN_PEPPER", "OWNER_RL_TRUST_FORWARDED"}
    src = inspect.getsource(auth_guard.bridge_secrets)
    assert "REQUIRED_ENV + OPTIONAL_ENV" in src


def test_app_pages_and_unrelated_modules_are_untouched_apart_from_the_two_oauth_gates():
    import subprocess
    out = subprocess.run(["git", "status", "--short"], capture_output=True, text=True, cwd=REPO).stdout
    changed = {l[3:] for l in out.splitlines()}
    assert not changed & {"shopee_api.py", "shopee_auth.py", "supabase_auth_setup.sql", "test_packer_sql.py", "test_auth.py"}, changed
    # Phase 3 step-up gating touches exactly these two OAuth entry points (covered in test_step_up.py)
    assert {c for c in changed if c.startswith("pages/")} <= {"pages/tiktok_callback.py"}, changed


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
