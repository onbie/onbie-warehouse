"""
REAL-Postgres tests for supabase_owner_pin_setup.sql (Phase 1: OWNER login by
username + PIN, SQL only).

Starts a THROWAWAY local PostgreSQL cluster (temp dir, unix socket, no network);
it never touches Supabase or any production database. Supabase's roles/schemas
(anon, authenticated, service_role, auth.users, extensions) are stubbed
(see test_packer_sql.BOOTSTRAP). Skipped if PostgreSQL server binaries or
psycopg2 are missing.

    python3 test_owner_sql.py

The Python-side derivation (OWNER_PIN_PEPPER + "onbie-owner-pin-v1:" domain) is
reproduced here as the reference spec; Phase 2 implements it in auth_guard.py.
"""
import hashlib
import hmac
import os
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO)
import test_packer_sql as tps  # noqa: E402

AUTH_SQL = open(os.path.join(REPO, "supabase_auth_setup.sql")).read()
OWNER_SQL_FILE = os.path.join(REPO, "supabase_owner_pin_setup.sql")
OWNER_SQL = open(OWNER_SQL_FILE).read()
psycopg2 = tps.psycopg2
q = tps.q
expect_error = tps.expect_error
PORT = "55442"

OWNER_PEPPER = "owner-pepper-" + "o" * 40
PACKER_PEPPER = tps.PEPPER                      # the PACKER pepper: must be a different secret
OWNER_DOMAIN = "onbie-owner-pin-v1"
PACKER_DOMAIN = "onbie-pin-v1"
RPC_ROLES = ("anon", "authenticated", "service_role")
SERVICE_FUNCS = ["owner_login(text,text)", "owner_create(uuid,text,text)", "owner_set_pin(uuid,uuid,text)",
                 "owner_set_active(uuid,uuid,boolean)", "owner_unlock(uuid,uuid)"]
POSTGRES_ONLY_FUNCS = ["owner_bootstrap(text,text,uuid)", "owner_audit_prune(timestamptz)", "owner_break_glass_reset_pin(text,text)",
                       "owner_break_glass_unlock(text)", "owner_break_glass_set_active(text,boolean)",
                       "owner_break_glass_link_auth(text,uuid)"]
INTERNAL_FUNCS = ["owner_actor_is_active(uuid)", "owner_guard_changes()", "owner_audit_guard()",
                  "owner_audit(text,text,uuid,uuid,text,jsonb)", "owner_audit_denied(text,uuid,uuid,text)"]


def osec(username, pin, pepper=OWNER_PEPPER, domain=OWNER_DOMAIN):
    return hmac.new(pepper.encode(), f"{domain}:{username}:{pin}".encode(), hashlib.sha256).hexdigest()


def conn_to(dbname):
    c = psycopg2.connect(host=tps.CLUSTER.tmp, port=PORT, user="postgres", dbname=dbname)
    c.autocommit = True
    return c


_n = [0]


def uname():
    _n[0] += 1
    return f"owner_{_n[0]:04d}"


def fresh():
    """Empty owner_accounts (bypassing the guard triggers as superuser, test-only)."""
    c = tps.conn(); cur = c.cursor()
    cur.execute("alter table public.owner_accounts disable trigger user")
    cur.execute("truncate public.owner_accounts")
    cur.execute("alter table public.owner_accounts enable trigger user")
    c.close()


def row(username):
    return q("select * from public.owner_accounts where username=%s", (username,))[0]


def d(sql, args=None, role="service_role"):
    """Call a jsonb-returning owner function as the app role and return its payload."""
    return q(sql + " as r", args, role=role)[0]["r"]


DENIED_MIN = {"status": "denied", "reason": "minimum"}
DENIED_SELF = {"status": "denied", "reason": "self"}
DENIED_ACTOR = {"status": "denied", "reason": "actor"}


def login(username, pin, **kw):
    return q("select public.owner_login(%s,%s) as r", (username, osec(username, pin, **kw)))[0]["r"]


def login_raw(username, secret):
    return q("select public.owner_login(%s,%s) as r", (username, secret))[0]["r"]


def owners(count, pin="482913"):
    """count active owners: the first two via bootstrap, the rest via owner_create by the first."""
    fresh()
    out = []
    for i in range(count):
        u = uname()
        if i < 2:
            r = q("select public.owner_bootstrap(%s,%s) as r", (u, osec(u, pin)))[0]["r"]
        else:
            r = q("select public.owner_create(%s,%s,%s) as r", (out[0]["user_id"], u, osec(u, pin)),
                  role="service_role")[0]["r"]
        out.append({"user_id": r["user_id"], "username": u, "pin": pin})
    return out


def expire_lock(username):
    q("update public.owner_accounts set locked_until = now() - interval '1 second' where username=%s", (username,))


def lock_left(username):
    return float(q("select extract(epoch from locked_until - now()) s from public.owner_accounts where username=%s",
                   (username,))[0]["s"])


def active_count():
    return q("select count(*) c from public.owner_accounts where is_active")[0]["c"]


def packer_snapshot():
    """Everything that defines PACKER auth: functions (full text + ACL), table, columns, grants, triggers, sequence, profiles."""
    return {
        "functions": q("select p.proname, pg_get_functiondef(p.oid) def, p.proacl::text acl from pg_proc p "
                       "where p.pronamespace='public'::regnamespace and p.proname like 'packer\\_%' order by 1"),
        "columns": q("select column_name, data_type, is_nullable, column_default from information_schema.columns "
                     "where table_schema='public' and table_name='packer_accounts' order by ordinal_position"),
        "col_privs": q("select grantee, column_name, privilege_type from information_schema.column_privileges "
                       "where table_schema='public' and table_name='packer_accounts' order by 1,2,3"),
        "table_privs": q("select grantee, privilege_type from information_schema.role_table_grants "
                         "where table_schema='public' and table_name='packer_accounts' order by 1,2"),
        "triggers": q("select pg_get_triggerdef(t.oid) d from pg_trigger t where tgrelid='public.packer_accounts'::regclass "
                      "and not tgisinternal order by 1"),
        "constraints": q("select pg_get_constraintdef(oid) d from pg_constraint where conrelid='public.packer_accounts'::regclass order by 1"),
        "sequence": q("select * from pg_sequences where sequencename='packer_code_seq'"),
        "profiles": q("select column_name, data_type, is_nullable from information_schema.columns "
                      "where table_schema='public' and table_name='profiles' order by ordinal_position"),
        "profiles_privs": q("select grantee, privilege_type from information_schema.role_table_grants "
                            "where table_schema='public' and table_name='profiles' order by 1,2"),
    }


# ----------------------------------------------------------------------
# Loading / compatibility
# ----------------------------------------------------------------------
def test_owner_file_runs_twice_and_alone_on_an_empty_database():
    for _ in range(2):
        c = tps.conn(); c.cursor().execute(OWNER_SQL); c.close()
    # depends only on pgcrypto + auth.users: a database WITHOUT supabase_auth_setup.sql
    c = conn_to("postgres"); cur = c.cursor()
    cur.execute("drop database if exists ownersolo"); cur.execute("create database ownersolo"); c.close()
    c = conn_to("ownersolo"); cur = c.cursor()
    cur.execute(tps.BOOTSTRAP.replace("create role anon nologin; create role authenticated nologin; create role service_role nologin bypassrls;", ""))
    cur.execute(OWNER_SQL); cur.execute(OWNER_SQL)
    cur.execute("select count(*) from information_schema.tables where table_name in ('packer_accounts','profiles')")
    assert cur.fetchone()[0] == 0
    c.close()


def test_packer_structure_and_rpc_behaviour_are_byte_identical_before_and_after():
    c = conn_to("postgres"); cur = c.cursor()
    cur.execute("drop database if exists packercmp"); cur.execute("create database packercmp"); c.close()
    c = conn_to("packercmp"); cur = c.cursor()
    cur.execute(tps.BOOTSTRAP.replace("create role anon nologin; create role authenticated nologin; create role service_role nologin bypassrls;", ""))
    cur.execute(AUTH_SQL)
    c.close()
    # snapshot of the shared DB (auth + owner applied) vs a DB with auth only
    def snap(dbname):
        old = tps.CLUSTER.connect
        tps.CLUSTER.connect = lambda autocommit=True: conn_to(dbname)
        try:
            return packer_snapshot()
        finally:
            tps.CLUSTER.connect = old
    only_auth = snap("packercmp")
    with_owner = snap("postgres")
    for k in only_auth:
        assert only_auth[k] == with_owner[k], k
    assert len(only_auth["functions"]) == 8 and only_auth["columns"]


def test_other_auth_paths_untouched_profiles_still_owner_only_and_independent():
    c = tps.conn(); cur = c.cursor()
    cur.execute("insert into auth.users(id) values ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa') on conflict do nothing")
    cur.execute("insert into public.profiles(user_id,email,role) values ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','o@x.test','OWNER') on conflict do nothing")
    c.close()
    assert q("select count(*) c from public.profiles")[0]["c"] >= 1
    fks = q("select pg_get_constraintdef(oid) d from pg_constraint where conrelid='public.owner_accounts'::regclass and contype='f'")
    assert not any("profiles" in f["d"] or "packer_accounts" in f["d"] for f in fks)


# ----------------------------------------------------------------------
# Schema, hashing, domain separation
# ----------------------------------------------------------------------
def test_schema_columns_types_and_username_rules():
    cols = {r["column_name"]: (r["data_type"], r["is_nullable"]) for r in q(
        "select column_name, data_type, is_nullable from information_schema.columns where table_name='owner_accounts'")}
    assert cols["username"] == ("text", "NO") and cols["pin_hash"] == ("text", "NO")
    assert cols["session_epoch"][0] == "bigint" and cols["is_active"][0] == "boolean"
    assert cols["auth_user_id"] == ("uuid", "YES") and cols["created_by"] == ("uuid", "YES")
    assert set(cols) == {"user_id", "username", "pin_hash", "is_active", "session_epoch", "failed_streak",
                         "window_started_at", "window_failures", "locked_until", "last_failed_at",
                         "pin_changed_at", "created_at", "created_by", "auth_user_id"}
    owners(0)
    bad = ["short", "Owner_0001x", "1234567890", "12", "_owner_001", "owner name1", "owner-name1", "a" * 33, "ownér_0001", "owner_0001\n"]
    for b in bad:
        expect_error("select public.owner_bootstrap(%s,%s)", (b, osec("x" * 8, "123456")), contains="invalid owner username")
    for ok in ("abcdefgh", "a1234567", "owner.one_1", "a" * 32):
        fresh()
        q("select public.owner_bootstrap(%s,%s)", (ok, osec(ok, "123456")))
    fresh()


def test_stored_hash_is_bcrypt_cost_12_and_neither_pin_nor_secret_is_stored():
    o = owners(1, pin="135792")[0]
    h = q("select pin_hash from public.owner_accounts where username=%s", (o["username"],))[0]["pin_hash"]
    assert h.startswith("$2a$12$") and len(h) == 60, h
    secret = osec(o["username"], o["pin"])
    dump = subprocess.run(
        ["pg_dump", "-h", tps.CLUSTER.tmp, "-p", PORT, "-U", "postgres", "--data-only", "-t", "public.owner_accounts", "postgres"],
        capture_output=True, text=True, env={**os.environ, "PATH": tps.CLUSTER.bin + os.pathsep + os.environ["PATH"]})
    assert dump.returncode == 0, dump.stderr
    assert secret not in dump.stdout and o["pin"] not in dump.stdout.replace(h, "")
    two = owners(2)
    q("select public.owner_set_pin(%s,%s,%s)", (two[0]["user_id"], two[1]["user_id"], osec(two[1]["username"], "654321")), role="service_role")
    h2 = q("select pin_hash from public.owner_accounts where username=%s", (two[1]["username"],))[0]["pin_hash"]
    assert h2.startswith("$2a$12$")


def test_domain_and_pepper_separation_owner_secret_is_not_a_packer_secret_and_vice_versa():
    o = owners(1)[0]
    u, pin = o["username"], o["pin"]
    assert login(u, pin)["status"] == "ok"
    assert osec(u, pin) != osec(u, pin, pepper=PACKER_PEPPER)
    assert login_raw(u, osec(u, pin, pepper=PACKER_PEPPER))["status"] == "invalid"                           # right domain, PACKER pepper
    assert login_raw(u, osec(u, pin, domain=PACKER_DOMAIN))["status"] == "invalid"                           # OWNER pepper, PACKER domain
    assert login_raw(u, osec(u, pin, pepper=PACKER_PEPPER, domain=PACKER_DOMAIN))["status"] == "invalid"     # exactly what a PACKER would derive
    # and the other direction: an OWNER-domain secret never opens a PACKER account
    code = q("select public.packer_reserve_code() as c")[0]["c"]
    q("select public.packer_create(%s,%s)", (code, tps.sec(code, "482913")))
    assert q("select public.packer_login(%s,%s) as r", (code, tps.sec(code, "482913")))[0]["r"]["status"] == "ok"
    assert q("select public.packer_login(%s,%s) as r", (code, osec(code, "482913")))[0]["r"]["status"] == "invalid"


def test_namespaces_are_disjoint_owner_usernames_never_look_like_packer_ids():
    owners(0)
    for packer_like in ("07", "99", "123456", "00"):
        expect_error("select public.owner_bootstrap(%s,%s)", (packer_like, osec("x" * 8, "123456")), contains="invalid owner username")
    assert login_raw("07", osec("07", "482913"))["status"] == "invalid"
    o = owners(1)[0]
    assert q("select public.packer_login(%s,%s) as r", (o["username"], osec(o["username"], o["pin"])))[0]["r"]["status"] == "invalid"


# ----------------------------------------------------------------------
# owner_login
# ----------------------------------------------------------------------
def test_login_ok_shape_and_wrong_pin_state():
    a, b = owners(2)
    r = login(a["username"], a["pin"])
    assert set(r) == {"status", "user_id", "username", "session_epoch"}                # no system state (e.g. owner count) leaks
    assert (r["status"], r["user_id"], r["username"], r["session_epoch"]) == ("ok", a["user_id"], a["username"], 0)
    assert login(a["username"], "000001")["status"] == "invalid"
    s = row(a["username"])
    assert s["failed_streak"] == 1 and s["window_failures"] == 1 and s["last_failed_at"] is not None


def test_unknown_malformed_and_uppercase_inputs_are_invalid_and_create_nothing():
    a, b = owners(2)
    n = q("select count(*) c from public.owner_accounts")[0]["c"]
    good = osec("someoneelse1", "123456")
    for u, s in (("someoneelse1", good), (a["username"].upper(), osec(a["username"], a["pin"])), ("short", good),
                 ("07", good), (a["username"], "short"), (a["username"], "G" * 64), (a["username"], None), (None, good),
                 (a["username"] + " ", osec(a["username"], a["pin"]))):
        assert login_raw(u, s)["status"] == "invalid", (u, s)
    assert q("select count(*) c from public.owner_accounts")[0]["c"] == n
    assert row(a["username"])["failed_streak"] == 0                      # none of those touched a real account


def test_unknown_username_is_indistinguishable_from_wrong_pin_in_status_and_time():
    a, _ = owners(2)
    t = time.time(); known = login(a["username"], "000001"); t_known = time.time() - t
    t = time.time(); unknown = login_raw("nobody_here_1", osec("nobody_here_1", "000001")); t_unknown = time.time() - t
    t = time.time(); malformed = login_raw("x", "y"); t_malformed = time.time() - t
    assert known == unknown == {"status": "invalid"}
    assert t_unknown > 0.5 * t_known and t_unknown > 20 * t_malformed, (t_known, t_unknown, t_malformed)   # a dummy bcrypt(12) is spent


def _median_time(fn, n=5):
    xs = []
    for _ in range(n):
        t = time.perf_counter(); fn(); xs.append(time.perf_counter() - t)
    return sorted(xs)[len(xs) // 2]


def test_every_well_formed_login_path_pays_one_bcrypt_so_timing_does_not_separate_them():
    """unknown / wrong pin / locked / inactive / ok: one cost-12 bcrypt each (real timing, medians)."""
    a, b, c, d = owners(4)
    q("select public.owner_set_active(%s,%s,false)", (a["user_id"], d["user_id"]), role="service_role")
    for _ in range(5):                                   # c -> locked (temporary)
        login(c["username"], "111112")
    assert login(c["username"], "111112")["status"] == "locked"
    # b: wrong pins that stay under the lock threshold between samples (reset counters each time)
    def wrong():
        q("update public.owner_accounts set failed_streak=0, window_failures=0, locked_until=null where username=%s",
          (b["username"],))
        assert login(b["username"], "111112")["status"] == "invalid"
    samples = {
        "unknown": _median_time(lambda: login_raw("nobody_here_1", osec("nobody_here_1", "000001"))),
        "wrong": _median_time(wrong),
        "locked": _median_time(lambda: login(c["username"], c["pin"])),
        "inactive": _median_time(lambda: login(d["username"], d["pin"])),
        "ok": _median_time(lambda: login(a["username"], a["pin"])),
    }
    assert login(c["username"], c["pin"])["status"] == "locked"
    malformed = _median_time(lambda: login_raw("x", "y"))
    fastest, slowest = min(samples.values()), max(samples.values())
    assert fastest > 20 * malformed, (samples, malformed)         # every real path spends a bcrypt
    assert slowest < 2.0 * fastest, samples                       # and none is obviously different


def test_locked_branch_runs_a_bcrypt_before_returning_locked():
    body = q("select pg_get_functiondef('public.owner_login(text,text)'::regprocedure) d")[0]["d"]
    start = body.index("a.locked_until > v_now")
    branch = body[start:body.index("return jsonb_build_object('status', 'locked'", start)]
    assert "extensions.crypt(" in branch and "extensions.gen_salt('bf', 12)" in branch


def test_inactive_reports_only_after_correct_pin_and_wrong_pins_still_count():
    a, b, c = owners(3)
    q("select public.owner_set_active(%s,%s,false)", (a["user_id"], c["user_id"]), role="service_role")
    assert login(c["username"], "000001")["status"] == "invalid" and row(c["username"])["failed_streak"] == 1
    assert login(c["username"], c["pin"])["status"] == "inactive"
    q("select public.owner_set_active(%s,%s,true)", (a["user_id"], c["user_id"]), role="service_role")
    assert login(c["username"], c["pin"])["status"] == "ok"


def test_login_payload_never_reveals_how_many_owners_exist_or_are_active():
    fresh()
    u = uname()
    q("select public.owner_bootstrap(%s,%s)", (u, osec(u, "482913")))
    one = login(u, "482913")
    v = uname()
    q("select public.owner_bootstrap(%s,%s)", (v, osec(v, "482913")))
    two = login(u, "482913")
    assert one == two and set(two) == {"status", "user_id", "username", "session_epoch"}
    assert "owner_minimum_met" not in q("select pg_get_functiondef('public.owner_login(text,text)'::regprocedure) d")[0]["d"]


# ----------------------------------------------------------------------
# Lockout (atomic, durable)
# ----------------------------------------------------------------------
def test_temporary_lock_after_5_blocks_even_the_correct_pin_and_does_not_count():
    a, _ = owners(2)
    u = a["username"]
    for _ in range(4):
        assert login(u, "111112")["status"] == "invalid"
    r5 = login(u, "111112")
    assert r5["status"] == "locked" and 0 < r5["retry_after_seconds"] <= 300
    before = row(u)
    for _ in range(3):
        assert login(u, a["pin"])["status"] == "locked"                  # correct PIN is NOT verified while locked
        assert login(u, "999999")["status"] == "locked"
    after = row(u)
    assert (after["failed_streak"], after["window_failures"]) == (before["failed_streak"], before["window_failures"]) == (5, 5)
    expire_lock(u)
    assert login(u, a["pin"])["status"] == "ok" and row(u)["failed_streak"] == 0


def test_failures_6_to_9_relock_5_minutes_and_10_means_30_minutes():
    a, _ = owners(2)
    u = a["username"]
    for _ in range(5):
        login(u, "222223")
    for n in range(6, 10):
        expire_lock(u)
        r = login(u, "222223")
        assert r["status"] == "locked" and r["retry_after_seconds"] <= 300, (n, r)
    expire_lock(u)
    r10 = login(u, "222223")
    assert r10["status"] == "locked" and 300 < r10["retry_after_seconds"] <= 1800 and row(u)["failed_streak"] == 10


def _lock_12h(u):
    r = None
    for _ in range(15):
        expire_lock(u)
        r = login(u, "333334")
    return r


def test_15_failures_in_window_lock_for_12_hours_then_expire_by_themselves():
    a, _ = owners(2)
    u = a["username"]
    r = _lock_12h(u)
    assert r["status"] == "locked" and 11 * 3600 < r["retry_after_seconds"] <= 12 * 3600, r
    assert row(u)["window_failures"] == 15 and 11.9 * 3600 < lock_left(u) <= 12 * 3600
    assert login(u, a["pin"])["status"] == "locked"
    expire_lock(u)                                                       # 12 hours pass
    r16 = login(u, "333336")                                             # window still holds 15 -> the 16th re-locks 12 h
    assert r16["status"] == "locked" and r16["retry_after_seconds"] > 11 * 3600 and row(u)["window_failures"] == 16
    expire_lock(u)
    assert login(u, a["pin"])["status"] == "ok" and row(u)["window_failures"] == 16      # a success does not reset the window


def test_success_does_not_reset_rolling_window_so_interleaved_logins_cannot_hide_guessing():
    a, _ = owners(2)
    u, statuses = a["username"], []
    for _ in range(6):
        for _ in range(4):
            statuses.append(login(u, "444445")["status"])
        if statuses[-1] == "locked":
            break
        assert login(u, a["pin"])["status"] == "ok"
    assert statuses[:12] == ["invalid"] * 12 and statuses[12:14] == ["invalid", "invalid"] and statuses[14] == "locked"
    assert row(u)["window_failures"] == 15 and lock_left(u) > 11.9 * 3600
    assert login(u, a["pin"])["status"] == "locked"


def test_window_rolls_after_30_days():
    a, _ = owners(2)
    u = a["username"]
    for _ in range(3):
        login(u, "555556")
    q("update public.owner_accounts set window_started_at = now() - interval '31 days' where username=%s", (u,))
    login(u, "555556")
    assert row(u)["window_failures"] == 1


def test_concurrent_wrong_guesses_cannot_race_past_the_lock():
    a, _ = owners(2)
    u = a["username"]
    statuses, errors = [], []

    def attempt():
        try:
            c = tps.CLUSTER.connect(); cur = c.cursor()
            cur.execute("select public.owner_login(%s,%s)", (u, osec(u, "777778")))
            statuses.append(cur.fetchone()[0]["status"]); c.close()
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))

    ts = [threading.Thread(target=attempt) for _ in range(30)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert not errors, errors[:2]
    r = row(u)
    assert r["failed_streak"] == 5 and r["window_failures"] == 5, r      # exactly 5 verified guesses, never more
    assert statuses.count("invalid") == 4 and statuses.count("locked") == 26, (statuses.count("invalid"), statuses.count("locked"))


def test_concurrent_attempts_across_the_12h_boundary():
    a, _ = owners(2)
    u = a["username"]
    q("update public.owner_accounts set window_failures = 12, window_started_at = now() where username=%s", (u,))
    out = []

    def attempt():
        c = tps.CLUSTER.connect(); cur = c.cursor()
        cur.execute("select public.owner_login(%s,%s)", (u, osec(u, "888889")))
        out.append(cur.fetchone()[0]["status"]); c.close()

    ts = [threading.Thread(target=attempt) for _ in range(12)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert row(u)["window_failures"] == 15 and out.count("invalid") == 2 and out.count("locked") == 10, out
    assert 11.9 * 3600 < lock_left(u) <= 12 * 3600


def test_lock_state_is_per_account_one_locked_owner_does_not_affect_others():
    a, b = owners(2)
    for _ in range(5):
        login(a["username"], "100001")
    assert login(a["username"], a["pin"])["status"] == "locked"
    assert login(b["username"], b["pin"])["status"] == "ok"


# ----------------------------------------------------------------------
# session_epoch
# ----------------------------------------------------------------------
def test_session_epoch_bumps_on_pin_reset_and_disable_but_not_on_enable_or_unlock():
    a, b, c = owners(3)
    act = a["user_id"]
    assert login(c["username"], c["pin"])["session_epoch"] == 0
    q("select public.owner_unlock(%s,%s)", (act, c["user_id"]), role="service_role")
    assert row(c["username"])["session_epoch"] == 0
    q("select public.owner_set_active(%s,%s,false)", (act, c["user_id"]), role="service_role")
    assert row(c["username"])["session_epoch"] == 1
    q("select public.owner_set_active(%s,%s,true)", (act, c["user_id"]), role="service_role")
    assert row(c["username"])["session_epoch"] == 1
    q("select public.owner_set_pin(%s,%s,%s)", (act, c["user_id"], osec(c["username"], "654987")), role="service_role")
    assert row(c["username"])["session_epoch"] == 2
    assert login(c["username"], c["pin"])["status"] == "invalid"        # the old PIN is dead
    ok = login(c["username"], "654987")
    assert ok["status"] == "ok" and ok["session_epoch"] == 2


def test_pin_reset_clears_every_lock_and_counter():
    a, b = owners(2)
    for _ in range(5):
        login(b["username"], "121213")
    assert login(b["username"], b["pin"])["status"] == "locked"
    q("select public.owner_set_pin(%s,%s,%s)", (a["user_id"], b["user_id"], osec(b["username"], "654987")), role="service_role")
    r = row(b["username"])
    assert (r["failed_streak"], r["window_failures"], r["locked_until"], r["window_started_at"]) == (0, 0, None, None)


# ----------------------------------------------------------------------
# Minimum of 2 active OWNERs
# ----------------------------------------------------------------------
def test_cannot_deactivate_below_two_active_owners():
    a, b, c = owners(3)
    assert d("select public.owner_set_active(%s,%s,false)", (a["user_id"], c["user_id"])) == {"status": "ok"}   # 3 -> 2: allowed
    assert active_count() == 2
    assert d("select public.owner_set_active(%s,%s,false)", (a["user_id"], b["user_id"])) == DENIED_MIN
    assert d("select public.owner_set_active(%s,%s,false)", (b["user_id"], a["user_id"])) == DENIED_MIN
    assert active_count() == 2 and row(b["username"])["session_epoch"] == 0                                   # nothing half-applied
    assert d("select public.owner_set_active(%s,%s,true)", (a["user_id"], c["user_id"])) == {"status": "ok"}   # re-enable: allowed
    assert active_count() == 3


def test_two_owner_system_cannot_drop_to_one_and_break_glass_needs_an_explicit_flag():
    a, b = owners(2)
    assert d("select public.owner_set_active(%s,%s,false)", (a["user_id"], b["user_id"])) == DENIED_MIN
    expect_error("select public.owner_break_glass_set_active(%s,null)", (a["username"],), contains="required")
    assert active_count() == 2


def test_minimum_is_enforced_by_the_table_trigger_for_every_path_even_direct_updates():
    a, b = owners(2)
    expect_error("update public.owner_accounts set is_active = false where username=%s", (a["username"],), contains="at least 2 active owners")
    expect_error("update public.owner_accounts set is_active = false", contains="at least 2 active owners")
    assert active_count() == 2


def test_concurrent_deactivations_cannot_both_pass_the_minimum():
    a, b, c = owners(3)
    results = []

    def deactivate(target):
        cn = tps.CLUSTER.connect(); cur = cn.cursor()
        try:
            cur.execute("set role service_role")
            cur.execute("select public.owner_set_active(%s,%s,false)", (a["user_id"], target))
            r = cur.fetchone()[0]
            results.append(r["status"] if r["status"] == "ok" else r["reason"])
        except psycopg2.Error as e:
            results.append(repr(e))
        finally:
            cn.close()

    ts = [threading.Thread(target=deactivate, args=(t,)) for t in (b["user_id"], c["user_id"])]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sorted(results) == ["minimum", "ok"], results
    assert active_count() == 2


def test_caller_cannot_spoof_the_break_glass_flag_through_the_app_role():
    a, b = owners(2)
    cn = tps.CLUSTER.connect(); cur = cn.cursor()
    cur.execute("set role service_role")
    cur.execute("set onbie.owner_break_glass = 'on'")
    cur.execute("select public.owner_set_active(%s,%s,false)", (a["user_id"], b["user_id"]))
    assert cur.fetchone()[0] == DENIED_MIN
    cn.close()
    assert active_count() == 2


def test_bootstrap_only_while_fewer_than_two_owners_exist_then_closed():
    fresh()
    u1, u2, u3 = uname(), uname(), uname()
    q("select public.owner_bootstrap(%s,%s)", (u1, osec(u1, "482913")))
    q("select public.owner_bootstrap(%s,%s)", (u2, osec(u2, "482913")))
    expect_error("select public.owner_bootstrap(%s,%s)", (u3, osec(u3, "482913")), contains="bootstrap is closed")
    expect_error("select public.owner_bootstrap(%s,%s)", (u1, osec(u1, "482913")), contains="bootstrap is closed")
    assert q("select count(*) c from public.owner_accounts")[0]["c"] == 2
    fresh()
    q("select public.owner_bootstrap(%s,%s)", (u1, osec(u1, "482913")))
    expect_error("select public.owner_bootstrap(%s,%s)", (u1, osec(u1, "482913")), contains="duplicate")
    expect_error("select public.owner_bootstrap(%s,%s)", (u3, "not-hex"), contains="invalid secret")


# ----------------------------------------------------------------------
# Self-restrictions and actor checks
# ----------------------------------------------------------------------
def test_owner_cannot_deactivate_unlock_or_reset_themselves():
    a, b, c = owners(3)
    me = a["user_id"]
    assert d("select public.owner_set_active(%s,%s,false)", (me, me)) == DENIED_SELF
    assert d("select public.owner_unlock(%s,%s)", (me, me)) == DENIED_SELF
    assert d("select public.owner_set_pin(%s,%s,%s)", (me, me, osec(a["username"], "654987"))) == DENIED_SELF
    r = row(a["username"])
    assert r["is_active"] and r["session_epoch"] == 0
    assert login(a["username"], a["pin"])["status"] == "ok"            # nothing changed
    assert d("select public.owner_set_active(%s,%s,true)", (me, me)) == {"status": "ok"}   # enabling yourself is harmless (no-op)


def test_actor_must_be_an_existing_active_owner():
    a, b, c = owners(3)
    ghost = "00000000-0000-0000-0000-000000000000"
    code = q("select public.packer_reserve_code() as c")[0]["c"]
    packer = q("select public.packer_create(%s,%s) as r", (code, tps.sec(code, "482913")))[0]["r"]["user_id"]
    d("select public.owner_set_active(%s,%s,false)", (a["user_id"], c["user_id"]))
    for actor in (ghost, packer, c["user_id"], None):                    # unknown, a PACKER uuid, an inactive owner, null
        for sql, args in (("select public.owner_unlock(%s,%s)", (actor, b["user_id"])),
                          ("select public.owner_set_active(%s,%s,true)", (actor, c["user_id"])),
                          ("select public.owner_set_pin(%s,%s,%s)", (actor, b["user_id"], osec(b["username"], "654987"))),
                          ("select public.owner_create(%s,%s,%s)", (actor, "newowner_01", osec("newowner_01", "123456")))):
            assert d(sql, args) == DENIED_ACTOR, (sql, actor)
    assert row(b["username"])["session_epoch"] == 0 and active_count() == 2
    assert q("select count(*) c from public.owner_accounts where username='newowner_01'")[0]["c"] == 0


def test_targets_and_secrets_are_validated():
    a, b = owners(2)
    ghost = "00000000-0000-0000-0000-000000000000"
    for sql, args in (("select public.owner_unlock(%s,%s)", (a["user_id"], ghost)),
                      ("select public.owner_set_active(%s,%s,true)", (a["user_id"], ghost)),
                      ("select public.owner_set_pin(%s,%s,%s)", (a["user_id"], ghost, osec("x" * 8, "1")))):
        expect_error(sql, args, role="service_role", contains="owner not found")
    expect_error("select public.owner_set_pin(%s,%s,%s)", (a["user_id"], b["user_id"], "not-hex"), role="service_role", contains="invalid secret")
    expect_error("select public.owner_set_active(%s,%s,null)", (a["user_id"], b["user_id"]), role="service_role", contains="required")


# ----------------------------------------------------------------------
# owner_create, uniqueness, immutability
# ----------------------------------------------------------------------
def test_owner_create_records_creator_enforces_format_and_never_reuses_usernames():
    a, b = owners(2)
    new = uname()
    out = q("select public.owner_create(%s,%s,%s) as r", (a["user_id"], new, osec(new, "246802")), role="service_role")[0]["r"]
    assert out["username"] == new and row(new)["created_by"] == a["user_id"] and row(new)["auth_user_id"] is None
    assert login(new, "246802")["status"] == "ok"
    expect_error("select public.owner_create(%s,%s,%s)", (a["user_id"], new, osec(new, "135792")), role="service_role", contains="never reused")
    q("select public.owner_set_active(%s,%s,false)", (a["user_id"], out["user_id"]), role="service_role")
    expect_error("select public.owner_create(%s,%s,%s)", (a["user_id"], new, osec(new, "135792")), role="service_role", contains="never reused")   # even disabled
    for bad in ("Short", "12", "UPPERCASE1", "has space 1", None):
        expect_error("select public.owner_create(%s,%s,%s)", (a["user_id"], bad, osec("x" * 8, "1")), role="service_role", contains="invalid owner username")
    expect_error("select public.owner_create(%s,%s,%s)", (a["user_id"], uname(), "not-hex"), role="service_role", contains="invalid secret")


def test_accounts_are_never_deleted_and_identity_is_immutable():
    a, b = owners(2)
    expect_error("delete from public.owner_accounts where username=%s", (a["username"],), contains="never deleted")
    expect_error("delete from public.owner_accounts", contains="never deleted")
    expect_error("truncate public.owner_accounts", contains="never deleted")
    expect_error("update public.owner_accounts set username='renamed_one' where username=%s", (a["username"],), contains="immutable")
    expect_error("update public.owner_accounts set user_id=gen_random_uuid() where username=%s", (a["username"],), contains="immutable")
    assert q("select count(*) c from public.owner_accounts")[0]["c"] == 2


# ----------------------------------------------------------------------
# Supabase Auth link (step-up, later phase)
# ----------------------------------------------------------------------
def test_auth_link_only_through_bootstrap_or_break_glass_and_is_unique():
    owners(0)
    c = tps.conn(); cur = c.cursor()
    for uid in ("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2"):
        cur.execute("insert into auth.users(id) values (%s) on conflict do nothing", (uid,))
    c.close()
    u1, u2 = uname(), uname()
    q("select public.owner_bootstrap(%s,%s,%s)", (u1, osec(u1, "482913"), "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1"))
    q("select public.owner_bootstrap(%s,%s)", (u2, osec(u2, "482913")))
    assert str(row(u1)["auth_user_id"]) == "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1"
    expect_error("select public.owner_break_glass_link_auth(%s,%s)", (u2, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1"), contains="duplicate")   # unique
    expect_error("select public.owner_break_glass_link_auth(%s,%s)", (u2, "cccccccc-cccc-cccc-cccc-cccccccccccc"), contains="foreign key")  # must be a real auth user
    q("select public.owner_break_glass_link_auth(%s,%s)", (u2, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2"))
    assert str(row(u2)["auth_user_id"]) == "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2"
    # the app role has no function that can set it (owner_create takes no link)
    a = row(u1)["user_id"]
    for sig in SERVICE_FUNCS:
        assert "auth" not in sig
    c = tps.conn(); c.cursor().execute("delete from auth.users where id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1'"); c.close()
    assert row(u1)["auth_user_id"] is None                                # deleting the auth user unlinks, never deletes the owner
    assert a == row(u1)["user_id"]


# ----------------------------------------------------------------------
# Break-glass (postgres role only)
# ----------------------------------------------------------------------
def test_break_glass_reset_pin_and_unlock_recover_a_fully_locked_system():
    a, b = owners(2)
    for o in (a, b):
        for _ in range(5):
            login(o["username"], "100002")
        assert login(o["username"], o["pin"])["status"] == "locked"     # every OWNER locked: nobody can unlock anybody
    q("select public.owner_break_glass_unlock(%s)", (a["username"],))
    assert login(a["username"], a["pin"])["status"] == "ok"
    q("select public.owner_break_glass_reset_pin(%s,%s)", (b["username"], osec(b["username"], "975310")))
    r = row(b["username"])
    assert r["session_epoch"] == 1 and r["locked_until"] is None and r["window_failures"] == 0
    assert login(b["username"], b["pin"])["status"] == "invalid" and login(b["username"], "975310")["status"] == "ok"
    expect_error("select public.owner_break_glass_reset_pin(%s,%s)", ("nobody_here_9", osec("nobody_here_9", "1")), contains="owner not found")
    expect_error("select public.owner_break_glass_reset_pin(%s,%s)", (a["username"], "bad"), contains="invalid secret")
    expect_error("select public.owner_break_glass_unlock(%s)", ("nobody_here_9",), contains="owner not found")


def test_break_glass_can_disable_a_compromised_owner_below_the_minimum_and_kills_its_sessions():
    a, b = owners(2)
    q("select public.owner_break_glass_set_active(%s,false)", (b["username"],))
    assert active_count() == 1 and row(b["username"])["session_epoch"] == 1
    assert login(b["username"], b["pin"])["status"] == "inactive"
    assert login(a["username"], a["pin"])["status"] == "ok"                # the remaining owner still logs in; the payload carries no count
    cn = tps.CLUSTER.connect(); cur = cn.cursor()                       # the bypass must not leak to later statements/transactions
    cur.execute("select current_setting('onbie.owner_break_glass', true)")
    assert cur.fetchone()[0] in (None, "", "off")
    cn.close()
    q("select public.owner_break_glass_set_active(%s,true)", (b["username"],))
    assert active_count() == 2


# ----------------------------------------------------------------------
# search_path hardening: nothing planted in public / pg_temp can hijack a definer function
# ----------------------------------------------------------------------
def test_planted_public_crypt_and_gen_salt_cannot_hijack_owner_functions():
    a, b = owners(2)
    c = tps.conn(); cur = c.cursor()
    cur.execute("create or replace function public.crypt(text, text) returns text language sql as $$ select 'HIJACKED' $$")
    cur.execute("create or replace function public.gen_salt(text, integer) returns text language sql as $$ select 'HIJACKED' $$")
    try:
        assert login(a["username"], a["pin"])["status"] == "ok"                      # real bcrypt compare still used
        assert login(a["username"], "000009")["status"] == "invalid"
        q("select public.owner_set_pin(%s,%s,%s)", (a["user_id"], b["user_id"], osec(b["username"], "654987")), role="service_role")
        h = q("select pin_hash from public.owner_accounts where username=%s", (b["username"],))[0]["pin_hash"]
        assert h.startswith("$2a$12$"), h
        assert login(b["username"], "654987")["status"] == "ok"
    finally:
        cur.execute("drop function public.crypt(text, text)")
        cur.execute("drop function public.gen_salt(text, integer)")
        c.close()


def test_planted_pg_temp_function_cannot_hijack_owner_functions():
    a, _ = owners(2)
    cn = tps.CLUSTER.connect(); cur = cn.cursor()
    cur.execute("create function pg_temp.crypt(text, text) returns text language sql as $$ select 'HIJACKED' $$")
    cur.execute("select public.owner_login(%s,%s)", (a["username"], osec(a["username"], "000009")))
    assert cur.fetchone()[0] == {"status": "invalid"}
    cur.execute("select public.owner_login(%s,%s)", (a["username"], osec(a["username"], a["pin"])))
    assert cur.fetchone()[0]["status"] == "ok"
    cn.close()


# ----------------------------------------------------------------------
# Audit log
# ----------------------------------------------------------------------
def audit(**where):
    cond = " and ".join(f"{k}=%s" for k in where) or "true"
    return q(f"select * from public.owner_audit_log where {cond} order by id", tuple(where.values()))


def clear_audit():
    c = tps.conn(); cur = c.cursor()
    cur.execute("alter table public.owner_audit_log disable trigger user")
    cur.execute("truncate public.owner_audit_log")
    cur.execute("alter table public.owner_audit_log enable trigger user")
    c.close()


def test_every_administrative_action_is_recorded_with_actor_target_action_source_and_time():
    fresh(); clear_audit()
    u1, u2, u3 = uname(), uname(), uname()
    r1 = q("select public.owner_bootstrap(%s,%s) as r", (u1, osec(u1, "482913")))[0]["r"]
    r2 = q("select public.owner_bootstrap(%s,%s) as r", (u2, osec(u2, "482913")))[0]["r"]
    r3 = q("select public.owner_create(%s,%s,%s) as r", (r1["user_id"], u3, osec(u3, "482913")), role="service_role")[0]["r"]
    for fn, args in (("owner_set_pin(%s,%s,%s)", (r1["user_id"], r2["user_id"], osec(u2, "654987"))),
                     ("owner_set_active(%s,%s,false)", (r1["user_id"], r3["user_id"])),
                     ("owner_set_active(%s,%s,true)", (r1["user_id"], r3["user_id"])),
                     ("owner_unlock(%s,%s)", (r2["user_id"], r1["user_id"]))):
        q("select public." + fn, args, role="service_role")
    rows = audit()
    assert [(x["action"], x["source"], x["target_username"]) for x in rows] == [
        ("bootstrap", "bootstrap", u1), ("bootstrap", "bootstrap", u2), ("create", "app", u3),
        ("pin_reset", "app", u2), ("deactivate", "app", u3), ("activate", "app", u3), ("unlock", "app", u1)]
    assert [(str(x["actor_user_id"]) if x["actor_user_id"] else None) for x in rows] == [
        None, None, r1["user_id"], r1["user_id"], r1["user_id"], r1["user_id"], r2["user_id"]]
    assert [str(x["target_user_id"]) for x in rows] == [r1["user_id"], r2["user_id"], r3["user_id"], r2["user_id"],
                                                          r3["user_id"], r3["user_id"], r1["user_id"]]
    assert all(x["at"] is not None and x["db_user"] == "postgres" for x in rows)
    assert [x["id"] for x in rows] == sorted(x["id"] for x in rows) and len({x["id"] for x in rows}) == 7


def test_break_glass_operations_are_recorded_as_break_glass_without_an_actor():
    a, b = owners(2); clear_audit()
    c = tps.conn(); cur = c.cursor()
    cur.execute("insert into auth.users(id) values ('dddddddd-dddd-dddd-dddd-dddddddddddd') on conflict do nothing"); c.close()
    q("select public.owner_break_glass_reset_pin(%s,%s)", (a["username"], osec(a["username"], "975310")))
    q("select public.owner_break_glass_unlock(%s)", (a["username"],))
    q("select public.owner_break_glass_set_active(%s,false)", (b["username"],))
    q("select public.owner_break_glass_set_active(%s,true)", (b["username"],))
    q("select public.owner_break_glass_link_auth(%s,%s)", (a["username"], "dddddddd-dddd-dddd-dddd-dddddddddddd"))
    rows = audit()
    assert [(x["action"], x["target_username"]) for x in rows] == [
        ("break_glass_pin_reset", a["username"]), ("break_glass_unlock", a["username"]),
        ("break_glass_deactivate", b["username"]), ("break_glass_activate", b["username"]),
        ("break_glass_link_auth", a["username"])]
    assert all(x["source"] == "break_glass" and x["actor_user_id"] is None for x in rows)
    assert rows[4]["detail"] == {"auth_user_id": "dddddddd-dddd-dddd-dddd-dddddddddddd"}
    assert [str(x["target_user_id"]) for x in rows][2] == b["user_id"]


def test_input_errors_leave_no_audit_row_and_audit_is_atomic_with_the_action():
    a, b, c = owners(3); clear_audit()
    me, ghost = a["user_id"], "00000000-0000-0000-0000-000000000000"
    for sql, args in (("select public.owner_unlock(%s,%s)", (me, ghost)),                                   # unknown target
                      ("select public.owner_set_pin(%s,%s,%s)", (me, b["user_id"], "bad")),                 # bad secret
                      ("select public.owner_set_active(%s,%s,null)", (me, b["user_id"])),
                      ("select public.owner_create(%s,%s,%s)", (me, b["username"], osec(b["username"], "1"))),   # duplicate
                      ("select public.owner_create(%s,%s,%s)", (me, "Bad Name", osec("x" * 8, "1")))):
        try:
            q(sql, args, role="service_role")
        except psycopg2.Error:
            pass
        else:
            raise AssertionError(sql)
    assert audit() == []                                                 # raised errors roll everything back, including the audit row
    d("select public.owner_set_active(%s,%s,false)", (me, c["user_id"]))                               # 3 -> 2 ok
    assert d("select public.owner_set_active(%s,%s,false)", (me, b["user_id"])) == DENIED_MIN          # denial is committed + audited
    assert [x["action"] for x in audit()] == ["deactivate", "denied_minimum"]
    cn = tps.CLUSTER.connect(autocommit=False); cur = cn.cursor()                                    # rollback removes the row too
    cur.execute("set role service_role")
    cur.execute("select public.owner_unlock(%s,%s)", (me, b["user_id"]))
    cur.execute("reset role"); cur.execute("select count(*) from public.owner_audit_log where action='unlock'")
    assert cur.fetchone()[0] == 1
    cn.rollback(); cn.close()
    assert audit(action="unlock") == []


def test_audit_log_is_append_only_for_every_role_and_unreadable_secrets_are_never_logged():
    a, b = owners(2)
    q("select public.owner_set_pin(%s,%s,%s)", (a["user_id"], b["user_id"], osec(b["username"], "654987")), role="service_role")
    assert audit()
    for sql in ("update public.owner_audit_log set action='unlock'", "delete from public.owner_audit_log",
                "truncate public.owner_audit_log"):
        expect_error(sql, contains="append-only")                                  # even the table owner / postgres
        expect_error(sql, role="service_role", contains="permission denied")
        for role in ("anon", "authenticated"):
            expect_error(sql, role=role, contains="permission denied")
    for role in ("service_role", "anon", "authenticated"):
        expect_error("insert into public.owner_audit_log(action,source,target_user_id,target_username) values ('unlock','app',gen_random_uuid(),'forged_user1')",
                     role=role, contains="permission denied")
        expect_error("select public.owner_audit('unlock','app',null,gen_random_uuid(),'forged_user1')", role=role, contains="permission denied")
        expect_error("select nextval('public.owner_audit_log_id_seq')", role=role, contains="permission denied")
    for role in ("anon", "authenticated"):
        expect_error("select * from public.owner_audit_log", role=role, contains="permission denied")
    assert len(q("select * from public.owner_audit_log", role="service_role")) >= 1                    # read-only for the app role
    privs = {r["privilege_type"] for r in q("select privilege_type from information_schema.role_table_grants "
                                            "where table_name='owner_audit_log' and grantee='service_role'")}
    assert privs == {"SELECT"}, privs
    assert q("select grantee from information_schema.role_table_grants where table_name='owner_audit_log' "
             "and grantee in ('anon','authenticated','PUBLIC')") == []
    assert q("select relrowsecurity r from pg_class where relname='owner_audit_log'")[0]["r"] is True
    assert q("select count(*) c from pg_policies where tablename='owner_audit_log'")[0]["c"] == 0
    expect_error("insert into public.owner_audit_log(action,source,target_user_id,target_username) values ('hack','app',gen_random_uuid(),'x')",
                 contains="violates check constraint")
    expect_error("insert into public.owner_audit_log(action,source,target_user_id,target_username) values ('unlock','web',gen_random_uuid(),'x')",
                 contains="violates check constraint")
    dump = subprocess.run(["pg_dump", "-h", tps.CLUSTER.tmp, "-p", PORT, "-U", "postgres", "--data-only", "-t", "public.owner_audit_log", "postgres"],
                          capture_output=True, text=True, env={**os.environ, "PATH": tps.CLUSTER.bin + os.pathsep + os.environ["PATH"]})
    assert dump.returncode == 0 and osec(b["username"], "654987") not in dump.stdout and "$2a$" not in dump.stdout


# ----------------------------------------------------------------------
# auto_lock events, denied_* events, growth bounds, retention
# ----------------------------------------------------------------------
def test_auto_lock_levels_5min_30min_12h_and_row_content():
    a, _ = owners(2); clear_audit()
    u, uid = a["username"], a["user_id"]
    for n in range(1, 16):
        r = login(u, "222224")
        if n < 5:
            assert r["status"] == "invalid" and audit() == []
        else:
            assert r["status"] == "locked"
            expire_lock(u)
    rows = audit()
    assert [x["action"] for x in rows] == ["auto_lock"] * 11            # failures 5..15, one row each
    assert [x["detail"]["level"] for x in rows] == ["5min"] * 5 + ["30min"] * 5 + ["12h"]
    assert [x["detail"]["failed_streak"] for x in rows] == list(range(5, 16))
    assert rows[-1]["detail"]["window_failures"] == 15 and set(rows[-1]["detail"]) == {"level", "failed_streak", "window_failures", "locked_until"}
    assert all(x["source"] == "app" and x["actor_user_id"] is None and str(x["target_user_id"]) == uid
               and x["target_username"] == u for x in rows)


def test_auto_lock_rows_cannot_be_inflated_by_hammering_locked_unknown_or_malformed_logins():
    a, _ = owners(2); clear_audit()
    u = a["username"]
    for _ in range(5):
        login(u, "333335")
    assert len(audit(action="auto_lock")) == 1
    for _ in range(60):                                                  # attempts while locked: not verified, not counted, not logged
        login(u, "333335"); login(u, a["pin"])
    for i in range(30):                                                  # unknown / malformed usernames never write
        login_raw(f"ghost_user_{i:03d}", osec(f"ghost_user_{i:03d}", "333335"))
        login_raw("x", "y"); login_raw(u.upper(), osec(u, "1"))
    assert [x["action"] for x in audit()] == ["auto_lock"]


def test_concurrent_wrong_guesses_write_exactly_one_auto_lock_row():
    a, _ = owners(2); clear_audit()
    u = a["username"]
    errors = []

    def attempt():
        try:
            c = tps.CLUSTER.connect(); cur = c.cursor()
            cur.execute("select public.owner_login(%s,%s)", (u, osec(u, "444446"))); cur.fetchone(); c.close()
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))

    ts = [threading.Thread(target=attempt) for _ in range(30)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert not errors and len(audit(action="auto_lock")) == 1 and len(audit()) == 1


def test_denied_events_are_recorded_with_reason_actor_target_and_only_fixed_vocabulary():
    a, b, c = owners(3); clear_audit()
    ghost = "00000000-0000-0000-0000-000000000000"
    d("select public.owner_unlock(%s,%s)", (a["user_id"], a["user_id"]))
    d("select public.owner_set_pin(%s,%s,%s)", (a["user_id"], a["user_id"], osec(a["username"], "654987")))
    d("select public.owner_set_active(%s,%s,false)", (a["user_id"], a["user_id"]))
    d("select public.owner_set_active(%s,%s,false)", (a["user_id"], c["user_id"]))                 # ok: 3 -> 2
    d("select public.owner_set_active(%s,%s,false)", (a["user_id"], b["user_id"]))                 # denied: minimum
    d("select public.owner_unlock(%s,%s)", (ghost, b["user_id"]))                                  # denied: unknown actor, real target
    d("select public.owner_create(%s,%s,%s)", (ghost, "intruder_001", osec("intruder_001", "1")))   # denied: unknown actor, no target
    rows = audit()
    got = [(x["action"], x["detail"]["reason"] if x["detail"] and "reason" in x["detail"] else None) for x in rows]
    assert got == [("denied_self", "self_unlock"), ("denied_self", "self_pin_reset"), ("denied_self", "self_deactivate"),
                   ("deactivate", None), ("denied_minimum", "minimum"), ("denied_actor", "actor"), ("denied_actor", "actor")], got
    r = rows[4]
    assert (str(r["actor_user_id"]), str(r["target_user_id"]), r["target_username"], r["source"]) == (a["user_id"], b["user_id"], b["username"], "app")
    r = rows[5]
    assert (str(r["actor_user_id"]), str(r["target_user_id"]), r["target_username"]) == (ghost, b["user_id"], b["username"])
    r = rows[6]
    assert (str(r["actor_user_id"]), r["target_user_id"], r["target_username"]) == (ghost, None, None)
    assert q("select count(*) c from public.owner_accounts where username='intruder_001'")[0]["c"] == 0
    assert all(set(x["detail"] or {}) <= {"reason"} for x in rows if x["action"].startswith("denied_"))


def test_denied_events_are_deduplicated_per_actor_target_and_capped_per_hour_with_one_marker():
    a, b, c = owners(3); clear_audit()
    for _ in range(25):                                                  # same denial repeated: one row
        assert d("select public.owner_unlock(%s,%s)", (a["user_id"], a["user_id"])) == DENIED_SELF
    assert len(audit(action="denied_self")) == 1
    clear_audit()
    cn = tps.CLUSTER.connect(); cur = cn.cursor(); cur.execute("set role service_role")
    for i in range(140):                                                 # varied actors dodge the dedupe, not the global cap
        cur.execute("select public.owner_unlock(gen_random_uuid(), %s)", (b["user_id"],))
        assert cur.fetchone()[0] == DENIED_ACTOR                         # the DENIAL itself is never throttled
    cn.close()
    assert len(audit(action="denied_actor")) == 100 and len(audit(action="audit_throttled")) == 1
    marker = audit(action="audit_throttled")[0]
    assert marker["detail"] == {"limit_per_hour": 100} and marker["target_user_id"] is None
    # real administrative events are never starved by denied-event flooding
    new = uname()
    assert d("select public.owner_create(%s,%s,%s)", (a["user_id"], new, osec(new, "246802")))["status"] == "ok"
    assert d("select public.owner_unlock(%s,%s)", (a["user_id"], b["user_id"])) == {"status": "ok"}
    assert [x["action"] for x in audit()][-2:] == ["create", "unlock"] and len(audit(action="denied_actor")) == 100
    assert len(audit()) == 100 + 1 + 2


def test_audit_log_has_the_lookup_index_used_by_the_throttle():
    idx = q("select indexdef from pg_indexes where tablename='owner_audit_log' and indexname='owner_audit_log_action_at_idx'")
    assert idx and "(action, at DESC)" in idx[0]["indexdef"], idx


def _insert_old(cur, age_days, who):
    cur.execute("insert into public.owner_audit_log(action, source, target_user_id, target_username, at) "
                "values ('unlock','app',gen_random_uuid(),%s, now() - %s * interval '1 day')", (who, age_days))


def test_prune_is_postgres_only_floors_at_365_days_writes_a_marker_and_keeps_append_only_otherwise():
    owners(2); clear_audit()
    c = tps.conn(); cur = c.cursor()
    cur.execute("alter table public.owner_audit_log disable trigger user")          # test-only back-dating
    for age, who in ((400, "old_user_01"), (401, "old_user_02"), (402, "old_user_03"), (370, "mid_user_01"), (100, "new_user_01")):
        _insert_old(cur, age, who)
    cur.execute("alter table public.owner_audit_log enable trigger user")
    for role in RPC_ROLES:
        expect_error("select public.owner_audit_prune(now() - interval '2 years')", role=role, contains="permission denied")
    for bad in ("now() - interval '364 days'", "now()", "now() + interval '1 day'", "null"):
        expect_error(f"select public.owner_audit_prune({bad})", contains="never pruned")
    assert len(audit()) == 5
    n = q("select public.owner_audit_prune(now() - interval '380 days') as n")[0]["n"]
    assert n == 3 and sorted(x["target_username"] for x in audit(action="unlock")) == ["mid_user_01", "new_user_01"]
    marker = audit(action="audit_pruned")
    assert len(marker) == 1 and marker[0]["source"] == "break_glass" and marker[0]["detail"]["deleted"] == 3
    assert marker[0]["actor_user_id"] is None and marker[0]["target_user_id"] is None
    # the switch alone cannot delete recent rows, UPDATE / TRUNCATE stay blocked, and the switch is off afterwards
    c2 = tps.CLUSTER.connect(); cur2 = c2.cursor()
    assert (cur2.execute("select current_setting('onbie.audit_prune', true)") or cur2.fetchone()[0]) in (None, "", "off")
    cur2.execute("set onbie.audit_prune = 'on'")
    for sql in ("delete from public.owner_audit_log where target_username='new_user_01'",
                "delete from public.owner_audit_log where at > now() - interval '300 days'",
                "update public.owner_audit_log set action='unlock'", "truncate public.owner_audit_log"):
        try:
            cur2.execute(sql)
        except psycopg2.Error as e:
            assert "append-only" in str(e), (sql, str(e))
        else:
            raise AssertionError(sql)
    c2.close()
    expect_error("delete from public.owner_audit_log where target_username='mid_user_01'", contains="append-only")   # no switch: refused even when old
    assert len(audit(action="unlock")) == 2
    assert q("select public.owner_audit_prune(now() - interval '366 days') as n")[0]["n"] == 1                    # mid_user_01 (370 d)
    assert [x["target_username"] for x in audit(action="unlock")] == ["new_user_01"] and len(audit(action="audit_pruned")) == 2
    c.close()


# ----------------------------------------------------------------------
# Privileges and RLS
# ----------------------------------------------------------------------
def _can_exec(role, sig):
    return q("select has_function_privilege(%s, %s, 'execute') ok", (role, "public." + sig))[0]["ok"]


def test_function_privileges_service_role_gets_only_the_five_app_functions():
    for sig in SERVICE_FUNCS:
        assert _can_exec("service_role", sig), sig
    for sig in POSTGRES_ONLY_FUNCS + INTERNAL_FUNCS:
        assert not _can_exec("service_role", sig), sig
    for role in ("anon", "authenticated"):
        for sig in SERVICE_FUNCS + POSTGRES_ONLY_FUNCS + INTERNAL_FUNCS:
            assert not _can_exec(role, sig), (role, sig)
    public_grants = q("select p.proname from pg_proc p, aclexplode(p.proacl) a where p.pronamespace='public'::regnamespace "
                      "and p.proname like 'owner\\_%' and a.grantee = 0")
    assert public_grants == [], public_grants                            # nothing granted to PUBLIC


def test_postgres_only_functions_reject_the_app_and_public_roles_for_real():
    a, b = owners(2)
    for role in RPC_ROLES:
        expect_error("select public.owner_bootstrap(%s,%s)", ("brand_new_1", osec("brand_new_1", "1")), role=role, contains="permission denied")
        expect_error("select public.owner_break_glass_unlock(%s)", (a["username"],), role=role, contains="permission denied")
        expect_error("select public.owner_break_glass_reset_pin(%s,%s)", (a["username"], osec(a["username"], "1")), role=role, contains="permission denied")
        expect_error("select public.owner_break_glass_set_active(%s,false)", (a["username"],), role=role, contains="permission denied")
        expect_error("select public.owner_break_glass_link_auth(%s,null)", (a["username"],), role=role, contains="permission denied")
        expect_error("select public.owner_actor_is_active(%s)", (a["user_id"],), role=role, contains="permission denied")
        expect_error("select public.owner_audit_denied('denied_actor',null,null,'x')", role=role, contains="permission denied")
        expect_error("select public.owner_audit_prune(now() - interval '2 years')", role=role, contains="permission denied")
    for role in ("anon", "authenticated"):
        expect_error("select public.owner_login(%s,%s)", (a["username"], osec(a["username"], a["pin"])), role=role, contains="permission denied")
        expect_error("select public.owner_unlock(%s,%s)", (a["user_id"], b["user_id"]), role=role, contains="permission denied")
        expect_error("select public.owner_create(%s,%s,%s)", (a["user_id"], "intruder_01", osec("intruder_01", "1")), role=role, contains="permission denied")
    assert q("select count(*) c from public.owner_accounts")[0]["c"] == 2


def test_table_privileges_rls_and_no_pin_hash_for_the_app_role():
    a, b = owners(2)
    assert q("select relrowsecurity r from pg_class where relname='owner_accounts'")[0]["r"] is True
    assert q("select count(*) c from pg_policies where tablename='owner_accounts'")[0]["c"] == 0
    cols = q("select column_name, privilege_type from information_schema.column_privileges "
             "where table_schema='public' and table_name='owner_accounts' and grantee='service_role'")
    assert {c["privilege_type"] for c in cols} == {"SELECT"}
    assert "pin_hash" not in {c["column_name"] for c in cols} and len({c["column_name"] for c in cols}) == 13
    assert q("select grantee from information_schema.role_table_grants where table_name='owner_accounts' "
             "and grantee in ('anon','authenticated','PUBLIC','service_role')") == []
    expect_error("select pin_hash from public.owner_accounts", role="service_role", contains="permission denied")
    expect_error("select * from public.owner_accounts", role="service_role", contains="permission denied")
    expect_error("update public.owner_accounts set is_active=false", role="service_role", contains="permission denied")
    expect_error("insert into public.owner_accounts(username,pin_hash) values ('hacker_001','x')", role="service_role", contains="permission denied")
    expect_error("delete from public.owner_accounts", role="service_role", contains="permission denied")
    for role in ("anon", "authenticated"):
        expect_error("select * from public.owner_accounts", role=role, contains="permission denied")
        expect_error("select username from public.owner_accounts", role=role, contains="permission denied")
    rows = q("select user_id, username, is_active, session_epoch, locked_until, auth_user_id from public.owner_accounts "
             "where username=%s", (a["username"],), role="service_role")
    assert rows[0]["username"] == a["username"]
    r = q("select public.owner_login(%s,%s) as r", (a["username"], osec(a["username"], a["pin"])), role="service_role")[0]["r"]
    assert r["status"] == "ok"                                           # the app role works only through the functions


def test_all_new_functions_pin_the_search_path_and_definers_are_security_definer():
    rows = q("select p.proname, p.prosecdef, p.proconfig::text cfg from pg_proc p "
             "where p.pronamespace='public'::regnamespace and p.proname like 'owner\\_%'")
    names = {r["proname"] for r in rows}
    assert names == {"owner_login", "owner_create", "owner_set_pin", "owner_set_active", "owner_unlock", "owner_bootstrap",
                     "owner_break_glass_reset_pin", "owner_break_glass_unlock", "owner_break_glass_set_active",
                     "owner_break_glass_link_auth", "owner_actor_is_active", "owner_guard_changes",
                     "owner_audit", "owner_audit_guard", "owner_audit_denied", "owner_audit_prune"}, names
    for r in rows:
        assert r["cfg"] == "{\"search_path=pg_catalog, pg_temp\"}", (r["proname"], r["cfg"])      # no public, no extensions
        assert r["prosecdef"] is (r["proname"] not in ("owner_guard_changes", "owner_audit_guard")), r["proname"]


def test_file_has_no_destructive_statements_and_never_references_packer_objects():
    import re
    code = "\n".join(l.split("--")[0] for l in OWNER_SQL.splitlines())
    m = re.search(r"create or replace function public\.owner_audit_prune\(.*?\nend \$\$;", code, re.S)
    assert m and len(re.findall(r"\bdelete\s+from\b", code, re.I)) == 1 and re.search(r"\bdelete\s+from\b", m.group(0), re.I)   # the ONLY delete is the prune function's
    code = code.replace(m.group(0), "")
    assert not re.search(r"\b(drop\s+table|drop\s+column|drop\s+function|drop\s+schema|delete\s+from|truncate\s+table)\b", code, re.I)
    assert "packer_" not in code and "profiles" not in code
    assert "gen_salt('bf', 12)" in code and "gen_salt('bf', 10)" not in code
    assert not re.search(r"(?<![\w.])(crypt|gen_salt)\(", code), "pgcrypto must be called schema-qualified"
    assert "extensions.crypt(" in code and "extensions.gen_salt(" in code
    assert "owner_assert_actor" not in code and "actor is not an active owner" not in code
    assert "owner_minimum_met" not in code and "search_path = pg_catalog, public" not in code


# ----------------------------------------------------------------------
def _collect():
    return [(n, f) for n, f in globals().items() if n.startswith("test_") and callable(f)]


if __name__ == "__main__":
    if psycopg2 is None:
        print("SKIPPED: psycopg2 not installed"); sys.exit(0)
    tps.PORT = PORT
    try:
        tps.CLUSTER = tps.Cluster()
        c = tps.CLUSTER.connect(); cur = c.cursor()
        cur.execute(tps.BOOTSTRAP); cur.execute(AUTH_SQL); cur.execute(OWNER_SQL); c.close()
    except Exception as e:  # noqa: BLE001
        print(f"SKIPPED: cannot start a local PostgreSQL ({type(e).__name__}: {e})"); sys.exit(0)
    failed = []
    try:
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
    finally:
        tps.CLUSTER.stop()
    sys.exit(1 if failed else 0)
