"""
REAL-Postgres tests for supabase_owner_totp_setup.sql (registered TOTP factor +
one-time recovery codes). Throwaway local PostgreSQL cluster only; it never
touches Supabase. Same approach as test_owner_sql.py (whose helpers it reuses).

    python3 test_owner_totp_sql.py
"""
import hashlib
import hmac
import os
import re
import sys
import threading
import time
import uuid

REPO = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO)
import test_packer_sql as tps  # noqa: E402
import test_owner_sql as tos  # noqa: E402

TOTP_SQL = open(os.path.join(REPO, "supabase_owner_totp_setup.sql")).read()
PORT = "55443"
q, d, row, audit, clear_audit, osec = tos.q, tos.d, tos.row, tos.audit, tos.clear_audit, tos.osec
expect_error = tps.expect_error
psycopg2 = tps.psycopg2
BODY = "ABCDEFGHJKLMNPQR"

NEW_FUNCS = ["owner_totp_register(uuid,uuid)", "owner_totp_enrollment_open(uuid)", "owner_totp_reset(uuid,uuid)",
             "owner_recovery_generate(uuid,text[])", "owner_recovery_consume(uuid,integer,text)"]
BREAK_GLASS = ["owner_break_glass_set_totp_factor(text,uuid)", "owner_break_glass_open_totp_enrollment(text,integer)"]


def fresh():
    c = tps.conn(); cur = c.cursor()
    cur.execute("alter table public.owner_accounts disable trigger user")
    cur.execute("truncate public.owner_recovery_codes, public.owner_accounts")
    cur.execute("alter table public.owner_accounts enable trigger user")
    c.close()


tos.fresh = fresh            # tos.owners() must truncate the referencing table too


def rsec(owner_id, slot, body=BODY, pepper=tos.OWNER_PEPPER):
    return hmac.new(pepper.encode(), f"onbie-owner-recovery-v1:{owner_id}:{slot}:{body}".encode(), hashlib.sha256).hexdigest()


def secrets_for(owner_id, tag=""):
    return [rsec(owner_id, i, BODY[:-1] + chr(65 + i) + tag) for i in range(1, 11)]


def linked_owners(count=2):
    """active owners, each linked to a (fake) Supabase Auth user."""
    out = tos.owners(count)
    for o in out:
        au = str(uuid.uuid4())
        c = tps.conn(); cur = c.cursor()
        cur.execute("insert into auth.users(id) values (%s)", (au,))
        c.close()
        q("select public.owner_break_glass_link_auth(%s,%s)", (o["username"], au))
        o["auth_user_id"] = au
    return out


def register(o, factor=None):
    factor = factor or str(uuid.uuid4())
    r = d("select public.owner_totp_register(%s,%s)", (o["user_id"], factor))
    o["factor"] = factor
    return r


def open_window(o, minutes=30):
    """The controlled bootstrap: the OPERATOR opens the enrolment window (postgres only)."""
    q("select public.owner_break_glass_open_totp_enrollment(%s,%s)", (o["username"], minutes))


def enrolled(count=2):
    out = linked_owners(count)
    for o in out:
        open_window(o)
        assert register(o) == {"status": "ok"}
    return out


def generate(o, tag=""):
    sec = secrets_for(o["user_id"], tag)
    assert d("select public.owner_recovery_generate(%s,%s)", (o["user_id"], sec)) == {"status": "ok"}
    return sec


def consume(o, slot, secret):
    return d("select public.owner_recovery_consume(%s,%s,%s)", (o["user_id"], slot, secret))


def expire_recovery_lock(o):
    q("update public.owner_accounts set recovery_locked_until = now() - interval '1 second' where user_id=%s", (o["user_id"],))


# ======================================================================
# A. Loading, privileges, structure
# ======================================================================
def test_migration_is_idempotent_and_changes_no_existing_function_except_the_audit_cap():
    def defs(cur):
        cur.execute("select p.proname, pg_get_functiondef(p.oid), p.proacl::text from pg_proc p "
                    "where p.pronamespace='public'::regnamespace and (p.proname like 'owner\\_%' or p.proname like 'packer\\_%') order by 1")
        return {r[0]: (r[1], r[2]) for r in cur.fetchall()}
    c = tos.conn_to("postgres"); cur = c.cursor()
    cur.execute("drop database if exists totpcmp"); cur.execute("create database totpcmp"); c.close()
    c = tos.conn_to("totpcmp"); cur = c.cursor()
    cur.execute(tps.BOOTSTRAP.replace("create role anon nologin; create role authenticated nologin; create role service_role nologin bypassrls;", ""))
    cur.execute(tos.AUTH_SQL); cur.execute(tos.OWNER_SQL)
    before = defs(cur)
    cur.execute(TOTP_SQL); cur.execute(TOTP_SQL)                                  # twice: idempotent
    after = defs(cur)
    changed = {n for n in before if before[n] != after[n]}
    assert changed == {"owner_audit_denied"}, changed                              # everything else byte-identical (PACKER included)
    assert {"owner_totp_register", "owner_totp_reset", "owner_recovery_generate", "owner_recovery_consume",
            "owner_break_glass_set_totp_factor", "owner_totp_enrollment_open",
            "owner_break_glass_open_totp_enrollment"} <= set(after) - set(before)
    c.close()


def test_new_functions_are_service_role_only_and_break_glass_is_postgres_only():
    for fn in NEW_FUNCS:
        for role in ("anon", "authenticated"):
            assert not q("select has_function_privilege(%s, %s, 'execute') h", (role, "public." + fn))[0]["h"], (fn, role)
        assert q("select has_function_privilege('service_role', %s, 'execute') h", ("public." + fn,))[0]["h"], fn
    for fn in BREAK_GLASS:
        for role in ("anon", "authenticated", "service_role"):
            assert not q("select has_function_privilege(%s, %s, 'execute') h", (role, "public." + fn))[0]["h"], (fn, role)
    for fn in ("owner_audit_denied(text,uuid,uuid,text)",):
        assert not q("select has_function_privilege('service_role', %s, 'execute') h", ("public." + fn,))[0]["h"]
    for fn in NEW_FUNCS + BREAK_GLASS:                                                # PUBLIC (everyone) has no EXECUTE either
        assert not q("select has_function_privilege('public', %s, 'execute') h", ("public." + fn,))[0]["h"], fn


def test_all_new_functions_are_security_definer_with_a_pinned_search_path():
    rows = q("select proname, prosecdef, proconfig::text cfg from pg_proc where pronamespace='public'::regnamespace "
             "and proname in ('owner_totp_register','owner_totp_reset','owner_recovery_generate','owner_recovery_consume',"
             "'owner_break_glass_set_totp_factor','owner_audit_denied')")
    assert len(rows) == 6
    for r in rows:
        assert r["prosecdef"] and "search_path=pg_catalog, pg_temp" in r["cfg"], r
    for r in q("select pg_get_functiondef(oid) d from pg_proc where pronamespace='public'::regnamespace and proname in "
               "('owner_recovery_generate','owner_recovery_consume')"):
        assert "extensions.crypt(" in r["d"] and not re.search(r"(?<!extensions\.)\bcrypt\(", r["d"])


def test_table_and_column_privileges():
    for role in ("anon", "authenticated"):
        expect_error("select * from public.owner_recovery_codes", role=role, contains="permission denied")
        expect_error("select totp_factor_id from public.owner_accounts", role=role, contains="permission denied")
    expect_error("select code_hash from public.owner_recovery_codes", role="service_role", contains="permission denied")
    expect_error("select * from public.owner_recovery_codes", role="service_role", contains="permission denied")
    q("select owner_id, slot, created_at, used_at from public.owner_recovery_codes", role="service_role")
    for sql in ("insert into public.owner_recovery_codes(owner_id,slot,code_hash) values (gen_random_uuid(),1,'x')",
                "update public.owner_recovery_codes set used_at = now()", "delete from public.owner_recovery_codes",
                "update public.owner_accounts set totp_factor_id = gen_random_uuid()",
                "update public.owner_accounts set recovery_failed_streak = 0"):
        expect_error(sql, role="service_role", contains="permission denied")
    q("select totp_factor_id, totp_enrolled_at, totp_registration_until, recovery_locked_until from public.owner_accounts", role="service_role")
    expect_error("select recovery_failed_streak from public.owner_accounts", role="service_role", contains="permission denied")
    expect_error("select pin_hash from public.owner_accounts", role="service_role", contains="permission denied")


def test_factor_id_is_unique_across_owners():
    a, b = linked_owners(2)
    open_window(a); open_window(b)
    f = str(uuid.uuid4())
    assert register(a, f) == {"status": "ok"}
    assert register(b, f) == {"status": "denied", "reason": "factor_in_use"}
    assert row(b["username"])["totp_factor_id"] is None
    expect_error("update public.owner_accounts set totp_factor_id=%s where username=%s", (f, b["username"]), contains="duplicate key")


# ======================================================================
# B. Registration (never silently replaces)
# ======================================================================
def test_first_registration_works_and_is_audited_without_secrets():
    a, b = linked_owners(2)
    open_window(a)
    clear_audit()
    f = str(uuid.uuid4())
    assert register(a, f) == {"status": "ok"}
    r = row(a["username"])
    assert str(r["totp_factor_id"]) == f and r["totp_enrolled_at"] is not None and r["totp_registration_until"] is None
    ev = audit(action="totp_registered")
    assert len(ev) == 1 and str(ev[0]["actor_user_id"]) == a["user_id"] == str(ev[0]["target_user_id"]) and ev[0]["source"] == "app"


def test_a_registered_factor_can_never_be_overwritten_by_register():
    a, b = enrolled(2)
    first = a["factor"]
    clear_audit()
    for _ in range(3):
        assert d("select public.owner_totp_register(%s,%s)", (a["user_id"], str(uuid.uuid4()))) == {"status": "denied", "reason": "exists"}
    assert str(row(a["username"])["totp_factor_id"]) == first
    assert d("select public.owner_totp_register(%s,%s)", (a["user_id"], first)) == {"status": "denied", "reason": "exists"}
    assert len(audit(action="denied_totp")) == 1                                   # the same denial is throttled (1 per 10 min)


def test_registration_requires_an_active_linked_owner_and_valid_arguments():
    a, b = tos.owners(2)                                                           # NOT linked
    assert d("select public.owner_totp_register(%s,%s)", (a["user_id"], str(uuid.uuid4()))) == {"status": "denied", "reason": "no_auth_link"}
    a, b, c = linked_owners(3)                                                      # 3 owners: deactivating one keeps the minimum of 2
    open_window(b)
    q("update public.owner_accounts set is_active=false where user_id=%s", (b["user_id"],))
    assert register(b) == {"status": "denied", "reason": "inactive"}
    assert row(b["username"])["totp_factor_id"] is None
    expect_error("select public.owner_totp_register(%s,%s)", (str(uuid.uuid4()), str(uuid.uuid4())), role="service_role", contains="owner not found")
    open_window(a)
    expect_error("select public.owner_totp_register(null,%s)", (str(uuid.uuid4()),), role="service_role", contains="required")
    expect_error("select public.owner_totp_register(%s,null)", (a["user_id"],), role="service_role", contains="required")


def test_an_enrolled_owner_without_a_factor_may_not_register_unless_the_window_is_open():
    a, b = enrolled(2)
    q("select public.owner_break_glass_set_totp_factor(%s, null)", (a["username"],))            # cleared by break-glass: no window
    assert register(a) == {"status": "denied", "reason": "window"}
    assert row(a["username"])["totp_factor_id"] is None
    assert d("select public.owner_totp_reset(%s,%s)", (b["user_id"], a["user_id"])) == {"status": "ok"}   # opens the window
    assert register(a) == {"status": "ok"}
    q("update public.owner_accounts set totp_factor_id=null, totp_registration_until = now() - interval '1 second' where user_id=%s", (a["user_id"],))
    assert register(a) == {"status": "denied", "reason": "window"}                  # window expired


# ======================================================================
# B0. Prerequisite guard (REAL, separate throwaway cluster: needs a database WITHOUT owner_pin_setup)
# ======================================================================
def test_running_the_totp_migration_before_the_owner_pin_migration_fails_with_a_clear_atomic_error():
    main_port = tps.PORT
    tps.PORT = "55447"
    other = None
    try:
        other = tps.Cluster()
        c = other.connect(); c.cursor().execute(tps.BOOTSTRAP)
        c.cursor().execute(open(os.path.join(REPO, "supabase_auth_setup.sql")).read()); c.close()
        c = other.connect(); cur = c.cursor()
        try:
            cur.execute(TOTP_SQL)
            raise AssertionError("expected the prerequisite guard to refuse")
        except psycopg2.Error as e:
            assert "PREREQUISITE MISSING" in str(e) and "supabase_owner_pin_setup.sql" in str(e)
        cur.execute("select to_regclass('public.owner_recovery_codes') is null as clean")
        assert cur.fetchone()[0] is True                                             # nothing was half-applied
        cur.execute(open(os.path.join(REPO, "supabase_owner_pin_setup.sql")).read())
        cur.execute(TOTP_SQL)                                                         # in the documented order it works
        c.close()
    finally:
        if other is not None:
            other.stop()
        tps.PORT = main_port


# ======================================================================
# B2. Controlled bootstrap: NO first-time self-enrolment
# ======================================================================
def test_unauthorized_first_factor_enrollment_is_refused_and_leaves_the_account_untouched():
    a, b = linked_owners(2)                                                          # never enrolled, no window
    clear_audit()
    for _ in range(3):
        assert register(a) == {"status": "denied", "reason": "window"}
    r = row(a["username"])
    assert r["totp_factor_id"] is None and r["totp_enrolled_at"] is None and r["totp_registration_until"] is None
    assert len(audit(action="denied_totp")) == 1 and not audit(action="totp_registered")
    assert q("select public.owner_totp_enrollment_open(%s) o", (a["user_id"],))[0]["o"] is False


def test_service_role_cannot_open_a_window_or_edit_the_columns_itself():
    a, b = linked_owners(2)
    expect_error("select public.owner_break_glass_open_totp_enrollment(%s,30)", (a["username"],), role="service_role", contains="permission denied")
    expect_error("select public.owner_break_glass_open_totp_enrollment(%s,30)", (a["username"],), role="authenticated", contains="permission denied")
    expect_error("update public.owner_accounts set totp_registration_until = now() + interval '1 hour' where user_id=%s", (a["user_id"],), role="service_role", contains="permission denied")
    expect_error("update public.owner_accounts set totp_factor_id = %s where user_id=%s", (str(uuid.uuid4()), a["user_id"]), role="service_role", contains="permission denied")
    assert register(a) == {"status": "denied", "reason": "window"}


def test_first_factor_bootstrap_opens_a_bounded_window_registers_once_and_closes():
    a, b = linked_owners(2)
    epoch = row(a["username"])["session_epoch"]
    clear_audit()
    q("select public.owner_break_glass_open_totp_enrollment(%s, 30)", (a["username"],))
    r = row(a["username"])
    assert r["totp_factor_id"] is None and r["session_epoch"] == epoch + 1               # nothing registered; old sessions die
    left = q("select extract(epoch from totp_registration_until - now()) s from public.owner_accounts where user_id=%s", (a["user_id"],))[0]["s"]
    assert 29 * 60 <= float(left) <= 30 * 60
    assert q("select public.owner_totp_enrollment_open(%s) o", (a["user_id"],))[0]["o"] is True
    ev = audit(action="break_glass_totp_window")
    assert len(ev) == 1 and ev[0]["source"] == "break_glass" and ev[0]["detail"] == {"minutes": 30} and ev[0]["actor_user_id"] is None
    f = str(uuid.uuid4())
    assert register(a, f) == {"status": "ok"}
    r = row(a["username"])
    assert str(r["totp_factor_id"]) == f and r["totp_registration_until"] is None        # window consumed
    assert q("select public.owner_totp_enrollment_open(%s) o", (a["user_id"],))[0]["o"] is False
    assert register(a) == {"status": "denied", "reason": "exists"}                       # cannot claim twice
    assert [e["source"] for e in audit(action="totp_registered")] == ["app"]


def test_bootstrap_window_is_bounded_validated_and_refuses_unsafe_targets():
    a, b = linked_owners(2)
    for bad in (0, 4, 61, 100000):
        expect_error("select public.owner_break_glass_open_totp_enrollment(%s,%s)", (a["username"], bad), contains="between 5 and 60")
    expect_error("select public.owner_break_glass_open_totp_enrollment(%s,null)", (a["username"],), contains="between 5 and 60")
    expect_error("select public.owner_break_glass_open_totp_enrollment('nobody_here_1',30)", contains="owner not found")
    q("select public.owner_break_glass_open_totp_enrollment(%s, 5)", (a["username"],))   # default arg also works
    q("select public.owner_break_glass_open_totp_enrollment(%s)", (a["username"],))
    a, b, c = linked_owners(3)
    q("update public.owner_accounts set auth_user_id = null where user_id=%s", (c["user_id"],))   # not linked to Supabase Auth
    expect_error("select public.owner_break_glass_open_totp_enrollment(%s,30)", (c["username"],), contains="no linked Supabase Auth user")
    open_window(a)
    register(a)
    expect_error("select public.owner_break_glass_open_totp_enrollment(%s,30)", (a["username"],), contains="already has a registered factor")
    assert row(a["username"])["totp_factor_id"] is not None


def test_an_expired_bootstrap_window_closes_and_enrollment_open_is_false():
    a, b = linked_owners(2)
    open_window(a)
    q("update public.owner_accounts set totp_registration_until = now() - interval '1 second' where user_id=%s", (a["user_id"],))
    assert q("select public.owner_totp_enrollment_open(%s) o", (a["user_id"],))[0]["o"] is False
    assert register(a) == {"status": "denied", "reason": "window"}
    assert q("select public.owner_totp_enrollment_open(%s) o", (str(uuid.uuid4()),))[0]["o"] is False     # unknown owner


def test_window_does_not_let_a_registered_factor_be_replaced():
    a, b = enrolled(2)
    q("update public.owner_accounts set totp_registration_until = now() + interval '10 minutes' where user_id=%s", (a["user_id"],))   # (postgres) forced
    assert register(a) == {"status": "denied", "reason": "exists"}
    assert q("select public.owner_totp_enrollment_open(%s) o", (a["user_id"],))[0]["o"] is False


def test_factor_replacement_is_only_authorized_by_reset_by_another_owner_recovery_or_breakglass():
    a, b = enrolled(2)
    old = a["factor"]
    # 1. self cannot replace (register) and cannot reset itself
    assert register(a) == {"status": "denied", "reason": "exists"}
    assert d("select public.owner_totp_reset(%s,%s)", (a["user_id"], a["user_id"])) == {"status": "denied", "reason": "self"}
    assert str(row(a["username"])["totp_factor_id"]) == old
    # 2. an unknown / inactive actor cannot reset
    assert d("select public.owner_totp_reset(%s,%s)", (str(uuid.uuid4()), a["user_id"])) == {"status": "denied", "reason": "actor"}
    assert str(row(a["username"])["totp_factor_id"]) == old
    # 3. another active OWNER can: factor cleared, window opened, sessions ended; then the replacement registers
    assert d("select public.owner_totp_reset(%s,%s)", (b["user_id"], a["user_id"])) == {"status": "ok"}
    assert row(a["username"])["totp_factor_id"] is None
    new = str(uuid.uuid4())
    assert register(a, new) == {"status": "ok"} and str(row(a["username"])["totp_factor_id"]) == new
    assert register(a) == {"status": "denied", "reason": "exists"}                          # window consumed: no 2nd replacement
    # 4. recovery code path
    codes = generate(a)
    assert consume(a, 1, codes[0]) == {"status": "ok"}
    assert row(a["username"])["totp_factor_id"] is None and register(a) == {"status": "ok"}
    # 5. break-glass clear does NOT open a window by itself (needs the operator window call)
    q("select public.owner_break_glass_set_totp_factor(%s,null)", (a["username"],))
    assert register(a) == {"status": "denied", "reason": "window"}
    open_window(a)
    assert register(a) == {"status": "ok"}


# ======================================================================
# C. Reset by another OWNER
# ======================================================================
def test_reset_clears_factor_opens_a_15_minute_window_ends_sessions_and_removes_codes():
    a, b = enrolled(2)
    generate(a)
    q("update public.owner_accounts set recovery_failed_streak=7, recovery_locked_until=now()+interval '1 hour' where user_id=%s", (a["user_id"],))
    epoch = row(a["username"])["session_epoch"]
    clear_audit()
    assert d("select public.owner_totp_reset(%s,%s)", (b["user_id"], a["user_id"])) == {"status": "ok"}
    r = row(a["username"])
    assert r["totp_factor_id"] is None and r["session_epoch"] == epoch + 1
    assert r["recovery_failed_streak"] == 0 and r["recovery_locked_until"] is None
    left = q("select extract(epoch from totp_registration_until - now()) s from public.owner_accounts where user_id=%s", (a["user_id"],))[0]["s"]
    assert 14 * 60 < float(left) <= 15 * 60
    assert q("select count(*) c from public.owner_recovery_codes where owner_id=%s", (a["user_id"],))[0]["c"] == 0
    ev = audit(action="totp_reset")
    assert len(ev) == 1 and str(ev[0]["actor_user_id"]) == b["user_id"] and str(ev[0]["target_user_id"]) == a["user_id"]
    assert str(row(b["username"])["totp_factor_id"]) == b["factor"]               # the actor's own factor is untouched


def test_reset_refuses_self_unknown_and_inactive_actors_and_audits_them():
    a, b, c = enrolled(3)
    clear_audit()
    assert d("select public.owner_totp_reset(%s,%s)", (a["user_id"], a["user_id"])) == tos.DENIED_SELF
    assert d("select public.owner_totp_reset(%s,%s)", (str(uuid.uuid4()), a["user_id"])) == tos.DENIED_ACTOR
    q("update public.owner_accounts set is_active=false where user_id=%s", (b["user_id"],))
    assert d("select public.owner_totp_reset(%s,%s)", (b["user_id"], a["user_id"])) == tos.DENIED_ACTOR
    assert str(row(a["username"])["totp_factor_id"]) == a["factor"]
    assert {e["action"] for e in audit()} == {"denied_self", "denied_actor"}
    expect_error("select public.owner_totp_reset(%s,%s)", (a["user_id"], str(uuid.uuid4())), role="service_role", contains="owner not found")


def test_reset_does_not_touch_pin_or_login_lock_state_and_pin_reset_keeps_the_factor():
    a, b = enrolled(2)
    h = q("select pin_hash from public.owner_accounts where user_id=%s", (a["user_id"],))[0]["pin_hash"]
    d("select public.owner_totp_reset(%s,%s)", (b["user_id"], a["user_id"]))
    assert q("select pin_hash from public.owner_accounts where user_id=%s", (a["user_id"],))[0]["pin_hash"] == h
    assert tos.login(a["username"], a["pin"])["status"] == "ok"                    # login path unchanged (new session after the epoch bump)
    c, e = enrolled(2)
    assert d("select public.owner_set_pin(%s,%s,%s)", (c["user_id"], e["user_id"], osec(e["username"], "135792"))) == {"status": "ok"}
    assert str(row(e["username"])["totp_factor_id"]) == e["factor"]                # a PIN reset is not a factor replacement


# ======================================================================
# D. Recovery codes: generation
# ======================================================================
def test_generate_stores_ten_bcrypt_hashes_and_never_the_secrets():
    a, b = enrolled(2)
    clear_audit()
    sec = generate(a)
    rows = q("select slot, code_hash, used_at from public.owner_recovery_codes where owner_id=%s order by slot", (a["user_id"],))
    assert [r["slot"] for r in rows] == list(range(1, 11)) and all(r["used_at"] is None for r in rows)
    assert all(re.fullmatch(r"\$2a\$12\$[./A-Za-z0-9]{53}", r["code_hash"]) for r in rows)
    assert len({r["code_hash"] for r in rows}) == 10
    dump = str(q("select * from public.owner_recovery_codes")) + str(q("select * from public.owner_audit_log")) + str(q("select * from public.owner_accounts"))
    for s in sec:
        assert s not in dump
    ev = audit(action="recovery_generated")
    assert len(ev) == 1 and ev[0]["detail"] == {"count": 10}


def test_generate_replaces_the_whole_set_and_old_codes_stop_working():
    a, b = enrolled(2)
    old = generate(a, "x")
    new = generate(a, "y")
    assert consume(a, 1, old[0]) == {"status": "invalid"}
    assert consume(a, 2, new[1]) == {"status": "ok"}
    assert q("select count(*) c from public.owner_recovery_codes where owner_id=%s", (a["user_id"],))[0]["c"] == 1   # used row only (others deleted)


def test_generate_validates_its_input_and_needs_a_registered_active_owner():
    a, b, c = enrolled(3)
    good = secrets_for(a["user_id"])
    bad = [good[:9], good + [rsec(a["user_id"], 11)], [good[0]] * 10, [s.upper() for s in good], [s[:-1] for s in good],
           ["zz" + s[2:] for s in good], good[:9] + [None], [], None]
    for arr in bad:
        expect_error("select public.owner_recovery_generate(%s,%s)", (a["user_id"], arr), role="service_role", contains="")
    assert q("select count(*) c from public.owner_recovery_codes where owner_id=%s", (a["user_id"],))[0]["c"] == 0
    expect_error("select public.owner_recovery_generate(%s,%s)", (str(uuid.uuid4()), good), role="service_role", contains="owner not found")
    expect_error("select public.owner_recovery_generate(null,%s)", (good,), role="service_role", contains="10 recovery secrets")
    q("select public.owner_break_glass_set_totp_factor(%s, null)", (b["username"],))
    assert d("select public.owner_recovery_generate(%s,%s)", (b["user_id"], secrets_for(b["user_id"]))) == {"status": "denied", "reason": "no_factor"}
    q("update public.owner_accounts set is_active=false where user_id=%s", (a["user_id"],))
    assert d("select public.owner_recovery_generate(%s,%s)", (a["user_id"], good)) == {"status": "denied", "reason": "inactive"}


# ======================================================================
# E. Recovery codes: consumption
# ======================================================================
def test_a_code_works_exactly_once_and_the_success_effects_are_atomic():
    a, b = enrolled(2)
    sec = generate(a)
    epoch = row(a["username"])["session_epoch"]
    clear_audit()
    assert consume(a, 3, sec[2]) == {"status": "ok"}
    r = row(a["username"])
    assert r["totp_factor_id"] is None and r["session_epoch"] == epoch + 1 and r["recovery_failed_streak"] == 0
    assert r["totp_registration_until"] is not None
    rows = q("select slot, used_at from public.owner_recovery_codes where owner_id=%s", (a["user_id"],))
    assert [(x["slot"], x["used_at"] is not None) for x in rows] == [(3, True)]    # others deleted, the spent one kept as evidence
    assert consume(a, 3, sec[2]) == {"status": "invalid"}                          # replay
    for i in (1, 2, 4):                                                            # (3 more failures: still below the lockout of 5)
        assert consume(a, i, sec[i - 1]) == {"status": "invalid"}                  # the other codes died with the factor
    ev = audit(action="recovery_used")
    assert len(ev) == 1 and ev[0]["detail"] == {"slot": 3} and str(ev[0]["actor_user_id"]) == a["user_id"]
    assert register(a) == {"status": "ok"}                                         # the replacement window is open for a new factor
    assert register(a, str(uuid.uuid4())) == {"status": "denied", "reason": "exists"}


def test_concurrent_consumption_of_the_same_code_succeeds_exactly_once():
    a, b = enrolled(2)
    sec = generate(a)
    results = []
    barrier = threading.Barrier(4)

    def go():
        barrier.wait()
        results.append(consume(a, 5, sec[4])["status"])
    ts = [threading.Thread(target=go) for _ in range(4)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sorted(results).count("ok") == 1, results
    assert set(results) <= {"ok", "invalid", "locked"}


def test_wrong_codes_other_owners_codes_and_other_slots_do_not_verify():
    a, b = enrolled(2)
    sa, sb = generate(a), generate(b)
    for slot, secret in ((1, rsec(a["user_id"], 1, "ZZZZZZZZZZZZZZZZ")), (1, sb[0]), (2, sa[0]), (1, "0" * 64), (11, sa[0]), (0, sa[0])):
        assert consume(a, slot, secret)["status"] in ("invalid",), (slot, secret)
    assert q("select count(*) c from public.owner_recovery_codes where owner_id=%s and used_at is null", (a["user_id"],))[0]["c"] == 10
    assert str(row(a["username"])["totp_factor_id"]) == a["factor"]                # nothing changed
    assert consume(a, 1, sa[0]) == {"status": "ok"}                                # and the right one still works


def test_malformed_input_is_invalid_and_does_not_count_as_a_failure():
    a, b = enrolled(2)
    generate(a)
    for slot, secret in ((None, "0" * 64), (1, None), (1, "xyz"), (1, "A" * 64), (1, "0" * 63), (1, "0" * 65)):
        assert d("select public.owner_recovery_consume(%s,%s,%s)", (a["user_id"], slot, secret)) == {"status": "invalid"}
    assert d("select public.owner_recovery_consume(null,1,%s)", ("0" * 64,)) == {"status": "invalid"}
    assert row(a["username"])["recovery_failed_streak"] == 0


def test_unknown_and_inactive_owners_get_the_same_generic_answer():
    a, b, c = enrolled(3)
    sec = generate(a)
    assert d("select public.owner_recovery_consume(%s,1,%s)", (str(uuid.uuid4()), "0" * 64)) == {"status": "invalid"}
    q("update public.owner_accounts set is_active=false where user_id=%s", (a["user_id"],))
    assert consume(a, 1, sec[0]) == {"status": "invalid"}                          # even the correct code
    q("update public.owner_accounts set is_active=true where user_id=%s", (a["user_id"],))
    assert consume(a, 1, sec[0]) == {"status": "ok"}


def test_recovery_lockout_5_failures_15_minutes_then_12_hours_and_locked_attempts_are_not_verified():
    a, b = enrolled(2)
    sec = generate(a)
    for i in range(4):
        assert consume(a, 1, "0" * 64) == {"status": "invalid"}
    r5 = consume(a, 1, "0" * 64)
    assert r5["status"] == "locked" and 0 < r5["retry_after_seconds"] <= 15 * 60
    streak = row(a["username"])["recovery_failed_streak"]
    assert streak == 5
    assert consume(a, 1, sec[0])["status"] == "locked"                              # the CORRECT code is refused while locked ...
    assert row(a["username"])["recovery_failed_streak"] == streak                   # ... and nothing is counted
    assert q("select count(*) c from public.owner_recovery_codes where owner_id=%s and used_at is null", (a["user_id"],))[0]["c"] == 10
    for k in range(5):                                                              # failures 6..10 (each after the previous lock expires)
        expire_recovery_lock(a)
        r = consume(a, 1, "0" * 64)
        assert r["status"] == ("locked" if streak + k + 1 >= 5 else "invalid")
    r = row(a["username"])
    assert r["recovery_failed_streak"] == 10
    left = q("select extract(epoch from recovery_locked_until - now()) s from public.owner_accounts where user_id=%s", (a["user_id"],))[0]["s"]
    assert 11 * 3600 < float(left) <= 12 * 3600
    expire_recovery_lock(a)
    assert consume(a, 1, sec[0]) == {"status": "ok"}                                # after the lock the code still works (and resets the streak)
    assert row(a["username"])["recovery_failed_streak"] == 0


def test_recovery_lock_is_independent_of_the_pin_lock():
    a, b = enrolled(2)
    generate(a)
    for _ in range(5):
        consume(a, 1, "0" * 64)
    assert row(a["username"])["locked_until"] is None and tos.login(a["username"], a["pin"])["status"] == "ok"
    assert row(a["username"])["recovery_locked_until"] is not None


def test_failed_and_successful_recovery_are_audited_throttled_and_never_contain_codes():
    a, b = enrolled(2)
    sec = generate(a)
    clear_audit()
    for _ in range(4):
        consume(a, 1, "0" * 64)
    wrong = audit(action="recovery_failed")
    assert len(wrong) == 1 and wrong[0]["detail"] == {"reason": "wrong"}            # 4 failures -> 1 row (throttled), count lives in the streak
    consume(a, 1, "0" * 64)                                                         # 5th: lock transition is its own reason
    assert {e["detail"]["reason"] for e in audit(action="recovery_failed")} == {"wrong", "locked_now"}
    consume(a, 1, sec[0])                                                           # locked attempt
    assert {e["detail"]["reason"] for e in audit(action="recovery_failed")} == {"wrong", "locked_now", "locked"}
    expire_recovery_lock(a)
    assert consume(a, 1, sec[0]) == {"status": "ok"}
    assert len(audit(action="recovery_used")) == 1
    dump = str(q("select * from public.owner_audit_log"))
    for s in sec + ["0" * 64]:
        assert s not in dump
    assert not re.search(r"[0-9a-f]{64}", dump), "no 64-hex value may ever appear in the audit log"


def test_every_verdict_path_pays_one_bcrypt_so_timing_does_not_separate_them():
    a, b, c = enrolled(3)
    sec = generate(a)
    q("update public.owner_accounts set is_active=false where user_id=%s", (c["user_id"],))
    t = tos._median_time

    def wrong():
        q("update public.owner_accounts set recovery_failed_streak=0, recovery_locked_until=null where user_id=%s", (a["user_id"],))
        assert consume(a, 2, "0" * 64)["status"] == "invalid"
    samples = {
        "wrong_code": t(wrong, 3),
        "no_such_slot": t(lambda: d("select public.owner_recovery_consume(%s,%s,%s)", (b["user_id"], 4, "1" * 64)), 3),   # b has no codes at all
        "unknown_owner": t(lambda: d("select public.owner_recovery_consume(%s,1,%s)", (str(uuid.uuid4()), "1" * 64)), 3),
        "inactive": t(lambda: consume(c, 1, "1" * 64), 3),
    }
    q("update public.owner_accounts set recovery_failed_streak=5, recovery_locked_until=now()+interval '1 hour' where user_id=%s", (a["user_id"],))
    samples["locked"] = t(lambda: consume(a, 1, sec[0]), 3)
    q("update public.owner_accounts set recovery_failed_streak=0, recovery_locked_until=null where user_id=%s", (a["user_id"],))
    s = time.perf_counter(); assert consume(a, 1, sec[0]) == {"status": "ok"}; samples["ok"] = time.perf_counter() - s
    malformed = t(lambda: d("select public.owner_recovery_consume(%s,1,'x')", (a["user_id"],)), 3)
    assert min(samples.values()) > 20 * malformed, (samples, malformed)             # every real path spends a bcrypt
    assert max(samples.values()) < 2.5 * min(samples.values()), samples


# ======================================================================
# F. Break-glass, audit vocabulary, interaction with existing functions
# ======================================================================
def test_break_glass_sets_and_clears_the_factor_and_kills_sessions_and_codes():
    a, b = enrolled(2)
    generate(a)
    epoch = row(a["username"])["session_epoch"]
    clear_audit()
    new = str(uuid.uuid4())
    q("select public.owner_break_glass_set_totp_factor(%s,%s)", (a["username"], new))
    r = row(a["username"])
    assert str(r["totp_factor_id"]) == new and r["session_epoch"] == epoch + 1
    assert q("select count(*) c from public.owner_recovery_codes where owner_id=%s", (a["user_id"],))[0]["c"] == 0
    expect_error("select public.owner_break_glass_set_totp_factor(%s,%s)", (b["username"], new), contains="duplicate key")   # one factor, one owner
    q("select public.owner_break_glass_set_totp_factor(%s,null)", (a["username"],))
    assert row(a["username"])["totp_factor_id"] is None
    ev = audit(action="break_glass_totp_set")
    assert [e["detail"] for e in ev] == [{"cleared": False}, {"cleared": True}] and all(e["source"] == "break_glass" and e["actor_user_id"] is None for e in ev)
    expect_error("select public.owner_break_glass_set_totp_factor('nobody_here_1', null)", contains="owner not found")


def test_audit_vocabulary_is_a_superset_stays_append_only_and_rejects_unknown_actions():
    clear_audit()
    for action in ("totp_registered", "totp_reset", "recovery_generated", "recovery_used", "recovery_failed", "denied_totp"):
        c = tps.conn(); c.cursor().execute("insert into public.owner_audit_log(action, source) values (%s,'app')", (action,)); c.close()
    c = tps.conn(); c.cursor().execute("insert into public.owner_audit_log(action, source) values ('break_glass_totp_set','break_glass')"); c.close()
    expect_error("insert into public.owner_audit_log(action, source) values ('made_up','app')", contains="check constraint")
    for old in ("bootstrap", "create", "pin_reset", "unlock", "auto_lock", "denied_minimum", "audit_pruned"):
        c = tps.conn(); c.cursor().execute("insert into public.owner_audit_log(action, source) values (%s,'app')", (old,)); c.close()
    expect_error("update public.owner_audit_log set action='unlock'", contains="append-only")
    expect_error("delete from public.owner_audit_log", contains="append-only")
    body = q("select pg_get_functiondef('public.owner_audit_denied(text,uuid,uuid,text)'::regprocedure) d")[0]["d"]
    assert "'denied_totp'" in body and "'recovery_failed'" in body                  # the hourly cap counts the new events too


def test_existing_owner_functions_still_behave_the_same_with_the_migration_applied():
    a, b = enrolled(2)
    assert tos.login(a["username"], a["pin"])["status"] == "ok"
    assert tos.login(a["username"], "000001") == {"status": "invalid"}
    assert d("select public.owner_unlock(%s,%s)", (a["user_id"], b["user_id"])) == {"status": "ok"}
    assert d("select public.owner_set_active(%s,%s,false)", (a["user_id"], b["user_id"])) == tos.DENIED_MIN                    # minimum-2 still enforced
    assert str(row(b["username"])["totp_factor_id"]) == b["factor"]


def test_python_derivation_and_code_format_interoperate_with_the_real_sql_functions():
    """owner_recovery.py (the real Python) produces the secrets; real Postgres hashes / verifies them."""
    import secrets as _secrets
    import auth_guard  # noqa: F401
    import owner_recovery as rec
    saved = os.environ.get("OWNER_PIN_PEPPER")
    os.environ["OWNER_PIN_PEPPER"] = tos.OWNER_PEPPER
    try:
        a, b = enrolled(2)
        codes, sec = [], []
        for slot in range(1, 11):
            body = "".join(_secrets.choice(rec._ALPHABET) for _ in range(rec._BODY_LEN))
            codes.append(rec.format_recovery_code(slot, body))
            sec.append(rec.derive_recovery_secret(a["user_id"], slot, body))
        assert d("select public.owner_recovery_generate(%s,%s)", (a["user_id"], sec)) == {"status": "ok"}
        typed = codes[6].lower().replace("-", " ")                                  # as a human might type it
        slot, body = rec.normalize_recovery_code(typed)
        assert slot == 7
        assert consume(a, slot, rec.derive_recovery_secret(a["user_id"], slot, body)) == {"status": "ok"}
        assert consume(a, slot, rec.derive_recovery_secret(a["user_id"], slot, body)) == {"status": "invalid"}      # single use
        other_slot, other_body = rec.normalize_recovery_code(codes[1])
        assert consume(a, other_slot, rec.derive_recovery_secret(a["user_id"], other_slot, other_body))["status"] == "invalid"   # codes died with the factor
    finally:
        if saved is None:
            os.environ.pop("OWNER_PIN_PEPPER", None)
        else:
            os.environ["OWNER_PIN_PEPPER"] = saved


def _collect():
    return [(n, f) for n, f in globals().items() if n.startswith("test_") and callable(f)]


if __name__ == "__main__":
    if psycopg2 is None:
        print("SKIPPED: psycopg2 not installed"); sys.exit(0)
    tps.PORT = PORT
    tos.PORT = PORT
    try:
        tps.CLUSTER = tps.Cluster()
        c = tps.CLUSTER.connect(); cur = c.cursor()
        cur.execute(tps.BOOTSTRAP); cur.execute(tos.AUTH_SQL); cur.execute(tos.OWNER_SQL); cur.execute(TOTP_SQL); c.close()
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
