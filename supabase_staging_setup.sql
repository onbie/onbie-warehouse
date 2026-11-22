-- =====================================================================
-- Onbie Packing System - COMPLETE STAGING SETUP (fresh Supabase project)
-- Target: a NEW, EMPTY project (e.g. "onbie-packing-test"). Idempotent.
--
-- HOW TO RUN: Supabase Dashboard > (confirm the project name in the top
-- bar!) > SQL Editor > paste this ENTIRE file > Run, once. Re-running is safe.
--
-- NOT executed by the app. Contains these parts, in this order:
--   PART 0  safety guard (aborts if this looks like a project with real data)
--   PART 1  application tables + RLS + service_role grants
--             shopee_tokens, packed_orders, packed_snapshot_items
--   PART 2  OWNER/PACKER authentication (verbatim copy of
--           supabase_auth_setup.sql: profiles, packer_accounts, sequence,
--           trigger, RPC functions packer_*, grants)
--   PART 2b OWNER PIN authentication (verbatim copy of
--           supabase_owner_pin_setup.sql: owner_accounts, owner_* functions)
--   PART 2c OWNER step-up (verbatim copy of supabase_owner_totp_setup.sql:
--           totp_factor_id, owner_recovery_codes, owner_totp_* / owner_recovery_*)
--   AFTER   manual steps (first OWNER, dashboard settings, secrets) - see end.
--
-- Evidence for PART 1 (see the comment on each table): columns, types and
-- constraints are taken from the Python code that reads/writes them, not
-- from the production database, which was NOT inspected. Anything the code
-- cannot prove is marked UNVERIFIED. This file does not claim to match the
-- production schema.
--
-- Access model: the app uses ONLY the service_role key on the server.
-- anon / authenticated get NO access to any table here (RLS enabled, no
-- policies, privileges revoked). service_role bypasses RLS and receives only
-- the privileges listed per table.
-- =====================================================================

-- ---------------------------------------------------------------------
-- PART 0 - safety guard
-- Refuses to run if any of the three application tables already EXISTS AND
-- HAS ROWS: that is what a production project looks like, and this file
-- enables RLS and revokes anon/authenticated access (which would break a
-- production app that still uses an anon-level key). On staging, re-running
-- after you have loaded test data needs an explicit override: put this line
-- ABOVE the script in the same editor run:
--     set onbie.allow_existing_data = 'yes';
-- ---------------------------------------------------------------------
do $$
declare
    t text;
    has_rows boolean;
begin
    if coalesce(current_setting('onbie.allow_existing_data', true), '') = 'yes' then
        return;
    end if;
    foreach t in array array['shopee_tokens', 'packed_orders', 'packed_snapshot_items'] loop
        if to_regclass('public.' || t) is not null then
            execute format('select exists (select 1 from public.%I)', t) into has_rows;
            if has_rows then
                raise exception
                    'ABORTED: public.% already contains data. This file is for a fresh staging project. '
                    'If this really is staging, add  set onbie.allow_existing_data = ''yes'';  above the script.', t;
            end if;
        end if;
    end loop;
end $$;

-- ---------------------------------------------------------------------
-- PART 1a - shopee_tokens
-- Evidence: shopee_auth.py (module docstring + _supabase_load_tokens /
-- _supabase_save_tokens). Reads "shop_id, access_token, refresh_token,
-- expire_in, fetch_time, partner_id" filtered by shop_id and ordered by
-- fetch_time; writes the same six columns with
-- upsert(on_conflict="shop_id")  ->  needs a unique/PK on shop_id.
-- Types: the docstring's table (bigint x4, text x2); values come from int()
-- / int(time.time()) / Shopee's integer expire_in. Token columns are
-- nullable because the save path passes whatever tokens.get() returns.
-- Never deleted by the code.
-- UNVERIFIED: that production uses exactly these types/nullability.
-- ---------------------------------------------------------------------
create table if not exists public.shopee_tokens (
    shop_id       bigint primary key,
    access_token  text,
    refresh_token text,
    expire_in     bigint,
    fetch_time    bigint,
    partner_id    bigint
);

-- ---------------------------------------------------------------------
-- PART 1b - packed_orders (V2.3)
-- Evidence: app.py (PACKED_ORDERS_TABLE, load_packed_df, persist_packed_order)
-- and migrate_packing_history.py docstring.
--   reads  "shop_id,order_number,packed_at"; filters by shop_id + order_number
--   writes {"shop_id","order_number","packed_at"} with
--   upsert(on_conflict="shop_id,order_number", ignore_duplicates=True)
--     -> needs UNIQUE (shop_id, order_number)   [REQUIRED by the code]
-- Types: shop_id bigint, order_number text, packed_at timestamptz
-- (migrate_packing_history.py docstring; app converts it to WIB).
-- packed_at is nullable because migrate_packing_history.py can send None
-- (_to_timestamptz); the app itself always sends a value.
-- UNVERIFIED: production defaults/NOT NULLs, extra columns, primary key.
-- ---------------------------------------------------------------------
create table if not exists public.packed_orders (
    shop_id      bigint      not null,
    order_number text        not null,
    packed_at    timestamptz,
    constraint packed_orders_shop_order_key unique (shop_id, order_number)
);

-- ---------------------------------------------------------------------
-- PART 1c - packed_snapshot_items (V2.3)
-- Evidence: app.py (SNAPSHOT_ITEMS_TABLE, SNAPSHOT_DB_TO_APP,
-- _build_snapshot_items, load_snapshots_df, persist_packed_order) and the
-- migrate_packing_history.py docstring.
--   reads  "shop_id,order_number,packed_at,row_index," + the 11 columns of
--          SNAPSHOT_DB_TO_APP; filters by shop_id + order_number
--   writes shop_id, order_number, packed_at, row_index + the 11 columns with
--   upsert(on_conflict="shop_id,order_number,row_index", ignore_duplicates=True)
--     -> needs UNIQUE (shop_id, order_number, row_index)  [REQUIRED by the code]
-- Types: from the migrate_packing_history.py docstring (text / integer /
-- timestamptz / bigint). row_index is an integer (0-based; code does
-- set(range(n)) <= {row_index...}). Content columns are nullable: the
-- migration can send None, and the app reads them with fillna("-").
-- id: the migration docstring only says "identity / default, not set by this
-- script"; the app never reads or writes it. UNVERIFIED: its name/type in
-- production. Kept as a harmless identity primary key.
-- ---------------------------------------------------------------------
create table if not exists public.packed_snapshot_items (
    id              bigint generated always as identity primary key,
    shop_id         bigint      not null,
    order_number    text        not null,
    packed_at       timestamptz,
    row_index       integer     not null,
    no_pesanan      text,
    username        text,
    nama_penerima   text,
    platform        text,
    toko            text,
    provinsi        text,
    kota_kabupaten  text,
    shipping        text,
    ekspedisi       text,
    nama_variasi    text,
    jumlah          integer,
    constraint packed_snapshot_items_shop_order_row_key unique (shop_id, order_number, row_index)
);

-- ---------------------------------------------------------------------
-- PART 1d - RLS + grants for the three tables
-- RLS on, NO policies: nobody except service_role (BYPASSRLS) can touch rows.
-- Privileges are reset, then only what the code needs is granted:
--   shopee_tokens          select, insert, update   (load + upsert; no delete)
--   packed_orders          select, insert           (ON CONFLICT DO NOTHING)
--   packed_snapshot_items  select, insert           (ON CONFLICT DO NOTHING)
-- (An identity column needs no separate sequence grant for INSERT.)
-- migrate_packing_history.py --execute uses a plain upsert (DO UPDATE); if you
-- want to run it against staging, also run the two optional grants below.
-- ---------------------------------------------------------------------
alter table public.shopee_tokens         enable row level security;
alter table public.packed_orders         enable row level security;
alter table public.packed_snapshot_items enable row level security;

revoke all on public.shopee_tokens         from public, anon, authenticated, service_role;
revoke all on public.packed_orders         from public, anon, authenticated, service_role;
revoke all on public.packed_snapshot_items from public, anon, authenticated, service_role;

grant select, insert, update on public.shopee_tokens         to service_role;
grant select, insert         on public.packed_orders         to service_role;
grant select, insert         on public.packed_snapshot_items to service_role;
-- optional, only for migrate_packing_history.py --execute on staging:
-- grant update on public.packed_orders         to service_role;
-- grant update on public.packed_snapshot_items to service_role;

-- =====================================================================
-- PART 2 - OWNER/PACKER authentication
-- Verbatim copy of supabase_auth_setup.sql (kept identical by
-- test_staging_setup.py - do not edit here; edit the original and regenerate).
-- =====================================================================
-- =====================================================================
-- Onbie Packing System - login setup (OWNER: Supabase Auth, PACKER: ID + PIN)
-- ---------------------------------------------------------------------
-- NOT executed by the app. Review, then run by hand in the Supabase SQL
-- Editor. This file does NOT touch packed_orders / packed_snapshot_items.
--
-- Design in one paragraph
--   OWNER  = Supabase Auth (email + password); authorization row in `profiles`.
--   PACKER = 2-digit ID (assigned automatically, never reused) + 6-digit PIN
--            (generated randomly by the app). PACKERs are NOT Supabase Auth
--            users, so no synthetic emails exist. The app never sends the
--            raw PIN anywhere: it sends HMAC-SHA256(PIN_PEPPER, "id:pin")
--            (64 hex chars); only a bcrypt hash of that value is stored.
--            Verification AND lockout bookkeeping happen inside ONE Postgres
--            function (packer_login) under a row lock, so concurrent guesses
--            cannot race the counters. Only the service_role key can call it,
--            and the service_role cannot even read pin_hash.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------
-- STEP 1 - profiles: OWNER accounts (Supabase Auth users)
-- ---------------------------------------------------------------------
create table if not exists public.profiles (
    user_id    uuid primary key references auth.users (id) on delete cascade,
    email      text        not null,
    role       text        not null check (role = 'OWNER'),
    is_active  boolean     not null default true,
    created_at timestamptz not null default now()
);
alter table public.profiles enable row level security;   -- no policies: server (service_role) only
revoke all on public.profiles from anon, authenticated;

-- ---------------------------------------------------------------------
-- STEP 2 - packer_accounts: PACKER accounts (ID + PIN)
-- ---------------------------------------------------------------------
-- IDs come from this sequence (01..99, no cycle): monotonic, so an ID is
-- never handed out twice. Accounts are never deleted (trigger below), only
-- disabled, so an old ID can never be reassigned to a new person either.
create sequence if not exists public.packer_code_seq
    minvalue 1 maxvalue 99 start 1 no cycle;

create table if not exists public.packer_accounts (
    user_id          uuid primary key default gen_random_uuid(),
    user_code        text        not null unique
                     check (user_code ~ '^[0-9]{2}$' and user_code <> '00'),
    pin_hash         text        not null,            -- bcrypt(HMAC(pepper,"id:pin")); never readable by the app role
    is_active        boolean     not null default true,
    session_epoch    bigint      not null default 0,  -- bumped on disable / PIN reset: kills live sessions
    failed_streak    integer     not null default 0,  -- consecutive failures (reset by a success)
    window_started_at timestamptz,
    window_failures  integer     not null default 0,  -- rolling 30-day failures (NOT reset by a success)
    locked_until     timestamptz,
    last_failed_at   timestamptz,
    pin_changed_at   timestamptz not null default now(),
    created_at       timestamptz not null default now()
);

-- Earlier draft had a permanent "hard lock"; replaced by a 12-hour lock (see packer_login).
alter table public.packer_accounts drop column if exists hard_locked;

alter table public.packer_accounts enable row level security;   -- no policies
revoke all on public.packer_accounts from public, anon, authenticated, service_role;
-- The app may read status columns - never pin_hash. All writes go through the functions below.
grant select (user_id, user_code, is_active, session_epoch, failed_streak, window_failures,
              window_started_at, locked_until, last_failed_at, pin_changed_at, created_at)
    on public.packer_accounts to service_role;
revoke all on sequence public.packer_code_seq from public, anon, authenticated, service_role;

create or replace function public.packer_guard_changes() returns trigger
language plpgsql as $$
begin
    if tg_op = 'DELETE' or tg_op = 'TRUNCATE' then
        raise exception 'packer accounts are never deleted (IDs are never reused); disable the account instead';
    end if;
    if new.user_code is distinct from old.user_code then
        raise exception 'packer user_code is immutable';
    end if;
    return new;
end $$;

drop trigger if exists packer_no_delete on public.packer_accounts;
create trigger packer_no_delete before delete on public.packer_accounts
    for each row execute function public.packer_guard_changes();
drop trigger if exists packer_no_truncate on public.packer_accounts;
create trigger packer_no_truncate before truncate on public.packer_accounts
    for each statement execute function public.packer_guard_changes();
drop trigger if exists packer_code_immutable on public.packer_accounts;
create trigger packer_code_immutable before update on public.packer_accounts
    for each row execute function public.packer_guard_changes();

-- ---------------------------------------------------------------------
-- STEP 3 - functions (SECURITY DEFINER; executable by service_role only)
-- ---------------------------------------------------------------------

-- Reserve the next ID. Consumed even if the later create fails: never reused.
create or replace function public.packer_reserve_code() returns text
language plpgsql security definer set search_path = pg_catalog, public, extensions as $$
declare n bigint;
begin
    n := nextval('public.packer_code_seq');      -- errors when 99 is exhausted (no cycle)
    return lpad(n::text, 2, '0');
end $$;

-- p_secret = 64-hex HMAC derived by the app, NOT the PIN.
create or replace function public.packer_create(p_code text, p_secret text) returns jsonb
language plpgsql security definer set search_path = pg_catalog, public, extensions as $$
declare
    v_id uuid;
    v_last bigint; v_called boolean;
begin
    if p_code is null or p_code !~ '^[0-9]{2}$' or p_code = '00' then
        raise exception 'invalid packer code';
    end if;
    if p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        raise exception 'invalid secret format';
    end if;
    select last_value, is_called into v_last, v_called from public.packer_code_seq;
    if not v_called or p_code::int > v_last then
        raise exception 'packer code was not reserved';
    end if;
    insert into public.packer_accounts (user_code, pin_hash)
    values (p_code, crypt(p_secret, gen_salt('bf', 10)))
    returning user_id into v_id;
    return jsonb_build_object('user_id', v_id, 'user_code', p_code);
end $$;

-- The login attempt. Verification + lockout in ONE transaction under a row
-- lock (concurrent attempts on the same account are serialized, so counters
-- cannot be raced). Status values:
--   ok | invalid | locked (+retry_after_seconds) | inactive
-- Policy (documented trade-offs in the README/report):
--   * 5 consecutive failures  -> locked 5 min   (each further failure re-locks)
--   * 10 consecutive failures -> locked 30 min
--   * 15 failures within a rolling 30 days (a success does NOT reset this)
--                              -> locked 12 HOURS (each further failure re-locks 12 h);
--                                 an OWNER can unlock earlier (packer_unlock / packer_unlock_all)
--     DoS trade-off: anyone who can reach the login page can lock IDs (about 15 requests
--     per ID), but a lock now expires by itself after 12 h instead of waiting for an OWNER.
--   * attempts while locked are NOT verified (no oracle) and NOT counted
create or replace function public.packer_login(p_code text, p_secret text) returns jsonb
language plpgsql security definer set search_path = pg_catalog, public, extensions as $$
declare
    a public.packer_accounts%rowtype;
    v_now timestamptz := clock_timestamp();
begin
    if p_code is null or p_code !~ '^[0-9]{2}$' or p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        return jsonb_build_object('status', 'invalid');
    end if;

    select * into a from public.packer_accounts where user_code = p_code for update;
    if not found then
        return jsonb_build_object('status', 'invalid');   -- an ID is not a secret; no state to track
    end if;

    if a.locked_until is not null and a.locked_until > v_now then
        return jsonb_build_object('status', 'locked',
            'retry_after_seconds', ceil(extract(epoch from (a.locked_until - v_now)))::int);
    end if;

    if a.window_started_at is null or v_now - a.window_started_at > interval '30 days' then
        a.window_started_at := v_now;
        a.window_failures := 0;
    end if;

    if crypt(p_secret, a.pin_hash) = a.pin_hash then
        update public.packer_accounts
           set failed_streak = 0, locked_until = null,
               window_started_at = a.window_started_at, window_failures = a.window_failures
         where user_id = a.user_id;
        if not a.is_active then
            return jsonb_build_object('status', 'inactive');
        end if;
        return jsonb_build_object('status', 'ok', 'user_id', a.user_id,
                                  'user_code', a.user_code, 'session_epoch', a.session_epoch);
    end if;

    a.failed_streak := a.failed_streak + 1;
    a.window_failures := a.window_failures + 1;
    a.last_failed_at := v_now;
    if a.window_failures >= 15 then
        a.locked_until := v_now + interval '12 hours';
    elsif a.failed_streak >= 10 then
        a.locked_until := v_now + interval '30 minutes';
    elsif a.failed_streak >= 5 then
        a.locked_until := v_now + interval '5 minutes';
    end if;

    update public.packer_accounts
       set failed_streak = a.failed_streak, window_started_at = a.window_started_at,
           window_failures = a.window_failures, last_failed_at = a.last_failed_at,
           locked_until = a.locked_until
     where user_id = a.user_id;

    if a.locked_until is not null and a.locked_until > v_now then
        return jsonb_build_object('status', 'locked',
            'retry_after_seconds', ceil(extract(epoch from (a.locked_until - v_now)))::int);
    end if;
    return jsonb_build_object('status', 'invalid');
end $$;

-- New PIN (OWNER reset): clears every lock/counter, kills live sessions.
create or replace function public.packer_set_pin(p_user_id uuid, p_secret text) returns void
language plpgsql security definer set search_path = pg_catalog, public, extensions as $$
begin
    if p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        raise exception 'invalid secret format';
    end if;
    update public.packer_accounts
       set pin_hash = crypt(p_secret, gen_salt('bf', 10)), pin_changed_at = now(),
           session_epoch = session_epoch + 1,
           failed_streak = 0, window_started_at = null, window_failures = 0,
           locked_until = null
     where user_id = p_user_id;
    if not found then raise exception 'packer not found'; end if;
end $$;

-- Disable / enable. Disabling also kills live sessions.
create or replace function public.packer_set_active(p_user_id uuid, p_active boolean) returns void
language plpgsql security definer set search_path = pg_catalog, public, extensions as $$
begin
    update public.packer_accounts
       set is_active = p_active,
           session_epoch = case when p_active then session_epoch else session_epoch + 1 end
     where user_id = p_user_id;
    if not found then raise exception 'packer not found'; end if;
end $$;

-- OWNER unlock: clears the lock (5 min / 30 min / 12 h) and the failure counters.
create or replace function public.packer_unlock(p_user_id uuid) returns void
language plpgsql security definer set search_path = pg_catalog, public, extensions as $$
begin
    update public.packer_accounts
       set failed_streak = 0, window_started_at = null, window_failures = 0,
           locked_until = null
     where user_id = p_user_id;
    if not found then raise exception 'packer not found'; end if;
end $$;

-- OWNER unlock-all: clears every lock and failure counter. Returns how many accounts
-- were locked at that moment. (The explicit confirmation lives in the app.)
create or replace function public.packer_unlock_all() returns integer
language plpgsql security definer set search_path = pg_catalog, public, extensions as $$
declare n integer;
begin
    select count(*) into n from public.packer_accounts where locked_until > clock_timestamp();
    update public.packer_accounts
       set failed_streak = 0, window_started_at = null, window_failures = 0, locked_until = null
     where locked_until is not null or failed_streak > 0 or window_failures > 0 or window_started_at is not null;
    return n;
end $$;

-- Only the server's service_role key may call these (not anon / logged-in users).
revoke all on function public.packer_reserve_code()            from public, anon, authenticated;
revoke all on function public.packer_create(text, text)        from public, anon, authenticated;
revoke all on function public.packer_login(text, text)         from public, anon, authenticated;
revoke all on function public.packer_set_pin(uuid, text)       from public, anon, authenticated;
revoke all on function public.packer_set_active(uuid, boolean) from public, anon, authenticated;
revoke all on function public.packer_unlock(uuid)              from public, anon, authenticated;
revoke all on function public.packer_unlock_all()              from public, anon, authenticated;
grant execute on function public.packer_reserve_code()            to service_role;
grant execute on function public.packer_create(text, text)        to service_role;
grant execute on function public.packer_login(text, text)         to service_role;
grant execute on function public.packer_set_pin(uuid, text)       to service_role;
grant execute on function public.packer_set_active(uuid, boolean) to service_role;
grant execute on function public.packer_unlock(uuid)              to service_role;
grant execute on function public.packer_unlock_all()              to service_role;

-- ---------------------------------------------------------------------
-- STEP 4 - first OWNER (manual; the app only ever creates PACKERs)
-- 1. Supabase Dashboard > Authentication > Users > "Add user" (tick
--    "Auto Confirm User"), strong password (12+ chars recommended).
-- 2. Copy that user's UUID and run (replace the placeholders):
-- ---------------------------------------------------------------------
-- insert into public.profiles (user_id, email, role, is_active)
-- values ('00000000-0000-0000-0000-000000000000', 'owner@example.com', 'OWNER', true);
--
-- Create at least TWO owners so there is always a way back in (and a way
-- to unlock a hard-locked PACKER).

-- ---------------------------------------------------------------------
-- STEP 5 - OPTIONAL hardening of existing tables (REVIEW FIRST)
-- Only if SUPABASE_KEY is the service_role key (otherwise the app would
-- lose access to its own data).
-- ---------------------------------------------------------------------
-- alter table public.shopee_tokens          enable row level security;
-- alter table public.packed_orders          enable row level security;
-- alter table public.packed_snapshot_items  enable row level security;

-- ---------------------------------------------------------------------
-- STEP 6 - Dashboard settings and secrets (cannot be done in SQL)
-- Authentication > Sign In / Providers > Email:
--   * "Allow new users to sign up" -> OFF (no public self-registration)
--   * Minimum password length       -> 10+ (applies to OWNER accounts)
-- Streamlit Cloud > App settings > Secrets, add:
--   SUPABASE_ANON_KEY = "<anon / publishable key - OWNER login only>"
--   PIN_PEPPER        = "<64+ random chars, e.g. python -c 'import secrets;print(secrets.token_hex(32))'>"
--   (SUPABASE_URL / SUPABASE_KEY exist already; SUPABASE_KEY must stay the
--    service-role key and never leave the server.)
-- Rotating PIN_PEPPER invalidates every PIN: all PACKERs need a new PIN
-- (OWNER panel > Reset PIN). Store the pepper somewhere safe.
-- =====================================================================

-- =====================================================================
-- PART 2b - OWNER PIN authentication (verbatim copy of
-- supabase_owner_pin_setup.sql: owner_accounts + owner_* functions; additive,
-- touches nothing from PART 2)
-- =====================================================================
-- =====================================================================
-- Onbie Packing System - OWNER login by username + PIN  (Phase 1: SQL only)
-- ---------------------------------------------------------------------
-- ADDITIVE. NOT executed by the app. Review, then run by hand in the
-- Supabase SQL Editor AFTER supabase_auth_setup.sql. Idempotent.
-- RE-RUN WARNING: if supabase_owner_totp_setup.sql was already applied, re-running THIS file
-- reverts owner_audit_denied() to its pre-TOTP version (its hourly cap would stop counting
-- denied_totp / recovery_failed). ALWAYS re-run supabase_owner_totp_setup.sql right after.
--
-- This file does NOT touch packer_accounts, packer_code_seq, the packer_*
-- functions, profiles, or any application table. PACKER login is unchanged.
-- The existing OWNER path (Supabase Auth email + password, profiles) keeps
-- working; owner_accounts.auth_user_id links an OWNER to a Supabase Auth user
-- so that a later phase can use it for step-up (password + TOTP).
--
-- Credential format (derived by the app in Phase 2; SQL only ever sees hex)
--   secret = HMAC-SHA256(key = OWNER_PIN_PEPPER,
--                        msg = "onbie-owner-pin-v1:<username>:<pin>")   (64 hex)
--   * OWNER_PIN_PEPPER is a DIFFERENT secret from PIN_PEPPER (PACKER), and the
--     domain prefix differs from the PACKER one ("onbie-pin-v1:"), so a PACKER
--     secret can never verify as an OWNER secret, or the other way round.
--   * <username> is already normalised (lowercase) by the caller; SQL does NOT
--     lowercase, it rejects anything that is not exactly in the allowed format.
--   * bcrypt cost 12 (OWNER logins are rare). Raw PINs never reach Postgres.
--
-- Usernames: ^[a-z][a-z0-9_.]{7,31}$ - always start with a letter, so they can
-- never collide with a 2-digit PACKER ID. Never reused (accounts are never
-- deleted, username is immutable). PINs are generated by the app, not chosen.
--
-- Lockout (same escalating policy as PACKER; decided per account, atomically,
-- under a row lock; attempts while locked are NOT verified and NOT counted):
--   5 consecutive failures  -> locked 5 min   (each further failure re-locks)
--   10 consecutive failures -> locked 30 min
--   15 failures in a rolling 30 days (a success does NOT reset this)
--                           -> locked 12 hours
-- An OWNER can be unlocked by ANOTHER active OWNER (never by themselves) or by
-- the break-glass functions below (postgres role only).
--
-- Minimum of 2 active OWNERs: a trigger refuses to deactivate an OWNER when
-- fewer than 2 OTHER active OWNERs would remain (serialised with an advisory
-- lock, so two concurrent deactivations cannot both pass). Bootstrap is only
-- possible while fewer than 2 OWNER rows exist; after that, OWNERs are created
-- by an existing OWNER. Only the break-glass function can go below 2
-- (e.g. disabling a compromised OWNER) and it is not reachable by service_role.
--
-- Who can call what
--   service_role : owner_login, owner_create, owner_set_pin, owner_set_active,
--                  owner_unlock   (the actor id is supplied by the trusted app)
--   postgres only (SQL Editor): owner_bootstrap, owner_break_glass_*
--   postgres only: also owner_audit_prune (retention, see below)
--   nobody       : owner_actor_is_active, owner_guard_changes, owner_audit,
--                  owner_audit_denied, owner_audit_guard (internal)
--
-- Return values: owner_create / owner_set_pin / owner_set_active / owner_unlock
-- return jsonb {"status": "ok", ...} or {"status": "denied", "reason":
-- "actor" | "self" | "minimum"}. Security-relevant refusals RETURN instead of
-- raising so that their audit row is committed (a raised exception would roll
-- the audit row back). THE CALLER MUST CHECK status; it is never an exception.
-- Malformed input (bad username / secret, unknown target) still raises.
--
-- Hardening: every function pins search_path = pg_catalog, pg_temp (NOT public,
-- NOT extensions) and calls pgcrypto as extensions.crypt / extensions.gen_salt,
-- so an object planted in public can never shadow what a SECURITY DEFINER
-- function runs. Requires pgcrypto in the "extensions" schema (Supabase default).
-- Every administrative action (create, PIN reset, activate/deactivate, unlock,
-- bootstrap, break-glass) is recorded in owner_audit_log (append-only), plus
-- automatic lockouts (auto_lock) and selected denied actions (denied_*).
--
-- AUDIT LOG GROWTH IS BOUNDED (an attacker cannot fill it cheaply)
--   * auto_lock: written only when a failed login CAUSES a lock; locks last >= 5
--     min and a locked account is not verified, so <= 1 row / 5 min / account.
--     Unknown usernames and malformed input never write anything.
--   * denied_actor / denied_self / denied_minimum: only reachable by a caller
--     holding the service key. At most 1 row per (action, actor, target, reason) per 10
--     minutes and 100 denied rows per rolling hour in total; beyond that ONE
--     audit_throttled marker per hour is written and the denial still happens.
--     Denied events can never starve real events: successful admin actions
--     (create, pin_reset, ...) and auto_lock are not subject to the cap.
--   * Rows contain only fixed vocabulary, UUIDs and database-derived usernames:
--     no caller-supplied text (no log injection), no PINs / secrets / hashes.
--
-- RETENTION & MAINTENANCE (append-only is never switched off by hand)
--   * Expected volume is tiny (admin actions are rare); worst-case attack volume
--     is capped as above (< ~2.5k rows/day plus auto_lock). Default: keep forever.
--   * Never DELETE / TRUNCATE / ALTER TRIGGER the log by hand. The triggers
--     refuse every UPDATE and TRUNCATE, and every DELETE except the one made by
--     owner_audit_prune.
--   * If pruning is ever wanted: 1) export first (Dashboard > Table Editor >
--     owner_audit_log > Export CSV, or pg_dump -t public.owner_audit_log) and
--     store it offline; 2) as postgres in the SQL Editor run
--         select public.owner_audit_prune('<cutoff timestamptz>');
--     It refuses any cutoff newer than 365 days, deletes only rows older than the
--     cutoff in one transaction, and itself writes an audit_pruned row (cutoff +
--     rows deleted) that is never pruned in the same run. The trigger re-checks
--     the 365-day floor per row, so the function's switch alone cannot delete
--     recent history.
--   * Review recently: select * from public.owner_audit_log order by id desc
--     limit 100;  auto_lock / denied_* / audit_throttled / any break_glass_* row
--     you did not perform yourself deserves a look.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------
-- STEP 1 - owner_accounts
-- ---------------------------------------------------------------------
create table if not exists public.owner_accounts (
    user_id           uuid        primary key default gen_random_uuid(),
    username          text        not null unique
                      check (username ~ '^[a-z][a-z0-9_.]{7,31}$'),
    pin_hash          text        not null,            -- bcrypt(12) of the derived secret; never readable by the app role
    is_active         boolean     not null default true,
    session_epoch     bigint      not null default 0,  -- bumped on disable / PIN reset: kills live sessions
    failed_streak     integer     not null default 0,
    window_started_at timestamptz,
    window_failures   integer     not null default 0,  -- rolling 30-day failures (NOT reset by a success)
    locked_until      timestamptz,
    last_failed_at    timestamptz,
    pin_changed_at    timestamptz not null default now(),
    created_at        timestamptz not null default now(),
    created_by        uuid        references public.owner_accounts (user_id),
    auth_user_id      uuid        unique references auth.users (id) on delete set null  -- Supabase Auth user used for step-up (later phase)
);

alter table public.owner_accounts enable row level security;   -- no policies
revoke all on public.owner_accounts from public, anon, authenticated, service_role;
-- The app may read status columns - never pin_hash. All writes go through the functions below.
grant select (user_id, username, is_active, session_epoch, failed_streak, window_failures,
              window_started_at, locked_until, last_failed_at, pin_changed_at, created_at,
              created_by, auth_user_id)
    on public.owner_accounts to service_role;

-- ---------------------------------------------------------------------
-- STEP 1b - owner_audit_log: append-only record of administrative actions.
-- Written ONLY by the SECURITY DEFINER functions below, in the SAME transaction
-- as the action (an action that fails leaves no row; an action that succeeds
-- always leaves one). service_role may read it, never write. Triggers refuse
-- UPDATE / DELETE / TRUNCATE for every role (disabling them needs the table
-- owner, i.e. break-glass level access). No secrets / PINs / hashes are logged.
--   source: app (service_role RPC) | bootstrap | break_glass
--   actor_user_id: NULL for bootstrap / break_glass (there is no OWNER actor);
--   db_user: session_user of the connection that made the call.
-- ---------------------------------------------------------------------
create table if not exists public.owner_audit_log (
    id              bigint      generated always as identity primary key,
    at              timestamptz not null default now(),
    action          text        not null check (action in (
                        'bootstrap', 'create', 'pin_reset', 'activate', 'deactivate', 'unlock',
                        'break_glass_pin_reset', 'break_glass_unlock', 'break_glass_activate',
                        'break_glass_deactivate', 'break_glass_link_auth',
                        'auto_lock', 'denied_actor', 'denied_self', 'denied_minimum',
                        'audit_throttled', 'audit_pruned')),
    source          text        not null check (source in ('app', 'bootstrap', 'break_glass')),
    actor_user_id   uuid,
    target_user_id  uuid,                       -- NULL only for markers and unknown targets
    target_username text,
    db_user         text        not null default session_user,
    detail          jsonb
);

create index if not exists owner_audit_log_action_at_idx on public.owner_audit_log (action, at desc);

alter table public.owner_audit_log enable row level security;   -- no policies
revoke all on public.owner_audit_log from public, anon, authenticated, service_role;
revoke all on sequence public.owner_audit_log_id_seq from public, anon, authenticated, service_role;
grant select on public.owner_audit_log to service_role;          -- read-only (admin view, later phase)

create or replace function public.owner_audit_guard() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
    if tg_op = 'DELETE'
       and coalesce(current_setting('onbie.audit_prune', true), '') = 'on'
       and old.at < now() - interval '365 days' then
        return old;                                    -- only owner_audit_prune sets the switch; floor re-checked per row
    end if;
    raise exception 'owner audit log is append-only';
end $$;

drop trigger if exists owner_audit_no_update on public.owner_audit_log;
create trigger owner_audit_no_update before update on public.owner_audit_log
    for each row execute function public.owner_audit_guard();
drop trigger if exists owner_audit_no_delete on public.owner_audit_log;
create trigger owner_audit_no_delete before delete on public.owner_audit_log
    for each row execute function public.owner_audit_guard();
drop trigger if exists owner_audit_no_truncate on public.owner_audit_log;
create trigger owner_audit_no_truncate before truncate on public.owner_audit_log
    for each statement execute function public.owner_audit_guard();

create or replace function public.owner_audit(p_action text, p_source text, p_actor uuid,
                                              p_target uuid, p_username text, p_detail jsonb default null)
returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
    insert into public.owner_audit_log (action, source, actor_user_id, target_user_id, target_username, detail)
    values (p_action, p_source, p_actor, p_target, p_username, p_detail);
end $$;

-- Throttled writer for denied_* events (see "AUDIT LOG GROWTH IS BOUNDED").
create or replace function public.owner_audit_denied(p_action text, p_actor uuid, p_target uuid, p_reason text)
returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_name text; n integer;
begin
    perform pg_advisory_xact_lock(hashtext('onbie.owner_audit_denied'));
    if exists (select 1 from public.owner_audit_log
                where action = p_action and actor_user_id is not distinct from p_actor
                  and target_user_id is not distinct from p_target
                  and detail ->> 'reason' is not distinct from p_reason
                  and at > clock_timestamp() - interval '10 minutes') then
        return;
    end if;
    select count(*) into n from public.owner_audit_log
     where action in ('denied_actor', 'denied_self', 'denied_minimum')
       and at > clock_timestamp() - interval '1 hour';
    if n >= 100 then
        if not exists (select 1 from public.owner_audit_log
                        where action = 'audit_throttled' and at > clock_timestamp() - interval '1 hour') then
            perform public.owner_audit('audit_throttled', 'app', null, null, null,
                                       jsonb_build_object('limit_per_hour', 100));
        end if;
        return;
    end if;
    select username into v_name from public.owner_accounts where user_id = p_target;
    perform public.owner_audit(p_action, 'app', p_actor, p_target, v_name, jsonb_build_object('reason', p_reason));
end $$;

-- Retention (postgres only). See "RETENTION & MAINTENANCE" in the header.
create or replace function public.owner_audit_prune(p_before timestamptz) returns integer
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare n integer;
begin
    if p_before is null or p_before > now() - interval '365 days' then
        raise exception 'audit rows newer than 365 days are never pruned';
    end if;
    perform pg_advisory_xact_lock(hashtext('onbie.owner_audit_denied'));
    perform set_config('onbie.audit_prune', 'on', true);
    delete from public.owner_audit_log where at < p_before;
    get diagnostics n = row_count;
    perform set_config('onbie.audit_prune', 'off', true);
    perform public.owner_audit('audit_pruned', 'break_glass', null, null, null,
                               jsonb_build_object('before', p_before, 'deleted', n));
    return n;
end $$;

-- ---------------------------------------------------------------------
-- STEP 2 - guard trigger: never delete, immutable identity, minimum 2 active
-- ---------------------------------------------------------------------
create or replace function public.owner_guard_changes() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
declare n integer;
begin
    if tg_op = 'DELETE' or tg_op = 'TRUNCATE' then
        raise exception 'owner accounts are never deleted (usernames are never reused); deactivate the account instead';
    end if;
    if new.username is distinct from old.username then
        raise exception 'owner username is immutable';
    end if;
    if new.user_id is distinct from old.user_id then
        raise exception 'owner user_id is immutable';
    end if;
    if old.is_active and not new.is_active then
        perform pg_advisory_xact_lock(hashtext('onbie.owner_minimum'));
        if coalesce(current_setting('onbie.owner_break_glass', true), '') <> 'on' then
            select count(*) into n from public.owner_accounts
             where is_active and user_id <> old.user_id;
            if n < 2 then
                raise exception 'at least 2 active owners are required' using errcode = 'OW001';
            end if;
        end if;
    end if;
    return new;
end $$;

drop trigger if exists owner_no_delete on public.owner_accounts;
create trigger owner_no_delete before delete on public.owner_accounts
    for each row execute function public.owner_guard_changes();
drop trigger if exists owner_no_truncate on public.owner_accounts;
create trigger owner_no_truncate before truncate on public.owner_accounts
    for each statement execute function public.owner_guard_changes();
drop trigger if exists owner_guard_update on public.owner_accounts;
create trigger owner_guard_update before update on public.owner_accounts
    for each row execute function public.owner_guard_changes();

-- ---------------------------------------------------------------------
-- STEP 3 - functions (SECURITY DEFINER)
-- ---------------------------------------------------------------------

-- Internal: the acting OWNER must exist and be active.
create or replace function public.owner_actor_is_active(p_actor uuid) returns boolean
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
    return p_actor is not null
       and exists (select 1 from public.owner_accounts where user_id = p_actor and is_active);
end $$;

-- First OWNERs only (postgres / SQL Editor). Open while fewer than 2 OWNER rows exist.
create or replace function public.owner_bootstrap(p_username text, p_secret text, p_auth_user_id uuid default null)
returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_id uuid; n integer;
begin
    if p_username is null or p_username !~ '^[a-z][a-z0-9_.]{7,31}$' then
        raise exception 'invalid owner username';
    end if;
    if p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        raise exception 'invalid secret format';
    end if;
    perform pg_advisory_xact_lock(hashtext('onbie.owner_minimum'));
    select count(*) into n from public.owner_accounts;
    if n >= 2 then
        raise exception 'bootstrap is closed: 2 owners already exist (use owner_create from an active owner)';
    end if;
    insert into public.owner_accounts (username, pin_hash, auth_user_id)
    values (p_username, extensions.crypt(p_secret, extensions.gen_salt('bf', 12)), p_auth_user_id)
    returning user_id into v_id;
    perform public.owner_audit('bootstrap', 'bootstrap', null, v_id, p_username,
                               case when p_auth_user_id is null then null
                                    else jsonb_build_object('auth_user_id', p_auth_user_id) end);
    return jsonb_build_object('user_id', v_id, 'username', p_username);
end $$;

-- Create another OWNER (the app passes the logged-in OWNER as p_actor).
-- No Supabase Auth link here on purpose: linking is a privileged step (see
-- owner_break_glass_link_auth) so a stolen session cannot attach its own login.
create or replace function public.owner_create(p_actor uuid, p_username text, p_secret text) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_id uuid;
begin
    if not public.owner_actor_is_active(p_actor) then
        perform public.owner_audit_denied('denied_actor', p_actor, null, 'actor');
        return jsonb_build_object('status', 'denied', 'reason', 'actor');
    end if;
    if p_username is null or p_username !~ '^[a-z][a-z0-9_.]{7,31}$' then
        raise exception 'invalid owner username';
    end if;
    if p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        raise exception 'invalid secret format';
    end if;
    begin
        insert into public.owner_accounts (username, pin_hash, created_by)
        values (p_username, extensions.crypt(p_secret, extensions.gen_salt('bf', 12)), p_actor)
        returning user_id into v_id;
    exception when unique_violation then
        raise exception 'owner username already exists (usernames are never reused)';
    end;
    perform public.owner_audit('create', 'app', p_actor, v_id, p_username);
    return jsonb_build_object('status', 'ok', 'user_id', v_id, 'username', p_username);
end $$;

-- The login attempt. Verification + lockout in ONE transaction under a row
-- lock. Status: ok | invalid | locked (+retry_after_seconds) | inactive
create or replace function public.owner_login(p_username text, p_secret text) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
    a public.owner_accounts%rowtype;
    v_now timestamptz := clock_timestamp();
begin
    if p_username is null or p_username !~ '^[a-z][a-z0-9_.]{7,31}$'
       or p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        return jsonb_build_object('status', 'invalid');
    end if;

    select * into a from public.owner_accounts where username = p_username for update;
    if not found then
        perform extensions.crypt(p_secret, extensions.gen_salt('bf', 12));      -- same cost as a real check: no timing oracle for unknown usernames
        return jsonb_build_object('status', 'invalid');
    end if;

    if a.locked_until is not null and a.locked_until > v_now then
        -- locked attempts are never verified or counted, but they still pay one bcrypt at the same cost so
        -- response time does not reveal "this username exists and is locked" (unknown/invalid/locked/inactive
        -- all take one cost-12 bcrypt)
        perform extensions.crypt(p_secret, extensions.gen_salt('bf', 12));
        return jsonb_build_object('status', 'locked',
            'retry_after_seconds', ceil(extract(epoch from (a.locked_until - v_now)))::int);
    end if;

    if a.window_started_at is null or v_now - a.window_started_at > interval '30 days' then
        a.window_started_at := v_now;
        a.window_failures := 0;
    end if;

    if extensions.crypt(p_secret, a.pin_hash) = a.pin_hash then
        update public.owner_accounts
           set failed_streak = 0, locked_until = null,
               window_started_at = a.window_started_at, window_failures = a.window_failures
         where user_id = a.user_id;
        if not a.is_active then
            return jsonb_build_object('status', 'inactive');
        end if;
        return jsonb_build_object('status', 'ok', 'user_id', a.user_id, 'username', a.username,
                                  'session_epoch', a.session_epoch);
    end if;

    a.failed_streak := a.failed_streak + 1;
    a.window_failures := a.window_failures + 1;
    a.last_failed_at := v_now;
    if a.window_failures >= 15 then
        a.locked_until := v_now + interval '12 hours';
    elsif a.failed_streak >= 10 then
        a.locked_until := v_now + interval '30 minutes';
    elsif a.failed_streak >= 5 then
        a.locked_until := v_now + interval '5 minutes';
    end if;

    update public.owner_accounts
       set failed_streak = a.failed_streak, window_started_at = a.window_started_at,
           window_failures = a.window_failures, last_failed_at = a.last_failed_at,
           locked_until = a.locked_until
     where user_id = a.user_id;

    if a.locked_until is not null and a.locked_until > v_now then
        -- every failure that reaches this point was verified, i.e. the account was NOT locked: this is a
        -- lock transition, so it is audited (<= 1 row per lock period; locked attempts return earlier)
        perform public.owner_audit('auto_lock', 'app', null, a.user_id, a.username,
            jsonb_build_object('level', case when a.window_failures >= 15 then '12h'
                                             when a.failed_streak >= 10 then '30min' else '5min' end,
                              'failed_streak', a.failed_streak, 'window_failures', a.window_failures,
                              'locked_until', a.locked_until));
        return jsonb_build_object('status', 'locked',
            'retry_after_seconds', ceil(extract(epoch from (a.locked_until - v_now)))::int);
    end if;
    return jsonb_build_object('status', 'invalid');
end $$;

-- New PIN for ANOTHER OWNER: clears every lock/counter, kills live sessions.
-- (An OWNER cannot reset their own PIN: that would also wipe their own failure counters.)
create or replace function public.owner_set_pin(p_actor uuid, p_target uuid, p_secret text) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_name text;
begin
    if not public.owner_actor_is_active(p_actor) then
        perform public.owner_audit_denied('denied_actor', p_actor, p_target, 'actor');
        return jsonb_build_object('status', 'denied', 'reason', 'actor');
    end if;
    if p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        raise exception 'invalid secret format';
    end if;
    if p_actor = p_target then
        perform public.owner_audit_denied('denied_self', p_actor, p_target, 'self_pin_reset');
        return jsonb_build_object('status', 'denied', 'reason', 'self');
    end if;
    update public.owner_accounts
       set pin_hash = extensions.crypt(p_secret, extensions.gen_salt('bf', 12)), pin_changed_at = now(),
           session_epoch = session_epoch + 1,
           failed_streak = 0, window_started_at = null, window_failures = 0,
           locked_until = null
     where user_id = p_target
    returning username into v_name;
    if not found then raise exception 'owner not found'; end if;
    perform public.owner_audit('pin_reset', 'app', p_actor, p_target, v_name);
    return jsonb_build_object('status', 'ok');
end $$;

-- Disable / enable ANOTHER OWNER. Disabling kills live sessions and may never
-- leave fewer than 2 active OWNERs (enforced by the trigger).
create or replace function public.owner_set_active(p_actor uuid, p_target uuid, p_active boolean) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_name text;
begin
    perform set_config('onbie.owner_break_glass', 'off', true);   -- a caller-set value must never reach the trigger
    if not public.owner_actor_is_active(p_actor) then
        perform public.owner_audit_denied('denied_actor', p_actor, p_target, 'actor');
        return jsonb_build_object('status', 'denied', 'reason', 'actor');
    end if;
    if p_active is null then
        raise exception 'p_active is required';
    end if;
    if not p_active and p_actor = p_target then
        perform public.owner_audit_denied('denied_self', p_actor, p_target, 'self_deactivate');
        return jsonb_build_object('status', 'denied', 'reason', 'self');
    end if;
    begin
        update public.owner_accounts
           set is_active = p_active,
               session_epoch = case when p_active then session_epoch else session_epoch + 1 end
         where user_id = p_target
        returning username into v_name;
    exception when sqlstate 'OW001' then                          -- the 2-active-OWNER trigger refused
        perform public.owner_audit_denied('denied_minimum', p_actor, p_target, 'minimum');
        return jsonb_build_object('status', 'denied', 'reason', 'minimum');
    end;
    if v_name is null then raise exception 'owner not found'; end if;
    perform public.owner_audit(case when p_active then 'activate' else 'deactivate' end,
                               'app', p_actor, p_target, v_name);
    return jsonb_build_object('status', 'ok');
end $$;

-- Unlock ANOTHER OWNER: clears the lock and the failure counters.
create or replace function public.owner_unlock(p_actor uuid, p_target uuid) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_name text;
begin
    if not public.owner_actor_is_active(p_actor) then
        perform public.owner_audit_denied('denied_actor', p_actor, p_target, 'actor');
        return jsonb_build_object('status', 'denied', 'reason', 'actor');
    end if;
    if p_actor = p_target then
        perform public.owner_audit_denied('denied_self', p_actor, p_target, 'self_unlock');
        return jsonb_build_object('status', 'denied', 'reason', 'self');
    end if;
    update public.owner_accounts
       set failed_streak = 0, window_started_at = null, window_failures = 0,
           locked_until = null
     where user_id = p_target
    returning username into v_name;
    if not found then raise exception 'owner not found'; end if;
    perform public.owner_audit('unlock', 'app', p_actor, p_target, v_name);
    return jsonb_build_object('status', 'ok');
end $$;

-- ---------------------------------------------------------------------
-- STEP 4 - break-glass (postgres role only: run from the SQL Editor).
-- For when no OWNER can act: all locked, a lost OWNER_PIN_PEPPER, a
-- compromised OWNER that must be disabled even though only 2 exist.
-- ---------------------------------------------------------------------
create or replace function public.owner_break_glass_reset_pin(p_username text, p_secret text) returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_id uuid;
begin
    if p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        raise exception 'invalid secret format';
    end if;
    update public.owner_accounts
       set pin_hash = extensions.crypt(p_secret, extensions.gen_salt('bf', 12)), pin_changed_at = now(),
           session_epoch = session_epoch + 1,
           failed_streak = 0, window_started_at = null, window_failures = 0,
           locked_until = null
     where username = p_username
    returning user_id into v_id;
    if not found then raise exception 'owner not found'; end if;
    perform public.owner_audit('break_glass_pin_reset', 'break_glass', null, v_id, p_username);
end $$;

create or replace function public.owner_break_glass_unlock(p_username text) returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_id uuid;
begin
    update public.owner_accounts
       set failed_streak = 0, window_started_at = null, window_failures = 0,
           locked_until = null
     where username = p_username
    returning user_id into v_id;
    if not found then raise exception 'owner not found'; end if;
    perform public.owner_audit('break_glass_unlock', 'break_glass', null, v_id, p_username);
end $$;

-- May take the active count below 2 (the only path that can).
create or replace function public.owner_break_glass_set_active(p_username text, p_active boolean) returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_id uuid;
begin
    if p_active is null then
        raise exception 'p_active is required';
    end if;
    perform set_config('onbie.owner_break_glass', 'on', true);
    update public.owner_accounts
       set is_active = p_active,
           session_epoch = case when p_active then session_epoch else session_epoch + 1 end
     where username = p_username
    returning user_id into v_id;
    if not found then raise exception 'owner not found'; end if;
    perform set_config('onbie.owner_break_glass', 'off', true);
    perform public.owner_audit(case when p_active then 'break_glass_activate' else 'break_glass_deactivate' end,
                               'break_glass', null, v_id, p_username);
end $$;

-- Link an OWNER to its Supabase Auth user (for step-up in a later phase).
create or replace function public.owner_break_glass_link_auth(p_username text, p_auth_user_id uuid) returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_id uuid;
begin
    update public.owner_accounts set auth_user_id = p_auth_user_id where username = p_username
    returning user_id into v_id;
    if not found then raise exception 'owner not found'; end if;
    perform public.owner_audit('break_glass_link_auth', 'break_glass', null, v_id, p_username, jsonb_build_object('auth_user_id', p_auth_user_id));
end $$;

-- ---------------------------------------------------------------------
-- STEP 5 - grants. Default privileges would let anon/authenticated/service_role
-- execute everything, so every function is revoked first.
-- ---------------------------------------------------------------------
revoke all on function public.owner_guard_changes()                        from public, anon, authenticated, service_role;
revoke all on function public.owner_audit_guard()                          from public, anon, authenticated, service_role;
revoke all on function public.owner_audit(text, text, uuid, uuid, text, jsonb) from public, anon, authenticated, service_role;
revoke all on function public.owner_actor_is_active(uuid)                  from public, anon, authenticated, service_role;
revoke all on function public.owner_audit_denied(text, uuid, uuid, text)   from public, anon, authenticated, service_role;
revoke all on function public.owner_audit_prune(timestamptz)               from public, anon, authenticated, service_role;
revoke all on function public.owner_bootstrap(text, text, uuid)            from public, anon, authenticated, service_role;
revoke all on function public.owner_break_glass_reset_pin(text, text)      from public, anon, authenticated, service_role;
revoke all on function public.owner_break_glass_unlock(text)               from public, anon, authenticated, service_role;
revoke all on function public.owner_break_glass_set_active(text, boolean)  from public, anon, authenticated, service_role;
revoke all on function public.owner_break_glass_link_auth(text, uuid)      from public, anon, authenticated, service_role;
revoke all on function public.owner_create(uuid, text, text)               from public, anon, authenticated;
revoke all on function public.owner_login(text, text)                      from public, anon, authenticated;
revoke all on function public.owner_set_pin(uuid, uuid, text)              from public, anon, authenticated;
revoke all on function public.owner_set_active(uuid, uuid, boolean)        from public, anon, authenticated;
revoke all on function public.owner_unlock(uuid, uuid)                     from public, anon, authenticated;
grant execute on function public.owner_create(uuid, text, text)            to service_role;
grant execute on function public.owner_login(text, text)                   to service_role;
grant execute on function public.owner_set_pin(uuid, uuid, text)           to service_role;
grant execute on function public.owner_set_active(uuid, uuid, boolean)     to service_role;
grant execute on function public.owner_unlock(uuid, uuid)                  to service_role;

-- ---------------------------------------------------------------------
-- STEP 6 - first two OWNERs (manual, SQL Editor). The secret is derived
-- OFFLINE (HMAC with OWNER_PIN_PEPPER, see header); never paste a raw PIN.
-- ---------------------------------------------------------------------
-- select public.owner_bootstrap('first.owner', '<64 hex>', null);
-- select public.owner_bootstrap('second.owner', '<64 hex>', null);
-- Optional step-up link to an existing Supabase Auth user:
-- select public.owner_break_glass_link_auth('first.owner', '<auth.users id>');
-- =====================================================================

-- =====================================================================
-- PART 2c - OWNER step-up: registered TOTP factor + recovery codes (verbatim copy of
-- supabase_owner_totp_setup.sql; additive on top of PART 2b, touches nothing from PART 2)
-- =====================================================================
-- =====================================================================
-- Onbie Packing System - OWNER step-up: registered TOTP factor + recovery codes
-- (Phase 3 migration, SQL only)
-- ---------------------------------------------------------------------
-- ADDITIVE and idempotent. NOT executed by the app. Review, then run by hand in
-- the Supabase SQL Editor AFTER supabase_owner_pin_setup.sql. It does not touch
-- packer_*, profiles, or any application table, and it changes no existing
-- function except owner_audit_denied (superset: it also counts the new denied
-- events in its hourly cap). owner_login / owner_create / owner_set_pin /
-- owner_set_active / owner_unlock are NOT modified.
-- Order is fixed: supabase_auth_setup.sql -> supabase_owner_pin_setup.sql -> this file (step 0 refuses
-- otherwise). If supabase_owner_pin_setup.sql is ever re-run, re-run THIS file afterwards (it
-- re-installs owner_audit_denied and the audit vocabulary).
--
-- WHAT THIS ADDS
--   owner_accounts.totp_factor_id          the ONE Supabase Auth TOTP factor that may
--                                          satisfy step-up for this OWNER (the app rejects
--                                          any other / additional verified factor)
--   owner_accounts.totp_enrolled_at        set when a factor is registered
--   owner_accounts.totp_registration_until end of the 15-minute window in which a
--                                          REPLACEMENT factor may be registered (opened only
--                                          by recovery / reset / break-glass, never by the owner alone)
--   owner_accounts.recovery_failed_streak / recovery_locked_until   recovery-code lockout
--   owner_recovery_codes                   10 one-time recovery codes per OWNER, bcrypt(12)
--                                          hashes ONLY (plaintext exists once, in the app,
--                                          at generation time)
--
-- FACTOR REPLACEMENT NEVER HAPPENS SILENTLY
--   * owner_totp_register only works when the OWNER has NO registered factor AND an
--     enrolment window is open. There is NO first-time self-enrolment: the app can neither
--     claim the first factor nor replace a registered one (status denied / "window" / "exists").
--   * A window (default 15 min, 5..60 for break-glass) is opened by exactly four audited paths:
--       - owner_break_glass_open_totp_enrollment (postgres only) = BOOTSTRAP of the first factor
--       - owner_recovery_consume   (OWNER lost the authenticator; spends one recovery code)
--       - owner_totp_reset         (ANOTHER active OWNER resets it; never self; needs step-up)
--       - owner_break_glass_set_totp_factor (postgres only; sets/clears directly, no window)
--     Each (except set with a factor) bumps session_epoch (kills live sessions) and deletes /
--     keeps recovery codes as documented in its function. See OWNER_TOTP_BOOTSTRAP.md.
--
-- RECOVERY CODES
--   Format shown to the OWNER: "NN-XXXX-XXXX-XXXX-XXXX" (NN = slot 01-10, 16 random chars,
--   80 bits). The app sends slot + secret = HMAC-SHA256(OWNER_PIN_PEPPER,
--   "onbie-owner-recovery-v1:<owner_id>:<slot>:<16 chars>") (64 hex); only bcrypt(12) of
--   that is stored. A code is consumed atomically under the OWNER row lock (works once; a
--   replay finds nothing). Every path that reaches a verdict spends exactly one bcrypt, so
--   timing does not separate "wrong", "used", "no such slot" and "locked".
--   Lockout: 5 consecutive failures -> 15 min, 10 -> 12 h (attempts while locked are not
--   verified). Failures and successes are audited; secrets and codes never are.
--
-- Who can call what
--   service_role : owner_totp_register, owner_totp_reset, owner_recovery_generate,
--                  owner_recovery_consume   (identity / actor supplied by the trusted app;
--                  the app requires step-up for reset and generate)
--                  owner_totp_enrollment_open (read-only boolean)
--   postgres only: owner_break_glass_set_totp_factor, owner_break_glass_open_totp_enrollment
--   All return jsonb {"status": ...}; refusals are RETURN values so that their audit rows
--   commit. THE CALLER MUST CHECK status.
--
-- AUDIT GROWTH stays bounded: denied_totp / recovery_failed go through the same throttled
-- writer as the other denied events (1 row per (action, actor, target, reason) per 10 min,
-- 100 denied rows per rolling hour in total, one audit_throttled marker per hour).
-- Successful actions (totp_registered, totp_reset, recovery_generated, recovery_used,
-- break_glass_totp_set, break_glass_totp_window) are always written. The exact failure COUNT is in
-- owner_accounts.recovery_failed_streak.
-- =====================================================================

-- ---------------------------------------------------------------------
-- STEP 0 - prerequisite guard: a clear message instead of "relation does not exist".
-- Order: supabase_auth_setup.sql -> supabase_owner_pin_setup.sql -> THIS file.
-- ---------------------------------------------------------------------
do $$
begin
    if to_regclass('public.owner_accounts') is null or to_regclass('public.owner_audit_log') is null
       or to_regprocedure('public.owner_audit(text,text,uuid,uuid,text,jsonb)') is null then
        raise exception 'PREREQUISITE MISSING: run supabase_owner_pin_setup.sql before supabase_owner_totp_setup.sql';
    end if;
end $$;

-- ---------------------------------------------------------------------
-- STEP 1 - owner_accounts columns
-- ---------------------------------------------------------------------
alter table public.owner_accounts
    add column if not exists totp_factor_id          uuid,
    add column if not exists totp_enrolled_at        timestamptz,
    add column if not exists totp_registration_until timestamptz,
    add column if not exists recovery_failed_streak  integer not null default 0,
    add column if not exists recovery_locked_until   timestamptz;

create unique index if not exists owner_accounts_totp_factor_uidx
    on public.owner_accounts (totp_factor_id) where totp_factor_id is not null;

grant select (totp_factor_id, totp_enrolled_at, totp_registration_until, recovery_locked_until)
    on public.owner_accounts to service_role;

-- ---------------------------------------------------------------------
-- STEP 2 - recovery codes (hashes only; service_role can never read code_hash)
-- ---------------------------------------------------------------------
create table if not exists public.owner_recovery_codes (
    owner_id   uuid        not null references public.owner_accounts (user_id),
    slot       smallint    not null check (slot between 1 and 10),
    code_hash  text        not null,                -- bcrypt(12) of the derived secret
    created_at timestamptz not null default now(),
    used_at    timestamptz,
    primary key (owner_id, slot)
);

alter table public.owner_recovery_codes enable row level security;   -- no policies
revoke all on public.owner_recovery_codes from public, anon, authenticated, service_role;
grant select (owner_id, slot, created_at, used_at) on public.owner_recovery_codes to service_role;

-- ---------------------------------------------------------------------
-- STEP 3 - audit vocabulary (superset of the existing list)
-- ---------------------------------------------------------------------
alter table public.owner_audit_log drop constraint if exists owner_audit_log_action_check;
alter table public.owner_audit_log add constraint owner_audit_log_action_check check (action in (
    'bootstrap', 'create', 'pin_reset', 'activate', 'deactivate', 'unlock',
    'break_glass_pin_reset', 'break_glass_unlock', 'break_glass_activate',
    'break_glass_deactivate', 'break_glass_link_auth',
    'auto_lock', 'denied_actor', 'denied_self', 'denied_minimum',
    'audit_throttled', 'audit_pruned',
    'totp_registered', 'totp_reset', 'recovery_generated', 'recovery_used', 'recovery_failed',
    'denied_totp', 'break_glass_totp_set', 'break_glass_totp_window'));

-- Same function as in supabase_owner_pin_setup.sql, but the hourly cap also counts the new denied events.
create or replace function public.owner_audit_denied(p_action text, p_actor uuid, p_target uuid, p_reason text)
returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_name text; n integer;
begin
    perform pg_advisory_xact_lock(hashtext('onbie.owner_audit_denied'));
    if exists (select 1 from public.owner_audit_log
                where action = p_action and actor_user_id is not distinct from p_actor
                  and target_user_id is not distinct from p_target
                  and detail ->> 'reason' is not distinct from p_reason
                  and at > clock_timestamp() - interval '10 minutes') then
        return;
    end if;
    select count(*) into n from public.owner_audit_log
     where action in ('denied_actor', 'denied_self', 'denied_minimum', 'denied_totp', 'recovery_failed')
       and at > clock_timestamp() - interval '1 hour';
    if n >= 100 then
        if not exists (select 1 from public.owner_audit_log
                        where action = 'audit_throttled' and at > clock_timestamp() - interval '1 hour') then
            perform public.owner_audit('audit_throttled', 'app', null, null, null,
                                       jsonb_build_object('limit_per_hour', 100));
        end if;
        return;
    end if;
    select username into v_name from public.owner_accounts where user_id = p_target;
    perform public.owner_audit(p_action, 'app', p_actor, p_target, v_name, jsonb_build_object('reason', p_reason));
end $$;

-- ---------------------------------------------------------------------
-- STEP 4 - functions (SECURITY DEFINER, search_path pinned, pgcrypto fully qualified)
-- ---------------------------------------------------------------------

-- Register the OWNER's Supabase Auth TOTP factor. Never overwrites a registered factor and never
-- works without an open enrolment window (first enrolment included).
create or replace function public.owner_totp_register(p_owner uuid, p_factor uuid) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare a public.owner_accounts%rowtype;
begin
    if p_owner is null or p_factor is null then
        raise exception 'owner and factor are required';
    end if;
    select * into a from public.owner_accounts where user_id = p_owner for update;
    if not found then raise exception 'owner not found'; end if;
    if not a.is_active then
        perform public.owner_audit_denied('denied_totp', p_owner, p_owner, 'inactive');
        return jsonb_build_object('status', 'denied', 'reason', 'inactive');
    end if;
    if a.auth_user_id is null then
        perform public.owner_audit_denied('denied_totp', p_owner, p_owner, 'no_auth_link');
        return jsonb_build_object('status', 'denied', 'reason', 'no_auth_link');
    end if;
    if a.totp_factor_id is not null then
        perform public.owner_audit_denied('denied_totp', p_owner, p_owner, 'exists');
        return jsonb_build_object('status', 'denied', 'reason', 'exists');
    end if;
    -- NO first-time self-enrolment: a factor can only be registered inside a window that was
    -- opened by an audited third party (break-glass, another OWNER's reset, or a recovery code).
    if a.totp_registration_until is null or a.totp_registration_until <= clock_timestamp() then
        perform public.owner_audit_denied('denied_totp', p_owner, p_owner, 'window');
        return jsonb_build_object('status', 'denied', 'reason', 'window');
    end if;
    begin
        update public.owner_accounts
           set totp_factor_id = p_factor, totp_enrolled_at = now(), totp_registration_until = null
         where user_id = p_owner;
    exception when unique_violation then
        perform public.owner_audit_denied('denied_totp', p_owner, p_owner, 'factor_in_use');
        return jsonb_build_object('status', 'denied', 'reason', 'factor_in_use');
    end;
    perform public.owner_audit('totp_registered', 'app', p_owner, p_owner, a.username);
    return jsonb_build_object('status', 'ok');
end $$;

-- ANOTHER active OWNER clears a target's registered factor and opens the 15-minute replacement window.
create or replace function public.owner_totp_reset(p_actor uuid, p_target uuid) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_name text;
begin
    if not public.owner_actor_is_active(p_actor) then
        perform public.owner_audit_denied('denied_actor', p_actor, p_target, 'actor');
        return jsonb_build_object('status', 'denied', 'reason', 'actor');
    end if;
    if p_actor = p_target then
        perform public.owner_audit_denied('denied_self', p_actor, p_target, 'self_totp_reset');
        return jsonb_build_object('status', 'denied', 'reason', 'self');
    end if;
    update public.owner_accounts
       set totp_factor_id = null, totp_registration_until = clock_timestamp() + interval '15 minutes',
           session_epoch = session_epoch + 1,
           recovery_failed_streak = 0, recovery_locked_until = null
     where user_id = p_target
    returning username into v_name;
    if not found then raise exception 'owner not found'; end if;
    delete from public.owner_recovery_codes where owner_id = p_target;
    perform public.owner_audit('totp_reset', 'app', p_actor, p_target, v_name);
    return jsonb_build_object('status', 'ok');
end $$;

-- Replace ALL of an OWNER's recovery codes with 10 new ones (hashes computed here).
create or replace function public.owner_recovery_generate(p_owner uuid, p_secrets text[]) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare a public.owner_accounts%rowtype; s text;
begin
    if p_owner is null or p_secrets is null or array_length(p_secrets, 1) is distinct from 10
       or array_ndims(p_secrets) <> 1 then
        raise exception 'exactly 10 recovery secrets are required';
    end if;
    foreach s in array p_secrets loop
        if s is null or s !~ '^[0-9a-f]{64}$' then
            raise exception 'invalid recovery secret format';
        end if;
    end loop;
    if (select count(distinct x) from unnest(p_secrets) as x) <> 10 then
        raise exception 'recovery secrets must be distinct';
    end if;
    select * into a from public.owner_accounts where user_id = p_owner for update;
    if not found then raise exception 'owner not found'; end if;
    if not a.is_active then
        perform public.owner_audit_denied('denied_totp', p_owner, p_owner, 'inactive');
        return jsonb_build_object('status', 'denied', 'reason', 'inactive');
    end if;
    if a.totp_factor_id is null then
        perform public.owner_audit_denied('denied_totp', p_owner, p_owner, 'no_factor');
        return jsonb_build_object('status', 'denied', 'reason', 'no_factor');
    end if;
    delete from public.owner_recovery_codes where owner_id = p_owner;
    insert into public.owner_recovery_codes (owner_id, slot, code_hash)
    select p_owner, i::smallint, extensions.crypt(p_secrets[i], extensions.gen_salt('bf', 12))
      from generate_subscripts(p_secrets, 1) as i;
    perform public.owner_audit('recovery_generated', 'app', p_owner, p_owner, a.username,
                               jsonb_build_object('count', 10));
    return jsonb_build_object('status', 'ok');
end $$;

-- Spend ONE recovery code: atomically, once. Success clears the registered factor, opens the
-- replacement window, ends the OWNER's sessions and deletes the remaining codes.
-- Statuses: ok | invalid | locked   (invalid covers wrong / used / unknown slot / inactive / malformed)
create or replace function public.owner_recovery_consume(p_owner uuid, p_slot integer, p_secret text) returns jsonb
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
    a public.owner_accounts%rowtype;
    c public.owner_recovery_codes%rowtype;
    v_now timestamptz := clock_timestamp();
    v_found boolean;
    v_ok boolean := false;
    v_streak integer;
    v_until timestamptz;
begin
    if p_owner is null or p_slot is null or p_slot not between 1 and 10
       or p_secret is null or p_secret !~ '^[0-9a-f]{64}$' then
        return jsonb_build_object('status', 'invalid');
    end if;

    select * into a from public.owner_accounts where user_id = p_owner for update;
    v_found := found;
    if not v_found or not a.is_active then
        perform extensions.crypt(p_secret, extensions.gen_salt('bf', 12));          -- same cost as a real check
        if v_found then
            perform public.owner_audit_denied('denied_totp', p_owner, p_owner, 'inactive');
        end if;
        return jsonb_build_object('status', 'invalid');
    end if;

    if a.recovery_locked_until is not null and a.recovery_locked_until > v_now then
        perform extensions.crypt(p_secret, extensions.gen_salt('bf', 12));          -- locked attempts are not verified or counted
        perform public.owner_audit_denied('recovery_failed', p_owner, p_owner, 'locked');
        return jsonb_build_object('status', 'locked',
            'retry_after_seconds', ceil(extract(epoch from (a.recovery_locked_until - v_now)))::int);
    end if;

    select * into c from public.owner_recovery_codes
     where owner_id = p_owner and slot = p_slot and used_at is null for update;
    if found then
        v_ok := extensions.crypt(p_secret, c.code_hash) = c.code_hash;
    else
        perform extensions.crypt(p_secret, extensions.gen_salt('bf', 12));          -- no such / used code: same cost
    end if;

    if v_ok then
        update public.owner_recovery_codes set used_at = v_now where owner_id = p_owner and slot = p_slot;
        delete from public.owner_recovery_codes where owner_id = p_owner and slot <> p_slot;
        update public.owner_accounts
           set totp_factor_id = null, totp_registration_until = v_now + interval '15 minutes',
               session_epoch = session_epoch + 1,
               recovery_failed_streak = 0, recovery_locked_until = null
         where user_id = p_owner;
        perform public.owner_audit('recovery_used', 'app', p_owner, p_owner, a.username,
                                   jsonb_build_object('slot', p_slot));
        return jsonb_build_object('status', 'ok');
    end if;

    v_streak := a.recovery_failed_streak + 1;
    v_until := case when v_streak >= 10 then v_now + interval '12 hours'
                    when v_streak >= 5  then v_now + interval '15 minutes' end;
    update public.owner_accounts
       set recovery_failed_streak = v_streak, recovery_locked_until = v_until
     where user_id = p_owner;
    perform public.owner_audit_denied('recovery_failed', p_owner, p_owner,
                                      case when v_until is null then 'wrong' else 'locked_now' end);
    if v_until is not null then
        return jsonb_build_object('status', 'locked',
            'retry_after_seconds', ceil(extract(epoch from (v_until - v_now)))::int);
    end if;
    return jsonb_build_object('status', 'invalid');
end $$;

-- Read-only: is an enrolment window open for this OWNER right now? (service_role; used by the UI
-- to decide whether to offer enrolment. It is NOT authorization - owner_totp_register decides.)
create or replace function public.owner_totp_enrollment_open(p_owner uuid) returns boolean
language sql stable security definer set search_path = pg_catalog, pg_temp as $$
    select coalesce((select a.is_active and a.auth_user_id is not null and a.totp_factor_id is null
                            and a.totp_registration_until > clock_timestamp()
                       from public.owner_accounts a where a.user_id = p_owner), false)
$$;

-- Break-glass (postgres only): open the enrolment window for an OWNER WITHOUT a registered factor
-- (the controlled bootstrap of the FIRST factor). Does not register anything; the OWNER then
-- enrols from the app (password + QR + code) inside the window. 5..60 minutes, default 30.
create or replace function public.owner_break_glass_open_totp_enrollment(p_username text, p_minutes integer default 30)
returns void language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare a public.owner_accounts%rowtype;
begin
    if p_minutes is null or p_minutes < 5 or p_minutes > 60 then
        raise exception 'minutes must be between 5 and 60';
    end if;
    select * into a from public.owner_accounts where username = p_username for update;
    if not found then raise exception 'owner not found'; end if;
    if not a.is_active then raise exception 'owner is inactive'; end if;
    if a.auth_user_id is null then raise exception 'owner has no linked Supabase Auth user (run owner_break_glass_link_auth first)'; end if;
    if a.totp_factor_id is not null then
        raise exception 'owner already has a registered factor (use owner_totp_reset by another OWNER, a recovery code, or owner_break_glass_set_totp_factor(.., null))';
    end if;
    update public.owner_accounts
       set totp_registration_until = clock_timestamp() + make_interval(mins => p_minutes),
           session_epoch = session_epoch + 1
     where user_id = a.user_id;
    perform public.owner_audit('break_glass_totp_window', 'break_glass', null, a.user_id, a.username,
                               jsonb_build_object('minutes', p_minutes));
end $$;

-- Break-glass (postgres only): set or clear (NULL) the registered factor of an OWNER.
create or replace function public.owner_break_glass_set_totp_factor(p_username text, p_factor uuid) returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_id uuid;
begin
    update public.owner_accounts
       set totp_factor_id = p_factor,
           totp_enrolled_at = case when p_factor is null then totp_enrolled_at else now() end,
           totp_registration_until = null,
           session_epoch = session_epoch + 1,
           recovery_failed_streak = 0, recovery_locked_until = null
     where username = p_username
    returning user_id into v_id;
    if not found then raise exception 'owner not found'; end if;
    delete from public.owner_recovery_codes where owner_id = v_id;
    perform public.owner_audit('break_glass_totp_set', 'break_glass', null, v_id, p_username,
                               jsonb_build_object('cleared', p_factor is null));
end $$;

-- ---------------------------------------------------------------------
-- STEP 5 - grants (default privileges would let anon/authenticated/service_role run everything)
-- ---------------------------------------------------------------------
revoke all on function public.owner_audit_denied(text, uuid, uuid, text)       from public, anon, authenticated, service_role;
revoke all on function public.owner_break_glass_set_totp_factor(text, uuid)    from public, anon, authenticated, service_role;
revoke all on function public.owner_break_glass_open_totp_enrollment(text, integer) from public, anon, authenticated, service_role;
revoke all on function public.owner_totp_enrollment_open(uuid)                 from public, anon, authenticated;
revoke all on function public.owner_totp_register(uuid, uuid)                  from public, anon, authenticated;
revoke all on function public.owner_totp_reset(uuid, uuid)                     from public, anon, authenticated;
revoke all on function public.owner_recovery_generate(uuid, text[])            from public, anon, authenticated;
revoke all on function public.owner_recovery_consume(uuid, integer, text)      from public, anon, authenticated;
grant execute on function public.owner_totp_register(uuid, uuid)               to service_role;
grant execute on function public.owner_totp_enrollment_open(uuid)              to service_role;
grant execute on function public.owner_totp_reset(uuid, uuid)                  to service_role;
grant execute on function public.owner_recovery_generate(uuid, text[])         to service_role;
grant execute on function public.owner_recovery_consume(uuid, integer, text)   to service_role;

-- ---------------------------------------------------------------------
-- STEP 6 - BOOTSTRAP of the first factor (manual, by the operator; see OWNER_TOTP_BOOTSTRAP.md)
-- ---------------------------------------------------------------------
-- 1) owner_break_glass_link_auth must already have linked the OWNER to its Supabase Auth user.
-- 2) Open the window, then the OWNER logs in and enrols in the app within the window:
-- select public.owner_break_glass_open_totp_enrollment('first.owner', 30);
-- Alternative (no window; operator enrolled + verified the factor out of band):
-- select public.owner_break_glass_set_totp_factor('first.owner', '<auth.mfa_factors id>');
-- =====================================================================

-- =====================================================================
-- PART 3 - least privilege for service_role on profiles
-- PART 2 (verbatim copy) only revokes profiles from anon/authenticated, so
-- service_role would keep the platform's default ALL. The app only READS
-- profiles (auth_guard._load_profile: user_id,email,role,is_active); the
-- first OWNER row is inserted by hand in the SQL Editor (runs as postgres).
-- =====================================================================
revoke all on public.profiles from public, service_role;
grant select on public.profiles to service_role;

-- =====================================================================
-- AFTER THE SCRIPT (manual; cannot be done in SQL)
--  1. Dashboard > Authentication > Providers > Email: "Allow new users to
--     sign up" OFF; minimum password length 10+.
--  2. Create the first OWNER (and a second one): Authentication > Users >
--     Add user (auto-confirm), then run the commented insert in STEP 4 above
--     with that user's UUID.
--  3. Staging app secrets (NEVER reuse production values):
--       SUPABASE_URL, SUPABASE_KEY (service_role / secret key),
--       SUPABASE_ANON_KEY, PIN_PEPPER (new random 64+ chars).
--  4. Do not point staging at production Shopee tokens/redirects (refresh
--     tokens rotate; app.py hard-codes the production redirect URL).
--
-- Read-only checks you may run afterwards (not part of the setup):
--   select tablename, rowsecurity from pg_tables
--    where schemaname = 'public' order by 1;              -- all true
--   select grantee, table_name, privilege_type from information_schema.role_table_grants
--    where table_schema = 'public' and grantee in ('anon','authenticated') ;   -- no rows
-- =====================================================================
