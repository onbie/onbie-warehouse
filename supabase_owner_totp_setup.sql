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
