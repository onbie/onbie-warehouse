# Staging deployment runbook — OWNER PIN + TOTP authentication

Scope: a **new, empty Supabase staging project** and a **separate staging Streamlit app**.
Never run any of this against the production project or the production app.
Nothing here has been executed against a real Supabase project yet; every "expect" below is what the
local PostgreSQL 16 tests produced, and each step marked **[STAGING CHECK]** is a place where real
Supabase behaviour must be confirmed and reported back.

Related: `OWNER_TOTP_BOOTSTRAP.md` (first-factor bootstrap + recovery behaviour in detail).

---

## 1. What is deployed

| File | Role |
|---|---|
| `supabase_staging_setup.sql` | **Use this on a fresh staging project.** One paste, in order: guard → app tables → auth (PACKER) → OWNER PIN → OWNER TOTP → least privilege. Idempotent. |
| `supabase_auth_setup.sql` → `supabase_owner_pin_setup.sql` → `supabase_owner_totp_setup.sql` | The same three parts standalone, for an existing project (later, production). **Fixed order**; the TOTP file refuses to run earlier (step 0 guard). |
| `app.py`, `auth_guard.py`, `account_admin.py`, `step_up.py`, `owner_recovery.py`, `totp_enrollment.py`, `owner_security_ui.py`, `pages/tiktok_callback.py` | Application code. |

`supabase_staging_setup.sql` contains verbatim copies of the three standalone files (a test enforces
this). PART 3 additionally trims `service_role` on `profiles` to SELECT only (the standalone
`supabase_auth_setup.sql` leaves the Supabase default there — the only intended difference).

## 2. Environment variables / Streamlit secrets (staging app → Settings → Secrets)

| Name | Required | Value / rule |
|---|---|---|
| `SUPABASE_URL` | yes | staging project URL |
| `SUPABASE_KEY` | yes | **service_role** key (server only; the app refuses an anon key here) |
| `SUPABASE_ANON_KEY` | yes | anon / publishable key (used only for OWNER password sign-in; must differ from the service key) |
| `PIN_PEPPER` | yes | ≥ 32 random chars (PACKER PIN secret) |
| `OWNER_PIN_PEPPER` | when the flag is on | ≥ 32 random chars, **different from `PIN_PEPPER` and from both Supabase keys** |
| `AUTH_OWNER_PIN_ENABLED` | optional | `"true"` to enable OWNER username+PIN login. Unset/`false` = legacy OWNER (Supabase email+password) and **no step-up/TOTP UI**. Any other value stops the app (fail closed). |
| `OWNER_RL_TRUST_FORWARDED` | optional | leave unset (X-Forwarded-For is not trusted on Streamlit Cloud) |
| `APP_BASE_URL` | staging: yes if Shopee is configured | the staging app's own `https://…streamlit.app` URL (no trailing slash). Used as the Shopee OAuth redirect. Unset = production URL (production behaviour unchanged), so **a staging app that has Shopee secrets must set it**. |
| `SHOPEE_PARTNER_ID`, `SHOPEE_PARTNER_KEY`, `TIKTOK_APP_KEY`, `TIKTOK_APP_SECRET`, `TIKTOK_AUTH_URL` | **leave unset on staging by default** | The app then runs normally and Connect shows a configuration error. Set them only to test OAuth step-up, and only after the staging redirect URL is registered in Shopee Open Platform / TikTok Partner Center; never reuse the production tokens. |

Generate peppers (do not reuse, do not commit): `python3 -c "import secrets;print(secrets.token_hex(32))"`.
Rotating `OWNER_PIN_PEPPER` invalidates every OWNER PIN **and** every recovery code.
Existing Shopee/TikTok secrets are unchanged by this work.

## 3. Create the project and configure Supabase Auth (manual, Dashboard)

1. Create a new project (e.g. `onbie-packing-test`). Confirm its name in the top bar before using the SQL Editor.
2. **Authentication → Sign In / Providers → Email:** *Allow new users to sign up* **OFF**; minimum password length ≥ 10; email provider enabled.
3. **MFA (TOTP):** Supabase documents TOTP MFA as enabled by default on all projects. **[STAGING CHECK]**
   In the Dashboard (Authentication → Sign In / Providers, the multi-factor section — the exact label may differ by
   Dashboard version) confirm that TOTP **enrol** and **verify** are both enabled. If either is disabled, step-up and
   enrolment will fail.
4. Do **not** add MFA factors by hand in the Dashboard; the app enrols them.
5. Create two Auth users (Authentication → Users → Add user, *Auto Confirm User* ticked, strong passwords). Note each user's UUID.
   They are the OWNERs' step-up identities (password + TOTP); they are different credentials from the OWNER PIN.

## 4. Run the migration (SQL Editor, staging project only)

1. Open `supabase_staging_setup.sql`, paste the **entire** file, Run **once**.
   PART 0 aborts if an application table already holds rows (it is a safety guard for production look-alikes).
2. Re-running is safe. **Never re-run only `supabase_owner_pin_setup.sql`** after the TOTP part is installed: it reverts
   `owner_audit_denied()` to its pre-TOTP version. If you ever do, run `supabase_owner_totp_setup.sql` right after.
3. Run the read-only verification queries below (they change nothing).

### 4.1 Verification queries (read-only)

```sql
-- V1 RLS on every auth table                                   expect: 5 rows, rls = true
select relname, relrowsecurity as rls from pg_class
 where relnamespace = 'public'::regnamespace and relkind = 'r'
   and relname in ('profiles','packer_accounts','owner_accounts','owner_audit_log','owner_recovery_codes') order by 1;

-- V2 anon / authenticated hold no table or column privileges   expect: 0 rows
select grantee, table_name, privilege_type from information_schema.role_table_grants
 where table_schema = 'public' and grantee in ('anon','authenticated')
union all
select grantee, table_name || '.' || column_name, privilege_type from information_schema.column_privileges
 where table_schema = 'public' and grantee in ('anon','authenticated');

-- V3 functions: SECURITY DEFINER, pinned search_path, who may execute
-- expect: every owner_*/packer_* function secdef = true with a search_path config, anon_x = false, auth_x = false;
-- service_x = true only for: owner_create, owner_login, owner_recovery_consume, owner_recovery_generate, owner_set_active,
--   owner_set_pin, owner_totp_enrollment_open, owner_totp_register, owner_totp_reset, owner_unlock, packer_create,
--   packer_login, packer_reserve_code, packer_set_active, packer_set_pin, packer_unlock, packer_unlock_all.
-- Known/benign: the trigger functions owner_audit_guard, owner_guard_changes, packer_guard_changes are not security
--   definer; packer_guard_changes (pre-existing) is executable by anon/authenticated but cannot be called except as a trigger.
select p.proname, p.prosecdef as secdef, coalesce(p.proconfig::text,'') as config,
       has_function_privilege('anon', p.oid, 'EXECUTE') as anon_x,
       has_function_privilege('authenticated', p.oid, 'EXECUTE') as auth_x,
       has_function_privilege('service_role', p.oid, 'EXECUTE') as service_x
  from pg_proc p where p.pronamespace = 'public'::regnamespace
   and (p.proname like 'owner\_%' or p.proname like 'packer\_%') order by 1;

-- V4 secrets unreadable even for service_role                  expect: false | false | false
select has_column_privilege('service_role','public.owner_accounts','pin_hash','SELECT')        as owner_pin_hash,
       has_column_privilege('service_role','public.packer_accounts','pin_hash','SELECT')       as packer_pin_hash,
       has_column_privilege('service_role','public.owner_recovery_codes','code_hash','SELECT') as recovery_code_hash;

-- V5 service_role cannot write the owner tables directly       expect: false | false | false
select has_table_privilege('service_role','public.owner_accounts','INSERT,UPDATE,DELETE')       as owner_accounts_write,
       has_table_privilege('service_role','public.owner_audit_log','INSERT,UPDATE,DELETE')      as audit_write,
       has_table_privilege('service_role','public.owner_recovery_codes','INSERT,UPDATE,DELETE') as recovery_write;

-- V6 TOTP columns / unique index / audit vocabulary            expect: 5 | owner_accounts_totp_factor_uidx | true
select count(*) as totp_columns from information_schema.columns where table_schema='public' and table_name='owner_accounts'
   and column_name in ('totp_factor_id','totp_enrolled_at','totp_registration_until','recovery_failed_streak','recovery_locked_until');
select indexname from pg_indexes where schemaname='public' and indexname = 'owner_accounts_totp_factor_uidx';
select pg_get_constraintdef(oid) ~ 'break_glass_totp_window' and pg_get_constraintdef(oid) ~ 'recovery_failed' as audit_vocabulary_ok
  from pg_constraint where conname = 'owner_audit_log_action_check';

-- V7 append-only audit triggers                                expect: owner_audit_no_delete / _no_truncate / _no_update
select tgname from pg_trigger where tgrelid = 'public.owner_audit_log'::regclass and not tgisinternal order by 1;

-- V8 pgcrypto location                                         expect: pgcrypto | extensions
select e.extname, n.nspname as schema from pg_extension e join pg_namespace n on n.oid = e.extnamespace where e.extname = 'pgcrypto';
```

These eight queries were executed against a **local PostgreSQL 16** loaded with `supabase_staging_setup.sql`
(roles and `auth.users` mocked), with the "expect" results above. They have **not** been run on Supabase **[STAGING CHECK]**:
on Supabase also confirm that `anon`/`authenticated` really get nothing (Supabase's default privileges differ from the mock).

## 5. Create the two OWNER accounts (operator, SQL Editor)

Needs `OWNER_PIN_PEPPER` (same value as in the staging secrets). The SQL only ever sees a derived 64-hex value, never a PIN.

1. Choose a random 6-digit PIN for each OWNER and hand it over privately
   (`python3 -c "import secrets;print(''.join(secrets.choice('0123456789') for _ in range(6)))"`).
2. Derive the secret on your machine. Both the pepper and the PIN are typed at silent prompts, so neither
   appears in the command text, the shell history or the process list (the username is not secret):
   ```bash
   read -rsp "OWNER_PIN_PEPPER: " OWNER_PIN_PEPPER; echo
   read -rsp "OWNER PIN (6 digits): " OWNER_PIN; echo
   read -rp  "OWNER username: " OWNER_USERNAME
   export OWNER_PIN_PEPPER OWNER_PIN OWNER_USERNAME
   python3 -c "import hashlib,hmac,os;print(hmac.new(os.environ['OWNER_PIN_PEPPER'].encode(),f\"onbie-owner-pin-v1:{os.environ['OWNER_USERNAME']}:{os.environ['OWNER_PIN']}\".encode(),hashlib.sha256).hexdigest())"
   unset OWNER_PIN_PEPPER OWNER_PIN OWNER_USERNAME
   ```
   Never type the PIN or the pepper as a literal in a command (`OWNER_PIN=123456 ...`, `export OWNER_PIN=...`).
   Use a fresh terminal, run it once per OWNER, and copy only the printed 64-hex value into the SQL below.
   (The command is verified equal to the app's `auth_guard.derive_owner_pin_secret`.) Usernames: `^[a-z][a-z0-9_.]{7,31}$`.
3. SQL Editor — twice (two different usernames); the third argument links the OWNER to its Supabase Auth user:
   ```sql
   select public.owner_bootstrap('first.owner',  '<64-hex for first.owner>',  '<auth user uuid 1>');
   select public.owner_bootstrap('second.owner', '<64-hex for second.owner>', '<auth user uuid 2>');
   ```
   Bootstrap closes itself once two OWNER rows exist; later OWNERs are created by an active OWNER from the app (step-up required) and linked with `owner_break_glass_link_auth(username, auth_user_uuid)`.
4. Deactivating an OWNER is refused if fewer than 2 other active OWNERs would remain.

## 6. Deploy the staging app and bootstrap the first TOTP factor

1. Create the **separate** staging app (Streamlit Community Cloud → *Create app* → *Deploy a public app from GitHub*, or your private-repo option):
   repository `onbie/onbie-warehouse`, branch **`feature/auth-owner-packer`** (never `main`), main file path **`app.py`**,
   custom subdomain `onbie-packing-lab` (must differ from `onbie-packing`). *Advanced settings* → Python version
   as production, and paste the staging secrets (§2, TOML) into *Secrets*. Deploy. Do **not** touch, reboot or redeploy `onbie-packing.streamlit.app`.
   Streamlit redeploys the staging app on every push to that branch; the production app keeps following `main`.
2. Open the OWNER bootstrap window for each OWNER (SQL Editor, 5–60 minutes; ends that OWNER's live sessions):
   ```sql
   select public.owner_break_glass_open_totp_enrollment('first.owner', 30);
   ```
3. The OWNER logs in (username + PIN) → sidebar **🔐 Keamanan OWNER** → *Daftarkan authenticator* → Auth email + password → **Tampilkan QR** → scan → first 6-digit code → **✅ Selesaikan**.
4. **Buat kode pemulihan baru** (step-up: password + TOTP) → store the 10 codes offline (shown once).
5. Repeat for the second OWNER. Then run:
   ```sql
   select id, at, action, source, target_username from public.owner_audit_log order by id desc limit 20;
   -- expect per OWNER: bootstrap, break_glass_totp_window, totp_registered, recovery_generated
   select username, totp_factor_id is not null as has_factor, totp_enrolled_at, totp_registration_until
     from public.owner_accounts order by username;      -- expect has_factor = true, window cleared (null)
   ```

## 7. Staging test checklist (real Supabase) — report each result

1. PACKER login/packing unchanged (flag on and off).
2. Flag off (`AUTH_OWNER_PIN_ENABLED = "false"`, the initial state): legacy OWNER login works and **no** security panel/step-up appears.
   Legacy login (`auth_guard.authenticate`) signs in with Supabase Auth email + password and then requires a **`public.profiles` row**
   for that Auth user with `role = 'OWNER'` and `is_active = true` (`_load_profile` / `_profile_is_usable`); without it the login is refused.
   `owner_bootstrap` does **not** create this row, and the app only has SELECT on `profiles`, so insert it by hand
   (SQL Editor, **staging project only**; it runs as `postgres`). Use one of the two Auth users from §3 (UUID from Authentication → Users) and that user's email:
   ```sql
   insert into public.profiles (user_id, email, role, is_active)
   values ('<auth user uuid>', '<that user''s email>', 'OWNER', true);
   ```
   (Same statement as the commented STEP 4 in `supabase_staging_setup.sql`; `user_id` references `auth.users`, so the Auth user must exist first.)
   Then log in on the OWNER (email) tab. Switch the flag to `"true"` only afterwards (§6 step 2 onwards); while it is on, the email login is closed and this row is unused.
3. Wrong PIN ×5 → 5-minute lock; unlock by the other OWNER; PACKER unaffected.
4. Enrolment without an open window is refused (UI says it was not opened; no Auth call made).
5. Enrolment: QR renders (**[STAGING CHECK]** the QR value Supabase returns — raw `<svg>` or `data:` URL — and that `st.image` displays it; otherwise only the manual key is shown), code verifies, factor registered; QR/key not shown again after a rerun.
6. Step-up: correct password+code issues a grant (≤ 300 s, single use); wrong code, wrong password, other user's credentials, a second factor added in the Dashboard → all refused with the generic message.
7. Step-up must not sign the user out elsewhere (`sign_out` scope local): keep a second browser logged in as the same Auth user; it must survive a step-up.
8. Sensitive actions (create OWNER, reset PIN, deactivate, unlock, PACKER admin, Shopee/TikTok connect) each consume one grant.
9. OAuth: redirect back from Shopee/TikTok asks for a **fresh** step-up even if a grant existed; after it, the exchange happens once; the pending code expires after 5 minutes.
10. Recovery: generate codes; redeem one → session ends, factor cleared, window 15 min; log in → enrol a new factor → generate new codes; old codes dead. Wrong code ×5 → locked 15 min (audited `recovery_failed`).
11. Reset by another OWNER: works with step-up; self-reset impossible.
12. Audit: `select action, count(*) from public.owner_audit_log group by 1;` shows the expected actions and no secrets in `detail`.
13. Real Supabase shapes: `mfa.enroll`, `admin.mfa.list_factors/delete_factor` (needs the service key), JWT claims `aal`/`amr`/`iat`; a TOTP code cannot be replayed within its window; `challenge_and_verify` available in the installed supabase-py.
14. Installed versions: record `pip freeze | grep -i -E "supabase|gotrue|streamlit"` on staging (requirements pin `streamlit==1.40.0`, `supabase>=2.9.0` — pin the supabase version that passes).

## 8. Rollback precautions

* **App rollback (fast, safe):** set `AUTH_OWNER_PIN_ENABLED = "false"` (or remove it) and redeploy/reboot. OWNER login returns to Supabase email+password, PACKER is untouched, no SQL change needed. PIN sessions are dropped.
* **SQL is additive.** Do **not** `drop table owner_*` / `drop function owner_*` to roll back: `owner_audit_log` is append-only by design (delete/update/truncate triggers) and holds the evidence; dropping loses it. If staging must be reset, delete the **whole staging project** (never a production one).
* Do not use "undo" by re-running an older SQL file: re-running `supabase_owner_pin_setup.sql` alone downgrades `owner_audit_denied()`; the audit-action constraint stays widened (harmless). Always follow with `supabase_owner_totp_setup.sql`.
* Before any change on a project with real data: take a backup/snapshot, export `owner_audit_log` (CSV), and keep a way in — at least two active OWNERs, and the break-glass functions (`postgres` role only).
* A TOTP lock-out recovery path always exists without the app: `select public.owner_break_glass_set_totp_factor('<user>', null); select public.owner_break_glass_open_totp_enrollment('<user>', 30);` (audited). Rotating `OWNER_PIN_PEPPER` is **not** a rollback — it invalidates all PINs and recovery codes.
* Deleting a verified Supabase MFA factor signs that Auth user out of Supabase everywhere; do it only deliberately.
* Production later: use the three standalone files in order (not the staging file), after a successful staging pass and with the production-data guard and backup above.

## 9. Known limitations (accepted, documented)

* Rate limiters in Python are per Streamlit process; the authoritative lockout is in Postgres.
* A password-only attacker (knows the Auth password, not the PIN) can add a second Supabase factor and make step-up fail closed until an operator/OWNER clears it (denial of service, not access).
* `packer_guard_changes()` (pre-existing trigger function) is executable by `anon/authenticated` but only usable as a trigger.
* supabase-py is not pinned in `requirements.txt` (`>=2.9.0`); pin after the staging pass.
