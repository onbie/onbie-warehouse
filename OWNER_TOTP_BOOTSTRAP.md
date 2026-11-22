# OWNER TOTP — bootstrap & recovery runbook

Applies to OWNER PIN accounts (`AUTH_OWNER_PIN_ENABLED=true`). The application **cannot** claim the
first TOTP factor or replace a registered one by itself: `owner_totp_register` (Postgres) refuses
unless an *enrolment window* was opened by an audited third party. Every step below that says
"SQL Editor" is run **by hand by the operator** (the app never does it).

## 0. One-time prerequisites (per environment) — full detail in `STAGING_DEPLOYMENT_RUNBOOK.md`
1. Run, in this order, in the Supabase SQL Editor: `supabase_auth_setup.sql`,
   `supabase_owner_pin_setup.sql`, `supabase_owner_totp_setup.sql` (or only the combined
   `supabase_staging_setup.sql` on a fresh staging project). The TOTP file refuses to run earlier.
2. Supabase Dashboard → Authentication → enable **MFA (TOTP)** (enrol + verify).
3. Streamlit secrets: `SUPABASE_URL`, `SUPABASE_KEY` (service_role), `SUPABASE_ANON_KEY`,
   `PIN_PEPPER`, `OWNER_PIN_PEPPER` (different from `PIN_PEPPER`), `AUTH_OWNER_PIN_ENABLED = "true"`.
4. The OWNER accounts exist (`owner_bootstrap`, see the runbook §5) and have a Supabase Auth user.

## 1. Bootstrap the FIRST factor of an OWNER (e.g. `first.owner`)
1. Supabase Dashboard → Authentication → Users → create the OWNER's Auth user (email + strong
   password). Copy the user's UUID. Do **not** add any MFA factor there.
2. SQL Editor (role `postgres`):
   ```sql
   select public.owner_break_glass_link_auth('first.owner', '<auth.users id>');
   select public.owner_break_glass_open_totp_enrollment('first.owner', 30);   -- 5..60 minutes
   ```
   Opening the window ends that OWNER's live sessions (epoch bump) and is audited
   (`break_glass_totp_window`). It fails if the OWNER already has a registered factor.
3. Within the window the OWNER logs in (username + PIN) → sidebar **🔐 Keamanan OWNER** →
   *Daftarkan authenticator*: enters the Auth email + password → **Tampilkan QR** (shown once) →
   scans it → enters the first 6-digit code → **Selesaikan**.
4. Same panel → **Buat kode pemulihan baru** (needs a step-up: password + TOTP) → the 10 codes are
   displayed **once**. Print/store them offline, in a different place from the PIN.
5. Verify: audit shows `break_glass_totp_window` then `totp_registered`:
   ```sql
   select at, action, source, target_username from public.owner_audit_log
    where action in ('break_glass_totp_window','totp_registered') order by id desc limit 5;
   ```
6. If the window expires unused: just run the `open_totp_enrollment` call again. If the OWNER cannot
   enrol through the app at all (operator-assisted alternative, no window): enrol + verify a factor
   for that Auth user yourself, then
   `select public.owner_break_glass_set_totp_factor('first.owner', '<auth.mfa_factors id>');`

A second OWNER can be bootstrapped either the same way, or by the first OWNER: **🔐 Keamanan OWNER →
Reset TOTP OWNER lain** (step-up required) opens a 15-minute window for them.

## 2. Recovery behaviour (what opens a window, and what it does)
| Situation | Who acts | Effect |
|---|---|---|
| Lost authenticator, has a recovery code | The OWNER (logged in with PIN) → *Authenticator hilang? Pakai kode pemulihan* | Spends that one code; registered factor cleared; **all** this OWNER's sessions end; remaining codes deleted; 15-minute window opens. Log in again → enrol a new factor → generate new codes. Wrong codes are rate-limited (5 → 15 min, 10 → 12 h) and audited. |
| Lost authenticator and codes | Another active OWNER → *Reset TOTP OWNER lain* (needs step-up; never on oneself) | Same effect as above. |
| No other OWNER can act | Operator, SQL Editor | `owner_break_glass_set_totp_factor('<user>', null)` then `owner_break_glass_open_totp_enrollment('<user>', 30)`. |
| New factor for an OWNER that already has one | — | **Not possible** except via the three rows above. `register` returns `exists`. |

While the window is open the app deletes any leftover Supabase factors of that Auth user (only after
the password is proven and Postgres confirms *no registered factor + window open*), so step-up's
"exactly one verified factor" rule holds. Deleting a *verified* factor signs that user out of
Supabase everywhere; the app's own sessions are unaffected.

## 3. Things to know
- The QR/secret and the recovery codes exist only in the run that created them; closing the tab
  loses them → start the enrolment / generate a new set.
- Enrolment state expires after 10 minutes; at most 5 wrong first-codes, then start over.
- OAuth (Shopee/TikTok) always asks for a **fresh** step-up after the provider redirects back; a
  grant from before the redirect is burned.
- Needs a staging check before production: real Supabase Auth shapes (`mfa.enroll`, `admin.mfa.*`,
  JWT `aal`/`amr`), supabase-py version pin.
