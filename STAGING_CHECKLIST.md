# Staging checklist (short) — `onbie-packing-lab`

Full detail: `STAGING_DEPLOYMENT_RUNBOOK.md`. Staging only; never touch production.
Branch `feature/auth-owner-packer`, commit `bfdeb810e45dcbc77b76d14a49d37c9c99e7b446` (or later on that branch).

**Automated locally (no dashboard):**
1. `python3 staging_secrets_tool.py generate` → creates `.streamlit/staging_secrets.toml` (git-ignored, chmod 600) with both peppers; values are never printed.
2. Edit that file: replace the two `REPLACE_ME` with the **staging** service_role and anon keys.
3. `python3 staging_secrets_tool.py check` → must print `OK`.

**Needs dashboard access (cannot be automated):**
4. Supabase `onbie-packing-staging` (`tdsylrxckypbjwgmqzfk`): copy the two keys (Project Settings → API Keys); Authentication: sign-ups OFF, min password ≥ 10, TOTP enrol + verify enabled; create the 2 OWNER Auth users (Auto Confirm). Runbook §3.
5. Supabase SQL Editor (staging, confirm project name in top bar): paste whole `supabase_staging_setup.sql`, Run once. Runbook §4.
6. share.streamlit.io → Create app: repo `onbie/onbie-warehouse`, branch `feature/auth-owner-packer`, main file `app.py`, subdomain `onbie-packing-lab`, **Python 3.12** (same as production), Advanced settings → Secrets = contents of `staging_secrets.toml` (it starts with `AUTH_OWNER_PIN_ENABLED = "false"`). Do not touch the `onbie-packing` app.
7. **Flag-off check** (runbook §7.2): confirm the app starts and shows the login form. For the legacy OWNER login, insert one `profiles` row for an Auth user (runbook §7.2).
8. Bootstrap the OWNERs (runbook §5: derive the 64-hex secret locally, then `owner_bootstrap` twice with the Auth user UUIDs).
9. **Switch the flag:** in the staging app's Settings → Secrets change `AUTH_OWNER_PIN_ENABLED` to `"true"` (also in your local `staging_secrets.toml`), save, reboot the app. Do this only after step 8; with `"true"` and no OWNER rows, nobody can log in as OWNER.
10. Open the TOTP enrolment window per OWNER, enrol, then run the runbook §7 checks (PIN/pepper only at silent prompts).

Leave `SHOPEE_*`, `TIKTOK_*` and `OWNER_RL_TRUST_FORWARDED` unset on staging.
