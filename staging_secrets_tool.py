#!/usr/bin/env python3
"""Local helper for the STAGING Streamlit secrets. Never prints secret values.

  python3 staging_secrets_tool.py generate   # create the 2 peppers -> .streamlit/staging_secrets.toml (chmod 600, git-ignored)
  python3 staging_secrets_tool.py check      # validate that file (names, lengths, placeholders) without printing values

Workflow: run `generate`, open .streamlit/staging_secrets.toml locally, fill the 3 Supabase
values from the STAGING project Dashboard, run `check`, then paste the whole file into the
staging app's Settings -> Secrets. Never paste production values into it.
"""
import os
import secrets
import stat
import sys
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None

PATH = Path(".streamlit") / "staging_secrets.toml"
STAGING_REF = "tdsylrxckypbjwgmqzfk"
APP_URL = "https://onbie-packing-lab.streamlit.app"
PLACEHOLDER = "REPLACE_ME"
REQUIRED = ("SUPABASE_URL", "SUPABASE_KEY", "SUPABASE_ANON_KEY", "PIN_PEPPER", "OWNER_PIN_PEPPER",
            "AUTH_OWNER_PIN_ENABLED", "APP_BASE_URL")
FORBIDDEN = ("SHOPEE_PARTNER_ID", "SHOPEE_PARTNER_KEY", "TIKTOK_APP_KEY", "TIKTOK_APP_SECRET",
             "TIKTOK_AUTH_URL", "OWNER_RL_TRUST_FORWARDED")


def generate():
    if PATH.exists():
        sys.exit(f"{PATH} already exists; refusing to overwrite (delete it yourself to regenerate).")
    PATH.parent.mkdir(exist_ok=True)
    body = (
        f'SUPABASE_URL = "https://{STAGING_REF}.supabase.co"\n'
        f'SUPABASE_KEY = "{PLACEHOLDER}"        # STAGING service_role key (Dashboard > Project Settings > API Keys)\n'
        f'SUPABASE_ANON_KEY = "{PLACEHOLDER}"   # STAGING anon / publishable key\n'
        f'PIN_PEPPER = "{secrets.token_hex(32)}"\n'
        f'OWNER_PIN_PEPPER = "{secrets.token_hex(32)}"\n'
        'AUTH_OWNER_PIN_ENABLED = "false"   # keep false until the OWNER rows exist; then "true" (STAGING_CHECKLIST.md)\n'
        f'APP_BASE_URL = "{APP_URL}"\n'
    )
    fd = os.open(PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(body)
    print(f"Created {PATH} (mode 600). Peppers generated, not displayed.")
    print(f"Next: replace the two {PLACEHOLDER} values with the STAGING keys, then run: check")


def check():
    if tomllib is None:
        sys.exit("Python 3.11+ required for `check`.")
    if not PATH.exists():
        sys.exit(f"{PATH} not found. Run `generate` first.")
    if PATH.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        print("WARN: file is readable by group/others; run chmod 600.")
    with open(PATH, "rb") as f:
        cfg = tomllib.load(f)
    errs = []
    for k in REQUIRED:
        v = str(cfg.get(k, "")).strip()
        if not v:
            errs.append(f"{k}: missing")
        elif PLACEHOLDER in v:
            errs.append(f"{k}: still a placeholder")
    for k in FORBIDDEN:
        if k in cfg:
            errs.append(f"{k}: must be unset on staging")
    g = lambda k: str(cfg.get(k, "")).strip()
    if g("SUPABASE_URL") != f"https://{STAGING_REF}.supabase.co":
        errs.append("SUPABASE_URL: is not the staging project URL")
    for k in ("PIN_PEPPER", "OWNER_PIN_PEPPER"):
        if len(g(k)) < 32:
            errs.append(f"{k}: shorter than 32 chars")
    vals = [g(k) for k in ("PIN_PEPPER", "OWNER_PIN_PEPPER", "SUPABASE_KEY", "SUPABASE_ANON_KEY") if g(k)]
    if len(set(vals)) != len(vals):
        errs.append("PIN_PEPPER, OWNER_PIN_PEPPER and the two Supabase keys must all be different")
    if g("AUTH_OWNER_PIN_ENABLED") not in ("true", "false"):
        errs.append("AUTH_OWNER_PIN_ENABLED: must be \"true\" or \"false\"")
    if g("APP_BASE_URL") != APP_URL:
        errs.append(f"APP_BASE_URL: expected {APP_URL}")
    if errs:
        print("NOT READY:\n  - " + "\n  - ".join(errs))
        sys.exit(1)
    print("OK: names, lengths, distinctness and staging URLs look right (values not shown).")
    print("Not verifiable here: that the two keys are really staging keys, and which one is service_role vs anon.")


if __name__ == "__main__":
    {"generate": generate, "check": check}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
