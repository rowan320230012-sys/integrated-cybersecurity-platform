"""Add this part's own random keys to the root .env, once. It never replaces an existing key:
without the old GRC_SIGNING_KEY, the seals of earlier decisions can no longer be checked.
GRC_COMPLIANCE_KEY lets the compliance part read our hand-over file, and nothing else."""
import secrets

from dotenv import dotenv_values

from grc.risk.app.config import RISK_ROOT

path = RISK_ROOT.parents[1] / ".env"
for name in ("GRC_SIGNING_KEY", "GRC_COMPLIANCE_KEY"):
    if dotenv_values(path, encoding="utf-8-sig").get(name):
        print(f"{name} is already in .env, not changed")
        continue
    text = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    path.write_text(text.rstrip("\n") + ("\n" if text else "")
                    + f"{name}={secrets.token_hex(32)}\n", encoding="utf-8")
    print(f"{name} added to .env")
