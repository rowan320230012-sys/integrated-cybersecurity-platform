"""Add a random GRC_SIGNING_KEY to the root .env, once. It never replaces an existing key:
without the old key, the seals of earlier decisions can no longer be checked."""
import secrets

from dotenv import dotenv_values

from grc.risk.app.config import RISK_ROOT

path = RISK_ROOT.parents[1] / ".env"
if dotenv_values(path, encoding="utf-8-sig").get("GRC_SIGNING_KEY"):
    print("GRC_SIGNING_KEY is already in .env, not changed")
else:
    text = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    path.write_text(text.rstrip("\n") + ("\n" if text else "")
                    + f"GRC_SIGNING_KEY={secrets.token_hex(32)}\n", encoding="utf-8")
    print("GRC_SIGNING_KEY added to .env")
