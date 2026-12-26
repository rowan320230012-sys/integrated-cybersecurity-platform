"""Creates .env with random API keys, and makes sure Git ignores it and the database."""
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
env = root / ".env"
current = env.read_text(encoding="utf-8-sig") if env.exists() else ""
names = ["RED_API_KEY", "BLUE_API_KEY", "GRC_API_KEY", "ADMIN_API_KEY", "POSTGRES_PASSWORD",
         "AUDIT_HMAC_KEY"]  # AUDIT_HMAC_KEY seals the audit log; never change it afterwards
have = {line.split("=")[0] for line in current.splitlines()}
new = "".join(f"{name}={secrets.token_hex(24)}\n" for name in names if name not in have)
if new:
    env.write_text(current.rstrip("\n") + ("\n" if current else "") + new, encoding="utf-8")
    print(".env updated")
else:
    print(".env already complete, not changed")

ignore = root / ".gitignore"
text = ignore.read_text(encoding="utf-8-sig") if ignore.exists() else ""
missing = [line for line in (".env", "*.db") if line not in text.splitlines()]
if missing:
    ignore.write_text(text.rstrip("\n") + "\n" + "\n".join(missing) + "\n", encoding="utf-8")
    print("added to .gitignore:", ", ".join(missing))
