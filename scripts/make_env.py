"""Creates .env with random API keys, and makes sure Git ignores it and the database."""
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
env = root / ".env"
if env.exists():
    print(".env already exists, not changed")
else:
    env.write_text("".join(f"{name}={secrets.token_hex(24)}\n" for name in
                   ["RED_API_KEY", "BLUE_API_KEY", "GRC_API_KEY", "ADMIN_API_KEY"]))
    print(".env created")

ignore = root / ".gitignore"
text = ignore.read_text(encoding="utf-8-sig") if ignore.exists() else ""
missing = [line for line in (".env", "*.db") if line not in text.splitlines()]
if missing:
    ignore.write_text(text.rstrip("\n") + "\n" + "\n".join(missing) + "\n", encoding="utf-8")
    print("added to .gitignore:", ", ".join(missing))
