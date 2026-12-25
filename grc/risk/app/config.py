"""Settings from environment variables. No secret has a default value."""
import os
from pathlib import Path

from dotenv import load_dotenv

RISK_ROOT = Path(__file__).resolve().parents[1]

load_dotenv(RISK_ROOT.parents[1] / ".env")


def database_url() -> str:
    """Own variable, so this part never opens M01's database by accident (ADR 0002)."""
    return os.getenv("GRC_DATABASE_URL") or f"sqlite:///{(RISK_ROOT / 'grc_risk.db').as_posix()}"


def signing_key() -> str | None:
    """The secret for sealing CISO decisions, or None if it is missing or too short."""
    key = os.getenv("GRC_SIGNING_KEY", "")
    return key if len(key) >= 32 else None
