"""API keys and roles (M01-06). Keys come from environment variables only."""
import hmac
import os

from fastapi import Depends, HTTPException, Security
from fastapi.security import APIKeyHeader

ROLE_KEYS = {
    "red_operator": "RED_API_KEY",
    "soc_analyst": "BLUE_API_KEY",
    "ciso": "GRC_API_KEY",
    "admin": "ADMIN_API_KEY",
}
header = APIKeyHeader(name="X-API-Key", auto_error=False)


def current_role(key: str | None = Security(header)) -> str:
    if key:
        for role, variable in ROLE_KEYS.items():
            expected = os.getenv(variable)
            if expected and hmac.compare_digest(key.encode(), expected.encode()):
                return role
    raise HTTPException(401, "Missing or invalid API key")


def require(*roles: str):
    def check(role: str = Depends(current_role)) -> str:
        if role not in roles:
            raise HTTPException(403, f"Role {role} is not allowed to do this")
        return role
    return check
