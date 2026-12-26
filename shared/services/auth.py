"""API keys and roles (M01-06). Keys come from environment variables only."""
import hmac
import os

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader

from shared.services import meter
from shared.services.errors import ApiError

ROLE_KEYS = {
    "red_operator": "RED_API_KEY",
    "soc_analyst": "BLUE_API_KEY",
    "ciso": "GRC_API_KEY",
    "admin": "ADMIN_API_KEY",
}
header = APIKeyHeader(name="X-API-Key", auto_error=False)


def current_role(key: str | None = Security(header), request: Request = None) -> str:
    """Key first, so code that calls current_role(key) directly (GRC screens) keeps working."""
    if key and isinstance(key, str):
        for role, variable in ROLE_KEYS.items():
            expected = os.getenv(variable)
            if expected and hmac.compare_digest(key.encode(), expected.encode()):
                if request is not None:
                    request.state.role = role  # read by the usage meter
                if meter.over_budget(role):
                    raise ApiError(429, "BUDGET_EXCEEDED",
                                   f"Role {role} used its CALL_BUDGET_PER_HOUR; try next hour")
                return role
    raise HTTPException(401, "Missing or invalid API key")


def require(*roles: str):
    def check(role: str = Depends(current_role)) -> str:
        if role not in roles:
            raise HTTPException(403, f"Role {role} is not allowed to do this")
        return role
    return check
