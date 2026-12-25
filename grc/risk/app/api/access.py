"""Who may use the API: an API key (programs), or the browser's sign-in cookie (our screens)."""
from typing import Annotated

from fastapi import HTTPException, Request, Security

from grc.risk.app.web import auth
from shared.services.auth import current_role, header

UI_HEADER = "X-GRC-UI"


def signed_in(request: Request, key: str | None) -> str:
    """The role of the caller. A key always wins. A cookie may change data only together with a
    header that another website cannot add, so a foreign page cannot act for a signed-in person."""
    if key:
        return current_role(key)
    try:
        role = auth.signed_in_role(request)
    except auth.NeedsLogin:
        raise HTTPException(401, "Missing or invalid API key, or not signed in") from None
    if request.method not in ("GET", "HEAD") and request.headers.get(UI_HEADER) != "1":
        raise HTTPException(403, f"Header {UI_HEADER} is missing")
    return role


def people(*roles: str):
    def check(request: Request, key: Annotated[str | None, Security(header)]) -> str:
        role = signed_in(request, key)
        if role not in roles:
            raise HTTPException(403, f"Role {role} is not allowed to do this")
        return role
    return check


allowed = people("ciso", "admin")
