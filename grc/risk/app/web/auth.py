"""Browser sign-in with the same API keys. The page only holds a random session cookie."""
import secrets
import time

from fastapi import Request, Response
from fastapi.exceptions import HTTPException

from shared.services.auth import current_role

COOKIE = "grc_session"
LIFETIME = 8 * 60 * 60  # seconds
_sessions: dict[str, tuple[str, float]] = {}  # in memory: a restart signs everyone out


class NeedsLogin(Exception):
    pass


def sign_in(key: str) -> str | None:
    """A new session token, or None if the key may not use these screens."""
    try:
        role = current_role(key.strip())
    except HTTPException:
        return None
    if role not in ("ciso", "admin"):
        return None
    now = time.monotonic()
    for token in [t for t, (_, end) in _sessions.items() if end < now]:
        _sessions.pop(token, None)
    token = secrets.token_urlsafe(32)
    _sessions[token] = (role, now + LIFETIME)
    return token


def set_cookie(response: Response, token: str) -> None:
    response.set_cookie(COOKIE, token, max_age=LIFETIME, httponly=True, samesite="strict")


def role_of(token: str) -> str:
    return _sessions[token][0]


def sign_out(request: Request) -> None:
    _sessions.pop(request.cookies.get(COOKIE, ""), None)


def signed_in_role(request: Request) -> str:
    role, end = _sessions.get(request.cookies.get(COOKIE, ""), ("", 0.0))
    if not role or end < time.monotonic():
        raise NeedsLogin
    return role
