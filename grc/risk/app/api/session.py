"""Sign-in for the React screens. The key is sent once; the browser then keeps only a random
cookie that its scripts cannot read."""
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from grc.risk.app.api.access import UI_HEADER, allowed
from grc.risk.app.web import auth

router = APIRouter(prefix="/api/v1/session", tags=["Session"])


class SignIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str = Field(min_length=1, max_length=500)


class SessionRead(BaseModel):
    role: str


@router.post("", response_model=SessionRead)
def sign_in(data: SignIn, request: Request, response: Response):
    if request.headers.get(UI_HEADER) != "1":
        raise HTTPException(403, f"Header {UI_HEADER} is missing")
    token = auth.sign_in(data.key)
    if token is None:
        raise HTTPException(401, "This key cannot open the GRC screens")
    auth.set_cookie(response, token)
    response.headers["Cache-Control"] = "no-store"
    return SessionRead(role=auth.role_of(token))


@router.get("", response_model=SessionRead)
def who_am_i(role: Annotated[str, Depends(allowed)]):
    return SessionRead(role=role)


@router.delete("", status_code=204, dependencies=[Depends(allowed)])
def sign_out(request: Request, response: Response):
    auth.sign_out(request)
    response.delete_cookie(auth.COOKIE)
