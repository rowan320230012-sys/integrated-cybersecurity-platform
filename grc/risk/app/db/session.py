"""One engine per app; one session per request."""
from fastapi import Request
from sqlalchemy.orm import Session


def get_session(request: Request):
    with Session(request.app.state.engine) as session:
        yield session
