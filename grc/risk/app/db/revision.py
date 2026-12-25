"""Does the database have the tables that this version of the code needs?"""
from functools import cache

from alembic.script import ScriptDirectory
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from grc.risk.app.config import RISK_ROOT


@cache
def needed() -> str:
    """The newest migration in migrations/versions."""
    return ScriptDirectory(str(RISK_ROOT / "migrations")).get_current_head()


def current(engine: Engine) -> str | None:
    try:
        with engine.connect() as connection:
            return connection.scalar(text("SELECT version_num FROM alembic_version"))
    except SQLAlchemyError:
        return None


def problem(engine: Engine) -> str | None:
    """What a person must do, or None if the database is ready."""
    found = current(engine)
    if found == needed():
        return None
    if found is None:
        return "Database is unreachable or not migrated"
    return (f"Database is at migration {found}, but this code needs {needed()}. Run: "
            "python -m alembic -c grc/risk/alembic.ini upgrade head")
