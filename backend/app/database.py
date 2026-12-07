"""Local SQLite engine, session management, and explicit schema initialization."""

from collections.abc import Iterator
from contextlib import contextmanager
from functools import cache
from pathlib import Path, PureWindowsPath
from sqlite3 import Connection

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine, URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import ConnectionPoolEntry

from .config import Settings
from .models import Base

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
INVALID_DATABASE_URL = "DATABASE_URL must use a local SQLite file without credentials, a host, or URI options."


def resolve_database_url(database_url: str) -> URL:
    try:
        url = make_url(database_url)
    except (ArgumentError, ValueError):
        raise ValueError(INVALID_DATABASE_URL) from None

    database = url.database
    if (
        url.drivername not in {"sqlite", "sqlite+pysqlite"}
        or any(part is not None for part in (url.username, url.password, url.host, url.port))
        or "?" in database_url
        or not database
        or database == ":memory:"
        or database.lower().startswith("file:")
        or database.replace("\\", "/").startswith("//")
    ):
        raise ValueError(INVALID_DATABASE_URL)

    path = Path(database)
    if not path.is_absolute() and (path.anchor or PureWindowsPath(database).drive):
        raise ValueError(INVALID_DATABASE_URL)
    try:
        path = (REPOSITORY_ROOT / path).resolve()
    except (OSError, RuntimeError, ValueError):
        raise ValueError(INVALID_DATABASE_URL) from None
    if path.as_posix().startswith("//"):
        raise ValueError(INVALID_DATABASE_URL)
    if path.is_relative_to(REPOSITORY_ROOT) and not path.name.endswith((".db", ".sqlite", ".sqlite3")):
        raise ValueError("A database inside the repository must use an ignored .db, .sqlite, or .sqlite3 filename.")
    return url.set(database=str(path))


def _enable_foreign_keys(connection: Connection, _record: ConnectionPoolEntry) -> None:
    original_autocommit = connection.autocommit
    connection.autocommit = True
    try:
        connection.execute("PRAGMA foreign_keys=ON").close()
    finally:
        connection.autocommit = original_autocommit


def create_database_engine(settings: Settings | None = None) -> Engine:
    if settings is None:
        settings = Settings()
    engine = create_engine(
        resolve_database_url(settings.database_url),
        connect_args={"autocommit": False, "check_same_thread": False},
        echo=False,
        hide_parameters=True,
    )
    event.listen(engine, "connect", _enable_foreign_keys)
    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False)


@cache
def get_session_factory() -> sessionmaker[Session]:
    return create_session_factory(create_database_engine())


@contextmanager
def session_scope(factory: sessionmaker[Session] | None = None) -> Iterator[Session]:
    """Open a fresh session, commit on success, and roll back on failure."""
    if factory is None:
        factory = get_session_factory()
    with factory.begin() as session:
        yield session


def initialize_database(engine: Engine | None = None) -> None:
    """Create missing tables without replacing tables or their data."""
    owns_engine = engine is None
    if engine is None:
        engine = create_database_engine()
    try:
        Base.metadata.create_all(engine)
    finally:
        if owns_engine:
            engine.dispose()


if __name__ == "__main__":
    try:
        initialize_database()
    except ValueError as error:
        raise SystemExit(str(error)) from None
