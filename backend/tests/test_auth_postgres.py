import os
from collections.abc import Iterator
from dataclasses import dataclass
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.engine import Engine, URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import Session, sessionmaker

from app.auth import security
from app.core.config import Settings
from app.db.session import get_db_session
from app.main import app
from app.models.user import User

INTEGRATION_ENABLED = os.getenv("RUN_AUTH_POSTGRES_INTEGRATION_TEST") == "1"
TEST_SECRET = "test-only-signing-secret-with-32-bytes-minimum"
TEST_ISSUER = "launchshield-test"
TEST_AUDIENCE = "launchshield-test-api"


@dataclass
class PostgreSQLAuthTestContext:
    engine: Engine
    session_factory: sessionmaker[Session]


def _database_identity(url: URL) -> tuple[str | None, int | None, str | None]:
    host = url.host
    if isinstance(host, str):
        host = host.strip().lower()
        if host in {"127.0.0.1", "::1"}:
            host = "localhost"
    if host is None:
        host = "localhost"
    port = url.port or 5432
    database = url.database.lower() if isinstance(url.database, str) else None
    return host, port, database


def _configured_development_database_url() -> URL:
    try:
        settings = Settings()
    except ValidationError:
        pytest.fail(
            "The configured development database URL could not be loaded; refusing to run.",
            pytrace=False,
        )

    if settings.database_url is None:
        pytest.fail(
            "DATABASE_URL is not configured; refusing to run integration tests.",
            pytrace=False,
        )

    try:
        return make_url(settings.database_url.get_secret_value())
    except ArgumentError:
        pytest.fail(
            "The configured development database URL could not be parsed; refusing to run.",
            pytrace=False,
        )


def _validate_test_database_url() -> URL:
    raw_url = os.getenv("AUTH_TEST_DATABASE_URL")
    if not raw_url:
        pytest.fail(
            "AUTH_TEST_DATABASE_URL is required for PostgreSQL auth integration tests.",
            pytrace=False,
        )

    try:
        url = make_url(raw_url)
    except ArgumentError:
        pytest.fail(
            "AUTH_TEST_DATABASE_URL is not a valid SQLAlchemy URL.",
            pytrace=False,
        )

    if (
        url.drivername != "postgresql+psycopg"
        or url.username != "launchshield_user"
        or not url.database
        or url.database.lower() in {"launchshield_ai", "postgres"}
        or not url.database.lower().endswith("_test")
    ):
        pytest.fail(
            "AUTH_TEST_DATABASE_URL must target the launchshield_user role in a dedicated *_test database.",
            pytrace=False,
        )

    development_url = _configured_development_database_url()
    test_identity = _database_identity(url)
    development_identity = _database_identity(development_url)
    if test_identity == development_identity:
        pytest.fail(
            "AUTH_TEST_DATABASE_URL identifies the development database; refusing to run.",
            pytrace=False,
        )

    return url


@pytest.fixture
def postgres_auth_context(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[PostgreSQLAuthTestContext, set[str]]]:
    url = _validate_test_database_url()
    engine = create_engine(
        url,
        pool_pre_ping=True,
        echo=False,
        hide_parameters=True,
    )

    created_emails: set[str] = set()
    try:
        with engine.begin() as connection:
            connection.execute(text("SELECT 1"))
            User.__table__.create(connection, checkfirst=True)

        test_session_factory = sessionmaker(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

        def override_database_session() -> Iterator[Session]:
            session = test_session_factory()
            try:
                yield session
            finally:
                session.close()

        app.dependency_overrides[get_db_session] = override_database_session
        monkeypatch.setattr(
            security,
            "get_settings",
            lambda: Settings(
                _env_file=None,
                JWT_SECRET_KEY=TEST_SECRET,
                JWT_ISSUER=TEST_ISSUER,
                JWT_AUDIENCE=TEST_AUDIENCE,
            ),
        )

        context = PostgreSQLAuthTestContext(
            engine=engine,
            session_factory=test_session_factory,
        )
        yield context, created_emails

    finally:
        try:
            app.dependency_overrides.pop(get_db_session, None)
            if created_emails:
                with engine.begin() as connection:
                    connection.execute(
                        delete(User).where(User.email.in_(created_emails))
                    )
        finally:
            app.dependency_overrides.pop(get_db_session, None)
            engine.dispose()


def _register_unique_user(
    client: TestClient,
    created_emails: set[str],
) -> tuple[dict, str, str]:
    unique = uuid4().hex
    email = f"integration-{unique}@example.com"
    created_emails.add(email)
    password = f"integration-password-{unique}"

    response = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert response.status_code == 201
    return response.json(), email, password


@pytest.mark.skipif(
    not INTEGRATION_ENABLED,
    reason="Set RUN_AUTH_POSTGRES_INTEGRATION_TEST=1 to enable PostgreSQL auth integration tests.",
)
def test_registration_persists_user_and_argon2_hash(
    postgres_auth_context: tuple[PostgreSQLAuthTestContext, set[str]],
) -> None:
    context, created_emails = postgres_auth_context

    with TestClient(app) as client:
        user_response, email, password = _register_unique_user(client, created_emails)

    with context.session_factory() as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        assert str(user.id) == user_response["id"]
        assert user.password_hash.startswith("$argon2id$")
        assert security.verify_password(password, user.password_hash)
        assert not security.verify_password("definitely-wrong-password", user.password_hash)


@pytest.mark.skipif(
    not INTEGRATION_ENABLED,
    reason="Set RUN_AUTH_POSTGRES_INTEGRATION_TEST=1 to enable PostgreSQL auth integration tests.",
)
def test_login_correct_password_and_auth_me(
    postgres_auth_context: tuple[PostgreSQLAuthTestContext, set[str]],
) -> None:
    context, created_emails = postgres_auth_context

    with TestClient(app) as client:
        user_response, email, password = _register_unique_user(client, created_emails)
        login_response = client.post(
            "/auth/login",
            json={"email": email, "password": password},
        )

        assert login_response.status_code == 200
        token = login_response.json()["access_token"]
        me_response = client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )

        assert me_response.status_code == 200
        assert me_response.json()["id"] == user_response["id"]
        assert me_response.json()["email"] == email
        assert "password_hash" not in me_response.text

        claims = jwt.decode(
            token,
            TEST_SECRET,
            algorithms=["HS256"],
            issuer=TEST_ISSUER,
            audience=TEST_AUDIENCE,
            options={"require": ["sub", "iat", "exp", "iss", "aud", "jti"]},
        )
        assert all(claim in claims for claim in (
            "sub", "iat", "exp", "iss", "aud", "jti"
        ))
        assert claims["iss"] == TEST_ISSUER
        assert claims["aud"] == TEST_AUDIENCE


@pytest.mark.skipif(
    not INTEGRATION_ENABLED,
    reason="Set RUN_AUTH_POSTGRES_INTEGRATION_TEST=1 to enable PostgreSQL auth integration tests.",
)
def test_login_incorrect_password_returns_generic_error(
    postgres_auth_context: tuple[PostgreSQLAuthTestContext, set[str]],
) -> None:
    _, created_emails = postgres_auth_context

    with TestClient(app) as client:
        _, email, _ = _register_unique_user(client, created_emails)
        response = client.post(
            "/auth/login",
            json={"email": email, "password": "incorrect-password"},
        )

        assert response.status_code == 401
        assert response.json()["detail"] == "Invalid email or password."
        assert "password_hash" not in response.text


@pytest.mark.skipif(
    not INTEGRATION_ENABLED,
    reason="Set RUN_AUTH_POSTGRES_INTEGRATION_TEST=1 to enable PostgreSQL auth integration tests.",
)
def test_postgresql_auth_rejects_development_database_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://launchshield_user:placeholder@localhost:5432/launchshield_ai_test")
    monkeypatch.setenv(
        "AUTH_TEST_DATABASE_URL",
        "postgresql+psycopg://launchshield_user:placeholder@localhost:5432/launchshield_ai_test",
    )

    with pytest.raises(pytest.fail.Exception):
        _validate_test_database_url()
