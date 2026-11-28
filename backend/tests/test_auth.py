from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import security
from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_db_session
from app.main import app
from app.models.user import User

TEST_SECRET = "test-only-signing-secret-with-32-bytes-minimum"
TEST_ISSUER = "launchshield-test"
TEST_AUDIENCE = "launchshield-test-api"


@pytest.fixture
def test_session_factory() -> Iterator[sessionmaker[Session]]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    yield factory
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def client(
    monkeypatch: pytest.MonkeyPatch,
    test_session_factory: sessionmaker[Session],
) -> Iterator[TestClient]:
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
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db_session, None)


def _register(client: TestClient, email: str = "user@example.com") -> dict:
    response = client.post(
        "/auth/register",
        json={"email": email, "password": "a-strong-password-123"},
    )
    assert response.status_code == 201
    return response.json()


def test_registration_stores_argon2id_hash_and_returns_no_secret(
    client: TestClient,
    test_session_factory: sessionmaker[Session],
) -> None:
    user_response = _register(client, "  USER@Example.com ")

    assert user_response["email"] == "user@example.com"
    assert "password" not in user_response
    assert "password_hash" not in user_response

    with test_session_factory() as session:
        user = session.scalar(select(User))
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert security.verify_password(
            "a-strong-password-123", user.password_hash
        )
        assert not security.verify_password("wrong-password", user.password_hash)


def test_registration_rejects_duplicate_email(client: TestClient) -> None:
    _register(client)

    response = client.post(
        "/auth/register",
        json={"email": "USER@example.com", "password": "another-strong-password"},
    )

    assert response.status_code == 409
    assert "password" not in response.text


def test_registration_requires_strong_minimum_password(client: TestClient) -> None:
    response = client.post(
        "/auth/register",
        json={"email": "user@example.com", "password": "short"},
    )

    assert response.status_code == 422


def test_login_returns_signed_access_token(client: TestClient) -> None:
    _register(client)

    response = client.post(
        "/auth/login",
        json={"email": "USER@example.com", "password": "a-strong-password-123"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 15 * 60
    claims = jwt.decode(
        body["access_token"],
        TEST_SECRET,
        algorithms=["HS256"],
        issuer=TEST_ISSUER,
        audience=TEST_AUDIENCE,
        options={"require": ["sub", "iat", "exp", "iss", "aud", "jti"]},
    )
    assert claims["iss"] == TEST_ISSUER
    assert claims["aud"] == TEST_AUDIENCE
    assert claims["jti"]

    second_response = client.post(
        "/auth/login",
        json={"email": "USER@example.com", "password": "a-strong-password-123"},
    )
    assert second_response.status_code == 200
    second_claims = jwt.decode(
        second_response.json()["access_token"],
        TEST_SECRET,
        algorithms=["HS256"],
        issuer=TEST_ISSUER,
        audience=TEST_AUDIENCE,
        options={"require": ["sub", "iat", "exp", "iss", "aud", "jti"]},
    )
    assert second_claims["jti"] != claims["jti"]


@pytest.mark.parametrize(
    ("email", "password"),
    [
        ("user@example.com", "incorrect-password"),
        ("missing@example.com", "incorrect-password"),
    ],
)
def test_login_errors_are_generic(
    client: TestClient,
    email: str,
    password: str,
) -> None:
    _register(client)

    response = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password."


def test_inactive_account_cannot_login_with_generic_error(
    client: TestClient,
    test_session_factory: sessionmaker[Session],
) -> None:
    _register(client, "inactive@example.com")
    with test_session_factory() as session:
        user = session.scalar(
            select(User).where(User.email == "inactive@example.com")
        )
        assert user is not None
        user.is_active = False
        session.commit()

    response = client.post(
        "/auth/login",
        json={"email": "inactive@example.com", "password": "a-strong-password-123"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password."


def test_unknown_user_login_error_matches_inactive_and_incorrect_errors(
    client: TestClient,
) -> None:
    response = client.post(
        "/auth/login",
        json={"email": "unknown@example.com", "password": "a-strong-password-123"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password."


def test_current_user_requires_and_accepts_bearer_token(client: TestClient) -> None:
    user_response = _register(client)
    login_response = client.post(
        "/auth/login",
        json={"email": "user@example.com", "password": "a-strong-password-123"},
    )
    token = login_response.json()["access_token"]

    missing_token = client.get("/auth/me")
    authenticated = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert missing_token.status_code == 401
    assert authenticated.status_code == 200
    assert authenticated.json()["id"] == user_response["id"]
    assert "password_hash" not in authenticated.text


@pytest.mark.parametrize("token", ["not-a-token", ""])
def test_current_user_rejects_invalid_tokens(
    client: TestClient,
    token: str,
) -> None:
    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_current_user_rejects_expired_token(client: TestClient) -> None:
    user = _register(client)
    expired_token = jwt.encode(
        {
            "sub": user["id"],
            "iat": datetime.now(UTC) - timedelta(minutes=2),
            "exp": datetime.now(UTC) - timedelta(minutes=1),
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "jti": str(uuid4()),
        },
        TEST_SECRET,
        algorithm="HS256",
    )

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )

    assert response.status_code == 401


def test_missing_token_secret_does_not_break_health_or_issue_tokens(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        security,
        "get_settings",
        lambda: Settings(_env_file=None),
    )

    assert client.get("/health").status_code == 200
    _register(client)
    response = client.post(
        "/auth/login",
        json={"email": "user@example.com", "password": "a-strong-password-123"},
    )
    assert response.status_code == 503


def test_invalid_expiration_configuration_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            JWT_ACCESS_TOKEN_EXPIRE_MINUTES=0,
        )


def test_negative_expiration_configuration_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            JWT_ACCESS_TOKEN_EXPIRE_MINUTES=-1,
        )


def test_weak_token_secret_is_rejected(client: TestClient) -> None:
    settings = Settings(_env_file=None, JWT_SECRET_KEY="too-short")

    with pytest.raises(security.TokenConfigurationError):
        security._token_configuration(settings)


def test_access_token_requires_all_registered_claims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    claims = {
        "sub": str(uuid4()),
        "iat": datetime.now(UTC),
        "exp": datetime.now(UTC) + timedelta(minutes=1),
        "iss": TEST_ISSUER,
        "aud": TEST_AUDIENCE,
    }
    token = jwt.encode(claims, TEST_SECRET, algorithm="HS256")

    with pytest.raises(jwt.MissingRequiredClaimError):
        security.decode_access_token(token)


def test_wrong_secret_token_is_rejected_by_protected_endpoint(
    client: TestClient,
) -> None:
    user = _register(client)
    token = jwt.encode(
        {
            "sub": user["id"],
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=15),
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "jti": str(uuid4()),
        },
        "wrong-secret-with-at-least-32-bytes-of-test-data",
        algorithm="HS256",
    )

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_incorrect_issuer_token_is_rejected_by_protected_endpoint(
    client: TestClient,
) -> None:
    user = _register(client)
    token = jwt.encode(
        {
            "sub": user["id"],
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=15),
            "iss": "incorrect-issuer",
            "aud": TEST_AUDIENCE,
            "jti": str(uuid4()),
        },
        TEST_SECRET,
        algorithm="HS256",
    )

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_incorrect_audience_token_is_rejected_by_protected_endpoint(
    client: TestClient,
) -> None:
    user = _register(client)
    token = jwt.encode(
        {
            "sub": user["id"],
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=15),
            "iss": TEST_ISSUER,
            "aud": "incorrect-audience",
            "jti": str(uuid4()),
        },
        TEST_SECRET,
        algorithm="HS256",
    )

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_malformed_uuid_subject_is_rejected_by_protected_endpoint(
    client: TestClient,
) -> None:
    token = jwt.encode(
        {
            "sub": "not-a-uuid",
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=15),
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "jti": str(uuid4()),
        },
        TEST_SECRET,
        algorithm="HS256",
    )

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_missing_credentials_return_401_with_bearer_challenge(
    client: TestClient,
) -> None:
    response = client.get("/auth/me")

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_invalid_credentials_return_401_with_bearer_challenge(
    client: TestClient,
) -> None:
    response = client.get(
        "/auth/me",
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_unknown_inactive_and_incorrect_password_login_errors_match(
    client: TestClient,
    test_session_factory: sessionmaker[Session],
) -> None:
    _register(client, "inactive@example.com")
    with test_session_factory() as session:
        inactive_user = session.scalar(
            select(User).where(User.email == "inactive@example.com")
        )
        assert inactive_user is not None
        inactive_user.is_active = False
        session.commit()

    unknown_response = client.post(
        "/auth/login",
        json={"email": "unknown@example.com", "password": "a-strong-password-123"},
    )
    inactive_response = client.post(
        "/auth/login",
        json={"email": "inactive@example.com", "password": "a-strong-password-123"},
    )
    incorrect_password_response = client.post(
        "/auth/login",
        json={"email": "inactive@example.com", "password": "incorrect-password"},
    )

    responses = [unknown_response, inactive_response, incorrect_password_response]
    assert all(response.status_code == 401 for response in responses)
    assert all(
        response.json()["detail"] == "Invalid email or password."
        for response in responses
    )


def test_token_without_jti_is_rejected_by_protected_endpoint(
    client: TestClient,
) -> None:
    user = _register(client)
    token = jwt.encode(
        {
            "sub": user["id"],
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=15),
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
        },
        TEST_SECRET,
        algorithm="HS256",
    )

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_existing_health_and_root_endpoints_remain_public(
    client: TestClient,
) -> None:
    assert client.get("/").status_code == 200
    assert client.get("/health").status_code == 200
