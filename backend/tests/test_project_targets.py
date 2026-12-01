from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from uuid import UUID, uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import security
from app.auth.dependencies import get_current_user
from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_db_session
from app.main import app
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.user import User


TEST_SECRET = "test-only-signing-secret-with-32-bytes-minimum"
TEST_ISSUER = "launchshield-test"
TEST_AUDIENCE = "launchshield-test-api"


@dataclass
class TargetTestContext:
    client: TestClient
    session_factory: sessionmaker[Session]
    owner: User
    foreign_owner: User
    project: Project
    foreign_project: Project


@pytest.fixture
def target_context(monkeypatch: pytest.MonkeyPatch) -> Iterator[TargetTestContext]:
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

    def override_database_session() -> Iterator[Session]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    with factory() as setup_session:
        owner = User(
            email="target-owner@example.com",
            password_hash="test-password-hash-owner",
            is_active=True,
        )
        foreign_owner = User(
            email="target-foreign-owner@example.com",
            password_hash="test-password-hash-foreign",
            is_active=True,
        )
        setup_session.add_all([owner, foreign_owner])
        setup_session.flush()

        project = Project(
            owner_id=owner.id,
            name="Owned Project",
            description="Owned description",
            target_url="https://owned.example.com",
        )
        foreign_project = Project(
            owner_id=foreign_owner.id,
            name="Foreign Project",
            description="Foreign description",
            target_url="https://foreign.example.com",
        )
        setup_session.add_all([project, foreign_project])
        setup_session.commit()
        setup_session.refresh(project)
        setup_session.refresh(foreign_project)

    def override_current_user() -> User:
        return owner

    app.dependency_overrides[get_db_session] = override_database_session
    app.dependency_overrides[get_current_user] = override_current_user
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
        with TestClient(app) as client:
            yield TargetTestContext(
                client=client,
                session_factory=factory,
                owner=owner,
                foreign_owner=foreign_owner,
                project=project,
                foreign_project=foreign_project,
            )
    finally:
        app.dependency_overrides.pop(get_db_session, None)
        app.dependency_overrides.pop(get_current_user, None)

        with factory() as cleanup_session:
            cleanup_session.execute(delete(ProjectTarget))
            cleanup_session.execute(delete(Project))
            cleanup_session.execute(delete(User))
            cleanup_session.commit()

        Base.metadata.drop_all(engine)
        engine.dispose()


def _create_target_directly(
    context: TargetTestContext,
    project: Project,
    hostname: str,
    created_at: datetime | None = None,
) -> ProjectTarget:
    target = ProjectTarget(project_id=project.id, hostname=hostname)
    if created_at is not None:
        target.created_at = created_at

    with context.session_factory() as session:
        session.add(target)
        session.commit()
        session.refresh(target)
        target_id = target.id

    with context.session_factory() as session:
        stored = session.scalar(select(ProjectTarget).where(ProjectTarget.id == target_id))
        assert stored is not None
        session.expunge(stored)
        return stored


def _encode_test_token(subject: UUID, *, expired: bool = False) -> str:
    now = datetime.now(UTC)
    if expired:
        issued_at = now - timedelta(minutes=2)
        expires_at = now - timedelta(minutes=1)
    else:
        issued_at = now
        expires_at = now + timedelta(minutes=15)

    return jwt.encode(
        {
            "sub": str(subject),
            "iat": issued_at,
            "exp": expires_at,
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "jti": str(uuid4()),
        },
        TEST_SECRET,
        algorithm="HS256",
    )


def _assert_generic_database_error(response) -> None:
    assert response.status_code == 500
    assert response.json()["detail"] == "Database operation failed."
    response_text = response.text.lower()
    for forbidden in (
        "internal",
        "sql",
        "secret",
        "credential",
        "connection",
        "postgres",
    ):
        assert forbidden not in response_text


def test_owner_can_create_target(target_context: TargetTestContext) -> None:
    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "  Example.COM. "},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["hostname"] == "example.com"
    assert body["project_id"] == str(target_context.project.id)
    assert set(body) == {"id", "project_id", "hostname", "created_at", "updated_at"}


def test_create_target_does_not_modify_project_target_url(
    target_context: TargetTestContext,
) -> None:
    original_target_url = target_context.project.target_url

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "target-url.example"},
    )

    assert response.status_code == 201
    with target_context.session_factory() as session:
        project = session.scalar(
            select(Project).where(Project.id == target_context.project.id)
        )
        assert project is not None
        assert project.target_url == original_target_url


def test_owner_can_list_targets(target_context: TargetTestContext) -> None:
    response = target_context.client.get(
        f"/projects/{target_context.project.id}/targets"
    )

    assert response.status_code == 200
    assert response.json() == []


def test_foreign_user_cannot_create_target(target_context: TargetTestContext) -> None:
    app.dependency_overrides[get_current_user] = lambda: target_context.foreign_owner

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "example.com"},
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Project not found."


def test_foreign_user_cannot_list_targets(target_context: TargetTestContext) -> None:
    app.dependency_overrides[get_current_user] = lambda: target_context.foreign_owner

    response = target_context.client.get(
        f"/projects/{target_context.project.id}/targets"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Project not found."


def test_foreign_and_nonexistent_projects_return_same_404(
    target_context: TargetTestContext,
) -> None:
    app.dependency_overrides[get_current_user] = lambda: target_context.foreign_owner

    foreign_create = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "example.com"},
    )
    nonexistent_create = target_context.client.post(
        f"/projects/{uuid4()}/targets",
        json={"hostname": "example.com"},
    )

    assert foreign_create.status_code == nonexistent_create.status_code == 404
    assert foreign_create.json() == nonexistent_create.json()
    assert foreign_create.json()["detail"] == "Project not found."


def test_unauthenticated_create_and_list_require_bearer(
    target_context: TargetTestContext,
) -> None:
    app.dependency_overrides.pop(get_current_user, None)
    before = 0
    with target_context.session_factory() as session:
        before = session.scalar(select(func.count()).select_from(ProjectTarget))

    create_response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "example.com"},
    )
    list_response = target_context.client.get(
        f"/projects/{target_context.project.id}/targets"
    )

    assert create_response.status_code == 401
    assert create_response.headers["WWW-Authenticate"] == "Bearer"
    assert list_response.status_code == 401
    assert list_response.headers["WWW-Authenticate"] == "Bearer"

    with target_context.session_factory() as session:
        after = session.scalar(select(func.count()).select_from(ProjectTarget))
    assert after == before


def test_valid_authenticated_request_succeeds(target_context: TargetTestContext) -> None:
    app.dependency_overrides.pop(get_current_user, None)
    token = _encode_test_token(target_context.owner.id)
    headers = {"Authorization": f"Bearer {token}"}

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "example.com"},
        headers=headers,
    )

    assert response.status_code == 201


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"project_id": str(uuid4())},
        {"owner_id": str(uuid4())},
        {"hostname": "localhost"},
        {"hostname": "http://example.com"},
        {"hostname": "example.com:443"},
        {"hostname": "example.com", "verified": True},
    ],
)
def test_invalid_target_payload_returns_422(
    target_context: TargetTestContext,
    payload: dict,
) -> None:
    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json=payload,
    )

    assert response.status_code == 422
    assert "detail" in response.json()


def test_duplicate_hostname_in_same_project_returns_409(
    target_context: TargetTestContext,
) -> None:
    first = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "Example.COM."},
    )
    second = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "example.com"},
    )

    assert first.status_code == 201
    assert second.status_code == 409
    assert second.json()["detail"] == "Project target already exists."


def test_same_hostname_in_different_projects_is_allowed(
    target_context: TargetTestContext,
) -> None:
    first = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "example.com"},
    )

    app.dependency_overrides[get_current_user] = lambda: target_context.foreign_owner
    second = target_context.client.post(
        f"/projects/{target_context.foreign_project.id}/targets",
        json={"hostname": "example.com"},
    )

    assert first.status_code == 201
    assert second.status_code == 201


def test_integrity_error_exact_duplicate_after_roll_back_returns_409(
    target_context: TargetTestContext,
) -> None:
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = target_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        captured["rollback"] = rollback
        original_flush = session.flush

        def flush_then_create_duplicate() -> None:
            with target_context.session_factory() as duplicate_session:
                duplicate_session.add(
                    ProjectTarget(
                        project_id=target_context.project.id,
                        hostname="race.example",
                    )
                )
                duplicate_session.commit()
            raise IntegrityError(
                "INSERT project target",
                {},
                Exception("INTERNAL constraint secret detail"),
            )

        session.flush = flush_then_create_duplicate
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "race.example"},
    )

    assert response.status_code == 409
    assert response.json()["detail"] == "Project target already exists."
    assert "INTERNAL" not in response.text
    captured["rollback"].assert_called()


def test_unrelated_integrity_error_returns_500(
    target_context: TargetTestContext,
) -> None:
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = target_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        captured["rollback"] = rollback
        session.flush = Mock(
            side_effect=IntegrityError(
                "UNRELATED INSERT",
                {},
                Exception("INTERNAL constraint secret detail"),
            )
        )
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "unrelated.example"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()


def test_post_lookup_failure_after_integrity_returns_500(
    target_context: TargetTestContext,
) -> None:
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = target_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        captured["rollback"] = rollback
        original_scalar = session.scalar
        scalar_call_count = 0
        post_rollback_lookup = False

        def scalar_with_lookup_failure(statement, *args, **kwargs):
            nonlocal scalar_call_count
            scalar_call_count += 1
            if post_rollback_lookup and scalar_call_count >= 3:
                raise SQLAlchemyError("INTERNAL post rollback SQL secret")
            return original_scalar(statement, *args, **kwargs)

        session.scalar = scalar_with_lookup_failure

        def failing_flush() -> None:
            nonlocal post_rollback_lookup
            post_rollback_lookup = True
            raise IntegrityError(
                "INTERNAL INSERT",
                {},
                Exception("INTERNAL constraint secret"),
            )

        session.flush = failing_flush
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "lookup-failure.example"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()


def test_flush_failure_rolls_back(target_context: TargetTestContext) -> None:
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = target_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        captured["rollback"] = rollback
        session.flush = Mock(
            side_effect=SQLAlchemyError("INTERNAL flush SQL secret")
        )
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "flush-failure.example"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()


def test_refresh_failure_rolls_back(target_context: TargetTestContext) -> None:
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = target_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        captured["rollback"] = rollback
        session.refresh = Mock(
            side_effect=SQLAlchemyError("INTERNAL refresh SQL secret")
        )
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "refresh-failure.example"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()


def test_commit_failure_rolls_back_and_removes_partial_target(
    target_context: TargetTestContext,
) -> None:
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = target_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        captured["rollback"] = rollback
        session.commit = Mock(
            side_effect=SQLAlchemyError("INTERNAL commit SQL secret")
        )
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session

    response = target_context.client.post(
        f"/projects/{target_context.project.id}/targets",
        json={"hostname": "commit-failure.example"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()

    with target_context.session_factory() as session:
        assert session.scalar(
            select(ProjectTarget).where(
                ProjectTarget.project_id == target_context.project.id,
                ProjectTarget.hostname == "commit-failure.example",
            )
        ) is None


def test_list_query_sqlalchemy_error_returns_500(target_context: TargetTestContext) -> None:
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = target_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        captured["rollback"] = rollback
        session.scalars = Mock(
            side_effect=SQLAlchemyError("INTERNAL list SQL secret")
        )
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session

    response = target_context.client.get(
        f"/projects/{target_context.project.id}/targets"
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()


def test_target_list_is_deterministically_ordered(
    target_context: TargetTestContext,
) -> None:
    now = datetime.now(UTC)
    _create_target_directly(
        target_context,
        target_context.project,
        "older.example",
        now - timedelta(minutes=10),
    )
    newer = _create_target_directly(
        target_context,
        target_context.project,
        "newer.example",
        now,
    )

    response = target_context.client.get(
        f"/projects/{target_context.project.id}/targets"
    )

    assert response.status_code == 200
    body = response.json()
    assert body[0]["id"] == str(newer.id)
    assert [target["hostname"] for target in body] == [
        "newer.example",
        "older.example",
    ]
