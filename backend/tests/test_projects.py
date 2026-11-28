from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from uuid import UUID, uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import security
from app.auth.dependencies import get_current_user
from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_db_session
from app.main import app
from app.models.project import Project
from app.models.user import User


@dataclass
class ProjectTestContext:
    client: TestClient
    session_factory: sessionmaker[Session]
    owner: User
    foreign_owner: User


TEST_SECRET = "test-only-signing-secret-with-32-bytes-minimum"
TEST_ISSUER = "launchshield-test"
TEST_AUDIENCE = "launchshield-test-api"


@pytest.fixture
def project_context(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[ProjectTestContext]:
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
            email="project-owner@example.com",
            password_hash="test-password-hash-owner",
            is_active=True,
        )
        foreign_owner = User(
            email="project-foreign-owner@example.com",
            password_hash="test-password-hash-foreign",
            is_active=True,
        )
        setup_session.add_all([owner, foreign_owner])
        setup_session.commit()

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
            yield ProjectTestContext(
                client=client,
                session_factory=factory,
                owner=owner,
                foreign_owner=foreign_owner,
            )
    finally:
        app.dependency_overrides.pop(get_db_session, None)
        app.dependency_overrides.pop(get_current_user, None)

        with factory() as cleanup_session:
            cleanup_session.execute(delete(Project))
            cleanup_session.execute(delete(User))
            cleanup_session.commit()

        Base.metadata.drop_all(engine)
        engine.dispose()


def _create_project(
    context: ProjectTestContext,
    *,
    owner: User | None = None,
    name: str = "LaunchShield Project",
) -> Project:
    owner = owner or context.owner
    project = Project(
        owner_id=owner.id,
        name=name,
        description="Initial description",
        target_url="https://example.com",
    )
    with context.session_factory() as session:
        session.add(project)
        session.commit()
        session.refresh(project)
        project_id = project.id

    with context.session_factory() as session:
        stored = session.scalar(select(Project).where(Project.id == project_id))
        assert stored is not None
        session.expunge(stored)
        return stored


def test_create_valid_project(project_context: ProjectTestContext) -> None:
    response = project_context.client.post(
        "/projects",
        json={
            "name": "  LaunchShield Project  ",
            "description": "  Initial description  ",
            "target_url": "  https://example.com  ",
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert body["name"] == "LaunchShield Project"
    assert body["description"] == "Initial description"
    assert body["target_url"] == "https://example.com"
    assert "owner_id" not in body

    with project_context.session_factory() as session:
        project = session.scalar(
            select(Project).where(Project.id == UUID(body["id"]))
        )
        assert project is not None
        assert project.owner_id == project_context.owner.id


def test_list_projects_for_current_user(project_context: ProjectTestContext) -> None:
    owned_project = _create_project(project_context, name="Owned Project")
    _create_project(
        project_context,
        owner=project_context.foreign_owner,
        name="Foreign Project",
    )

    response = project_context.client.get("/projects")

    assert response.status_code == 200
    body = response.json()
    assert [project["id"] for project in body] == [str(owned_project.id)]


def test_retrieve_owned_project(project_context: ProjectTestContext) -> None:
    project = _create_project(project_context)

    response = project_context.client.get(f"/projects/{project.id}")

    assert response.status_code == 200
    assert response.json()["id"] == str(project.id)
    assert response.json()["name"] == project.name


def test_update_owned_project(project_context: ProjectTestContext) -> None:
    project = _create_project(project_context)

    response = project_context.client.patch(
        f"/projects/{project.id}",
        json={
            "name": "  Updated Project  ",
            "description": None,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["name"] == "Updated Project"
    assert body["description"] is None
    assert body["target_url"] == "https://example.com"


def test_delete_owned_project_returns_empty_204(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)

    response = project_context.client.delete(f"/projects/{project.id}")

    assert response.status_code == 204
    assert response.content == b""

    with project_context.session_factory() as session:
        assert session.scalar(
            select(Project).where(Project.id == project.id)
        ) is None


def test_empty_patch_owned_project_returns_422(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)

    response = project_context.client.patch(f"/projects/{project.id}", json={})

    assert response.status_code == 422
    assert response.json()["detail"] == "At least one project field must be supplied."


def test_empty_patch_foreign_project_returns_404(
    project_context: ProjectTestContext,
) -> None:
    foreign_project = _create_project(
        project_context,
        owner=project_context.foreign_owner,
    )

    response = project_context.client.patch(
        f"/projects/{foreign_project.id}",
        json={},
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Project not found."


def test_empty_patch_nonexistent_project_returns_404(
    project_context: ProjectTestContext,
) -> None:
    response = project_context.client.patch(
        f"/projects/{uuid4()}",
        json={},
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Project not found."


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


def test_user_cannot_list_another_users_projects(
    project_context: ProjectTestContext,
) -> None:
    _create_project(project_context, name="Owned by A")
    foreign_project = _create_project(
        project_context,
        owner=project_context.foreign_owner,
        name="Owned by B",
    )

    response = project_context.client.get("/projects")

    assert response.status_code == 200
    ids = {project["id"] for project in response.json()}
    assert str(foreign_project.id) not in ids


def test_user_cannot_retrieve_another_users_project(
    project_context: ProjectTestContext,
) -> None:
    foreign_project = _create_project(
        project_context,
        owner=project_context.foreign_owner,
    )

    response = project_context.client.get(f"/projects/{foreign_project.id}")

    assert response.status_code == 404
    assert response.json()["detail"] == "Project not found."


def test_user_cannot_update_another_users_project(
    project_context: ProjectTestContext,
) -> None:
    foreign_project = _create_project(
        project_context,
        owner=project_context.foreign_owner,
    )

    response = project_context.client.patch(
        f"/projects/{foreign_project.id}",
        json={"name": "Unauthorized Update", "description": "Changed"},
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Project not found."

    with project_context.session_factory() as session:
        stored = session.scalar(
            select(Project).where(Project.id == foreign_project.id)
        )
        assert stored is not None
        assert stored.name == foreign_project.name
        assert stored.description == foreign_project.description


def test_user_cannot_delete_another_users_project(
    project_context: ProjectTestContext,
) -> None:
    foreign_project = _create_project(
        project_context,
        owner=project_context.foreign_owner,
    )

    response = project_context.client.delete(f"/projects/{foreign_project.id}")

    assert response.status_code == 404
    assert response.json()["detail"] == "Project not found."

    with project_context.session_factory() as session:
        assert session.scalar(
            select(Project).where(Project.id == foreign_project.id)
        ) is not None


@pytest.mark.parametrize("method", ["get", "patch", "delete"])
def test_foreign_and_nonexistent_responses_match(
    project_context: ProjectTestContext,
    method: str,
) -> None:
    foreign_project = _create_project(
        project_context,
        owner=project_context.foreign_owner,
    )
    nonexistent_id = uuid4()

    kwargs = {"json": {"name": "Unauthorized Update"}} if method == "patch" else {}
    foreign_response = getattr(project_context.client, method)(
        f"/projects/{foreign_project.id}",
        **kwargs,
    )
    nonexistent_response = getattr(project_context.client, method)(
        f"/projects/{nonexistent_id}",
        **kwargs,
    )

    assert foreign_response.status_code == nonexistent_response.status_code == 404
    assert foreign_response.json()["detail"] == nonexistent_response.json()["detail"]
    assert foreign_response.json()["detail"] == "Project not found."


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("post", "/projects", {"name": "Unauthenticated", "target_url": "https://example.com"}),
        ("get", "/projects", None),
        ("get", "/projects/{project_id}", None),
        ("patch", "/projects/{project_id}", {"name": "Unauthorized"}),
        ("delete", "/projects/{project_id}", None),
    ],
)
def test_project_endpoints_require_authentication(
    project_context: ProjectTestContext,
    method: str,
    path: str,
    payload: dict | None,
) -> None:
    app.dependency_overrides.pop(get_current_user, None)
    project = _create_project(project_context)
    resolved_path = path.replace("{project_id}", str(project.id))

    with project_context.session_factory() as session:
        project_count_before = session.scalar(
            select(func.count()).select_from(Project)
        )

    kwargs = {"json": payload} if payload is not None else {}
    response = getattr(project_context.client, method)(resolved_path, **kwargs)

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"

    with project_context.session_factory() as session:
        project_count_after = session.scalar(
            select(func.count()).select_from(Project)
        )
        assert project_count_after == project_count_before

        stored = session.scalar(select(Project).where(Project.id == project.id))
        assert stored is not None
        if method in {"patch", "delete"}:
            assert stored.name == "LaunchShield Project"


def test_invalid_bearer_token_is_rejected(project_context: ProjectTestContext) -> None:
    app.dependency_overrides.pop(get_current_user, None)

    response = project_context.client.get(
        "/projects",
        headers={"Authorization": "Bearer not-a-valid-token"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_expired_bearer_token_is_rejected(project_context: ProjectTestContext) -> None:
    app.dependency_overrides.pop(get_current_user, None)
    token = _encode_test_token(project_context.owner.id, expired=True)

    response = project_context.client.get(
        "/projects",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_valid_bearer_token_accepts_active_user(project_context: ProjectTestContext) -> None:
    app.dependency_overrides.pop(get_current_user, None)
    token = _encode_test_token(project_context.owner.id)

    response = project_context.client.get(
        "/projects",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200


def test_bearer_token_for_nonexistent_user_is_rejected(
    project_context: ProjectTestContext,
) -> None:
    app.dependency_overrides.pop(get_current_user, None)
    token = _encode_test_token(uuid4())

    response = project_context.client.get(
        "/projects",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "payload",
    [
        {"target_url": "https://example.com"},
        {"name": "Valid Name"},
        {"name": "", "target_url": "https://example.com"},
        {"name": "   ", "target_url": "https://example.com"},
        {"name": "Valid Name", "target_url": ""},
        {"name": "Valid Name", "target_url": "   "},
        {"name": "Valid Name", "target_url": "ftp://example.com"},
        {"name": "Valid Name", "target_url": "http:///missing-host"},
        {"name": "Valid Name", "target_url": "http://example.com:abc"},
        {"name": "Valid Name", "target_url": "http://example.com:0"},
        {"name": "Valid Name", "target_url": "http://example.com:65536"},
        {"name": "x" * 151, "target_url": "https://example.com"},
        {"name": "Valid Name", "target_url": "https://example.com/" + ("x" * 2032)},
        {"name": "Valid Name", "target_url": "https://example.com", "unexpected": True},
        {"name": "Valid Name", "target_url": "https://example.com", "owner_id": str(uuid4())},
        {"name": "Valid Name", "target_url": "https://example.com", "id": str(uuid4())},
        {"name": "Valid Name", "target_url": "https://example.com", "created_at": "2026-01-01T00:00:00Z"},
        {"name": "Valid Name", "target_url": "https://example.com", "updated_at": "2026-01-01T00:00:00Z"},
        {"name": None, "target_url": "https://example.com"},
        {"name": "Valid Name", "target_url": None},
        {"name": "Valid Name", "target_url": "https://example.com", "description": "x" * 5001},
    ],
)
def test_create_project_rejects_invalid_input(
    project_context: ProjectTestContext,
    payload: dict,
) -> None:
    response = project_context.client.post("/projects", json=payload)

    assert response.status_code == 422
    assert "detail" in response.json()


@pytest.mark.parametrize(
    "target_url",
    [
        "http://example.com",
        "https://example.com",
        "http://example.com:8080",
        "https://example.com:443",
    ],
)
def test_create_project_accepts_valid_http_urls(
    project_context: ProjectTestContext,
    target_url: str,
) -> None:
    response = project_context.client.post(
        "/projects",
        json={"name": "Valid Project", "target_url": target_url},
    )

    assert response.status_code == 201
    assert response.json()["target_url"] == target_url


def test_create_project_description_omitted_and_null(
    project_context: ProjectTestContext,
) -> None:
    omitted = project_context.client.post(
        "/projects",
        json={"name": "Omitted Description", "target_url": "https://example.com"},
    )
    explicit_null = project_context.client.post(
        "/projects",
        json={
            "name": "Null Description",
            "description": None,
            "target_url": "https://example.com",
        },
    )

    assert omitted.status_code == 201
    assert omitted.json()["description"] is None
    assert explicit_null.status_code == 201
    assert explicit_null.json()["description"] is None


def test_create_project_accepts_length_limits(
    project_context: ProjectTestContext,
) -> None:
    name = "n" * 150
    target_url = "https://example.com/" + ("u" * (2048 - len("https://example.com/")))
    description = "d" * 5000

    response = project_context.client.post(
        "/projects",
        json={
            "name": name,
            "description": description,
            "target_url": target_url,
        },
    )

    assert response.status_code == 201
    assert len(response.json()["name"]) == 150
    assert len(response.json()["description"]) == 5000
    assert len(response.json()["target_url"]) == 2048


@pytest.mark.parametrize(
    "payload",
    [
        {"name": ""},
        {"name": "   "},
        {"name": None},
        {"target_url": None},
        {"target_url": "ftp://example.com"},
        {"target_url": "http:///missing-host"},
        {"target_url": "http://example.com:abc"},
        {"target_url": "http://example.com:0"},
        {"target_url": "http://example.com:65536"},
        {"target_url": "http://example.com:"},
        {"name": "x" * 151},
        {"target_url": "https://example.com/" + ("x" * 2032)},
        {"description": "x" * 5001},
        {"unexpected": True},
        {"owner_id": str(uuid4())},
        {"id": str(uuid4())},
        {"created_at": "2026-01-01T00:00:00Z"},
        {"updated_at": "2026-01-01T00:00:00Z"},
    ],
)
def test_patch_project_rejects_invalid_fields(
    project_context: ProjectTestContext,
    payload: dict,
) -> None:
    project = _create_project(project_context)

    response = project_context.client.patch(
        f"/projects/{project.id}",
        json=payload,
    )

    assert response.status_code == 422
    assert "detail" in response.json()


def test_patch_description_explicit_null_and_omitted_fields(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)

    clear_description = project_context.client.patch(
        f"/projects/{project.id}",
        json={"description": None},
    )
    preserve_fields = project_context.client.patch(
        f"/projects/{project.id}",
        json={"name": "Updated Name"},
    )

    assert clear_description.status_code == 200
    assert clear_description.json()["description"] is None
    assert preserve_fields.status_code == 200
    assert preserve_fields.json()["name"] == "Updated Name"
    assert preserve_fields.json()["target_url"] == "https://example.com"


@pytest.mark.parametrize(
    "target_url",
    [
        "http://example.com",
        "https://example.com",
        "http://example.com:8080",
        "https://example.com:443",
    ],
)
def test_patch_project_accepts_valid_http_urls(
    project_context: ProjectTestContext,
    target_url: str,
) -> None:
    project = _create_project(project_context)

    response = project_context.client.patch(
        f"/projects/{project.id}",
        json={"target_url": target_url},
    )

    assert response.status_code == 200
    assert response.json()["target_url"] == target_url


def test_patch_project_accepts_description_and_field_length_limits(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)
    name = "n" * 150
    target_url = "https://example.com/" + ("u" * (2048 - len("https://example.com/")))

    response = project_context.client.patch(
        f"/projects/{project.id}",
        json={
            "name": name,
            "description": "d" * 5000,
            "target_url": target_url,
        },
    )

    assert response.status_code == 200
    assert len(response.json()["name"]) == 150
    assert len(response.json()["description"]) == 5000
    assert len(response.json()["target_url"]) == 2048


def _override_failure_session(
    context: ProjectTestContext,
    *,
    commit_error: bool = False,
    refresh_error: bool = False,
    scalar_error: bool = False,
    scalars_error: bool = False,
) -> dict[str, object]:
    captured: dict[str, object] = {}

    def failure_database_session() -> Iterator[Session]:
        session = context.session_factory()
        captured["session"] = session
        captured["rollback"] = Mock(wraps=session.rollback)
        session.rollback = captured["rollback"]

        if commit_error:
            captured["commit"] = Mock(
                side_effect=SQLAlchemyError("INTERNAL COMMIT SQL secret detail")
            )
            session.commit = captured["commit"]
        if refresh_error:
            captured["refresh"] = Mock(
                side_effect=SQLAlchemyError("INTERNAL REFRESH SQL secret detail")
            )
            session.refresh = captured["refresh"]
        if scalar_error:
            session.scalar = Mock(
                side_effect=SQLAlchemyError("INTERNAL LOOKUP SQL secret detail")
            )
        if scalars_error:
            session.scalars = Mock(
                side_effect=SQLAlchemyError("INTERNAL LIST SQL secret detail")
            )

        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failure_database_session
    return captured


def _assert_generic_database_error(response) -> None:
    assert response.status_code == 500
    assert response.json()["detail"] == "Database operation failed."
    response_text = response.text
    for secret_fragment in (
        "INTERNAL",
        "SQL",
        "secret",
        "credential",
        "connection",
        "postgres",
        "database_url",
    ):
        assert secret_fragment.lower() not in response_text.lower()


def test_post_project_commit_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    captured = _override_failure_session(
        project_context,
        commit_error=True,
    )

    response = project_context.client.post(
        "/projects",
        json={"name": "Failed Create", "target_url": "https://example.com"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()
    with project_context.session_factory() as session:
        assert session.scalar(
            select(func.count()).select_from(Project)
        ) == 0


def test_post_project_refresh_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    captured = _override_failure_session(
        project_context,
        refresh_error=True,
    )

    response = project_context.client.post(
        "/projects",
        json={"name": "Failed Refresh", "target_url": "https://example.com"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()
    with project_context.session_factory() as session:
        assert session.scalar(
            select(func.count()).select_from(Project)
        ) == 0


def test_get_project_list_query_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    captured = _override_failure_session(
        project_context,
        scalars_error=True,
    )

    response = project_context.client.get("/projects")

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()


def test_get_project_detail_lookup_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    captured = _override_failure_session(
        project_context,
        scalar_error=True,
    )

    response = project_context.client.get(f"/projects/{uuid4()}")

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()


def test_patch_project_lookup_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)
    captured = _override_failure_session(
        project_context,
        scalar_error=True,
    )

    response = project_context.client.patch(
        f"/projects/{project.id}",
        json={"name": "Should Not Apply"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()
    with project_context.session_factory() as session:
        stored = session.scalar(select(Project).where(Project.id == project.id))
        assert stored is not None
        assert stored.name == "LaunchShield Project"


def test_patch_project_commit_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)
    captured = _override_failure_session(
        project_context,
        commit_error=True,
    )

    response = project_context.client.patch(
        f"/projects/{project.id}",
        json={"name": "Should Roll Back"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()
    with project_context.session_factory() as session:
        stored = session.scalar(select(Project).where(Project.id == project.id))
        assert stored is not None
        assert stored.name == "LaunchShield Project"


def test_patch_project_refresh_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)
    captured = _override_failure_session(
        project_context,
        refresh_error=True,
    )

    response = project_context.client.patch(
        f"/projects/{project.id}",
        json={"name": "Committed Before Refresh"},
    )

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()
    with project_context.session_factory() as session:
        stored = session.scalar(select(Project).where(Project.id == project.id))
        assert stored is not None
        assert stored.name == "LaunchShield Project"


def test_delete_project_lookup_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)
    captured = _override_failure_session(
        project_context,
        scalar_error=True,
    )

    response = project_context.client.delete(f"/projects/{project.id}")

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()
    with project_context.session_factory() as session:
        assert session.scalar(
            select(Project).where(Project.id == project.id)
        ) is not None


def test_delete_project_commit_failure_rolls_back(
    project_context: ProjectTestContext,
) -> None:
    project = _create_project(project_context)
    captured = _override_failure_session(
        project_context,
        commit_error=True,
    )

    response = project_context.client.delete(f"/projects/{project.id}")

    _assert_generic_database_error(response)
    captured["rollback"].assert_called()
    with project_context.session_factory() as session:
        assert session.scalar(
            select(Project).where(Project.id == project.id)
        ) is not None


def test_bearer_token_for_inactive_user_is_rejected(
    project_context: ProjectTestContext,
) -> None:
    app.dependency_overrides.pop(get_current_user, None)
    with project_context.session_factory() as session:
        inactive_user = session.scalar(
            select(User).where(User.id == project_context.owner.id)
        )
        assert inactive_user is not None
        inactive_user.is_active = False
        session.commit()

    token = _encode_test_token(project_context.owner.id)
    response = project_context.client.get(
        "/projects",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
