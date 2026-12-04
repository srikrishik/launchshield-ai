from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Callable
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, event, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth.dependencies import get_current_user
from app.db.base import Base
from app.db.session import get_db_session
from app.main import app
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge
from app.targets.authorization_schemas import (
    AUTHORIZATION_DECLARATION_V1,
    render_authorization_declaration_v1,
)


@dataclass
class AuthorizationRouteContext:
    client: TestClient
    session_factory: sessionmaker[Session]
    owner: User
    foreign_owner: User
    project: Project
    target: ProjectTarget
    set_current_user: Callable[[User], None]


@pytest.fixture
def authorization_route_context() -> Iterator[AuthorizationRouteContext]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def configure_sqlite(dbapi_connection, _connection_record) -> None:
        dbapi_connection.create_function(
            "octet_length",
            1,
            lambda value: len(value) if value is not None else None,
        )
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with factory() as session:
        owner = User(
            email=f"auth-route-owner-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
            is_active=True,
        )
        foreign_owner = User(
            email=f"auth-route-foreign-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
            is_active=True,
        )
        session.add_all([owner, foreign_owner])
        session.flush()
        project = Project(
            owner_id=owner.id,
            name="Authorization route test",
            target_url="https://example.com",
        )
        session.add(project)
        session.flush()
        target = ProjectTarget(project_id=project.id, hostname="example.com")
        session.add(target)
        session.commit()
        owner_id = owner.id
        foreign_owner_id = foreign_owner.id
        project_id = project.id
        target_id = target.id

    current_user_id = [owner_id]

    def override_database_session() -> Iterator[Session]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    def override_current_user() -> User:
        with factory() as session:
            user = session.get(User, current_user_id[0])
            assert user is not None
            session.expunge(user)
            return user

    def set_current_user(user: User) -> None:
        current_user_id[0] = user.id

    app.dependency_overrides[get_db_session] = override_database_session
    app.dependency_overrides[get_current_user] = override_current_user

    try:
        with TestClient(app) as client:
            with factory() as session:
                owner = session.get(User, owner_id)
                foreign_owner = session.get(User, foreign_owner_id)
                project = session.get(Project, project_id)
                target = session.get(ProjectTarget, target_id)
                assert owner is not None
                assert foreign_owner is not None
                assert project is not None
                assert target is not None
                session.expunge_all()

            yield AuthorizationRouteContext(
                client=client,
                session_factory=factory,
                owner=owner,
                foreign_owner=foreign_owner,
                project=project,
                target=target,
                set_current_user=set_current_user,
            )
    finally:
        app.dependency_overrides.pop(get_db_session, None)
        app.dependency_overrides.pop(get_current_user, None)
        with factory() as cleanup:
            cleanup.execute(delete(TargetAuthorization))
            cleanup.execute(delete(VerificationChallenge))
            cleanup.execute(delete(ProjectTarget))
            cleanup.execute(delete(Project))
            cleanup.execute(delete(User))
            cleanup.commit()
        Base.metadata.drop_all(engine)
        engine.dispose()


def _create_challenge(
    context: AuthorizationRouteContext,
    *,
    status: str = "verified",
) -> UUID:
    now = datetime.now(UTC)
    challenge = VerificationChallenge(
        target_id=context.target.id,
        method="dns_txt",
        token_hash=uuid4().bytes * 2,
        status=status,
        attempt_count=0,
        expires_at=now + timedelta(minutes=30),
        verified_at=now if status == "verified" else None,
        created_at=now,
    )
    with context.session_factory() as session:
        session.add(challenge)
        session.commit()
        return challenge.id


def _grant_payload(challenge_id: UUID) -> dict[str, object]:
    return {
        "verified_challenge_id": str(challenge_id),
        "declaration_version": 1,
        "declaration_accepted": True,
    }


def _authorization_path(context: AuthorizationRouteContext) -> str:
    return (
        f"/projects/{context.project.id}/targets/{context.target.id}"
        "/authorizations"
    )


def test_grant_route_returns_versioned_consent_and_fixed_expiry(
    authorization_route_context: AuthorizationRouteContext,
) -> None:
    context = authorization_route_context
    challenge_id = _create_challenge(context)

    response = context.client.post(
        _authorization_path(context),
        json=_grant_payload(challenge_id),
    )

    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "active"
    assert body["declaration_accepted"] is True
    assert body["declaration_version"] == 1
    assert body["declaration_text"] == render_authorization_declaration_v1(
        hostname=context.target.hostname,
        project_name=context.project.name,
    )
    assert body["declaration_text"] != AUTHORIZATION_DECLARATION_V1
    assert body["hostname"] == context.target.hostname
    accepted_at = datetime.fromisoformat(body["accepted_at"])
    expires_at = datetime.fromisoformat(body["expires_at"])
    assert expires_at - accepted_at == timedelta(days=30)

    with context.session_factory() as session:
        authorization = session.scalar(
            select(TargetAuthorization).where(
                TargetAuthorization.id == UUID(body["id"])
            )
        )
        assert authorization is not None
        assert authorization.user_id == context.owner.id
        assert authorization.project_id == context.project.id
        assert authorization.target_id == context.target.id


def test_authorization_grant_requires_authentication(
    authorization_route_context: AuthorizationRouteContext,
) -> None:
    context = authorization_route_context
    challenge_id = _create_challenge(context)
    current_user_override = app.dependency_overrides.pop(get_current_user)
    try:
        response = context.client.post(
            _authorization_path(context),
            json=_grant_payload(challenge_id),
        )
    finally:
        app.dependency_overrides[get_current_user] = current_user_override

    assert response.status_code == 401


@pytest.mark.parametrize(
    "changes",
    [
        {"declaration_accepted": False},
        {"declaration_version": 2},
        {"expires_at": "2099-01-01T00:00:00Z"},
        {"user_id": str(uuid4())},
        {"status": "active"},
    ],
)
def test_grant_route_rejects_unaccepted_or_client_controlled_fields(
    authorization_route_context: AuthorizationRouteContext,
    changes: dict[str, object],
) -> None:
    context = authorization_route_context
    payload = _grant_payload(_create_challenge(context))
    payload.update(changes)

    response = context.client.post(_authorization_path(context), json=payload)

    assert response.status_code == 422
    with context.session_factory() as session:
        assert session.scalars(select(TargetAuthorization)).all() == []


def test_grant_route_requires_verified_challenge_for_target(
    authorization_route_context: AuthorizationRouteContext,
) -> None:
    context = authorization_route_context
    challenge_id = _create_challenge(context, status="pending")

    response = context.client.post(
        _authorization_path(context),
        json=_grant_payload(challenge_id),
    )

    assert response.status_code == 409
    assert response.json()["detail"] == (
        "A verified challenge for this target is required."
    )


def test_grant_route_rejects_reused_verification_challenge(
    authorization_route_context: AuthorizationRouteContext,
) -> None:
    context = authorization_route_context
    challenge_id = _create_challenge(context)
    path = _authorization_path(context)
    assert context.client.post(path, json=_grant_payload(challenge_id)).status_code == 201

    response = context.client.post(path, json=_grant_payload(challenge_id))

    assert response.status_code == 409
    assert response.json()["detail"] == (
        "The verification challenge has already been used for authorization."
    )


def test_grant_route_rejects_second_active_authorization(
    authorization_route_context: AuthorizationRouteContext,
) -> None:
    context = authorization_route_context
    first = _create_challenge(context)
    second = _create_challenge(context)
    path = _authorization_path(context)
    assert context.client.post(path, json=_grant_payload(first)).status_code == 201

    response = context.client.post(path, json=_grant_payload(second))

    assert response.status_code == 409


def test_authorization_routes_enforce_owner_scope(
    authorization_route_context: AuthorizationRouteContext,
) -> None:
    context = authorization_route_context
    challenge_id = _create_challenge(context)
    path = _authorization_path(context)

    context.set_current_user(context.foreign_owner)
    grant_response = context.client.post(path, json=_grant_payload(challenge_id))

    assert grant_response.status_code == 404
    context.set_current_user(context.owner)
    grant_response = context.client.post(path, json=_grant_payload(challenge_id))
    assert grant_response.status_code == 201

    context.set_current_user(context.foreign_owner)
    revoke_response = context.client.delete(
        f"{path}/{grant_response.json()['id']}"
    )

    assert revoke_response.status_code == 404


def test_revoke_route_is_idempotent(
    authorization_route_context: AuthorizationRouteContext,
) -> None:
    context = authorization_route_context
    challenge_id = _create_challenge(context)
    path = _authorization_path(context)
    created = context.client.post(path, json=_grant_payload(challenge_id))
    authorization_id = created.json()["id"]

    first = context.client.delete(f"{path}/{authorization_id}")
    second = context.client.delete(f"{path}/{authorization_id}")

    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["status"] == "revoked"
    assert second.json()["status"] == "revoked"
    assert first.json()["revoked_at"] == second.json()["revoked_at"]
