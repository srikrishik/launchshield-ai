from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
import dns.resolver
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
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
from app.targets import challenge_service
from app.targets.challenge_service import (
    ChallengeCreationLimitError,
    create_challenge,
)
from app.targets.challenge_tokens import verify_challenge_digest
from app.targets.network_safety import ValidatedAddressSnapshot
from app.targets.pinned_http import PinnedHttpsTimeoutError
from app.targets.verification_contracts import (
    PinnedHttpResponse,
    TemporaryInfrastructureFailure,
    UnsafeDestination,
)


@dataclass
class ChallengeTestContext:
    client: TestClient
    session_factory: sessionmaker[Session]
    owner: User
    foreign_owner: User
    project: Project
    foreign_project: Project
    target: ProjectTarget


@pytest.fixture
def challenge_context() -> Iterator[ChallengeTestContext]:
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

    with factory() as setup:
        owner = User(
            email="challenge-owner@example.com",
            password_hash="test-password-hash-owner",
            is_active=True,
        )
        foreign_owner = User(
            email="challenge-foreign@example.com",
            password_hash="test-password-hash-foreign",
            is_active=True,
        )
        setup.add_all([owner, foreign_owner])
        setup.flush()

        project = Project(
            owner_id=owner.id,
            name="Challenge Project",
            description=None,
            target_url="https://example.com",
        )
        foreign_project = Project(
            owner_id=foreign_owner.id,
            name="Foreign Challenge Project",
            description=None,
            target_url="https://foreign.example.com",
        )
        setup.add_all([project, foreign_project])
        setup.flush()

        target = ProjectTarget(project_id=project.id, hostname="example.com")
        setup.add(target)
        setup.commit()
        setup.refresh(owner)
        setup.refresh(foreign_owner)
        setup.refresh(project)
        setup.refresh(foreign_project)
        setup.refresh(target)

    def override_current_user() -> User:
        return owner

    app.dependency_overrides[get_db_session] = override_database_session
    app.dependency_overrides[get_current_user] = override_current_user

    try:
        with TestClient(app) as client:
            yield ChallengeTestContext(
                client=client,
                session_factory=factory,
                owner=owner,
                foreign_owner=foreign_owner,
                project=project,
                foreign_project=foreign_project,
                target=target,
            )
    finally:
        app.dependency_overrides.pop(get_db_session, None)
        app.dependency_overrides.pop(get_current_user, None)
        with factory() as cleanup:
            cleanup.execute(delete(VerificationChallenge))
            cleanup.execute(delete(ProjectTarget))
            cleanup.execute(delete(Project))
            cleanup.execute(delete(User))
            cleanup.commit()
        Base.metadata.drop_all(engine)
        engine.dispose()


def _challenge_url(context: ChallengeTestContext) -> str:
    return (
        f"/projects/{context.project.id}/targets/{context.target.id}/challenges"
    )


def _cancel_url(context: ChallengeTestContext, challenge_id: str) -> str:
    return f"{_challenge_url(context)}/{challenge_id}/cancel"


def _verify_url(context: ChallengeTestContext, challenge_id: str) -> str:
    return f"{_challenge_url(context)}/{challenge_id}/verify"


def test_create_dns_challenge_returns_exact_instructions_and_digest(
    challenge_context: ChallengeTestContext,
) -> None:
    response = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["method"] == "dns_txt"
    assert body["target_id"] == str(challenge_context.target.id)
    assert body["instructions"]["record_name"] == (
        "_launchshield-verify.example.com"
    )
    assert body["instructions"]["txt_value"].startswith("launchshield=")
    assert set(body) == {
        "id", "target_id", "method", "status", "created_at",
        "expires_at", "instructions",
    }

    token = body["instructions"]["txt_value"].removeprefix("launchshield=")
    with challenge_context.session_factory() as session:
        challenge = session.scalar(select(VerificationChallenge))
        assert challenge is not None
        assert verify_challenge_digest(token, challenge.token_hash)

    created_at = datetime.fromisoformat(body["created_at"])
    expires_at = datetime.fromisoformat(body["expires_at"])
    assert expires_at - created_at == timedelta(minutes=30)


def test_create_http_challenge_returns_exact_instructions(
    challenge_context: ChallengeTestContext,
) -> None:
    response = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["instructions"] == {
        "verification_url": (
            "https://example.com/.well-known/launchshield-verification"
        ),
        "token": body["instructions"]["token"],
    }
    assert "raw_token" not in body
    assert "token_hash" not in response.text


def test_status_retrieval_is_safe_and_uses_read_only_expiry_view(
    challenge_context: ChallengeTestContext,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]

    response = challenge_context.client.get(
        f"{_challenge_url(challenge_context)}/{challenge_id}"
    )

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {
        "id", "target_id", "method", "status", "attempt_count",
        "expires_at", "verified_at", "created_at",
    }
    assert "launchshield=" not in response.text
    assert "token_hash" not in response.text

    with challenge_context.session_factory() as session:
        challenge = session.scalar(select(VerificationChallenge))
        assert challenge is not None
        challenge.created_at = datetime.now(UTC) - timedelta(minutes=31)
        challenge.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    expired_response = challenge_context.client.get(
        f"{_challenge_url(challenge_context)}/{challenge_id}"
    )
    assert expired_response.status_code == 200
    assert expired_response.json()["status"] == "expired"

    with challenge_context.session_factory() as session:
        challenge = session.scalar(select(VerificationChallenge))
        assert challenge is not None
        assert challenge.status == "pending"


@pytest.mark.parametrize("method", ["dns_txt", "http"])
def test_owner_can_cancel_pending_challenge_without_exposing_token(
    challenge_context: ChallengeTestContext,
    method: str,
) -> None:
    creation = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": method},
    )
    assert creation.status_code == 201
    challenge_id = creation.json()["id"]

    response = challenge_context.client.post(
        _cancel_url(challenge_context, challenge_id)
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == challenge_id
    assert body["target_id"] == str(challenge_context.target.id)
    assert body["method"] == method
    assert body["status"] == "cancelled"
    assert set(body) == {
        "id", "target_id", "method", "status", "attempt_count",
        "expires_at", "verified_at", "created_at",
    }
    assert "token_hash" not in response.text
    raw_token = (
        creation.json()["instructions"].get("txt_value", "")
        .removeprefix("launchshield=")
        or creation.json()["instructions"].get("token", "")
    )
    assert raw_token not in response.text

    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "cancelled"


def test_cancel_requires_authentication_and_owned_project(
    challenge_context: ChallengeTestContext,
) -> None:
    creation = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = creation.json()["id"]
    cancel_url = _cancel_url(challenge_context, challenge_id)

    app.dependency_overrides.pop(get_current_user)
    unauthenticated = challenge_context.client.post(cancel_url)
    assert unauthenticated.status_code == 401

    app.dependency_overrides[get_current_user] = (
        lambda: challenge_context.foreign_owner
    )
    foreign_project = challenge_context.client.post(cancel_url)
    assert foreign_project.status_code == 404
    assert foreign_project.json()["detail"] == "Project not found."


def test_cancel_rejects_mismatched_target_and_challenge_hierarchy(
    challenge_context: ChallengeTestContext,
) -> None:
    creation = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = creation.json()["id"]

    with challenge_context.session_factory() as session:
        other_project = Project(
            owner_id=challenge_context.owner.id,
            name="Other Project for Cancellation",
            description=None,
            target_url="https://other.example.com",
        )
        session.add(other_project)
        session.flush()
        other_target = ProjectTarget(
            project_id=other_project.id,
            hostname="other.example.com",
        )
        session.add(other_target)
        session.commit()
        other_target_id = other_target.id

    wrong_project_target = challenge_context.client.post(
        f"/projects/{challenge_context.project.id}/targets/"
        f"{other_target_id}/challenges/{challenge_id}/cancel"
    )
    assert wrong_project_target.status_code == 404

    with challenge_context.session_factory() as session:
        another_target = ProjectTarget(
            project_id=challenge_context.project.id,
            hostname="another.example.com",
        )
        session.add(another_target)
        session.commit()
        another_target_id = another_target.id

    wrong_target_challenge = challenge_context.client.post(
        f"/projects/{challenge_context.project.id}/targets/"
        f"{another_target_id}/challenges/{challenge_id}/cancel"
    )
    assert wrong_target_challenge.status_code == 404


@pytest.mark.parametrize(
    ("terminal_status", "verified"),
    [
        ("verified", True),
        ("failed", False),
        ("expired", False),
        ("cancelled", False),
    ],
)
def test_terminal_challenge_cannot_be_cancelled(
    challenge_context: ChallengeTestContext,
    terminal_status: str,
    verified: bool,
) -> None:
    creation = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )
    challenge_id = creation.json()["id"]

    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        stored.status = terminal_status
        stored.verified_at = datetime.now(UTC) if verified else None
        session.commit()

    response = challenge_context.client.post(
        _cancel_url(challenge_context, challenge_id)
    )

    assert response.status_code == 409
    assert response.json()["detail"] == "Challenge is no longer pending."
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == terminal_status


def test_expired_pending_challenge_becomes_expired_on_cancellation(
    challenge_context: ChallengeTestContext,
) -> None:
    creation = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = creation.json()["id"]

    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        stored.created_at = datetime.now(UTC) - timedelta(minutes=31)
        stored.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    response = challenge_context.client.post(
        _cancel_url(challenge_context, challenge_id)
    )

    assert response.status_code == 200
    assert response.json()["status"] == "expired"
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "expired"


def test_challenge_expiring_exactly_at_cancellation_time_becomes_expired(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    creation = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = creation.json()["id"]
    cancellation_time = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        stored.created_at = cancellation_time - timedelta(minutes=31)
        stored.expires_at = cancellation_time
        session.commit()

    monkeypatch.setattr(
        challenge_service,
        "datetime",
        Mock(now=Mock(return_value=cancellation_time)),
    )

    response = challenge_context.client.post(
        _cancel_url(challenge_context, challenge_id)
    )

    assert response.status_code == 200
    assert response.json()["status"] == "expired"
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "expired"


def test_cancellation_database_error_rolls_back_and_is_generic(
    challenge_context: ChallengeTestContext,
) -> None:
    creation = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )
    challenge_id = creation.json()["id"]
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = challenge_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        session.flush = Mock(
            side_effect=SQLAlchemyError("INTERNAL SQL TOKEN_HASH")
        )
        captured["rollback"] = rollback
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session
    response = challenge_context.client.post(
        _cancel_url(challenge_context, challenge_id)
    )

    assert response.status_code == 500
    assert response.json()["detail"] == "Database operation failed."
    assert "INTERNAL" not in response.text
    assert "token_hash" not in response.text
    captured["rollback"].assert_called()

    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "pending"


def test_cancellation_commit_failure_rolls_back_and_is_generic(
    challenge_context: ChallengeTestContext,
) -> None:
    creation = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )
    challenge_id = creation.json()["id"]
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = challenge_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        session.commit = Mock(
            side_effect=SQLAlchemyError("INTERNAL commit SQL TOKEN_HASH")
        )
        captured["rollback"] = rollback
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session
    response = challenge_context.client.post(
        _cancel_url(challenge_context, challenge_id)
    )

    assert response.status_code == 500
    assert response.json()["detail"] == "Database operation failed."
    assert "INTERNAL" not in response.text
    assert "token_hash" not in response.text
    captured["rollback"].assert_called()

    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "pending"


def test_authentication_project_target_and_challenge_hierarchy(
    challenge_context: ChallengeTestContext,
) -> None:
    app.dependency_overrides.pop(get_current_user)
    unauthenticated = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    assert unauthenticated.status_code == 401

    app.dependency_overrides[get_current_user] = lambda: challenge_context.foreign_owner
    foreign_project = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    assert foreign_project.status_code == 404
    assert foreign_project.json()["detail"] == "Project not found."

    app.dependency_overrides[get_current_user] = lambda: challenge_context.owner
    wrong_target = challenge_context.client.post(
        f"/projects/{challenge_context.project.id}/targets/{uuid4()}/challenges",
        json={"method": "dns_txt"},
    )
    assert wrong_target.status_code == 404
    assert wrong_target.json()["detail"] == "Target not found."


def test_target_from_another_project_is_not_accessible_through_project_url(
    challenge_context: ChallengeTestContext,
) -> None:
    with challenge_context.session_factory() as session:
        second_project = Project(
            owner_id=challenge_context.owner.id,
            name="Second Owned Project",
            description=None,
            target_url="https://other.example.com",
        )
        session.add(second_project)
        session.flush()
        second_target = ProjectTarget(
            project_id=second_project.id,
            hostname="other.example.com",
        )
        session.add(second_target)
        session.commit()
        second_target_id = second_target.id

    response = challenge_context.client.post(
        f"/projects/{challenge_context.project.id}/targets/"
        f"{second_target_id}/challenges",
        json={"method": "dns_txt"},
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Target not found."


def test_duplicate_pending_and_dns_http_coexistence(
    challenge_context: ChallengeTestContext,
) -> None:
    dns = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    assert dns.status_code == 201

    duplicate = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    assert duplicate.status_code == 409

    http = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )
    assert http.status_code == 201


def test_rolling_limit_counts_all_created_challenges(
    challenge_context: ChallengeTestContext,
) -> None:
    for method in ("dns_txt", "http", "dns_txt", "http", "dns_txt"):
        if method == "dns_txt":
            with challenge_context.session_factory() as session:
                existing = session.scalar(select(VerificationChallenge).where(
                    VerificationChallenge.target_id == challenge_context.target.id,
                    VerificationChallenge.method == method,
                    VerificationChallenge.status == "pending",
                ))
                if existing is not None:
                    existing.status = "cancelled"
                    session.commit()
        elif method == "http":
            with challenge_context.session_factory() as session:
                existing = session.scalar(select(VerificationChallenge).where(
                    VerificationChallenge.target_id == challenge_context.target.id,
                    VerificationChallenge.method == method,
                    VerificationChallenge.status == "pending",
                ))
                if existing is not None:
                    existing.status = "cancelled"
                    session.commit()

        response = challenge_context.client.post(
            _challenge_url(challenge_context),
            json={"method": method},
        )
        assert response.status_code == 201

    limited = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )
    assert limited.status_code == 429


def test_challenges_older_than_rolling_window_do_not_count(
    challenge_context: ChallengeTestContext,
) -> None:
    now = datetime.now(UTC)
    with challenge_context.session_factory() as session:
        session.add_all(
            [
                VerificationChallenge(
                    target_id=challenge_context.target.id,
                    method="dns_txt",
                    token_hash=uuid4().bytes * 2,
                    status="cancelled",
                    attempt_count=0,
                    expires_at=now - timedelta(minutes=1),
                    verified_at=None,
                    created_at=now - timedelta(minutes=31),
                )
                for _ in range(5)
            ]
        )
        session.commit()

    response = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )

    assert response.status_code == 201


def test_integrity_error_fallback_checks_rate_limit_before_duplicate(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.now(UTC)
    with challenge_context.session_factory() as setup:
        setup.add_all(
            [
                VerificationChallenge(
                    target_id=challenge_context.target.id,
                    method="dns_txt",
                    token_hash=uuid4().bytes * 2,
                    status="cancelled",
                    attempt_count=0,
                    expires_at=now + timedelta(minutes=30),
                    verified_at=None,
                    created_at=now - timedelta(minutes=1),
                )
                for _ in range(4)
            ]
        )
        setup.commit()

    with challenge_context.session_factory() as session:
        actual_count = challenge_service._count_recent_challenges
        count_calls = 0

        def count_initial_four_then_fallback_five(
            db_session: Session,
            target_id,
            cutoff: datetime,
        ) -> int:
            nonlocal count_calls
            count_calls += 1
            if count_calls == 1:
                return actual_count(db_session, target_id, cutoff)
            return 5

        scalar = session.scalar
        scalar_calls = 0

        def return_pending_only_in_fallback(statement, *args, **kwargs):
            nonlocal scalar_calls
            scalar_calls += 1
            return scalar(statement, *args, **kwargs)

        monkeypatch.setattr(
            challenge_service,
            "_count_recent_challenges",
            count_initial_four_then_fallback_five,
        )
        session.scalar = return_pending_only_in_fallback
        session.flush = Mock(
            side_effect=IntegrityError(
                "challenge flush",
                {},
                Exception("simulated integrity conflict"),
            )
        )

        with pytest.raises(ChallengeCreationLimitError):
            create_challenge(
                session,
                challenge_context.project.id,
                challenge_context.target.id,
                challenge_context.owner.id,
                "dns_txt",
            )

        assert count_calls == 2
        assert scalar_calls == 4


def test_expired_pending_challenge_is_replaced_during_creation(
    challenge_context: ChallengeTestContext,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    assert created.status_code == 201

    with challenge_context.session_factory() as session:
        challenge = session.scalar(select(VerificationChallenge))
        assert challenge is not None
        challenge.created_at = datetime.now(UTC) - timedelta(minutes=31)
        challenge.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    replacement = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    assert replacement.status_code == 201

    with challenge_context.session_factory() as session:
        challenges = session.scalars(select(VerificationChallenge)).all()
        statuses = {challenge.status for challenge in challenges}
        assert "expired" in statuses


def test_invalid_payload_and_wrong_challenge_hierarchy(
    challenge_context: ChallengeTestContext,
) -> None:
    invalid = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "tcp"},
    )
    assert invalid.status_code == 422

    unknown = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt", "target_id": str(uuid4())},
    )
    assert unknown.status_code == 422

    wrong_challenge = challenge_context.client.get(
        f"{_challenge_url(challenge_context)}/{uuid4()}"
    )
    assert wrong_challenge.status_code == 404


def test_database_failure_returns_generic_error(
    challenge_context: ChallengeTestContext,
) -> None:
    def failing_database_session() -> Iterator[Session]:
        session = challenge_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.rollback = rollback
        session.flush = Mock(side_effect=SQLAlchemyError("INTERNAL SQL SECRET"))
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session

    response = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )

    assert response.status_code == 500
    assert response.json()["detail"] == "Database operation failed."
    assert "secret" not in response.text.lower()
    assert "sql" not in response.text.lower()


def test_dns_verification_succeeds_and_does_not_create_authorization(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]
    token = created.json()["instructions"]["txt_value"].removeprefix(
        "launchshield="
    )

    class FakeTxtResolver:
        def lookup_txt(self, qname: str) -> tuple[bytes, ...]:
            assert qname == "_launchshield-verify.example.com"
            return (f"launchshield={token}".encode("ascii"),)

    monkeypatch.setattr(
        challenge_service,
        "DnsTxtResolver",
        FakeTxtResolver,
    )

    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 200
    assert response.json()["status"] == "verified"
    assert response.json()["attempt_count"] == 0
    assert response.json()["verified_at"] is not None
    assert token not in response.text
    assert "token_hash" not in response.text
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "verified"
        assert session.scalars(select(TargetAuthorization)).all() == []


def test_network_verification_runs_after_initial_database_transaction_ends(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]
    token = created.json()["instructions"]["txt_value"].removeprefix(
        "launchshield="
    )
    captured: dict[str, Session] = {}

    def tracked_database_session() -> Iterator[Session]:
        session = challenge_context.session_factory()
        captured["session"] = session
        try:
            yield session
        finally:
            session.close()

    class FakeTxtResolver:
        def lookup_txt(self, qname: str) -> tuple[bytes, ...]:
            assert captured["session"].in_transaction() is False
            return (f"launchshield={token}".encode("ascii"),)

    app.dependency_overrides[get_db_session] = tracked_database_session
    monkeypatch.setattr(
        challenge_service,
        "DnsTxtResolver",
        FakeTxtResolver,
    )

    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 200


def test_http_verification_succeeds_using_safe_resolved_snapshot(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )
    challenge_id = created.json()["id"]
    token = created.json()["instructions"]["token"]
    snapshot = ValidatedAddressSnapshot(
        ipv4_addresses=(IPv4Address("1.1.1.1"),),
        ipv6_addresses=(),
    )
    captured: dict[str, object] = {}

    class FakeAddressResolver:
        def resolve_a(self, hostname: str) -> tuple[IPv4Address, ...]:
            assert hostname == "example.com"
            return snapshot.ipv4_addresses

        def resolve_aaaa(self, hostname: str) -> tuple:
            assert hostname == "example.com"
            return ()

    class FakeHttpsClient:
        def fetch_verification_file(self, *, canonical_hostname, snapshot):
            captured["hostname"] = canonical_hostname
            captured["snapshot"] = snapshot
            return PinnedHttpResponse(status_code=200, body=token.encode("ascii"))

    monkeypatch.setattr(
        challenge_service,
        "DnsAddressResolver",
        FakeAddressResolver,
    )
    monkeypatch.setattr(
        challenge_service,
        "PinnedHttpsClient",
        FakeHttpsClient,
    )

    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 200
    assert response.json()["status"] == "verified"
    assert captured == {
        "hostname": "example.com",
        "snapshot": snapshot,
    }


@pytest.mark.parametrize(
    ("method", "http_status"),
    [("dns_txt", None), ("http", 404), ("http", 302)],
)
def test_invalid_proof_consumes_attempts_and_fails_at_five(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    http_status: int | None,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": method},
    )
    challenge_id = created.json()["id"]

    if method == "dns_txt":
        class FakeTxtResolver:
            def lookup_txt(self, qname: str) -> tuple[bytes, ...]:
                return ()

        monkeypatch.setattr(
            challenge_service,
            "DnsTxtResolver",
            FakeTxtResolver,
        )
    else:
        assert http_status is not None

        class FakeAddressResolver:
            def resolve_a(self, hostname: str) -> tuple[IPv4Address, ...]:
                return (IPv4Address("1.1.1.1"),)

            def resolve_aaaa(self, hostname: str) -> tuple:
                return ()

        class NotFoundHttpsClient:
            def fetch_verification_file(self, *, canonical_hostname, snapshot):
                return PinnedHttpResponse(status_code=http_status, body=b"")

        monkeypatch.setattr(
            challenge_service,
            "DnsAddressResolver",
            FakeAddressResolver,
        )
        monkeypatch.setattr(
            challenge_service,
            "PinnedHttpsClient",
            NotFoundHttpsClient,
        )

    for attempt in range(1, 6):
        response = challenge_context.client.post(
            _verify_url(challenge_context, challenge_id)
        )
        assert response.status_code == 200
        assert response.json()["attempt_count"] == attempt
        assert response.json()["status"] == (
            "failed" if attempt == 5 else "pending"
        )

    terminal = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )
    assert terminal.status_code == 409
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.attempt_count == 5
        assert stored.status == "failed"


def test_temporary_dns_failure_does_not_consume_attempt(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]

    class TemporaryTxtResolver:
        def lookup_txt(self, qname: str) -> tuple[bytes, ...]:
            raise dns.resolver.Timeout()

    monkeypatch.setattr(
        challenge_service,
        "DnsTxtResolver",
        TemporaryTxtResolver,
    )

    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 503
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "pending"
        assert stored.attempt_count == 0


@pytest.mark.parametrize(
    "resolution",
    [TemporaryInfrastructureFailure(), UnsafeDestination()],
)
def test_http_resolution_failures_do_not_consume_attempt_or_connect(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
    resolution: object,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )
    challenge_id = created.json()["id"]

    monkeypatch.setattr(
        challenge_service,
        "resolve_safe_addresses",
        lambda **kwargs: resolution,
    )
    client_created = False

    def forbidden_client() -> object:
        nonlocal client_created
        client_created = True
        raise AssertionError("HTTPS client must not be constructed")

    monkeypatch.setattr(challenge_service, "PinnedHttpsClient", forbidden_client)

    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == (
        503 if isinstance(resolution, TemporaryInfrastructureFailure) else 422
    )
    assert client_created is False
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "pending"
        assert stored.attempt_count == 0


def test_http_transport_failure_does_not_consume_attempt(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "http"},
    )
    challenge_id = created.json()["id"]

    class FakeAddressResolver:
        def resolve_a(self, hostname: str) -> tuple[IPv4Address, ...]:
            return (IPv4Address("1.1.1.1"),)

        def resolve_aaaa(self, hostname: str) -> tuple:
            return ()

    class FailingHttpsClient:
        def fetch_verification_file(self, *, canonical_hostname, snapshot):
            raise PinnedHttpsTimeoutError()

    monkeypatch.setattr(
        challenge_service,
        "DnsAddressResolver",
        FakeAddressResolver,
    )
    monkeypatch.setattr(
        challenge_service,
        "PinnedHttpsClient",
        FailingHttpsClient,
    )

    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 503
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "pending"
        assert stored.attempt_count == 0


def test_expired_challenge_is_persisted_before_verifier_runs(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        now = datetime.now(UTC)
        stored.created_at = now - timedelta(minutes=31)
        stored.expires_at = now - timedelta(seconds=1)
        session.commit()

    monkeypatch.setattr(
        challenge_service,
        "DnsTxtResolver",
        lambda: pytest.fail("Expired challenge must not perform DNS lookup"),
    )
    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 409
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "expired"


@pytest.mark.parametrize("terminal_status", ["verified", "failed", "cancelled", "expired"])
def test_terminal_challenge_does_not_invoke_verifier(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
    terminal_status: str,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        stored.status = terminal_status
        stored.verified_at = (
            datetime.now(UTC) if terminal_status == "verified" else None
        )
        session.commit()

    monkeypatch.setattr(
        challenge_service,
        "DnsTxtResolver",
        lambda: pytest.fail("Terminal challenge must not perform DNS lookup"),
    )
    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 409
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == terminal_status


def test_verification_enforces_authentication_and_resource_hierarchy(
    challenge_context: ChallengeTestContext,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]
    url = _verify_url(challenge_context, challenge_id)

    app.dependency_overrides.pop(get_current_user)
    assert challenge_context.client.post(url).status_code == 401

    app.dependency_overrides[get_current_user] = (
        lambda: challenge_context.foreign_owner
    )
    assert challenge_context.client.post(url).status_code == 404

    app.dependency_overrides[get_current_user] = lambda: challenge_context.owner
    assert challenge_context.client.post(
        f"/projects/{challenge_context.project.id}/targets/"
        f"{uuid4()}/challenges/{challenge_id}/verify"
    ).status_code == 404
    assert challenge_context.client.post(
        f"/projects/{challenge_context.project.id}/targets/"
        f"{challenge_context.target.id}/challenges/{uuid4()}/verify"
    ).status_code == 404


def test_unexpected_verifier_error_is_generic_and_does_not_consume_attempt(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]
    sensitive_error = "unexpected sensitive proof and token_hash"

    monkeypatch.setattr(
        challenge_service,
        "verify_dns_txt_proof",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError(sensitive_error)),
    )
    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 500
    assert response.json()["detail"] == "Verification could not be completed."
    assert sensitive_error not in response.text
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "pending"
        assert stored.attempt_count == 0


def test_verification_commit_failure_rolls_back(
    challenge_context: ChallengeTestContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = challenge_context.client.post(
        _challenge_url(challenge_context),
        json={"method": "dns_txt"},
    )
    challenge_id = created.json()["id"]
    monkeypatch.setattr(
        challenge_service,
        "verify_dns_txt_proof",
        lambda **kwargs: challenge_service.InvalidProof(),
    )
    captured: dict[str, object] = {}

    def failing_database_session() -> Iterator[Session]:
        session = challenge_context.session_factory()
        rollback = Mock(wraps=session.rollback)
        session.commit = Mock(side_effect=SQLAlchemyError("sensitive database error"))
        session.rollback = rollback
        captured["rollback"] = rollback
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = failing_database_session
    response = challenge_context.client.post(
        _verify_url(challenge_context, challenge_id)
    )

    assert response.status_code == 500
    assert response.json()["detail"] == "Database operation failed."
    assert "sensitive database error" not in response.text
    captured["rollback"].assert_called()
    with challenge_context.session_factory() as session:
        stored = session.get(VerificationChallenge, UUID(challenge_id))
        assert stored is not None
        assert stored.status == "pending"
        assert stored.attempt_count == 0
