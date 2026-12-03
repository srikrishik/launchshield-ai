from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.base import Base
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge


@pytest.fixture
def authorization_session_factory():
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
    try:
        yield factory
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def _create_authorization_context(
    session: Session,
) -> tuple[User, Project, ProjectTarget]:
    user = User(
        email=f"authorization-{uuid4().hex}@example.com",
        password_hash="test-password-hash",
        is_active=True,
    )
    session.add(user)
    session.flush()

    project = Project(
        owner_id=user.id,
        name="Authorization index test",
        description=None,
        target_url="https://example.com",
    )
    session.add(project)
    session.flush()

    target = ProjectTarget(project_id=project.id, hostname="example.com")
    session.add(target)
    session.flush()
    return user, project, target


def _create_verified_challenge(
    session: Session,
    target_id,
    *,
    now: datetime,
) -> VerificationChallenge:
    challenge = VerificationChallenge(
        target_id=target_id,
        method="dns_txt",
        token_hash=uuid4().bytes * 2,
        status="verified",
        attempt_count=0,
        expires_at=now + timedelta(minutes=30),
        verified_at=now,
        created_at=now,
    )
    session.add(challenge)
    session.flush()
    return challenge


def _create_authorization(
    session: Session,
    *,
    project_id,
    target_id,
    user_id,
    challenge_id,
    now: datetime,
    status: str,
) -> TargetAuthorization:
    return TargetAuthorization(
        project_id=project_id,
        target_id=target_id,
        user_id=user_id,
        verified_challenge_id=challenge_id,
        status=status,
        declaration_accepted=status == "active",
        hostname="example.com",
        declaration_version=1,
        accepted_at=now,
        expires_at=now + timedelta(days=1),
        revoked_at=now if status == "revoked" else None,
        created_at=now,
    )


def test_active_authorization_index_allows_only_one_active_per_target(
    authorization_session_factory,
) -> None:
    now = datetime.now(UTC)
    with authorization_session_factory() as session:
        user, project, target = _create_authorization_context(session)
        first_challenge = _create_verified_challenge(
            session,
            target.id,
            now=now,
        )
        second_challenge = _create_verified_challenge(
            session,
            target.id,
            now=now,
        )
        first = _create_authorization(
            session,
            project_id=project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=first_challenge.id,
            now=now,
            status="active",
        )
        session.add(first)
        session.commit()

        duplicate = _create_authorization(
            session,
            project_id=project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=second_challenge.id,
            now=now,
            status="active",
        )
        session.add(duplicate)
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_historical_authorizations_allow_new_active_after_expire_or_revoke(
    authorization_session_factory,
) -> None:
    now = datetime.now(UTC)
    with authorization_session_factory() as session:
        user, project, target = _create_authorization_context(session)
        challenges = [
            _create_verified_challenge(session, target.id, now=now)
            for _ in range(6)
        ]
        previous_active = _create_authorization(
            session,
            project_id=project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=challenges[0].id,
            now=now,
            status="active",
        )
        session.add(previous_active)
        session.commit()

        previous_active.status = "expired"
        session.commit()

        historical_expired = _create_authorization(
            session,
            project_id=project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=challenges[1].id,
            now=now,
            status="expired",
        )
        historical_revoked = _create_authorization(
            session,
            project_id=project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=challenges[2].id,
            now=now,
            status="revoked",
        )
        session.add_all([historical_expired, historical_revoked])
        session.commit()

        replacement_active = _create_authorization(
            session,
            project_id=project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=challenges[3].id,
            now=now,
            status="active",
        )
        session.add(replacement_active)
        session.commit()

        replacement_active.status = "revoked"
        replacement_active.revoked_at = now
        session.commit()

        next_active = _create_authorization(
            session,
            project_id=project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=challenges[4].id,
            now=now,
            status="active",
        )
        session.add(next_active)
        session.commit()

        authorizations = session.scalars(
            select(TargetAuthorization).where(
                TargetAuthorization.target_id == target.id
            )
        ).all()
        assert sum(item.status == "active" for item in authorizations) == 1
        assert sum(item.status == "expired" for item in authorizations) >= 2
        assert sum(item.status == "revoked" for item in authorizations) >= 2


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "active", "declaration_accepted": False},
        {"status": "unknown"},
        {"expires_at": datetime.now(UTC) - timedelta(days=1)},
    ],
)
def test_authorization_constraints_reject_invalid_consent_and_expiry(
    authorization_session_factory,
    changes: dict[str, object],
) -> None:
    now = datetime.now(UTC)
    with authorization_session_factory() as session:
        user, project, target = _create_authorization_context(session)
        challenge = _create_verified_challenge(session, target.id, now=now)
        authorization = _create_authorization(
            session,
            project_id=project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=challenge.id,
            now=now,
            status="expired",
        )
        for field, value in changes.items():
            setattr(authorization, field, value)
        session.add(authorization)
        with pytest.raises(IntegrityError):
            session.commit()


def test_authorization_rejects_mismatched_project_and_target(
    authorization_session_factory,
) -> None:
    now = datetime.now(UTC)
    with authorization_session_factory() as session:
        user, project, target = _create_authorization_context(session)
        other_project = Project(
            owner_id=user.id,
            name="Other project",
            target_url="https://other.example.com",
        )
        session.add(other_project)
        session.flush()
        challenge = _create_verified_challenge(session, target.id, now=now)
        authorization = _create_authorization(
            session,
            project_id=other_project.id,
            target_id=target.id,
            user_id=user.id,
            challenge_id=challenge.id,
            now=now,
            status="expired",
        )
        session.add(authorization)
        with pytest.raises(IntegrityError):
            session.commit()
