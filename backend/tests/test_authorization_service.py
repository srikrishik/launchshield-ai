from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.base import Base
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge
from app.targets.authorization_service import (
    AUTHORIZATION_LIFETIME,
    ActiveAuthorizationExistsError,
    AuthorizationChallengeAlreadyUsedError,
    AuthorizationChallengeInvalidError,
    AuthorizationDeclarationNotAcceptedError,
    AuthorizationInvalidError,
    AuthorizationResourceNotFoundError,
    grant_authorization,
    revoke_authorization,
    validate_authorization,
)


@pytest.fixture
def authorization_session_factory() -> sessionmaker[Session]:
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


def _seed_context(
    session: Session,
) -> tuple[User, Project, ProjectTarget, VerificationChallenge]:
    owner = User(
        email=f"auth-owner-{uuid4().hex}@example.com",
        password_hash="test-password-hash",
        is_active=True,
    )
    session.add(owner)
    session.flush()

    project = Project(
        owner_id=owner.id,
        name="Authorization service test",
        target_url="https://example.com",
    )
    session.add(project)
    session.flush()

    target = ProjectTarget(project_id=project.id, hostname="example.com")
    session.add(target)
    session.flush()

    now = datetime.now(UTC)
    challenge = VerificationChallenge(
        target_id=target.id,
        method="dns_txt",
        token_hash=uuid4().bytes * 2,
        status="verified",
        attempt_count=0,
        expires_at=now + timedelta(minutes=30),
        verified_at=now,
        created_at=now,
    )
    session.add(challenge)
    session.commit()
    return owner, project, target, challenge


def _new_authorization(
    *,
    owner: User,
    project: Project,
    target: ProjectTarget,
    challenge: VerificationChallenge,
    status: str = "active",
    accepted_at: datetime | None = None,
    expires_at: datetime | None = None,
    revoked_at: datetime | None = None,
) -> TargetAuthorization:
    now = datetime.now(UTC)
    accepted = accepted_at or now
    return TargetAuthorization(
        project_id=project.id,
        target_id=target.id,
        user_id=owner.id,
        verified_challenge_id=challenge.id,
        status=status,
        declaration_accepted=status == "active",
        hostname=target.hostname,
        declaration_version=1,
        accepted_at=accepted,
        expires_at=expires_at or accepted + timedelta(days=1),
        revoked_at=revoked_at,
    )


def test_grant_records_approved_consent_and_fixed_lifetime(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, challenge = _seed_context(session)

        authorization = grant_authorization(
            session,
            project.id,
            target.id,
            owner.id,
            challenge.id,
            declaration_version=1,
            declaration_accepted=True,
        )

        assert authorization.status == "active"
        assert authorization.declaration_accepted is True
        assert authorization.declaration_version == 1
        assert authorization.hostname == target.hostname
        assert authorization.user_id == owner.id
        assert authorization.project_id == project.id
        assert authorization.target_id == target.id
        assert authorization.verified_challenge_id == challenge.id
        assert authorization.expires_at - authorization.accepted_at == AUTHORIZATION_LIFETIME


def test_grant_rejects_reused_verification_challenge(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, challenge = _seed_context(session)

        grant_authorization(
            session,
            project.id,
            target.id,
            owner.id,
            challenge.id,
            declaration_version=1,
            declaration_accepted=True,
        )

        with pytest.raises(AuthorizationChallengeAlreadyUsedError):
            grant_authorization(
                session,
                project.id,
                target.id,
                owner.id,
                challenge.id,
                declaration_version=1,
                declaration_accepted=True,
            )


@pytest.mark.parametrize(
    ("declaration_version", "declaration_accepted"),
    [(1, False), (2, True)],
)
def test_grant_requires_affirmative_current_declaration(
    authorization_session_factory: sessionmaker[Session],
    declaration_version: int,
    declaration_accepted: bool,
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, challenge = _seed_context(session)

        with pytest.raises(AuthorizationDeclarationNotAcceptedError):
            grant_authorization(
                session,
                project.id,
                target.id,
                owner.id,
                challenge.id,
                declaration_version=declaration_version,
                declaration_accepted=declaration_accepted,
            )

        assert session.scalars(select(TargetAuthorization)).all() == []


def test_grant_rejects_unverified_or_wrong_target_challenge(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, _ = _seed_context(session)
        foreign_target = ProjectTarget(
            project_id=project.id,
            hostname="other.example.com",
        )
        session.add(foreign_target)
        session.flush()
        now = datetime.now(UTC)
        challenge = VerificationChallenge(
            target_id=foreign_target.id,
            method="dns_txt",
            token_hash=uuid4().bytes * 2,
            status="verified",
            attempt_count=0,
            expires_at=now + timedelta(minutes=30),
            verified_at=now,
            created_at=now,
        )
        unverified = VerificationChallenge(
            target_id=target.id,
            method="dns_txt",
            token_hash=uuid4().bytes * 2,
            status="pending",
            attempt_count=0,
            expires_at=now + timedelta(minutes=30),
            verified_at=None,
            created_at=now,
        )
        session.add_all([challenge, unverified])
        session.commit()

        for challenge_id in (challenge.id, unverified.id):
            with pytest.raises(AuthorizationChallengeInvalidError):
                grant_authorization(
                    session,
                    project.id,
                    target.id,
                    owner.id,
                    challenge_id,
                    declaration_version=1,
                    declaration_accepted=True,
                )

        assert session.scalars(select(TargetAuthorization)).all() == []


def test_grant_requires_owner_project_and_target_association(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, challenge = _seed_context(session)
        foreign_owner = User(
            email=f"auth-foreign-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
            is_active=True,
        )
        session.add(foreign_owner)
        session.flush()
        foreign_project = Project(
            owner_id=foreign_owner.id,
            name="Foreign project",
            target_url="https://foreign.example.com",
        )
        session.add(foreign_project)
        session.flush()

        with pytest.raises(AuthorizationResourceNotFoundError):
            grant_authorization(
                session,
                project.id,
                target.id,
                foreign_owner.id,
                challenge.id,
                declaration_version=1,
                declaration_accepted=True,
            )

        with pytest.raises(AuthorizationResourceNotFoundError):
            grant_authorization(
                session,
                foreign_project.id,
                target.id,
                foreign_owner.id,
                challenge.id,
                declaration_version=1,
                declaration_accepted=True,
            )


def test_grant_rejects_second_valid_active_authorization(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, first_challenge = _seed_context(session)
        now = datetime.now(UTC)
        second_challenge = VerificationChallenge(
            target_id=target.id,
            method="http",
            token_hash=uuid4().bytes * 2,
            status="verified",
            attempt_count=0,
            expires_at=now + timedelta(minutes=30),
            verified_at=now,
            created_at=now,
        )
        existing = _new_authorization(
            owner=owner,
            project=project,
            target=target,
            challenge=first_challenge,
        )
        session.add_all([second_challenge, existing])
        session.commit()

        with pytest.raises(ActiveAuthorizationExistsError):
            grant_authorization(
                session,
                project.id,
                target.id,
                owner.id,
                second_challenge.id,
                declaration_version=1,
                declaration_accepted=True,
            )

        assert session.scalars(
            select(TargetAuthorization).where(
                TargetAuthorization.target_id == target.id
            )
        ).all() == [existing]


def test_grant_expires_previous_record_before_renewal(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, previous_challenge = _seed_context(session)
        now = datetime.now(UTC)
        new_challenge = VerificationChallenge(
            target_id=target.id,
            method="http",
            token_hash=uuid4().bytes * 2,
            status="verified",
            attempt_count=0,
            expires_at=now + timedelta(minutes=30),
            verified_at=now,
            created_at=now,
        )
        previous = _new_authorization(
            owner=owner,
            project=project,
            target=target,
            challenge=previous_challenge,
            accepted_at=now - timedelta(days=31),
            expires_at=now - timedelta(days=1),
        )
        session.add_all([new_challenge, previous])
        session.commit()

        renewed = grant_authorization(
            session,
            project.id,
            target.id,
            owner.id,
            new_challenge.id,
            declaration_version=1,
            declaration_accepted=True,
        )

        session.refresh(previous)
        assert previous.status == "expired"
        assert renewed.status == "active"
        assert renewed.verified_challenge_id == new_challenge.id
        assert len(
            session.scalars(
                select(TargetAuthorization).where(
                    TargetAuthorization.target_id == target.id
                )
            ).all()
        ) == 2


def test_validate_authorization_enforces_scope_status_consent_and_expiry(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, challenge = _seed_context(session)
        authorization = _new_authorization(
            owner=owner,
            project=project,
            target=target,
            challenge=challenge,
        )
        session.add(authorization)
        session.commit()

        assert validate_authorization(
            session,
            authorization.id,
            project.id,
            target.id,
            owner.id,
            lock=True,
        ).id == authorization.id

        for kwargs in (
            {"owner_id": uuid4()},
            {"project_id": uuid4()},
            {"target_id": uuid4()},
        ):
            with pytest.raises(AuthorizationInvalidError):
                validate_authorization(
                    session,
                    authorization.id,
                    kwargs.get("project_id", project.id),
                    kwargs.get("target_id", target.id),
                    kwargs.get("owner_id", owner.id),
                )

        authorization.declaration_version = 2
        session.commit()
        with pytest.raises(AuthorizationInvalidError):
            validate_authorization(
                session,
                authorization.id,
                project.id,
                target.id,
                owner.id,
            )

        authorization.declaration_version = 1
        authorization.status = "expired"
        session.commit()
        with pytest.raises(AuthorizationInvalidError):
            validate_authorization(
                session,
                authorization.id,
                project.id,
                target.id,
                owner.id,
            )


def test_revoke_is_idempotent_and_persists_expiration(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, active_challenge = _seed_context(session)
        now = datetime.now(UTC)
        expired_target = ProjectTarget(
            project_id=project.id,
            hostname="expired.example.com",
        )
        session.add(expired_target)
        session.flush()
        expired_challenge = VerificationChallenge(
            target_id=expired_target.id,
            method="http",
            token_hash=uuid4().bytes * 2,
            status="verified",
            attempt_count=0,
            expires_at=now + timedelta(minutes=30),
            verified_at=now,
            created_at=now,
        )
        session.add(expired_challenge)
        session.flush()
        active = _new_authorization(
            owner=owner,
            project=project,
            target=target,
            challenge=active_challenge,
        )
        expired = _new_authorization(
            owner=owner,
            project=project,
            target=expired_target,
            challenge=expired_challenge,
            accepted_at=now - timedelta(days=31),
            expires_at=now - timedelta(days=1),
        )
        session.add_all([active, expired])
        session.commit()

        revoked = revoke_authorization(
            session, project.id, target.id, active.id, owner.id
        )
        first_revocation_time = revoked.revoked_at
        repeated = revoke_authorization(
            session, project.id, target.id, active.id, owner.id
        )
        expired_result = revoke_authorization(
            session, project.id, expired_target.id, expired.id, owner.id
        )

        assert revoked.status == "revoked"
        assert first_revocation_time is not None
        assert repeated.status == "revoked"
        assert repeated.revoked_at == first_revocation_time
        assert expired_result.status == "expired"
        assert expired_result.revoked_at is None


def test_revoke_hides_authorizations_outside_owner_scope(
    authorization_session_factory: sessionmaker[Session],
) -> None:
    with authorization_session_factory() as session:
        owner, project, target, challenge = _seed_context(session)
        authorization = _new_authorization(
            owner=owner,
            project=project,
            target=target,
            challenge=challenge,
        )
        session.add(authorization)
        session.commit()

        with pytest.raises(AuthorizationResourceNotFoundError):
            revoke_authorization(
                session,
                project.id,
                target.id,
                authorization.id,
                uuid4(),
            )
