from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.base import Base
from app.models.outbox_event import OutboxEvent
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.scan import Scan
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge


@pytest.fixture
def scan_session_factory() -> sessionmaker[Session]:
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


def _insert_authorized_target(session: Session) -> tuple[User, Project, ProjectTarget, TargetAuthorization]:
    user = User(
        email=f"scan-{uuid4().hex}@example.com",
        password_hash="test-password-hash",
        is_active=True,
    )
    session.add(user)
    session.flush()

    project = Project(
        owner_id=user.id,
        name="Scan model test",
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
    session.flush()

    authorization = TargetAuthorization(
        project_id=project.id,
        target_id=target.id,
        user_id=user.id,
        verified_challenge_id=challenge.id,
        status="active",
        declaration_accepted=True,
        hostname=target.hostname,
        declaration_version=1,
        accepted_at=now,
        expires_at=now + timedelta(days=30),
    )
    session.add(authorization)
    session.flush()
    return user, project, target, authorization


def test_scan_and_outbox_defaults_and_relationships(
    scan_session_factory: sessionmaker[Session],
) -> None:
    with scan_session_factory() as session:
        user, project, target, authorization = _insert_authorized_target(session)
        scan = Scan(
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            requested_by_user_id=user.id,
        )
        session.add(scan)
        session.flush()

        event = OutboxEvent(
            scan_id=scan.id,
            execution_generation=scan.execution_generation,
        )
        session.add(event)
        session.commit()

        assert scan.status == "queued"
        assert scan.options == {}
        assert scan.attempt_count == 0
        assert scan.execution_generation == 1
        assert scan.lease_expires_at is None
        assert event.event_type == "scan.execute"
        assert event.payload == {}
        assert event.available_at is not None
        assert scan.target.id == target.id
        assert scan.authorization.id == authorization.id
        assert scan.project.id == project.id
        assert scan.requested_by.id == user.id
        assert event.scan.id == scan.id


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "unknown"},
        {"attempt_count": 4},
        {"execution_generation": 0},
        {"failure_code": "x" * 65},
        {"status": "running", "attempt_count": 0},
        {"status": "running", "attempt_count": 1, "started_at": None},
        {
            "status": "running",
            "attempt_count": 1,
            "created_at": datetime.now(UTC),
            "started_at": datetime.now(UTC) - timedelta(seconds=1),
        },
        {"status": "queued", "attempt_count": 3},
        {"status": "queued", "started_at": datetime.now(UTC)},
        {"status": "failed"},
        {
            "status": "completed",
            "created_at": datetime.now(UTC),
            "completed_at": datetime.now(UTC) - timedelta(seconds=1),
        },
        {
            "status": "completed",
            "created_at": datetime.now(UTC) - timedelta(minutes=1),
            "started_at": datetime.now(UTC),
            "completed_at": datetime.now(UTC) - timedelta(seconds=1),
        },
    ],
)
def test_scan_constraints_reject_invalid_states(
    scan_session_factory: sessionmaker[Session],
    changes: dict[str, object],
) -> None:
    with scan_session_factory() as session:
        user, project, target, authorization = _insert_authorized_target(session)
        values: dict[str, object] = {
            "project_id": project.id,
            "target_id": target.id,
            "authorization_id": authorization.id,
            "requested_by_user_id": user.id,
        }
        values.update(changes)
        if changes.get("status") == "running":
            values["lease_expires_at"] = datetime.now(UTC) + timedelta(minutes=5)
        session.add(Scan(**values))

        with pytest.raises(IntegrityError):
            session.commit()


def test_running_scan_requires_attempt_and_lease_and_terminal_timestamp(
    scan_session_factory: sessionmaker[Session],
) -> None:
    with scan_session_factory() as session:
        user, project, target, authorization = _insert_authorized_target(session)
        scan = Scan(
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            requested_by_user_id=user.id,
            status="running",
            attempt_count=1,
            created_at=datetime.now(UTC) - timedelta(minutes=1),
            started_at=datetime.now(UTC),
            lease_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
        session.add(scan)
        session.commit()

        assert scan.status == "running"


def test_scan_rejects_mismatched_target_authorization_and_requester(
    scan_session_factory: sessionmaker[Session],
) -> None:
    with scan_session_factory() as session:
        user, project, target, authorization = _insert_authorized_target(session)
        foreign_user = User(
            email=f"foreign-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
        )
        session.add(foreign_user)
        session.flush()
        foreign_project = Project(
            owner_id=foreign_user.id,
            name="Foreign project",
            target_url="https://foreign.example.com",
        )
        session.add(foreign_project)
        session.flush()
        foreign_target = ProjectTarget(
            project_id=foreign_project.id,
            hostname="foreign.example.com",
        )
        session.add(foreign_target)
        session.commit()

        session.add(
            Scan(
                project_id=project.id,
                target_id=target.id,
                authorization_id=authorization.id,
                requested_by_user_id=foreign_user.id,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        session.add(
            Scan(
                project_id=project.id,
                target_id=foreign_target.id,
                authorization_id=authorization.id,
                requested_by_user_id=user.id,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()


def test_outbox_generation_and_event_type_are_unique(
    scan_session_factory: sessionmaker[Session],
) -> None:
    with scan_session_factory() as session:
        user, project, target, authorization = _insert_authorized_target(session)
        scan = Scan(
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            requested_by_user_id=user.id,
        )
        session.add(scan)
        session.flush()
        session.add(
            OutboxEvent(
                scan_id=scan.id,
                execution_generation=1,
            )
        )
        session.commit()

        session.add(
            OutboxEvent(
                scan_id=scan.id,
                execution_generation=1,
                event_type="scan.execute",
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
