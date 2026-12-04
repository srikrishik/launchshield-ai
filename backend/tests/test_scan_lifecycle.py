from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import IntegrityError, PendingRollbackError
from sqlalchemy.orm import Session, sessionmaker

from app.db.base import Base
from app.models.outbox_event import OutboxEvent
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.scan import Scan
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge
from app.scans.lifecycle_service import (
    ScanAuthorizationInvalidError,
    ScanConflictError,
    ScanNotFoundError,
    cancel_scan,
    create_scan,
    get_scan,
)


@pytest.fixture
def lifecycle_session_factory(tmp_path) -> sessionmaker[Session]:
    engine = create_engine(
        f"sqlite:///{tmp_path / 'scan_lifecycle.db'}",
        connect_args={"check_same_thread": False},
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


def _insert_context(
    session: Session,
) -> tuple[User, Project, ProjectTarget, TargetAuthorization]:
    owner = User(
        email=f"scan-lifecycle-{uuid4().hex}@example.com",
        password_hash="test-password-hash",
        is_active=True,
    )
    session.add(owner)
    session.flush()

    project = Project(
        owner_id=owner.id,
        name="Lifecycle test",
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
        user_id=owner.id,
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
    return owner, project, target, authorization


def _insert_scan(
    session: Session,
    owner: User,
    project: Project,
    target: ProjectTarget,
    authorization: TargetAuthorization,
    *,
    status: str = "queued",
) -> Scan:
    values: dict[str, object] = {}
    if status == "running":
        now = datetime.now(UTC)
        values = {
            "created_at": now - timedelta(seconds=1),
            "attempt_count": 1,
            "started_at": now,
            "lease_expires_at": now + timedelta(minutes=5),
        }
    elif status in {"completed", "partially_completed", "failed", "cancelled"}:
        now = datetime.now(UTC)
        values["created_at"] = now - timedelta(seconds=1)
        values["completed_at"] = now
    scan = Scan(
        project_id=project.id,
        target_id=target.id,
        authorization_id=authorization.id,
        requested_by_user_id=owner.id,
        status=status,
        **values,
    )
    session.add(scan)
    session.flush()
    return scan


def test_create_scan_inserts_scan_and_outbox_in_caller_transaction(
    lifecycle_session_factory: sessionmaker[Session],
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        session.commit()

        scan = create_scan(
            session,
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            requested_by_user_id=owner.id,
        )

        outbox = session.scalar(
            select(OutboxEvent).where(OutboxEvent.scan_id == scan.id)
        )
        assert scan.status == "queued"
        assert scan.attempt_count == 0
        assert scan.execution_generation == 1
        assert outbox is not None
        assert outbox.event_type == "scan.execute"
        assert outbox.execution_generation == scan.execution_generation
        assert outbox.payload == {"scan_id": str(scan.id)}

        with lifecycle_session_factory() as other_session:
            assert other_session.get(Scan, scan.id) is None
            assert other_session.scalar(
                select(OutboxEvent).where(OutboxEvent.scan_id == scan.id)
            ) is None

        session.rollback()
        assert session.get(Scan, scan.id) is None


def test_create_scan_persists_both_records_when_caller_commits(
    lifecycle_session_factory: sessionmaker[Session],
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        session.commit()
        scan = create_scan(
            session,
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            requested_by_user_id=owner.id,
        )
        scan_id = scan.id
        session.commit()

    with lifecycle_session_factory() as session:
        assert session.get(Scan, scan_id) is not None
        assert session.scalar(
            select(OutboxEvent).where(OutboxEvent.scan_id == scan_id)
        ) is not None


def test_create_scan_rejects_another_owners_authorization(
    lifecycle_session_factory: sessionmaker[Session],
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        foreign_owner, _, _, _ = _insert_context(session)
        session.commit()

        with pytest.raises(ScanAuthorizationInvalidError):
            create_scan(
                session,
                project_id=project.id,
                target_id=target.id,
                authorization_id=authorization.id,
                requested_by_user_id=foreign_owner.id,
            )
        session.rollback()
        assert session.scalar(select(Scan)) is None


def test_get_scan_is_owner_scoped(
    lifecycle_session_factory: sessionmaker[Session],
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        foreign_owner, _, _, _ = _insert_context(session)
        scan = _insert_scan(session, owner, project, target, authorization)
        session.commit()

        assert get_scan(session, scan_id=scan.id, owner_id=owner.id).id == scan.id
        with pytest.raises(ScanNotFoundError):
            get_scan(session, scan_id=scan.id, owner_id=foreign_owner.id)
        with pytest.raises(ScanNotFoundError):
            get_scan(session, scan_id=uuid4(), owner_id=owner.id)


def test_cancel_scan_cancels_queued_scan_immediately_and_idempotently(
    lifecycle_session_factory: sessionmaker[Session],
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        scan = _insert_scan(session, owner, project, target, authorization)
        session.commit()

        result = cancel_scan(session, scan_id=scan.id, owner_id=owner.id)
        assert result.changed is True
        assert result.scan.status == "cancelled"
        assert result.scan.completed_at is not None
        assert result.scan.attempt_count == 0
        session.commit()

        repeated = cancel_scan(session, scan_id=scan.id, owner_id=owner.id)
        assert repeated.changed is False
        assert repeated.scan.status == "cancelled"


def test_cancel_scan_requests_cooperative_cancellation_for_running_scan(
    lifecycle_session_factory: sessionmaker[Session],
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        scan = _insert_scan(
            session,
            owner,
            project,
            target,
            authorization,
            status="running",
        )
        session.commit()

        first = cancel_scan(session, scan_id=scan.id, owner_id=owner.id)
        requested_at = first.scan.cancel_requested_at
        assert first.changed is True
        assert first.scan.status == "running"
        assert requested_at is not None
        session.commit()

        repeated = cancel_scan(session, scan_id=scan.id, owner_id=owner.id)
        assert repeated.changed is False
        assert repeated.scan.cancel_requested_at == requested_at
        assert repeated.scan.status == "running"


@pytest.mark.parametrize("status", ["completed", "partially_completed", "failed", "cancelled"])
def test_cancel_scan_leaves_terminal_scan_unchanged(
    lifecycle_session_factory: sessionmaker[Session],
    status: str,
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        scan = _insert_scan(
            session,
            owner,
            project,
            target,
            authorization,
            status=status,
        )
        original_completed_at = scan.completed_at
        session.commit()

        result = cancel_scan(session, scan_id=scan.id, owner_id=owner.id)
        assert result.changed is False
        assert result.scan.status == status
        assert result.scan.completed_at == original_completed_at


def test_cancel_scan_does_not_disclose_other_owners_scan(
    lifecycle_session_factory: sessionmaker[Session],
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        foreign_owner, _, _, _ = _insert_context(session)
        scan = _insert_scan(session, owner, project, target, authorization)
        session.commit()

        with pytest.raises(ScanNotFoundError):
            cancel_scan(session, scan_id=scan.id, owner_id=foreign_owner.id)


def test_create_scan_leaves_rollback_to_the_caller_after_flush_error(
    lifecycle_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        session.commit()
        original_flush = session.flush
        flush_count = 0

        def fail_outbox_flush(*args, **kwargs) -> None:
            nonlocal flush_count
            flush_count += 1
            if flush_count == 2:
                raise IntegrityError("statement", {}, Exception("sensitive detail"))
            original_flush(*args, **kwargs)

        monkeypatch.setattr(session, "flush", fail_outbox_flush)
        with pytest.raises(ScanConflictError) as error:
            create_scan(
                session,
                project_id=project.id,
                target_id=target.id,
                authorization_id=authorization.id,
                requested_by_user_id=owner.id,
            )
        assert str(error.value) == ""
        assert session.in_transaction()
        session.rollback()
        assert session.scalar(select(Scan)) is None
        assert session.scalar(select(OutboxEvent)) is None


@pytest.mark.parametrize("failure_type", [Scan, OutboxEvent])
@pytest.mark.parametrize("outer_action", ["commit", "rollback"])
def test_create_scan_failure_preserves_caller_transaction(
    lifecycle_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
    failure_type: type[Scan] | type[OutboxEvent],
    outer_action: str,
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        session.commit()
        project_id = project.id
        original_project_name = project.name
        project.name = f"Pending caller update {uuid4().hex}"

        statements: list[str] = []

        def record_statement(
            _connection,
            _cursor,
            statement: str,
            _parameters,
            _context,
            _executemany,
        ) -> None:
            statements.append(statement.upper())

        engine = session.get_bind()
        event.listen(engine, "before_cursor_execute", record_statement)
        original_flush = session.flush

        def fail_selected_insert(*args, **kwargs) -> None:
            if any(isinstance(item, failure_type) for item in session.new):
                raise IntegrityError("statement", {}, Exception("test failure"))
            original_flush(*args, **kwargs)

        monkeypatch.setattr(session, "flush", fail_selected_insert)
        try:
            with pytest.raises(ScanConflictError):
                create_scan(
                    session,
                    project_id=project.id,
                    target_id=target.id,
                    authorization_id=authorization.id,
                    requested_by_user_id=owner.id,
                )
        finally:
            event.remove(engine, "before_cursor_execute", record_statement)

        update_index = next(
            index
            for index, statement in enumerate(statements)
            if "UPDATE PROJECTS" in statement
        )
        savepoint_index = next(
            index
            for index, statement in enumerate(statements)
            if statement.startswith("SAVEPOINT")
        )
        assert update_index < savepoint_index
        assert session.is_active
        assert session.scalar(select(Scan)) is None
        assert session.scalar(select(OutboxEvent)) is None
        assert session.get(Project, project_id).name != original_project_name

        if outer_action == "commit":
            expected_project_name = project.name
            session.commit()
        else:
            expected_project_name = original_project_name
            session.rollback()

    with lifecycle_session_factory() as verifier:
        assert verifier.get(Project, project_id).name == expected_project_name
        assert verifier.scalar(select(Scan)) is None
        assert verifier.scalar(select(OutboxEvent)) is None


def test_create_scan_pre_savepoint_flush_failure_requires_outer_rollback(
    lifecycle_session_factory: sessionmaker[Session],
) -> None:
    with lifecycle_session_factory() as session:
        owner, project, target, authorization = _insert_context(session)
        session.commit()
        session.add(
            User(
                email=owner.email,
                password_hash="duplicate-test-hash",
                is_active=True,
            )
        )

        with pytest.raises(ScanConflictError):
            create_scan(
                session,
                project_id=project.id,
                target_id=target.id,
                authorization_id=authorization.id,
                requested_by_user_id=owner.id,
            )

        assert not session.is_active
        with pytest.raises(PendingRollbackError):
            session.scalar(select(Scan))

        session.rollback()
        assert session.is_active
        assert session.scalar(select(Scan)) is None
        assert session.scalar(select(OutboxEvent)) is None
