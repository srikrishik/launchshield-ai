from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, SessionTransaction

from app.models.outbox_event import OutboxEvent
from app.models.project import Project
from app.models.scan import Scan
from app.targets.authorization_service import (
    AuthorizationDatabaseError,
    AuthorizationInvalidError,
    validate_authorization,
)


class ScanLifecycleError(Exception):
    """Base exception for sanitized Scan lifecycle failures."""


class ScanNotFoundError(ScanLifecycleError):
    pass


class ScanAuthorizationInvalidError(ScanLifecycleError):
    pass


class ScanConflictError(ScanLifecycleError):
    pass


class ScanDatabaseError(ScanLifecycleError):
    pass


@dataclass(frozen=True)
class ScanCancellationResult:
    scan: Scan
    changed: bool


def _begin_savepoint(session: Session) -> SessionTransaction:
    connection = session.connection()
    if connection.dialect.name == "sqlite":
        driver_connection = connection.connection.driver_connection
        if not driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN")
    return session.begin_nested()


def create_scan(
    session: Session,
    *,
    project_id: UUID,
    target_id: UUID,
    authorization_id: UUID,
    requested_by_user_id: UUID,
) -> Scan:
    """Create a Scan and OutboxEvent without committing the caller's transaction.

    Validation and both inserts run in a savepoint. Failures inside it roll back
    that unit of work while preserving the outer transaction. The caller remains
    responsible for committing or rolling back the outer transaction; beginning
    the savepoint may flush any work already pending in that transaction.
    """
    try:
        with _begin_savepoint(session):
            validate_authorization(
                session,
                authorization_id,
                project_id,
                target_id,
                requested_by_user_id,
                lock=True,
                rollback_on_database_error=False,
            )

            scan = Scan(
                project_id=project_id,
                target_id=target_id,
                authorization_id=authorization_id,
                requested_by_user_id=requested_by_user_id,
            )
            session.add(scan)
            session.flush()

            session.add(
                OutboxEvent(
                    scan_id=scan.id,
                    execution_generation=scan.execution_generation,
                    payload={"scan_id": str(scan.id)},
                )
            )
            session.flush()
    except AuthorizationInvalidError:
        raise ScanAuthorizationInvalidError() from None
    except AuthorizationDatabaseError:
        raise ScanDatabaseError() from None
    except IntegrityError:
        raise ScanConflictError() from None
    except SQLAlchemyError:
        raise ScanDatabaseError() from None
    return scan


def get_scan(
    session: Session,
    *,
    scan_id: UUID,
    owner_id: UUID,
) -> Scan:
    try:
        scan = session.scalar(
            select(Scan)
            .join(Project, Project.id == Scan.project_id)
            .where(
                Scan.id == scan_id,
                Project.owner_id == owner_id,
            )
        )
    except SQLAlchemyError:
        raise ScanDatabaseError() from None

    if scan is None:
        raise ScanNotFoundError()
    return scan


def cancel_scan(
    session: Session,
    *,
    scan_id: UUID,
    owner_id: UUID,
) -> ScanCancellationResult:
    try:
        scan = session.scalar(
            select(Scan)
            .join(Project, Project.id == Scan.project_id)
            .where(
                Scan.id == scan_id,
                Project.owner_id == owner_id,
            )
            .with_for_update(of=Scan)
        )
        if scan is None:
            raise ScanNotFoundError()

        now = datetime.now(UTC)
        changed = False
        if scan.status == "queued":
            scan.status = "cancelled"
            scan.completed_at = now
            changed = True
        elif scan.status == "running" and scan.cancel_requested_at is None:
            scan.cancel_requested_at = now
            changed = True

        if changed:
            session.flush()
        return ScanCancellationResult(scan=scan, changed=changed)
    except ScanLifecycleError:
        raise
    except IntegrityError:
        raise ScanConflictError() from None
    except SQLAlchemyError:
        raise ScanDatabaseError() from None
