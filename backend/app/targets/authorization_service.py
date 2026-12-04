from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.target_authorization import TargetAuthorization
from app.models.verification_challenge import VerificationChallenge
from app.targets.authorization_schemas import AUTHORIZATION_DECLARATION_VERSION

AUTHORIZATION_LIFETIME = timedelta(days=30)


class AuthorizationError(Exception):
    """Base exception for sanitized authorization service failures."""


class AuthorizationResourceNotFoundError(AuthorizationError):
    pass


class AuthorizationDeclarationNotAcceptedError(AuthorizationError):
    pass


class AuthorizationChallengeInvalidError(AuthorizationError):
    pass


class AuthorizationChallengeAlreadyUsedError(
    AuthorizationChallengeInvalidError
):
    pass


class ActiveAuthorizationExistsError(AuthorizationError):
    pass


class AuthorizationConflictError(AuthorizationError):
    pass


class AuthorizationInvalidError(AuthorizationError):
    pass


class AuthorizationDatabaseError(AuthorizationError):
    pass


def _utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _get_owned_target(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    owner_id: UUID,
) -> tuple[Project, ProjectTarget]:
    project = session.scalar(
        select(Project).where(
            Project.id == project_id,
            Project.owner_id == owner_id,
        )
    )
    if project is None:
        raise AuthorizationResourceNotFoundError()

    target = session.scalar(
        select(ProjectTarget)
        .where(
            ProjectTarget.id == target_id,
            ProjectTarget.project_id == project.id,
        )
        .with_for_update()
    )
    if target is None:
        raise AuthorizationResourceNotFoundError()
    return project, target


def grant_authorization(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    owner_id: UUID,
    verified_challenge_id: UUID,
    *,
    declaration_version: int,
    declaration_accepted: bool,
) -> TargetAuthorization:
    try:
        if (
            declaration_version != AUTHORIZATION_DECLARATION_VERSION
            or declaration_accepted is not True
        ):
            raise AuthorizationDeclarationNotAcceptedError()

        project, target = _get_owned_target(
            session,
            project_id,
            target_id,
            owner_id,
        )

        challenge = session.scalar(
            select(VerificationChallenge)
            .where(
                VerificationChallenge.id == verified_challenge_id,
                VerificationChallenge.target_id == target.id,
            )
            .with_for_update()
        )
        if (
            challenge is None
            or challenge.status != "verified"
            or challenge.verified_at is None
        ):
            raise AuthorizationChallengeInvalidError()

        consumed_authorization = session.scalar(
            select(TargetAuthorization)
            .where(
                TargetAuthorization.verified_challenge_id == challenge.id
            )
            .order_by(TargetAuthorization.id)
            .with_for_update()
        )
        if consumed_authorization is not None:
            raise AuthorizationChallengeAlreadyUsedError()

        now = datetime.now(UTC)
        existing_authorizations = session.scalars(
            select(TargetAuthorization)
            .where(
                TargetAuthorization.target_id == target.id,
                TargetAuthorization.status == "active",
            )
            .order_by(TargetAuthorization.id)
            .with_for_update()
        ).all()
        for existing in existing_authorizations:
            if _utc_datetime(existing.expires_at) > now:
                raise ActiveAuthorizationExistsError()
            existing.status = "expired"

        authorization = TargetAuthorization(
            project_id=project.id,
            target_id=target.id,
            user_id=owner_id,
            verified_challenge_id=challenge.id,
            status="active",
            declaration_accepted=True,
            hostname=target.hostname,
            declaration_version=AUTHORIZATION_DECLARATION_VERSION,
            accepted_at=now,
            expires_at=now + AUTHORIZATION_LIFETIME,
        )
        session.add(authorization)
        session.flush()
        session.refresh(authorization)
        session.commit()
        return authorization
    except AuthorizationError:
        session.rollback()
        raise
    except IntegrityError:
        session.rollback()
        reused = session.scalar(
            select(TargetAuthorization).where(
                TargetAuthorization.verified_challenge_id
                == verified_challenge_id
            )
        )
        if reused is not None:
            raise AuthorizationChallengeAlreadyUsedError() from None
        raise AuthorizationConflictError() from None
    except SQLAlchemyError:
        session.rollback()
        raise AuthorizationDatabaseError() from None


def validate_authorization(
    session: Session,
    authorization_id: UUID,
    project_id: UUID,
    target_id: UUID,
    owner_id: UUID,
    *,
    lock: bool = False,
    rollback_on_database_error: bool = True,
) -> TargetAuthorization:
    """Validate scoped authorization, optionally rolling back on database errors.

    The default preserves existing callers' rollback behavior. Callers that set
    this to false must provide a transaction boundary that safely rolls back a
    failed database operation.
    """
    try:
        statement = select(TargetAuthorization).where(
            TargetAuthorization.id == authorization_id,
            TargetAuthorization.project_id == project_id,
            TargetAuthorization.target_id == target_id,
            TargetAuthorization.user_id == owner_id,
        )
        if lock:
            statement = statement.with_for_update()

        authorization = session.scalar(statement)
        if authorization is None:
            raise AuthorizationInvalidError()

        if (
            authorization.status != "active"
            or not authorization.declaration_accepted
            or authorization.declaration_version
            != AUTHORIZATION_DECLARATION_VERSION
            or _utc_datetime(authorization.expires_at) <= datetime.now(UTC)
        ):
            raise AuthorizationInvalidError()

        challenge = session.scalar(
            select(VerificationChallenge).where(
                VerificationChallenge.id == authorization.verified_challenge_id,
                VerificationChallenge.target_id == authorization.target_id,
                VerificationChallenge.status == "verified",
                VerificationChallenge.verified_at.is_not(None),
            )
        )
        if challenge is None:
            raise AuthorizationInvalidError()

        return authorization
    except AuthorizationError:
        raise
    except SQLAlchemyError:
        if rollback_on_database_error:
            session.rollback()
        raise AuthorizationDatabaseError() from None


def revoke_authorization(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    authorization_id: UUID,
    owner_id: UUID,
) -> TargetAuthorization:
    try:
        authorization = session.scalar(
            select(TargetAuthorization)
            .where(
                TargetAuthorization.id == authorization_id,
                TargetAuthorization.project_id == project_id,
                TargetAuthorization.target_id == target_id,
                TargetAuthorization.user_id == owner_id,
            )
            .with_for_update()
        )
        if authorization is None:
            raise AuthorizationResourceNotFoundError()

        if authorization.status == "active":
            now = datetime.now(UTC)
            if _utc_datetime(authorization.expires_at) <= now:
                authorization.status = "expired"
            else:
                authorization.status = "revoked"
                authorization.revoked_at = now

        session.flush()
        session.refresh(authorization)
        session.commit()
        return authorization
    except AuthorizationError:
        session.rollback()
        raise
    except SQLAlchemyError:
        session.rollback()
        raise AuthorizationDatabaseError() from None
