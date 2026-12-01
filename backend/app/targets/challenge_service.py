from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.verification_challenge import VerificationChallenge
from app.targets.challenge_tokens import (
    CHALLENGE_LIFETIME,
    generate_challenge_token,
    hash_challenge_token,
)


CHALLENGE_CREATION_WINDOW = timedelta(minutes=30)
MAX_CHALLENGE_CREATIONS = 5


def _normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class ResourceNotFoundError(Exception):
    pass


class DuplicatePendingChallengeError(Exception):
    pass


class ChallengeCreationLimitError(Exception):
    pass


class DatabaseOperationError(Exception):
    pass


class ChallengeNotCancellableError(Exception):
    pass


def _get_owned_target(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    user_id: UUID,
    *,
    lock: bool = False,
) -> ProjectTarget:
    project = session.scalar(
        select(Project).where(
            Project.id == project_id,
            Project.owner_id == user_id,
        )
    )
    if project is None:
        raise ResourceNotFoundError("Project not found.")

    statement = select(ProjectTarget).where(
        ProjectTarget.id == target_id,
        ProjectTarget.project_id == project.id,
    )
    if lock:
        statement = statement.with_for_update()

    target = session.scalar(statement)
    if target is None:
        raise ResourceNotFoundError("Target not found.")
    return target


def _count_recent_challenges(
    session: Session,
    target_id: UUID,
    cutoff: datetime,
) -> int:
    count = session.scalar(
        select(func.count())
        .select_from(VerificationChallenge)
        .where(
            VerificationChallenge.target_id == target_id,
            VerificationChallenge.created_at >= cutoff,
        )
    )
    return count or 0


def create_challenge(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    user_id: UUID,
    method: str,
) -> tuple[VerificationChallenge, str]:
    try:
        target = _get_owned_target(
            session,
            project_id,
            target_id,
            user_id,
            lock=True,
        )

        now = datetime.now(UTC)
        cutoff = now - CHALLENGE_CREATION_WINDOW

        expired_pending = session.scalars(
            select(VerificationChallenge).where(
                VerificationChallenge.target_id == target.id,
                VerificationChallenge.status == "pending",
                VerificationChallenge.expires_at <= now,
            )
        ).all()
        for challenge in expired_pending:
            challenge.status = "expired"

        recent_count = _count_recent_challenges(session, target.id, cutoff)
        if recent_count >= MAX_CHALLENGE_CREATIONS:
            raise ChallengeCreationLimitError()

        existing_pending = session.scalar(
            select(VerificationChallenge).where(
                VerificationChallenge.target_id == target.id,
                VerificationChallenge.method == method,
                VerificationChallenge.status == "pending",
                VerificationChallenge.expires_at > now,
            )
        )
        if existing_pending is not None:
            raise DuplicatePendingChallengeError()

        raw_token = generate_challenge_token()
        challenge = VerificationChallenge(
            target_id=target.id,
            method=method,
            token_hash=hash_challenge_token(raw_token),
            status="pending",
            attempt_count=0,
            expires_at=now + CHALLENGE_LIFETIME,
            verified_at=None,
            created_at=now,
        )
        session.add(challenge)
        session.flush()
        session.refresh(challenge)
        session.commit()
        return challenge, raw_token
    except DuplicatePendingChallengeError:
        session.rollback()
        raise
    except ChallengeCreationLimitError:
        session.rollback()
        raise
    except ResourceNotFoundError:
        raise
    except IntegrityError:
        session.rollback()
        try:
            fallback_now = datetime.now(UTC)
            recent_count = _count_recent_challenges(
                session,
                target_id,
                fallback_now - CHALLENGE_CREATION_WINDOW,
            )
            if recent_count >= MAX_CHALLENGE_CREATIONS:
                raise ChallengeCreationLimitError()

            existing_pending = session.scalar(
                select(VerificationChallenge).where(
                    VerificationChallenge.target_id == target_id,
                    VerificationChallenge.method == method,
                    VerificationChallenge.status == "pending",
                    VerificationChallenge.expires_at > fallback_now,
                )
            )
            if existing_pending is not None:
                raise DuplicatePendingChallengeError()
        except SQLAlchemyError:
            raise DatabaseOperationError() from None
        raise DatabaseOperationError() from None
    except SQLAlchemyError:
        session.rollback()
        raise DatabaseOperationError() from None


def get_challenge_status(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    challenge_id: UUID,
    user_id: UUID,
) -> dict:
    try:
        target = _get_owned_target(
            session,
            project_id,
            target_id,
            user_id,
            lock=False,
        )
        challenge = session.scalar(
            select(VerificationChallenge).where(
                VerificationChallenge.id == challenge_id,
                VerificationChallenge.target_id == target.id,
            )
        )
    except ResourceNotFoundError:
        raise
    except SQLAlchemyError:
        session.rollback()
        raise DatabaseOperationError() from None

    if challenge is None:
        raise ResourceNotFoundError("Challenge not found.")

    effective_status = challenge.status
    if (
        challenge.status == "pending"
        and _normalize_utc(challenge.expires_at) <= datetime.now(UTC)
    ):
        effective_status = "expired"

    return {
        "id": challenge.id,
        "target_id": challenge.target_id,
        "method": challenge.method,
        "status": effective_status,
        "attempt_count": challenge.attempt_count,
        "expires_at": challenge.expires_at,
        "verified_at": challenge.verified_at,
        "created_at": challenge.created_at,
    }


def cancel_challenge(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    challenge_id: UUID,
    user_id: UUID,
) -> VerificationChallenge:
    try:
        target = _get_owned_target(
            session,
            project_id,
            target_id,
            user_id,
            lock=False,
        )
        challenge = session.scalar(
            select(VerificationChallenge)
            .where(
                VerificationChallenge.id == challenge_id,
                VerificationChallenge.target_id == target.id,
            )
            .with_for_update()
        )
        if challenge is None:
            raise ResourceNotFoundError("Challenge not found.")

        if challenge.status != "pending":
            raise ChallengeNotCancellableError()

        now = datetime.now(UTC)
        if _normalize_utc(challenge.expires_at) <= now:
            challenge.status = "expired"
        else:
            challenge.status = "cancelled"

        session.flush()
        session.refresh(challenge)
        session.commit()
        return challenge
    except ResourceNotFoundError:
        session.rollback()
        raise
    except ChallengeNotCancellableError:
        session.rollback()
        raise
    except SQLAlchemyError:
        session.rollback()
        raise DatabaseOperationError() from None
