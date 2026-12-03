from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.verification_challenge import VerificationChallenge
from app.targets.dns_verifier import DnsTxtResolver, verify_dns_txt_proof
from app.targets.challenge_tokens import (
    CHALLENGE_LIFETIME,
    MAX_FAILED_PROOF_ATTEMPTS,
    generate_challenge_token,
    hash_challenge_token,
)
from app.targets.network_safety import (
    DnsAddressResolver,
    ValidatedAddressSnapshot,
    resolve_safe_addresses,
)
from app.targets.pinned_http import PinnedHttpsClient
from app.targets.http_verifier import verify_http_proof
from app.targets.verification_contracts import (
    InvalidProof,
    TemporaryInfrastructureFailure,
    UnsafeDestination,
    ValidProof,
    VerificationOutcome,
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


class ChallengeNotVerifiableError(Exception):
    pass


class ChallengeExpiredError(Exception):
    pass


class TemporaryVerificationError(Exception):
    pass


class UnsafeVerificationDestinationError(Exception):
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


def _lock_owned_challenge(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    challenge_id: UUID,
    user_id: UUID,
) -> VerificationChallenge:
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
    return challenge


def _finalize_verification(
    session: Session,
    project_id: UUID,
    target_id: UUID,
    challenge_id: UUID,
    user_id: UUID,
    outcome: VerificationOutcome | None,
    *,
    persist_expiry: bool = False,
) -> VerificationChallenge:
    try:
        challenge = _lock_owned_challenge(
            session,
            project_id,
            target_id,
            challenge_id,
            user_id,
        )
        if challenge.status != "pending":
            current_status = challenge.status
            session.rollback()
            if current_status == "expired":
                raise ChallengeExpiredError()
            raise ChallengeNotVerifiableError()

        now = datetime.now(UTC)
        if (
            persist_expiry
            or _normalize_utc(challenge.expires_at) <= now
        ):
            challenge.status = "expired"
            session.flush()
            session.commit()
            raise ChallengeExpiredError()

        if challenge.attempt_count >= MAX_FAILED_PROOF_ATTEMPTS:
            challenge.status = "failed"
            session.flush()
            session.commit()
            raise ChallengeNotVerifiableError()

        if isinstance(outcome, ValidProof):
            challenge.status = "verified"
            challenge.verified_at = now
        elif isinstance(outcome, InvalidProof):
            challenge.attempt_count += 1
            if challenge.attempt_count >= MAX_FAILED_PROOF_ATTEMPTS:
                challenge.status = "failed"
        elif isinstance(outcome, TemporaryInfrastructureFailure):
            session.rollback()
            raise TemporaryVerificationError()
        elif isinstance(outcome, UnsafeDestination):
            session.rollback()
            raise UnsafeVerificationDestinationError()
        else:
            session.rollback()
            raise RuntimeError("Verification outcome was not recognized.")

        session.flush()
        session.commit()
        return challenge
    except (
        ChallengeExpiredError,
        ChallengeNotVerifiableError,
        TemporaryVerificationError,
        UnsafeVerificationDestinationError,
    ):
        raise
    except ResourceNotFoundError:
        session.rollback()
        raise
    except SQLAlchemyError:
        session.rollback()
        raise DatabaseOperationError() from None


def verify_challenge(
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
            select(VerificationChallenge).where(
                VerificationChallenge.id == challenge_id,
                VerificationChallenge.target_id == target.id,
            )
        )
        if challenge is None:
            raise ResourceNotFoundError("Challenge not found.")

        method = challenge.method
        stored_token_digest = bytes(challenge.token_hash)
        expires_at = _normalize_utc(challenge.expires_at)
        hostname = target.hostname
        challenge_status = challenge.status
        attempt_count = challenge.attempt_count
        session.rollback()
    except ResourceNotFoundError:
        session.rollback()
        raise
    except SQLAlchemyError:
        session.rollback()
        raise DatabaseOperationError() from None

    if challenge_status != "pending":
        if challenge_status == "expired":
            raise ChallengeExpiredError()
        raise ChallengeNotVerifiableError()

    if expires_at <= datetime.now(UTC):
        return _finalize_verification(
            session,
            project_id,
            target_id,
            challenge_id,
            user_id,
            None,
            persist_expiry=True,
        )

    if attempt_count >= MAX_FAILED_PROOF_ATTEMPTS:
        return _finalize_verification(
            session,
            project_id,
            target_id,
            challenge_id,
            user_id,
            None,
        )

    if method == "dns_txt":
        outcome = verify_dns_txt_proof(
            canonical_hostname=hostname,
            stored_token_digest=stored_token_digest,
            resolver=DnsTxtResolver(),
        )
    elif method == "http":
        snapshot = resolve_safe_addresses(
            canonical_hostname=hostname,
            resolver=DnsAddressResolver(),
        )
        if isinstance(snapshot, (TemporaryInfrastructureFailure, UnsafeDestination)):
            outcome = snapshot
        elif isinstance(snapshot, ValidatedAddressSnapshot):
            outcome = verify_http_proof(
                canonical_hostname=hostname,
                stored_token_digest=stored_token_digest,
                snapshot=snapshot,
                https_client=PinnedHttpsClient(),
            )
        else:
            raise RuntimeError("Address resolution returned an unknown result.")
    else:
        raise RuntimeError("Stored challenge method was not recognized.")

    return _finalize_verification(
        session,
        project_id,
        target_id,
        challenge_id,
        user_id,
        outcome,
    )
