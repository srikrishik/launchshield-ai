from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.db.session import get_db_session
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge
from app.targets.challenge_schemas import (
    ChallengeCreate,
    ChallengeCancellationResponse,
    ChallengeCreationResponse,
    ChallengeStatusResponse,
)
from app.targets.authorization_schemas import (
    AuthorizationGrantRequest,
    AuthorizationResponse,
    render_authorization_declaration_v1,
)
from app.targets.authorization_service import (
    ActiveAuthorizationExistsError,
    AuthorizationChallengeAlreadyUsedError,
    AuthorizationChallengeInvalidError,
    AuthorizationConflictError,
    AuthorizationDatabaseError,
    AuthorizationDeclarationNotAcceptedError,
    AuthorizationResourceNotFoundError,
    grant_authorization,
    revoke_authorization,
)
from app.targets.challenge_service import (
    ChallengeExpiredError,
    ChallengeCreationLimitError,
    ChallengeNotVerifiableError,
    ChallengeNotCancellableError,
    DatabaseOperationError,
    DuplicatePendingChallengeError,
    ResourceNotFoundError,
    TemporaryVerificationError,
    UnsafeVerificationDestinationError,
    cancel_challenge,
    create_challenge,
    get_challenge_status,
    verify_challenge,
)
from app.targets.schemas import ProjectTargetCreate, ProjectTargetResponse

router = APIRouter(
    prefix="/projects/{project_id}/targets",
    tags=["targets"],
)


def _database_error(session: Session) -> HTTPException:
    session.rollback()
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Database operation failed.",
    )


def _get_owned_project(
    project_id: UUID,
    current_user: User,
    session: Session,
) -> Project:
    try:
        project = session.scalar(
            select(Project).where(
                Project.id == project_id,
                Project.owner_id == current_user.id,
            )
        )
    except SQLAlchemyError:
        raise _database_error(session) from None

    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found.",
        )
    return project


def _find_existing_target(
    session: Session,
    project_id: UUID,
    hostname: str,
) -> ProjectTarget | None:
    return session.scalar(
        select(ProjectTarget).where(
            ProjectTarget.project_id == project_id,
            ProjectTarget.hostname == hostname,
        )
    )


def _authorization_response(
    authorization: TargetAuthorization,
    project_name: str,
) -> AuthorizationResponse:
    return AuthorizationResponse(
        id=authorization.id,
        project_id=authorization.project_id,
        target_id=authorization.target_id,
        verified_challenge_id=authorization.verified_challenge_id,
        status=authorization.status,
        declaration_accepted=authorization.declaration_accepted,
        declaration_version=authorization.declaration_version,
        declaration_text=render_authorization_declaration_v1(
            hostname=authorization.hostname,
            project_name=project_name,
        ),
        hostname=authorization.hostname,
        accepted_at=authorization.accepted_at,
        expires_at=authorization.expires_at,
        revoked_at=authorization.revoked_at,
        created_at=authorization.created_at,
    )


@router.post(
    "",
    response_model=ProjectTargetResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_project_target(
    project_id: UUID,
    payload: ProjectTargetCreate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> ProjectTarget:
    project = _get_owned_project(project_id, current_user, session)

    try:
        existing = _find_existing_target(session, project.id, payload.hostname)
    except SQLAlchemyError:
        raise _database_error(session) from None

    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Project target already exists.",
        )

    target = ProjectTarget(
        project_id=project.id,
        hostname=payload.hostname,
    )
    session.add(target)

    try:
        session.flush()
        session.refresh(target)
        session.commit()
    except IntegrityError:
        session.rollback()
        try:
            exact_target = _find_existing_target(
                session,
                project.id,
                payload.hostname,
            )
        except SQLAlchemyError:
            raise _database_error(session) from None

        if exact_target is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Project target already exists.",
            )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database operation failed.",
        )
    except SQLAlchemyError:
        raise _database_error(session) from None

    return target


@router.get("", response_model=list[ProjectTargetResponse])
def list_project_targets(
    project_id: UUID,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> list[ProjectTarget]:
    project = _get_owned_project(project_id, current_user, session)

    try:
        targets = session.scalars(
            select(ProjectTarget)
            .where(ProjectTarget.project_id == project.id)
            .order_by(ProjectTarget.created_at.desc(), ProjectTarget.id)
        ).all()
    except SQLAlchemyError:
        raise _database_error(session) from None

    return list(targets)


@router.post(
    "/{target_id}/authorizations",
    response_model=AuthorizationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_target_authorization(
    project_id: UUID,
    target_id: UUID,
    payload: AuthorizationGrantRequest,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> AuthorizationResponse:
    try:
        authorization = grant_authorization(
            session,
            project_id,
            target_id,
            current_user.id,
            payload.verified_challenge_id,
            declaration_version=payload.declaration_version,
            declaration_accepted=payload.declaration_accepted,
        )
    except AuthorizationResourceNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project target not found.",
        ) from None
    except AuthorizationDeclarationNotAcceptedError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Authorization declaration must be accepted.",
        ) from None
    except AuthorizationChallengeAlreadyUsedError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The verification challenge has already been used for authorization.",
        ) from None
    except AuthorizationChallengeInvalidError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A verified challenge for this target is required.",
        ) from None
    except ActiveAuthorizationExistsError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active authorization already exists for this target.",
        ) from None
    except AuthorizationConflictError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Authorization conflicts with an existing record.",
        ) from None
    except AuthorizationDatabaseError:
        raise _database_error(session) from None

    try:
        project = session.get(Project, authorization.project_id)
    except SQLAlchemyError:
        raise _database_error(session) from None
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found.",
        )
    return _authorization_response(authorization, project.name)


@router.delete(
    "/{target_id}/authorizations/{authorization_id}",
    response_model=AuthorizationResponse,
)
def revoke_target_authorization(
    project_id: UUID,
    target_id: UUID,
    authorization_id: UUID,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> AuthorizationResponse:
    try:
        authorization = revoke_authorization(
            session,
            project_id,
            target_id,
            authorization_id,
            current_user.id,
        )
    except AuthorizationResourceNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Authorization not found.",
        ) from None
    except AuthorizationDatabaseError:
        raise _database_error(session) from None

    try:
        project = session.get(Project, authorization.project_id)
    except SQLAlchemyError:
        raise _database_error(session) from None
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found.",
        )
    return _authorization_response(authorization, project.name)


@router.post(
    "/{target_id}/challenges",
    response_model=ChallengeCreationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_verification_challenge(
    project_id: UUID,
    target_id: UUID,
    payload: ChallengeCreate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> dict:
    try:
        challenge, raw_token = create_challenge(
            session,
            project_id,
            target_id,
            current_user.id,
            payload.method,
        )
    except ResourceNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from None
    except DuplicatePendingChallengeError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A pending challenge already exists for this verification method.",
        ) from None
    except ChallengeCreationLimitError:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Challenge creation limit exceeded.",
        ) from None
    except DatabaseOperationError:
        raise _database_error(session) from None

    if payload.method == "dns_txt":
        instructions = {
            "record_name": f"_launchshield-verify.{challenge.target.hostname}",
            "txt_value": f"launchshield={raw_token}",
        }
    else:
        instructions = {
            "verification_url": (
                f"https://{challenge.target.hostname}"
                "/.well-known/launchshield-verification"
            ),
            "token": raw_token,
        }

    return {
        "id": challenge.id,
        "target_id": challenge.target_id,
        "method": challenge.method,
        "status": challenge.status,
        "created_at": challenge.created_at,
        "expires_at": challenge.expires_at,
        "instructions": instructions,
    }


@router.get(
    "/{target_id}/challenges/{challenge_id}",
    response_model=ChallengeStatusResponse,
)
def get_verification_challenge_status(
    project_id: UUID,
    target_id: UUID,
    challenge_id: UUID,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> dict:
    try:
        return get_challenge_status(
            session,
            project_id,
            target_id,
            challenge_id,
            current_user.id,
        )
    except ResourceNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from None
    except DatabaseOperationError:
        raise _database_error(session) from None


@router.post(
    "/{target_id}/challenges/{challenge_id}/cancel",
    response_model=ChallengeCancellationResponse,
)
def cancel_verification_challenge(
    project_id: UUID,
    target_id: UUID,
    challenge_id: UUID,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> VerificationChallenge:
    try:
        return cancel_challenge(
            session,
            project_id,
            target_id,
            challenge_id,
            current_user.id,
        )
    except ResourceNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from None
    except ChallengeNotCancellableError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge is no longer pending.",
        ) from None
    except DatabaseOperationError:
        raise _database_error(session) from None


@router.post(
    "/{target_id}/challenges/{challenge_id}/verify",
    response_model=ChallengeStatusResponse,
)
def verify_verification_challenge(
    project_id: UUID,
    target_id: UUID,
    challenge_id: UUID,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> VerificationChallenge:
    try:
        return verify_challenge(
            session,
            project_id,
            target_id,
            challenge_id,
            current_user.id,
        )
    except ResourceNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from None
    except (ChallengeExpiredError, ChallengeNotVerifiableError):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge is no longer pending.",
        ) from None
    except TemporaryVerificationError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Verification is temporarily unavailable.",
        ) from None
    except UnsafeVerificationDestinationError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Verification destination is not allowed.",
        ) from None
    except DatabaseOperationError:
        raise _database_error(session) from None
    except Exception:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Verification could not be completed.",
        ) from None
