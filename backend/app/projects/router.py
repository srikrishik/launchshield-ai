from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.db.session import get_db_session
from app.models.project import Project
from app.models.user import User
from app.projects.schemas import ProjectCreate, ProjectResponse, ProjectUpdate

router = APIRouter(prefix="/projects", tags=["projects"])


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


def _database_error(session: Session) -> HTTPException:
    session.rollback()
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Database operation failed.",
    )


@router.post("", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> Project:
    project = Project(
        owner_id=current_user.id,
        **payload.model_dump(),
    )
    session.add(project)
    try:
        session.flush()
        session.refresh(project)
        session.commit()
    except SQLAlchemyError:
        raise _database_error(session) from None
    return project


@router.get("", response_model=list[ProjectResponse])
def list_projects(
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> list[Project]:
    try:
        projects = session.scalars(
            select(Project)
            .where(Project.owner_id == current_user.id)
            .order_by(Project.created_at.desc(), Project.id)
        ).all()
    except SQLAlchemyError:
        raise _database_error(session) from None
    return list(projects)


@router.get("/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: UUID,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> Project:
    return _get_owned_project(project_id, current_user, session)


@router.patch("/{project_id}", response_model=ProjectResponse)
def update_project(
    project_id: UUID,
    payload: ProjectUpdate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> Project:
    project = _get_owned_project(project_id, current_user, session)

    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At least one project field must be supplied.",
        )

    for field, value in updates.items():
        setattr(project, field, value)

    try:
        session.flush()
        session.refresh(project)
        session.commit()
    except SQLAlchemyError:
        raise _database_error(session) from None
    return project


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: UUID,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db_session),
) -> Response:
    project = _get_owned_project(project_id, current_user, session)
    session.delete(project)
    try:
        session.commit()
    except SQLAlchemyError:
        raise _database_error(session) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
