"""Import model modules here so Alembic can register their tables."""

from app.db.base import Base
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge

__all__ = [
    "Base",
    "Project",
    "ProjectTarget",
    "TargetAuthorization",
    "User",
    "VerificationChallenge",
]
