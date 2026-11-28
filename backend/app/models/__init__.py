"""Import model modules here so Alembic can register their tables."""

from app.db.base import Base
from app.models.project import Project
from app.models.user import User

__all__ = ["Base", "Project", "User"]
