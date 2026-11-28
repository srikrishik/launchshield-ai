"""Import model modules here so Alembic can register their tables."""

from app.db.base import Base
from app.models.user import User

__all__ = ["Base", "User"]
