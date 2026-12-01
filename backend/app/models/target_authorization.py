from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.project_target import ProjectTarget
    from app.models.user import User
    from app.models.verification_challenge import VerificationChallenge


class TargetAuthorization(Base):
    __tablename__ = "target_authorizations"
    __table_args__ = (
        UniqueConstraint("verified_challenge_id", name="uq_target_authorizations_verified_challenge_id"),
        CheckConstraint(
            "status IN ('active', 'expired', 'revoked')",
            name="ck_target_authorizations_status",
        ),
        CheckConstraint(
            "hostname <> '' AND hostname = lower(hostname)",
            name="ck_target_authorizations_hostname",
        ),
        CheckConstraint(
            "declaration_version >= 1",
            name="ck_target_authorizations_declaration_version",
        ),
        CheckConstraint(
            "expires_at > accepted_at",
            name="ck_target_authorizations_expires_at",
        ),
        CheckConstraint(
            "(status = 'revoked' AND revoked_at IS NOT NULL) OR "
            "(status IN ('active', 'expired') AND revoked_at IS NULL)",
            name="ck_target_authorizations_revoked_at",
        ),
        ForeignKeyConstraint(
            ["target_id"],
            ["project_targets.id"],
            ondelete="RESTRICT",
            name="fk_target_authorizations_target_id",
        ),
        ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="RESTRICT",
            name="fk_target_authorizations_user_id",
        ),
        ForeignKeyConstraint(
            ["target_id", "verified_challenge_id"],
            ["verification_challenges.target_id", "verification_challenges.id"],
            ondelete="RESTRICT",
            name="fk_target_authorizations_challenge_target",
        ),
        Index(
            "uq_target_authorizations_active_target",
            "target_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
        Index(
            "ix_target_authorizations_target_status_expires_at",
            "target_id",
            "status",
            "expires_at",
        ),
        Index(
            "ix_target_authorizations_user_status_expires_at",
            "user_id",
            "status",
            "expires_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    target_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
    )
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
    )
    verified_challenge_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String, nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    declaration_version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    accepted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
    )

    target: Mapped["ProjectTarget"] = relationship(
        back_populates="authorizations",
        foreign_keys="TargetAuthorization.target_id",
    )
    user: Mapped["User"] = relationship(back_populates="target_authorizations")
    verified_challenge: Mapped["VerificationChallenge"] = relationship(
        back_populates="authorizations",
        foreign_keys="TargetAuthorization.target_id,TargetAuthorization.verified_challenge_id",
        overlaps="authorizations,target",
    )
