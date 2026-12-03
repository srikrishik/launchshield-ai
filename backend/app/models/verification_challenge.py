from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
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
    from app.models.target_authorization import TargetAuthorization


class VerificationChallenge(Base):
    __tablename__ = "verification_challenges"
    __table_args__ = (
        UniqueConstraint("target_id", "id", name="uq_verification_challenges_target_id_id"),
        UniqueConstraint("token_hash", name="uq_verification_challenges_token_hash"),
        CheckConstraint(
            "octet_length(token_hash) = 32",
            name="ck_verification_challenges_token_hash_length",
        ),
        CheckConstraint(
            "method IN ('dns_txt', 'http')",
            name="ck_verification_challenges_method",
        ),
        CheckConstraint(
            "status IN ('pending', 'verified', 'failed', 'expired', 'cancelled')",
            name="ck_verification_challenges_status",
        ),
        CheckConstraint(
            "attempt_count BETWEEN 0 AND 5",
            name="ck_verification_challenges_attempt_count",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_verification_challenges_expires_at",
        ),
        CheckConstraint(
            "(status = 'verified' AND verified_at IS NOT NULL) OR "
            "(status <> 'verified' AND verified_at IS NULL)",
            name="ck_verification_challenges_verified_at",
        ),
        Index(
            "ix_verification_challenges_target_status_created_at",
            "target_id",
            "status",
            "created_at",
        ),
        Index(
            "ix_verification_challenges_target_expires_at",
            "target_id",
            "expires_at",
        ),
        Index(
            "ux_verification_challenges_pending_target_method",
            "target_id",
            "method",
            unique=True,
            postgresql_where=text("status = 'pending'"),
            sqlite_where=text("status = 'pending'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    target_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("project_targets.id", ondelete="RESTRICT"),
        nullable=False,
    )
    method: Mapped[str] = mapped_column(String, nullable=False)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary(32), nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    attempt_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
    )

    target: Mapped["ProjectTarget"] = relationship(back_populates="challenges")
    authorizations: Mapped[list["TargetAuthorization"]] = relationship(
        back_populates="verified_challenge",
        foreign_keys="TargetAuthorization.target_id,TargetAuthorization.verified_challenge_id",
        overlaps="authorizations,target,target_authorizations",
    )
