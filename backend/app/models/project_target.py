from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.scan import Scan
    from app.models.target_authorization import TargetAuthorization
    from app.models.verification_challenge import VerificationChallenge


class ProjectTarget(Base):
    __tablename__ = "project_targets"
    __table_args__ = (
        UniqueConstraint("project_id", "hostname", name="uq_project_targets_project_id_hostname"),
        UniqueConstraint("project_id", "id", name="uq_project_targets_project_id_id"),
        CheckConstraint("hostname <> ''", name="ck_project_targets_hostname_not_empty"),
        CheckConstraint("hostname = lower(hostname)", name="ck_project_targets_hostname_lowercase"),
        CheckConstraint("length(hostname) <= 253", name="ck_project_targets_hostname_length"),
        Index("ix_project_targets_project_id", "project_id"),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    project_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("projects.id", ondelete="RESTRICT"),
        nullable=False,
    )
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        server_default=func.now(),
    )

    project: Mapped["Project"] = relationship(back_populates="targets")
    challenges: Mapped[list["VerificationChallenge"]] = relationship(
        back_populates="target",
    )
    authorizations: Mapped[list["TargetAuthorization"]] = relationship(
        back_populates="target",
        foreign_keys="TargetAuthorization.project_id,TargetAuthorization.target_id",
        overlaps="verified_challenge",
    )
    scans: Mapped[list["Scan"]] = relationship(
        back_populates="target",
        foreign_keys="Scan.project_id,Scan.target_id",
        overlaps="authorization,project,scans",
    )
