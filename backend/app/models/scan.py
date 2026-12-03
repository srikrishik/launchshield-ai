from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    JSON,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import Uuid

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.outbox_event import OutboxEvent
    from app.models.project import Project
    from app.models.project_target import ProjectTarget
    from app.models.target_authorization import TargetAuthorization
    from app.models.user import User


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', "
            "'partially_completed', 'failed', 'cancelled')",
            name="ck_scans_status",
        ),
        CheckConstraint(
            "attempt_count BETWEEN 0 AND 3",
            name="ck_scans_attempt_count",
        ),
        CheckConstraint(
            "execution_generation >= 1",
            name="ck_scans_execution_generation",
        ),
        CheckConstraint(
            "length(failure_code) <= 64",
            name="ck_scans_failure_code_length",
        ),
        CheckConstraint(
            "(status = 'running' AND attempt_count BETWEEN 1 AND 3 "
            "AND lease_expires_at IS NOT NULL) OR "
            "(status <> 'running' AND lease_expires_at IS NULL)",
            name="ck_scans_running_lease",
        ),
        CheckConstraint(
            "(status IN ('completed', 'partially_completed', 'failed', 'cancelled') "
            "AND completed_at IS NOT NULL) OR "
            "(status IN ('queued', 'running') AND completed_at IS NULL)",
            name="ck_scans_completed_at",
        ),
        CheckConstraint(
            "(status = 'running' AND started_at IS NOT NULL) OR "
            "(status = 'queued' AND started_at IS NULL) OR "
            "status IN ('completed', 'partially_completed', 'failed', 'cancelled')",
            name="ck_scans_started_at",
        ),
        CheckConstraint(
            "started_at IS NULL OR started_at >= created_at",
            name="ck_scans_started_at_after_created_at",
        ),
        CheckConstraint(
            "completed_at IS NULL OR completed_at >= created_at",
            name="ck_scans_completed_at_after_created_at",
        ),
        CheckConstraint(
            "completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at",
            name="ck_scans_completed_at_after_started_at",
        ),
        CheckConstraint(
            "status <> 'queued' OR attempt_count < 3",
            name="ck_scans_queued_attempt_count",
        ),
        ForeignKeyConstraint(
            ["project_id", "target_id"],
            ["project_targets.project_id", "project_targets.id"],
            ondelete="RESTRICT",
            name="fk_scans_project_target",
        ),
        ForeignKeyConstraint(
            ["project_id", "target_id", "authorization_id"],
            [
                "target_authorizations.project_id",
                "target_authorizations.target_id",
                "target_authorizations.id",
            ],
            ondelete="RESTRICT",
            name="fk_scans_authorization_target",
        ),
        ForeignKeyConstraint(
            ["project_id", "requested_by_user_id"],
            ["projects.id", "projects.owner_id"],
            ondelete="RESTRICT",
            name="fk_scans_project_requester",
        ),
        ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["users.id"],
            ondelete="RESTRICT",
            name="fk_scans_requested_by_user_id",
        ),
        Index(
            "ix_scans_project_created_at",
            "project_id",
            "created_at",
            "id",
        ),
        Index(
            "ix_scans_target_created_at",
            "target_id",
            "created_at",
            "id",
        ),
        Index(
            "ix_scans_queued_next_attempt",
            "next_attempt_at",
            "created_at",
            "id",
            postgresql_where=text("status = 'queued'"),
            sqlite_where=text("status = 'queued'"),
        ),
        Index(
            "ix_scans_running_lease_expires_at",
            "lease_expires_at",
            postgresql_where=text("status = 'running'"),
            sqlite_where=text("status = 'running'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    project_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    target_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    authorization_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    requested_by_user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String,
        nullable=False,
        default="queued",
        server_default=text("'queued'"),
    )
    options: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
        server_default=text("'{}'"),
    )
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
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    attempt_count: Mapped[int] = mapped_column(
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
    )
    cancel_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    execution_generation: Mapped[int] = mapped_column(
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)

    project: Mapped["Project"] = relationship(
        back_populates="scans",
        foreign_keys="Scan.project_id,Scan.requested_by_user_id",
        overlaps="authorization,project,requested_by,scans,target",
    )
    target: Mapped["ProjectTarget"] = relationship(
        back_populates="scans",
        foreign_keys="Scan.project_id,Scan.target_id",
        overlaps="authorization,project,scans",
    )
    authorization: Mapped["TargetAuthorization"] = relationship(
        back_populates="scans",
        foreign_keys="Scan.project_id,Scan.target_id,Scan.authorization_id",
        overlaps="authorization,project,scans,target",
    )
    requested_by: Mapped["User"] = relationship(
        back_populates="requested_scans",
        foreign_keys=[requested_by_user_id],
        overlaps="project,requested_by,scans",
    )
    outbox_events: Mapped[list["OutboxEvent"]] = relationship(
        back_populates="scan",
    )
