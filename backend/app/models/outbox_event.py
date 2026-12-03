from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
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
    from app.models.scan import Scan


class OutboxEvent(Base):
    __tablename__ = "outbox_events"
    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "execution_generation",
            "event_type",
            name="uq_outbox_scan_generation_event_type",
        ),
        CheckConstraint(
            "event_type = 'scan.execute'",
            name="ck_outbox_event_type",
        ),
        CheckConstraint(
            "execution_generation >= 1",
            name="ck_outbox_execution_generation",
        ),
        CheckConstraint(
            "attempt_count >= 0",
            name="ck_outbox_attempt_count",
        ),
        CheckConstraint(
            "(lease_token IS NULL AND lease_expires_at IS NULL) OR "
            "(lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)",
            name="ck_outbox_lease_pair",
        ),
        CheckConstraint(
            "published_at IS NULL OR "
            "(lease_token IS NULL AND lease_expires_at IS NULL)",
            name="ck_outbox_published_without_lease",
        ),
        ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            ondelete="RESTRICT",
            name="fk_outbox_events_scan_id",
        ),
        Index(
            "ix_outbox_events_due",
            "available_at",
            "created_at",
            "id",
            postgresql_where=text("published_at IS NULL"),
            sqlite_where=text("published_at IS NULL"),
        ),
        Index(
            "ix_outbox_events_expired_lease",
            "lease_expires_at",
            postgresql_where=text(
                "published_at IS NULL AND lease_expires_at IS NOT NULL"
            ),
            sqlite_where=text(
                "published_at IS NULL AND lease_expires_at IS NOT NULL"
            ),
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    event_type: Mapped[str] = mapped_column(
        String,
        nullable=False,
        default="scan.execute",
        server_default=text("'scan.execute'"),
    )
    scan_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
    )
    execution_generation: Mapped[int] = mapped_column(nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(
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
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
    )
    attempt_count: Mapped[int] = mapped_column(
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    lease_token: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    scan: Mapped["Scan"] = relationship(back_populates="outbox_events")
