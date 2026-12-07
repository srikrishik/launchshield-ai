"""Persisted scan requests and their findings."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, CheckConstraint, String
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates
from sqlalchemy.types import TypeDecorator

from ..utils.enums import ScannerType, ScanStatus, validate_scanner_selection
from ..utils.targets import PROJECT_REF_LIMIT, WEBSITE_URL_LIMIT, validate_project_ref, validate_website_url
from .base import Base, UTCDateTime, string_enum, utc_now

if TYPE_CHECKING:
    from .vulnerability import Vulnerability


class _ScannerSelection(TypeDecorator[list[ScannerType]]):
    impl = JSON
    cache_ok = True

    def process_bind_param(self, value: list[ScannerType], dialect: Dialect) -> list[str]:
        if not isinstance(value, list):
            raise ValueError("Scanner selection must be a list.")
        try:
            scanners = [ScannerType(item) for item in value]
        except ValueError:
            raise ValueError("Scanner selection contains an unsupported scanner.") from None
        return [scanner.value for scanner in validate_scanner_selection(scanners)]

    def process_result_value(self, value: list[str], dialect: Dialect) -> list[ScannerType]:
        return [ScannerType(item) for item in value]


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "json_type(selected_scanners) = 'array' AND json_array_length(selected_scanners) > 0",
            name="scan_scanners_nonempty_array",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    website_url: Mapped[str | None] = mapped_column(String(WEBSITE_URL_LIMIT))
    project_ref: Mapped[str | None] = mapped_column(String(PROJECT_REF_LIMIT))
    selected_scanners: Mapped[list[ScannerType]] = mapped_column(_ScannerSelection())
    status: Mapped[ScanStatus] = mapped_column(
        string_enum(ScanStatus, "scan_status"),
        default=ScanStatus.PENDING,
        server_default=ScanStatus.PENDING.value,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now, index=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    error_message: Mapped[str | None] = mapped_column(String(1024))

    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    @validates("website_url")
    def _validate_website_url(self, _key: str, value: str | None) -> str | None:
        return validate_website_url(value) if value is not None else None

    @validates("project_ref")
    def _validate_project_ref(self, _key: str, value: str | None) -> str | None:
        return validate_project_ref(value) if value is not None else None
