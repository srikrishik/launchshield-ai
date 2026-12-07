"""Scan input and response validation for later API phases."""

from typing import Annotated, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, PositiveInt, model_validator

from ..utils.enums import ScannerType, ScanStatus, validate_scanner_selection
from ..utils.targets import PROJECT_REF_LIMIT, WEBSITE_URL_LIMIT, validate_project_ref, validate_website_url
from . import UtcTimestamp

WebsiteUrl = Annotated[str, Field(max_length=WEBSITE_URL_LIMIT), AfterValidator(validate_website_url)]
ProjectReference = Annotated[str, Field(max_length=PROJECT_REF_LIMIT), AfterValidator(validate_project_ref)]
ScannerSelection = Annotated[
    list[ScannerType], Field(min_length=1), AfterValidator(validate_scanner_selection)
]


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    website_url: WebsiteUrl | None = None
    project_ref: ProjectReference | None = None
    selected_scanners: ScannerSelection

    @model_validator(mode="after")
    def validate_required_targets(self) -> Self:
        if ScannerType.ZAP in self.selected_scanners and self.website_url is None:
            raise ValueError("ZAP requires a website URL.")
        if self.project_ref is None and any(
            scanner in self.selected_scanners for scanner in (ScannerType.OSV, ScannerType.GITLEAKS)
        ):
            raise ValueError("OSV and Gitleaks require a project reference.")
        return self


class ScanResponse(ScanCreate):
    model_config = ConfigDict(from_attributes=True)

    id: PositiveInt
    status: ScanStatus
    created_at: UtcTimestamp
    started_at: UtcTimestamp | None
    completed_at: UtcTimestamp | None
    error_message: Annotated[str, Field(max_length=1024)] | None
