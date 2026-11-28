from datetime import datetime
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _trimmed_string(value: str) -> str:
    trimmed = value.strip()
    if not trimmed:
        raise ValueError("must not be empty")
    return trimmed


def _validate_target_url(value: str) -> str:
    trimmed = value.strip()
    if not trimmed:
        raise ValueError("must not be empty")

    try:
        parsed = urlsplit(trimmed)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ValueError("must be a valid HTTP or HTTPS URL") from None

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("must use the http or https scheme")
    if parsed.netloc.endswith(":"):
        raise ValueError("must include a valid port")
    if hostname is None:
        raise ValueError("must include a hostname")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")

    return trimmed


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=150)
    description: str | None = Field(default=None, max_length=5000)
    target_url: str = Field(max_length=2048)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _trimmed_string(value)

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip()

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, value: str) -> str:
        return _validate_target_url(value)


class ProjectUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(default=None, min_length=1, max_length=150)
    description: str | None = Field(default=None, max_length=5000)
    target_url: str = Field(default=None, max_length=2048)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _trimmed_string(value)

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip()

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, value: str) -> str:
        return _validate_target_url(value)


class ProjectResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None
    target_url: str
    created_at: datetime
    updated_at: datetime
