"""Application settings for LaunchShield AI."""

import re
from ipaddress import ip_address
from pathlib import Path
from typing import ClassVar, Literal, Self

from pydantic import AnyHttpUrl, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AppEnvironment = Literal["development", "testing", "production"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[2] / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
        str_strip_whitespace=True,
    )

    app_name: str = Field(default="LaunchShield AI", min_length=1)
    app_env: AppEnvironment = "development"
    app_version: ClassVar[str] = "0.1.0"
    backend_host: str = Field(default="127.0.0.1", min_length=1)
    backend_port: int = Field(default=8000, ge=1, le=65535)
    database_url: str = Field(default="sqlite:///./launchshield.db", min_length=1, repr=False)
    frontend_origin: AnyHttpUrl = AnyHttpUrl("http://127.0.0.1:5173")
    zap_enabled: bool = False
    zap_java_path: Path | None = Field(default=None, repr=False)
    zap_jar_path: Path | None = Field(default=None, repr=False)
    zap_timeout_seconds: int = Field(default=120, ge=15, le=180)
    zap_max_heap_mb: int = Field(default=512, ge=256, le=1024)
    osv_enabled: bool = False
    osv_executable_path: Path | None = Field(default=None, repr=False)
    osv_timeout_seconds: int = Field(default=90, ge=5, le=180)

    @field_validator("frontend_origin", mode="before")
    @classmethod
    def validate_frontend_origin(cls, value: object) -> str:
        origin = str(value) if isinstance(value, AnyHttpUrl) else value
        if not isinstance(origin, str) or not re.fullmatch(
            r"https?://[^/?#@\\*\s]+/?", origin, flags=re.IGNORECASE
        ):
            raise ValueError(
                "FRONTEND_ORIGIN must be an HTTP(S) origin without credentials, a path, a query, or a fragment"
            )
        return origin

    @model_validator(mode="after")
    def validate_development_host(self) -> Self:
        if self.app_env == "development" and self.backend_host.lower() != "localhost":
            try:
                if ip_address(self.backend_host).is_loopback:
                    return self
            except ValueError:
                pass
            raise ValueError("BACKEND_HOST must be a loopback address in development")
        return self
