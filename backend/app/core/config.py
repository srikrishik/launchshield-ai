from functools import lru_cache
from pathlib import Path
import re
from typing import Any
from urllib.parse import unquote_to_bytes, urlsplit

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
_REDIS_USERINFO_PATTERN = re.compile(
    r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:]|%[0-9A-Fa-f]{2})*\Z"
)


def _validate_redis_url(value: str) -> None:
    if not value.strip():
        return
    if value != value.strip():
        raise ValueError("Redis URL must not contain surrounding whitespace.")

    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ValueError("Redis URL is invalid.") from None

    if parsed.scheme not in {"redis", "rediss"}:
        raise ValueError("Redis URL scheme must be redis or rediss.")
    if not parsed.netloc or not hostname:
        raise ValueError("Redis URL must include a hostname.")
    if (
        any(character.isspace() or ord(character) < 32 for character in hostname)
        or "%" in hostname
    ):
        raise ValueError("Redis URL hostname is invalid.")
    if parsed.netloc.rsplit("@", 1)[-1].endswith(":"):
        raise ValueError("Redis URL port is invalid.")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Redis URL port must be between 1 and 65535.")

    authority_parts = parsed.netloc.rsplit("@", 1)
    if len(authority_parts) == 2:
        userinfo = authority_parts[0]
        if "@" in userinfo:
            raise ValueError("Redis URL credentials must be URL-encoded.")
        username, separator, password = userinfo.partition(":")
        for component in (username, password if separator else ""):
            if not _REDIS_USERINFO_PATTERN.fullmatch(component):
                raise ValueError("Redis URL credentials must be URL-encoded.")
            try:
                unquote_to_bytes(component).decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError("Redis URL credentials are invalid.") from None

    if parsed.fragment:
        raise ValueError("Redis URL must not include a fragment.")


class Settings(BaseSettings):
    app_name: str = "LaunchShield AI"
    app_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False
    database_url: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("DATABASE_URL", "LAUNCHSHIELD_DATABASE_URL"),
    )
    redis_url: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("REDIS_URL", "LAUNCHSHIELD_REDIS_URL"),
    )
    jwt_secret_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "JWT_SECRET_KEY", "LAUNCHSHIELD_JWT_SECRET_KEY"
        ),
    )
    jwt_issuer: str = Field(
        default="launchshield-ai",
        validation_alias=AliasChoices("JWT_ISSUER", "LAUNCHSHIELD_JWT_ISSUER"),
    )
    jwt_audience: str = Field(
        default="launchshield-api",
        validation_alias=AliasChoices("JWT_AUDIENCE", "LAUNCHSHIELD_JWT_AUDIENCE"),
    )
    jwt_access_token_expire_minutes: int = Field(
        default=15,
        gt=0,
        validation_alias=AliasChoices(
            "JWT_ACCESS_TOKEN_EXPIRE_MINUTES",
            "LAUNCHSHIELD_JWT_ACCESS_TOKEN_EXPIRE_MINUTES",
        ),
    )

    @model_validator(mode="before")
    @classmethod
    def protect_redis_url_input(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        protected_data = data.copy()
        for key in ("redis_url", "REDIS_URL", "LAUNCHSHIELD_REDIS_URL"):
            value = protected_data.get(key)
            if isinstance(value, str):
                protected_data[key] = SecretStr(value)
        return protected_data

    @field_validator("redis_url")
    @classmethod
    def validate_redis_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        _validate_redis_url(value.get_secret_value())
        if not value.get_secret_value().strip():
            return None
        return value

    model_config = SettingsConfigDict(
        env_prefix="LAUNCHSHIELD_",
        case_sensitive=False,
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        hide_input_in_errors=True,
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
