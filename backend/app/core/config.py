from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    app_name: str = "LaunchShield AI"
    app_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False
    database_url: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("DATABASE_URL", "LAUNCHSHIELD_DATABASE_URL"),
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

    model_config = SettingsConfigDict(
        env_prefix="LAUNCHSHIELD_",
        case_sensitive=False,
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
