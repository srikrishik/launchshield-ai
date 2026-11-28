from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import jwt
from pwdlib import PasswordHash

from app.core.config import Settings, get_settings

password_hash = PasswordHash.recommended()
DUMMY_PASSWORD_HASH = password_hash.hash("unused-dummy-password")


class TokenConfigurationError(RuntimeError):
    """Raised when authentication token settings are missing or unsafe."""


def _token_configuration(
    settings: Settings,
) -> tuple[str, str, str, int]:
    secret_value = settings.jwt_secret_key
    if secret_value is None:
        raise TokenConfigurationError("JWT_SECRET_KEY is not configured.")

    secret = secret_value.get_secret_value()
    if len(secret.encode("utf-8")) < 32:
        raise TokenConfigurationError(
            "JWT_SECRET_KEY must contain at least 32 bytes."
        )
    if not settings.jwt_issuer.strip() or not settings.jwt_audience.strip():
        raise TokenConfigurationError("JWT issuer and audience must not be empty.")
    if settings.jwt_access_token_expire_minutes <= 0:
        raise TokenConfigurationError("JWT lifetime must be a positive number.")

    return (
        secret,
        settings.jwt_issuer,
        settings.jwt_audience,
        settings.jwt_access_token_expire_minutes,
    )


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    return password_hash.verify(password, hashed_password)


def create_access_token(subject: UUID) -> tuple[str, int]:
    secret, issuer, audience, lifetime_minutes = _token_configuration(get_settings())
    now = datetime.now(UTC)
    expires_in = lifetime_minutes * 60
    claims = {
        "sub": str(subject),
        "iat": now,
        "exp": now + timedelta(seconds=expires_in),
        "iss": issuer,
        "aud": audience,
        "jti": str(uuid4()),
    }
    token = jwt.encode(claims, secret, algorithm="HS256")
    return token, expires_in


def decode_access_token(token: str) -> dict[str, object]:
    secret, issuer, audience, _ = _token_configuration(get_settings())
    claims = jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        issuer=issuer,
        audience=audience,
        options={
            "require": ["sub", "iat", "exp", "iss", "aud", "jti"],
            "verify_signature": True,
            "verify_exp": True,
            "verify_iat": True,
            "verify_iss": True,
            "verify_aud": True,
        },
    )
    return claims
