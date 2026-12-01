import base64
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.targets.challenge_schemas import (
    ChallengeCancellationResponse,
    ChallengeCreate,
    ChallengeStatusResponse,
    DnsChallengeCreationResponse,
    HttpChallengeCreationResponse,
)
from app.targets.challenge_tokens import (
    CHALLENGE_LIFETIME,
    MAX_FAILED_PROOF_ATTEMPTS,
    generate_challenge_token,
    hash_challenge_token,
    verify_challenge_digest,
)


URLSAFE_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


def test_generate_challenge_token_uses_urlsafe_format() -> None:
    token = generate_challenge_token()

    assert URLSAFE_TOKEN_PATTERN.fullmatch(token)
    assert len(token) >= 43


def test_generate_challenge_token_requests_32_random_bytes() -> None:
    with patch("app.targets.challenge_tokens.secrets.token_urlsafe", return_value="test-token") as generate:
        token = generate_challenge_token()

    assert token == "test-token"
    generate.assert_called_once_with(32)


def test_generated_token_decodes_to_32_random_bytes() -> None:
    token = generate_challenge_token()
    padded = token + ("=" * (-len(token) % 4))

    random_bytes = base64.urlsafe_b64decode(padded)

    assert len(random_bytes) == 32


def test_sha256_digest_is_exactly_32_bytes() -> None:
    digest = hash_challenge_token("LaunchShield-test-token")

    assert isinstance(digest, bytes)
    assert len(digest) == 32


def test_digest_comparison_accepts_correct_token() -> None:
    digest = hash_challenge_token("LaunchShield-test-token")

    assert verify_challenge_digest("LaunchShield-test-token", digest) is True


def test_digest_comparison_rejects_incorrect_token() -> None:
    digest = hash_challenge_token("LaunchShield-test-token")

    assert verify_challenge_digest("incorrect-token", digest) is False


def test_digest_comparison_rejects_short_stored_digest() -> None:
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        verify_challenge_digest("LaunchShield-test-token", b"short")


def test_digest_comparison_rejects_non_bytes_digest() -> None:
    with pytest.raises(TypeError, match="bytes"):
        verify_challenge_digest("LaunchShield-test-token", "not-bytes")


@pytest.mark.parametrize("method", ["dns_txt", "http"])
def test_challenge_create_accepts_supported_methods(method: str) -> None:
    challenge = ChallengeCreate(method=method)

    assert challenge.method == method


@pytest.mark.parametrize("method", ["dns", "tcp", "HTTP", "", "dns-txt"])
def test_challenge_create_rejects_invalid_method(method: str) -> None:
    with pytest.raises(ValidationError):
        ChallengeCreate(method=method)


def test_challenge_create_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        ChallengeCreate(method="dns_txt", token="must-not-be-accepted")


def test_challenge_create_rejects_missing_method() -> None:
    with pytest.raises(ValidationError):
        ChallengeCreate()


def test_challenge_status_response_accepts_orm_attributes_and_excludes_hashes() -> None:
    now = datetime.now(UTC)
    challenge = SimpleNamespace(
        id=uuid4(),
        target_id=uuid4(),
        method="dns_txt",
        status="pending",
        attempt_count=0,
        expires_at=now + timedelta(minutes=30),
        verified_at=None,
        created_at=now,
        token_hash=b"x" * 32,
        raw_token="must-not-be-exposed",
    )

    response = ChallengeStatusResponse.model_validate(challenge)

    assert set(response.model_dump()) == {
        "id",
        "target_id",
        "method",
        "status",
        "attempt_count",
        "expires_at",
        "verified_at",
        "created_at",
    }
    assert response.attempt_count == 0
    assert response.verified_at is None


def test_challenge_cancellation_response_excludes_token_and_hash() -> None:
    now = datetime.now(UTC)
    challenge = SimpleNamespace(
        id=uuid4(),
        target_id=uuid4(),
        method="http",
        status="cancelled",
        attempt_count=2,
        expires_at=now + timedelta(minutes=30),
        verified_at=None,
        created_at=now,
        token_hash=b"x" * 32,
        raw_token="must-not-be-exposed",
    )

    response = ChallengeCancellationResponse.model_validate(challenge)

    assert set(response.model_dump()) == {
        "id",
        "target_id",
        "method",
        "status",
        "attempt_count",
        "expires_at",
        "verified_at",
        "created_at",
    }


def test_dns_creation_response_contains_only_safe_instruction_fields() -> None:
    now = datetime.now(UTC)
    challenge_id = uuid4()
    target_id = uuid4()

    response = DnsChallengeCreationResponse.model_validate({
        "id": challenge_id,
        "target_id": target_id,
        "method": "dns_txt",
        "status": "pending",
        "created_at": now,
        "expires_at": now + timedelta(minutes=30),
        "instructions": {
            "record_name": "_launchshield-verify.example.com",
            "txt_value": "launchshield=test-token",
        },
    })

    assert set(response.model_dump()) == {
        "id", "target_id", "method", "status", "created_at",
        "expires_at", "instructions",
    }
    assert "token_hash" not in response.model_dump_json()


def test_http_creation_response_contains_verification_file_token() -> None:
    now = datetime.now(UTC)

    response = HttpChallengeCreationResponse.model_validate({
        "id": uuid4(),
        "target_id": uuid4(),
        "method": "http",
        "status": "pending",
        "created_at": now,
        "expires_at": now + timedelta(minutes=30),
        "instructions": {
            "verification_url": (
                "https://example.com/.well-known/launchshield-verification"
            ),
            "token": "test-token",
        },
    })

    assert set(response.model_dump()) == {
        "id", "target_id", "method", "status", "created_at",
        "expires_at", "instructions",
    }


def test_challenge_lifetime_and_attempt_limit_constants() -> None:
    assert CHALLENGE_LIFETIME == timedelta(minutes=30)
    assert MAX_FAILED_PROOF_ATTEMPTS == 5
