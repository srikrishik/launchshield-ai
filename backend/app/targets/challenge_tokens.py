import hashlib
import hmac
import secrets
from datetime import timedelta


CHALLENGE_LIFETIME = timedelta(minutes=30)
MAX_FAILED_PROOF_ATTEMPTS = 5


def generate_challenge_token() -> str:
    return secrets.token_urlsafe(32)


def hash_challenge_token(raw_token: str) -> bytes:
    if not isinstance(raw_token, str):
        raise TypeError("raw token must be a string")

    try:
        token_bytes = raw_token.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("raw token must contain only ASCII characters") from None

    digest = hashlib.sha256(token_bytes).digest()
    if len(digest) != 32:
        raise RuntimeError("SHA-256 digest must be exactly 32 bytes")
    return digest


def verify_challenge_digest(raw_token: str, stored_digest: bytes) -> bool:
    if not isinstance(stored_digest, bytes):
        raise TypeError("stored digest must be bytes")
    if len(stored_digest) != 32:
        raise ValueError("stored digest must be exactly 32 bytes")

    candidate_digest = hash_challenge_token(raw_token)
    return hmac.compare_digest(candidate_digest, stored_digest)
