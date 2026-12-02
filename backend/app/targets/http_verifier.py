from app.targets.challenge_tokens import verify_challenge_digest
from app.targets.network_safety import ValidatedAddressSnapshot
from app.targets.pinned_http import (
    PinnedHttpsPeerMismatchError,
    PinnedHttpsResponseError,
    PinnedHttpsSnapshotError,
    PinnedHttpsTimeoutError,
    PinnedHttpsTransportError,
)
from app.targets.schemas import normalize_project_hostname
from app.targets.verification_contracts import (
    MAX_HTTP_VERIFICATION_RESPONSE_BYTES,
    InvalidProof,
    PinnedHttpResponse,
    PinnedHttpsClient,
    TemporaryInfrastructureFailure,
    UnsafeDestination,
    ValidProof,
    VerificationOutcome,
)


def _validate_stored_token_digest(stored_token_digest: bytes) -> None:
    if not isinstance(stored_token_digest, bytes):
        raise TypeError("stored token digest must be bytes")
    if len(stored_token_digest) != 32:
        raise ValueError("stored token digest must be exactly 32 bytes")


def _validate_canonical_hostname(canonical_hostname: str) -> str:
    if not isinstance(canonical_hostname, str):
        raise ValueError("hostname must be a string")

    normalized = normalize_project_hostname(canonical_hostname)
    if normalized != canonical_hostname:
        raise ValueError("hostname must be canonical")
    return normalized


def verify_http_proof(
    *,
    canonical_hostname: str,
    stored_token_digest: bytes,
    snapshot: ValidatedAddressSnapshot,
    https_client: PinnedHttpsClient,
) -> VerificationOutcome:
    """Verify the exact ASCII token returned by the pinned HTTPS endpoint."""
    _validate_stored_token_digest(stored_token_digest)
    hostname = _validate_canonical_hostname(canonical_hostname)

    if not isinstance(snapshot, ValidatedAddressSnapshot):
        return UnsafeDestination()
    if not isinstance(snapshot.ipv4_addresses, tuple) or not isinstance(
        snapshot.ipv6_addresses, tuple
    ):
        return UnsafeDestination()
    if not snapshot.ipv4_addresses and not snapshot.ipv6_addresses:
        return UnsafeDestination()

    try:
        response = https_client.fetch_verification_file(
            canonical_hostname=hostname,
            snapshot=snapshot,
        )
    except (PinnedHttpsPeerMismatchError, PinnedHttpsSnapshotError):
        return UnsafeDestination()
    except (
        PinnedHttpsTimeoutError,
        PinnedHttpsTransportError,
        PinnedHttpsResponseError,
    ):
        return TemporaryInfrastructureFailure()

    if not isinstance(response, PinnedHttpResponse):
        return TemporaryInfrastructureFailure()

    status_code = response.status_code
    if (
        isinstance(status_code, bool)
        or not isinstance(status_code, int)
        or not 200 <= status_code <= 599
    ):
        return TemporaryInfrastructureFailure()

    if status_code in (408, 429) or 500 <= status_code <= 599:
        return TemporaryInfrastructureFailure()
    if status_code != 200:
        return InvalidProof()

    body = response.body
    if (
        not isinstance(body, bytes)
        or len(body) > MAX_HTTP_VERIFICATION_RESPONSE_BYTES
        or not body
    ):
        return InvalidProof()

    try:
        candidate_token = body.decode("ascii")
    except UnicodeDecodeError:
        return InvalidProof()

    if verify_challenge_digest(candidate_token, stored_token_digest):
        return ValidProof()
    return InvalidProof()
