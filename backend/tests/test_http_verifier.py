from ipaddress import IPv4Address
from typing import cast

import pytest

from app.targets.challenge_tokens import hash_challenge_token
from app.targets.http_verifier import verify_http_proof
from app.targets.network_safety import ValidatedAddressSnapshot
from app.targets.pinned_http import (
    PinnedHttpsPeerMismatchError,
    PinnedHttpsResponseError,
    PinnedHttpsSnapshotError,
    PinnedHttpsTimeoutError,
    PinnedHttpsTransportError,
)
from app.targets.verification_contracts import (
    MAX_HTTP_VERIFICATION_RESPONSE_BYTES,
    InvalidProof,
    PinnedHttpResponse,
    TemporaryInfrastructureFailure,
    UnsafeDestination,
    ValidProof,
    VerificationOutcome,
)


TOKEN = "LaunchShield-test_token-123"
SNAPSHOT = ValidatedAddressSnapshot(
    ipv4_addresses=(IPv4Address("1.1.1.1"),),
    ipv6_addresses=(),
)


class FakePinnedHttpsClient:
    def __init__(
        self,
        response: object | None = None,
        error: Exception | None = None,
    ) -> None:
        self.response = response
        self.error = error
        self.calls: list[tuple[str, ValidatedAddressSnapshot]] = []

    def fetch_verification_file(
        self,
        *,
        canonical_hostname: str,
        snapshot: ValidatedAddressSnapshot,
    ) -> PinnedHttpResponse:
        self.calls.append((canonical_hostname, snapshot))
        if self.error is not None:
            raise self.error
        return cast(PinnedHttpResponse, self.response)


def verify(
    client: FakePinnedHttpsClient,
    *,
    hostname: str = "example.com",
    token: str = TOKEN,
    snapshot: ValidatedAddressSnapshot = SNAPSHOT,
) -> VerificationOutcome:
    return verify_http_proof(
        canonical_hostname=hostname,
        stored_token_digest=hash_challenge_token(token),
        snapshot=snapshot,
        https_client=client,
    )


def test_exact_ascii_token_in_200_response_is_valid() -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=200, body=TOKEN.encode("ascii"))
    )

    result = verify(client)

    assert isinstance(result, ValidProof)
    assert client.calls == [("example.com", SNAPSHOT)]


def test_invalid_snapshot_does_not_call_client() -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=200, body=TOKEN.encode("ascii"))
    )

    result = verify(client, snapshot=cast(ValidatedAddressSnapshot, object()))

    assert isinstance(result, UnsafeDestination)
    assert client.calls == []


def test_empty_snapshot_does_not_call_client() -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=200, body=TOKEN.encode("ascii"))
    )
    empty_snapshot = ValidatedAddressSnapshot(
        ipv4_addresses=(),
        ipv6_addresses=(),
    )

    result = verify(client, snapshot=empty_snapshot)

    assert isinstance(result, UnsafeDestination)
    assert client.calls == []


def test_non_tuple_snapshot_addresses_do_not_call_client() -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=200, body=TOKEN.encode("ascii"))
    )
    malformed_snapshot = ValidatedAddressSnapshot(
        ipv4_addresses=cast(tuple, [IPv4Address("1.1.1.1")]),
        ipv6_addresses=(),
    )

    result = verify(client, snapshot=malformed_snapshot)

    assert isinstance(result, UnsafeDestination)
    assert client.calls == []


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"wrong-token",
        (TOKEN + " ").encode("ascii"),
        (" " + TOKEN).encode("ascii"),
        (TOKEN + "\n").encode("ascii"),
        (TOKEN + "\r\n").encode("ascii"),
        TOKEN.upper().encode("ascii"),
        b"\xff",
    ],
)
def test_non_exact_proof_bodies_are_invalid(body: bytes) -> None:
    client = FakePinnedHttpsClient(PinnedHttpResponse(status_code=200, body=body))

    assert isinstance(verify(client), InvalidProof)


@pytest.mark.parametrize(
    "status_code",
    [201, 202, 204, 299, 301, 302, 307, 308, 400, 401, 403, 404, 499],
)
def test_ordinary_success_redirect_and_client_error_statuses_are_invalid(
    status_code: int,
) -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=status_code, body=TOKEN.encode("ascii"))
    )

    assert isinstance(verify(client), InvalidProof)


@pytest.mark.parametrize("status_code", [408, 429, 500, 502, 599])
def test_retryable_http_statuses_are_temporary_failures(status_code: int) -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=status_code, body=b"")
    )

    assert isinstance(verify(client), TemporaryInfrastructureFailure)


@pytest.mark.parametrize(
    "status_code",
    [100, 199, 600, -1, True, "200"],
)
def test_malformed_http_statuses_are_temporary_failures(status_code: object) -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=status_code, body=b"")
    )

    assert isinstance(verify(client), TemporaryInfrastructureFailure)


def test_oversized_or_malformed_transport_response_is_temporary() -> None:
    class MalformedResponse:
        status_code = 200
        body = b"x" * (MAX_HTTP_VERIFICATION_RESPONSE_BYTES + 1)

    client = FakePinnedHttpsClient(MalformedResponse())

    assert isinstance(verify(client), TemporaryInfrastructureFailure)


@pytest.mark.parametrize(
    ("error", "expected_type"),
    [
        (PinnedHttpsTimeoutError(), TemporaryInfrastructureFailure),
        (PinnedHttpsTransportError(), TemporaryInfrastructureFailure),
        (PinnedHttpsResponseError(), TemporaryInfrastructureFailure),
        (PinnedHttpsPeerMismatchError(), UnsafeDestination),
        (PinnedHttpsSnapshotError(), UnsafeDestination),
    ],
)
def test_transport_exceptions_map_to_safe_outcomes(
    error: Exception,
    expected_type: type,
) -> None:
    client = FakePinnedHttpsClient(error=error)

    assert isinstance(verify(client), expected_type)


@pytest.mark.parametrize(
    "hostname",
    [
        "http://example.com",
        "example.com:443",
        "127.0.0.1",
        "EXAMPLE.com",
        "example.com.",
    ],
)
def test_invalid_hostname_does_not_call_client(hostname: str) -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=200, body=TOKEN.encode("ascii"))
    )

    with pytest.raises(ValueError):
        verify(client, hostname=hostname)

    assert client.calls == []


@pytest.mark.parametrize("digest", ["not-bytes", b"short"])
def test_invalid_digest_does_not_call_client(digest: object) -> None:
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=200, body=TOKEN.encode("ascii"))
    )
    expected_exception = TypeError if isinstance(digest, str) else ValueError

    with pytest.raises(expected_exception):
        verify_http_proof(
            canonical_hostname="example.com",
            stored_token_digest=digest,  # type: ignore[arg-type]
            snapshot=SNAPSHOT,
            https_client=client,
        )

    assert client.calls == []


def test_unexpected_client_exception_propagates() -> None:
    error = RuntimeError("unexpected programming error")
    client = FakePinnedHttpsClient(error=error)

    with pytest.raises(RuntimeError, match="unexpected programming error"):
        verify(client)


def test_safe_representations_do_not_expose_proof_material() -> None:
    raw_token = "sensitive-token"
    digest_hex = hash_challenge_token(raw_token).hex()
    client = FakePinnedHttpsClient(
        PinnedHttpResponse(status_code=200, body=raw_token.encode("ascii"))
    )
    outcomes = (
        verify_http_proof(
            canonical_hostname="example.com",
            stored_token_digest=hash_challenge_token("different-token"),
            snapshot=SNAPSHOT,
            https_client=client,
        ),
        TemporaryInfrastructureFailure(),
        UnsafeDestination(),
    )

    assert all(raw_token not in repr(outcome) for outcome in outcomes)
    assert all(digest_hex not in repr(outcome) for outcome in outcomes)
