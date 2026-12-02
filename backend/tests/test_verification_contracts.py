from ipaddress import ip_address
from typing import Sequence, cast

import pytest

from app.targets.verification_contracts import (
    MAX_HTTP_VERIFICATION_RESPONSE_BYTES,
    DnsResolver,
    IPAddress,
    InvalidProof,
    InvalidProofError,
    PinnedHttpsClient,
    PinnedHttpResponse,
    TemporaryInfrastructureError,
    TemporaryInfrastructureFailure,
    UnsafeDestination,
    UnsafeDestinationError,
    ValidProof,
    VerificationOutcome,
)
from app.targets.network_safety import ValidatedAddressSnapshot


def test_verification_outcomes_are_typed_and_constructible() -> None:
    outcomes: tuple[VerificationOutcome, ...] = (
        ValidProof(),
        InvalidProof(),
        TemporaryInfrastructureFailure(),
        UnsafeDestination(),
    )

    assert [outcome.outcome for outcome in outcomes] == [
        "valid",
        "invalid",
        "temporary_infrastructure_failure",
        "unsafe_destination",
    ]


def test_verification_errors_are_classified_with_safe_messages() -> None:
    errors = (
        (InvalidProofError(), "Proof is invalid."),
        (
            TemporaryInfrastructureError(),
            "Verification is temporarily unavailable.",
        ),
        (
            UnsafeDestinationError(),
            "Verification destination is not allowed.",
        ),
    )

    for error, expected_message in errors:
        assert str(error) == expected_message
    assert [type(error) for error, _ in errors] == [
        InvalidProofError,
        TemporaryInfrastructureError,
        UnsafeDestinationError,
    ]

    with pytest.raises(TypeError):
        InvalidProofError("sensitive token material")


class FakeDnsResolver:
    """Address values demonstrate types only, not public reachability."""

    def lookup_txt(self, qname: str) -> Sequence[bytes]:
        assert qname == "_launchshield-verify.example.com"
        return (b"launchshield=proof", b"unrelated=value")

    def resolve_addresses(self, hostname: str) -> Sequence[IPAddress]:
        assert hostname == "example.com"
        return (ip_address("1.1.1.1"), ip_address("2606:4700:4700::1111"))


class FakePinnedHttpsClient:
    def __init__(self) -> None:
        self.hostname: str | None = None
        self.snapshot: ValidatedAddressSnapshot | None = None

    def fetch_verification_file(
        self,
        *,
        canonical_hostname: str,
        snapshot: ValidatedAddressSnapshot,
    ) -> PinnedHttpResponse:
        self.hostname = canonical_hostname
        self.snapshot = snapshot
        return PinnedHttpResponse(status_code=200, body=b"proof")


def test_resolver_protocol_contract_with_fake() -> None:
    resolver: DnsResolver = FakeDnsResolver()

    assert isinstance(resolver, DnsResolver)
    assert resolver.lookup_txt("_launchshield-verify.example.com") == (
        b"launchshield=proof",
        b"unrelated=value",
    )
    assert resolver.resolve_addresses("example.com") == (
        ip_address("1.1.1.1"),
        ip_address("2606:4700:4700::1111"),
    )


def test_pinned_https_protocol_is_narrow_and_returns_bounded_body() -> None:
    client: PinnedHttpsClient = FakePinnedHttpsClient()
    snapshot = ValidatedAddressSnapshot(
        ipv4_addresses=(ip_address("1.1.1.1"),),
        ipv6_addresses=(),
    )

    assert isinstance(client, PinnedHttpsClient)
    response = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=snapshot,
    )

    assert response.status_code == 200
    assert response.body == b"proof"
    assert client.hostname == "example.com"
    assert client.snapshot is snapshot


def test_pinned_http_response_accepts_body_at_configured_limit() -> None:
    response = PinnedHttpResponse(
        status_code=200,
        body=b"x" * MAX_HTTP_VERIFICATION_RESPONSE_BYTES,
    )

    assert len(response.body) == MAX_HTTP_VERIFICATION_RESPONSE_BYTES


def test_pinned_http_response_rejects_body_over_configured_limit() -> None:
    body = b"x" * (MAX_HTTP_VERIFICATION_RESPONSE_BYTES + 1)

    with pytest.raises(ValueError, match="permitted size"):
        PinnedHttpResponse(status_code=200, body=body)


@pytest.mark.parametrize("body", ["not-bytes", bytearray(b"proof"), None])
def test_pinned_http_response_rejects_invalid_body_types(body: object) -> None:
    with pytest.raises(TypeError, match="body must be bytes"):
        PinnedHttpResponse(status_code=200, body=cast(bytes, body))


def test_sensitive_proof_material_is_not_in_representations() -> None:
    raw_token = "secret-raw-token"
    token_digest = "secret-token-digest"
    response = PinnedHttpResponse(
        status_code=200,
        body=f"{raw_token}:{token_digest}".encode(),
    )

    representations = [
        repr(ValidProof()),
        repr(InvalidProof()),
        repr(TemporaryInfrastructureFailure()),
        repr(UnsafeDestination()),
        repr(response),
        repr(InvalidProofError()),
        repr(TemporaryInfrastructureError()),
        repr(UnsafeDestinationError()),
    ]

    assert all(raw_token not in value for value in representations)
    assert all(token_digest not in value for value in representations)
    assert raw_token not in str(InvalidProofError())
    assert token_digest not in str(TemporaryInfrastructureError())
