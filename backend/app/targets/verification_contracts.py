from collections.abc import Sequence
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address
from typing import Literal, Protocol, TypeAlias, runtime_checkable


IPAddress: TypeAlias = IPv4Address | IPv6Address
MAX_HTTP_VERIFICATION_RESPONSE_BYTES = 256


@dataclass(frozen=True, slots=True)
class ValidProof:
    outcome: Literal["valid"] = field(default="valid", init=False)


@dataclass(frozen=True, slots=True)
class InvalidProof:
    outcome: Literal["invalid"] = field(default="invalid", init=False)


@dataclass(frozen=True, slots=True)
class TemporaryInfrastructureFailure:
    outcome: Literal["temporary_infrastructure_failure"] = field(
        default="temporary_infrastructure_failure",
        init=False,
    )


@dataclass(frozen=True, slots=True)
class UnsafeDestination:
    outcome: Literal["unsafe_destination"] = field(
        default="unsafe_destination",
        init=False,
    )


VerificationOutcome: TypeAlias = (
    ValidProof
    | InvalidProof
    | TemporaryInfrastructureFailure
    | UnsafeDestination
)


class VerificationError(Exception):
    safe_message = "Verification could not be completed."

    def __init__(self) -> None:
        super().__init__(self.safe_message)


class InvalidProofError(VerificationError):
    safe_message = "Proof is invalid."


class TemporaryInfrastructureError(VerificationError):
    safe_message = "Verification is temporarily unavailable."


class UnsafeDestinationError(VerificationError):
    safe_message = "Verification destination is not allowed."


@runtime_checkable
class DnsResolver(Protocol):
    """Resolve DNS proof records and all address records for a hostname."""

    def lookup_txt(self, qname: str) -> Sequence[bytes]:
        """Return each TXT resource-record value, with its segments joined."""
        ...

    def resolve_addresses(self, hostname: str) -> Sequence[IPAddress]:
        """Return parsed A and AAAA addresses without applying policy."""
        ...


@dataclass(frozen=True, slots=True)
class PinnedHttpResponse:
    status_code: int
    body: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.body, bytes):
            raise TypeError("Verification response body must be bytes.")
        if len(self.body) > MAX_HTTP_VERIFICATION_RESPONSE_BYTES:
            raise ValueError("Verification response exceeds the permitted size.")


@runtime_checkable
class PinnedHttpsClient(Protocol):
    """Fetch only the fixed HTTPS verification file using validated IPs.

    Implementations connect to one of ``validated_addresses`` on HTTPS port
    443, preserve ``hostname`` for TLS validation/SNI and the HTTP Host header,
    disable redirects and proxy use, and stop reading at the response limit.

    Implementations MUST enforce ``MAX_HTTP_VERIFICATION_RESPONSE_BYTES``
    while streaming or reading the response, and stop reading immediately
    once the limit is exceeded. ``PinnedHttpResponse`` also checks the limit
    after construction as defense in depth.

    ``hostname`` must be a canonical hostname only: never a URL, hostname with
    a port, IP literal, or arbitrary destination. Implementations must validate
    it before resolving or connecting.
    """

    def fetch_verification_file(
        self,
        # A canonical hostname only; not a URL, host:port, IP literal, or
        # caller-selected destination. Validate before resolving/connecting.
        hostname: str,
        validated_addresses: Sequence[IPAddress],
    ) -> PinnedHttpResponse:
        """Fetch ``/.well-known/launchshield-verification`` over HTTPS."""
        ...
