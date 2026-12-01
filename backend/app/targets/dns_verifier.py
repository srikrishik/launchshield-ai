from collections.abc import Sequence
from typing import Protocol, runtime_checkable

import dns.exception
import dns.resolver

from app.targets.challenge_tokens import verify_challenge_digest
from app.targets.schemas import normalize_project_hostname
from app.targets.verification_contracts import (
    InvalidProof,
    TemporaryInfrastructureFailure,
    ValidProof,
    VerificationOutcome,
)


DNS_TXT_PREFIX = b"launchshield="
DNS_TXT_TIMEOUT_SECONDS = 2.0
DNS_TXT_LIFETIME_SECONDS = 5.0


@runtime_checkable
class TxtResolver(Protocol):
    def lookup_txt(self, qname: str) -> Sequence[bytes]:
        ...


class DnsTxtResolver:
    """Concrete dnspython TXT resolver with bounded query settings."""

    def __init__(
        self,
        *,
        timeout: float = DNS_TXT_TIMEOUT_SECONDS,
        lifetime: float = DNS_TXT_LIFETIME_SECONDS,
    ) -> None:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.use_search_by_default = False
        resolver.timeout = timeout
        resolver.lifetime = lifetime
        resolver.retry_servfail = False
        self._resolver = resolver

    def lookup_txt(self, qname: str) -> Sequence[bytes]:
        answer = self._resolver.resolve(qname, "TXT")
        return tuple(
            b"".join(bytes(fragment) for fragment in rdata.strings)
            for rdata in answer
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


def verify_dns_txt_proof(
    *,
    canonical_hostname: str,
    stored_token_digest: bytes,
    resolver: TxtResolver,
) -> VerificationOutcome:
    """Check exact TXT proof values for a pending DNS challenge."""
    _validate_stored_token_digest(stored_token_digest)
    hostname = _validate_canonical_hostname(canonical_hostname)
    query_name = f"_launchshield-verify.{hostname}"

    try:
        txt_records = resolver.lookup_txt(query_name)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return InvalidProof()
    except (
        dns.resolver.Timeout,
        dns.resolver.LifetimeTimeout,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.FormError,
    ):
        return TemporaryInfrastructureFailure()

    if txt_records is None:
        return InvalidProof()

    for txt_record in txt_records:
        if not isinstance(txt_record, bytes):
            raise TypeError("TXT resource-record values must be bytes")
        if not txt_record.startswith(DNS_TXT_PREFIX):
            continue

        candidate_bytes = txt_record[len(DNS_TXT_PREFIX):]
        if not candidate_bytes:
            continue
        try:
            candidate_token = candidate_bytes.decode("ascii")
        except UnicodeDecodeError:
            continue

        if verify_challenge_digest(candidate_token, stored_token_digest):
            return ValidProof()

    return InvalidProof()
