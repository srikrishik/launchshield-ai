from typing import Sequence

import dns.exception
import dns.resolver
import pytest

from app.targets.challenge_tokens import hash_challenge_token
from app.targets.dns_verifier import (
    DNS_TXT_LIFETIME_SECONDS,
    DNS_TXT_TIMEOUT_SECONDS,
    DnsTxtResolver,
    verify_dns_txt_proof,
)
from app.targets.verification_contracts import (
    InvalidProof,
    TemporaryInfrastructureFailure,
    ValidProof,
)


class FakeDnsResolver:
    def __init__(
        self,
        txt_records: Sequence[bytes] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.txt_records = () if txt_records is None else tuple(txt_records)
        self.error = error
        self.queries: list[str] = []

    def lookup_txt(self, qname: str) -> Sequence[bytes]:
        self.queries.append(qname)
        if self.error is not None:
            raise self.error
        return self.txt_records



def test_exact_valid_txt_record() -> None:
    token = "LaunchShield-test-token"
    resolver = FakeDnsResolver((b"launchshield=" + token.encode("ascii"),))

    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token(token),
        resolver=resolver,
    )

    assert isinstance(result, ValidProof)
    assert resolver.queries == ["_launchshield-verify.example.com"]


def test_incorrect_token_is_invalid() -> None:
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token("correct-token"),
        resolver=FakeDnsResolver((b"launchshield=incorrect-token",)),
    )

    assert isinstance(result, InvalidProof)


def test_missing_txt_record_is_invalid() -> None:
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token("test-token"),
        resolver=FakeDnsResolver(()),
    )

    assert isinstance(result, InvalidProof)


def test_multiple_txt_records_one_valid() -> None:
    token = "test-token"
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token(token),
        resolver=FakeDnsResolver((
            b"launchshield=wrong",
            b"launchshield=" + token.encode("ascii"),
        )),
    )

    assert isinstance(result, ValidProof)


def test_multiple_txt_records_none_valid() -> None:
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token("test-token"),
        resolver=FakeDnsResolver((
            b"launchshield=wrong",
            b"unrelated=value",
        )),
    )

    assert isinstance(result, InvalidProof)


@pytest.mark.parametrize(
    "candidate",
    [
        b"launchshield=Test-Token ",
        b" launchshield=Test-Token",
        b"launchshield=Test-Token\n",
        b"launchshield=TEST-TOKEN",
        b"launchshield=Test-Token-extra",
        b"launchshield=",
    ],
)
def test_rejected_candidate_variants(candidate: bytes) -> None:
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token("Test-Token"),
        resolver=FakeDnsResolver((candidate,)),
    )

    assert isinstance(result, InvalidProof)


def test_non_ascii_candidate_is_invalid() -> None:
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token("Test-Token"),
        resolver=FakeDnsResolver((b"launchshield=\xff",)),
    )

    assert isinstance(result, InvalidProof)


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
def test_noncanonical_hostname_is_rejected_before_lookup(hostname: str) -> None:
    resolver = FakeDnsResolver((b"launchshield=test-token",))

    with pytest.raises(ValueError):
        verify_dns_txt_proof(
            canonical_hostname=hostname,
            stored_token_digest=hash_challenge_token("test-token"),
            resolver=resolver,
        )

    assert resolver.queries == []


@pytest.mark.parametrize("stored_digest", ["not-bytes", b"short"])
def test_invalid_stored_digest_is_rejected_before_lookup(
    stored_digest: object,
) -> None:
    resolver = FakeDnsResolver((b"launchshield=test-token",))

    expected_exception = TypeError if isinstance(stored_digest, str) else ValueError
    with pytest.raises(expected_exception):
        verify_dns_txt_proof(
            canonical_hostname="example.com",
            stored_token_digest=stored_digest,  # type: ignore[arg-type]
            resolver=resolver,
        )

    assert resolver.queries == []


@pytest.mark.parametrize(
    "error",
    [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()],
)
def test_nxdomain_and_no_answer_are_invalid(error: Exception) -> None:
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token("test-token"),
        resolver=FakeDnsResolver(error=error),
    )

    assert isinstance(result, InvalidProof)


@pytest.mark.parametrize(
    "error",
    [
        dns.resolver.Timeout(),
        dns.resolver.LifetimeTimeout(),
        dns.resolver.NoNameservers(),
        dns.exception.Timeout(),
    ],
)
def test_temporary_resolver_failures_are_infrastructure_errors(
    error: Exception,
) -> None:
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token("test-token"),
        resolver=FakeDnsResolver(error=error),
    )

    assert isinstance(result, TemporaryInfrastructureFailure)


def test_unexpected_resolver_error_is_not_swallowed() -> None:
    result_error = RuntimeError("uncontrolled programming error")

    with pytest.raises(RuntimeError, match="uncontrolled programming error"):
        verify_dns_txt_proof(
            canonical_hostname="example.com",
            stored_token_digest=hash_challenge_token("test-token"),
            resolver=FakeDnsResolver(error=result_error),
        )


def test_txt_fragments_are_joined_within_one_rdata_only(monkeypatch) -> None:
    class MockDnspythonResolver:
        use_search_by_default = True
        timeout = 0.0
        lifetime = 0.0
        retry_servfail = True

        def __init__(self, configure: bool) -> None:
            assert configure is True

        def resolve(self, qname: str, rdtype: str):
            assert qname == "_launchshield-verify.example.com"
            assert rdtype == "TXT"

            class Rdata:
                def __init__(self, strings: tuple[bytes, ...]) -> None:
                    self.strings = strings

            return (
                Rdata((b"launchshield=Test-", b"Token")),
                Rdata((b"launchshield=Other", b"-Token")),
            )

    monkeypatch.setattr(dns.resolver, "Resolver", MockDnspythonResolver)

    resolver = DnsTxtResolver()
    txt_records = resolver.lookup_txt("_launchshield-verify.example.com")

    assert txt_records == (
        b"launchshield=Test-Token",
        b"launchshield=Other-Token",
    )

    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=hash_challenge_token("Test-Token"),
        resolver=resolver,
    )

    assert isinstance(result, ValidProof)


def test_concrete_resolver_uses_bounded_txt_settings(monkeypatch) -> None:
    configured = {}

    class RecordingDnspythonResolver:
        def __init__(self, configure: bool) -> None:
            assert configure is True

        use_search_by_default = True
        timeout = 0.0
        lifetime = 0.0
        retry_servfail = True

        def resolve(self, qname: str, rdtype: str):
            configured["query"] = (qname, rdtype)

            class Rdata:
                strings = (b"launchshield=Test-", b"Token")

            return (Rdata(),)

    monkeypatch.setattr(dns.resolver, "Resolver", RecordingDnspythonResolver)

    resolver = DnsTxtResolver(
        timeout=DNS_TXT_TIMEOUT_SECONDS,
        lifetime=DNS_TXT_LIFETIME_SECONDS,
    )

    assert resolver._resolver.use_search_by_default is False
    assert resolver._resolver.timeout == 2.0
    assert resolver._resolver.lifetime == 5.0
    assert resolver._resolver.retry_servfail is False
    assert resolver.lookup_txt("_launchshield-verify.example.com") == (
        b"launchshield=Test-Token",
    )
    assert configured["query"] == (
        "_launchshield-verify.example.com",
        "TXT",
    )


def test_sensitive_values_are_not_exposed_in_outcomes() -> None:
    raw_token = "highly-sensitive-token"
    digest = hash_challenge_token(raw_token)
    result = verify_dns_txt_proof(
        canonical_hostname="example.com",
        stored_token_digest=digest,
        resolver=FakeDnsResolver((b"launchshield=highly-sensitive-token",)),
    )

    for representation in (repr(result), str(result)):
        assert raw_token not in representation
    assert "TOKEN-HASH" not in repr(result)
