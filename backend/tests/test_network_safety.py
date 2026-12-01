from ipaddress import (
    IPv4Address,
    IPv6Address,
    ip_address,
)
from typing import Sequence

import dns.exception
import dns.resolver
import pytest

from app.targets.network_safety import (
    DNS_ADDRESS_LIFETIME_SECONDS,
    DNS_ADDRESS_TIMEOUT_SECONDS,
    DnsAddressResolver,
    ValidatedAddressSnapshot,
    resolve_safe_addresses,
)
from app.targets.verification_contracts import (
    TemporaryInfrastructureFailure,
    UnsafeDestination,
)


class FakeAddressResolver:
    def __init__(
        self,
        *,
        a: Sequence[IPv4Address] = (),
        aaaa: Sequence[IPv6Address] = (),
        a_error: Exception | None = None,
        aaaa_error: Exception | None = None,
    ) -> None:
        self.a = tuple(a)
        self.aaaa = tuple(aaaa)
        self.a_error = a_error
        self.aaaa_error = aaaa_error
        self.a_queries: list[str] = []
        self.aaaa_queries: list[str] = []

    def resolve_a(self, canonical_hostname: str) -> Sequence[IPv4Address]:
        self.a_queries.append(canonical_hostname)
        if self.a_error is not None:
            raise self.a_error
        return self.a

    def resolve_aaaa(self, canonical_hostname: str) -> Sequence[IPv6Address]:
        self.aaaa_queries.append(canonical_hostname)
        if self.aaaa_error is not None:
            raise self.aaaa_error
        return self.aaaa


@pytest.mark.parametrize(
    "address",
    [
        "8.8.8.8",
        "1.1.1.1",
        "9.9.9.9",
    ],
)
def test_public_ipv4_accepted(address: str) -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(a=(IPv4Address(address),)),
    )

    assert isinstance(result, ValidatedAddressSnapshot)
    assert result.ipv4_addresses == (IPv4Address(address),)
    assert result.ipv6_addresses == ()


@pytest.mark.parametrize(
    "address",
    [
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "2a00:1450:4001:800::200e",
    ],
)
def test_public_ipv6_accepted(address: str) -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(aaaa=(IPv6Address(address),)),
    )

    assert isinstance(result, ValidatedAddressSnapshot)
    assert result.ipv4_addresses == ()
    assert result.ipv6_addresses == (IPv6Address(address),)


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",
        "168.63.129.16",
        "0.0.0.0",
        "100.64.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
    ],
)
def test_unsafe_ipv4_rejected(address: str) -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(a=(IPv4Address(address),)),
    )

    assert isinstance(result, UnsafeDestination)


@pytest.mark.parametrize(
    "address",
    [
        "::",
        "::1",
        "fc00::1",
        "fd00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "2001:0000::1",
        "2002:c000:0201::1",
        "64:ff9b::808:808",
        "64:ff9b:1::1",
        "100::1",
        "3fff::1",
        "fec0::1",
        "3ffe::1",
        "5f00::1",
        "2001:1::1",
        "2001:3::1",
        "2001:4:112::1",
        "2001:30::1",
        "64:ff9b:1::1",
    ],
)
def test_unsafe_ipv6_rejected(address: str) -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(aaaa=(IPv6Address(address),)),
    )

    assert isinstance(result, UnsafeDestination)


def test_mixed_public_private_ipv4_rejected() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(a=(
            IPv4Address("1.1.1.1"),
            IPv4Address("10.0.0.1"),
        )),
    )

    assert isinstance(result, UnsafeDestination)


def test_mixed_public_private_ipv6_rejected() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(aaaa=(
            IPv6Address("2606:4700:4700::1111"),
            IPv6Address("fe80::1"),
        )),
    )

    assert isinstance(result, UnsafeDestination)


def test_mixed_safe_a_and_unsafe_aaaa_rejected() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a=(IPv4Address("1.1.1.1"),),
            aaaa=(IPv6Address("::1"),),
        ),
    )

    assert isinstance(result, UnsafeDestination)


def test_mixed_unsafe_a_and_safe_aaaa_rejected() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a=(IPv4Address("127.0.0.1"),),
            aaaa=(IPv6Address("2606:4700:4700::1111"),),
        ),
    )

    assert isinstance(result, UnsafeDestination)


@pytest.mark.parametrize(
    "address",
    [
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:192.0.2.1",
        "::ffff:100.64.0.1",
    ],
)
def test_ipv4_mapped_ipv6_rejected_for_unsafe_embedded_ipv4(address: str) -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(aaaa=(IPv6Address(address),)),
    )

    assert isinstance(result, UnsafeDestination)


def test_ipv4_mapped_ipv6_rejects_public_embedded_form_as_mapped() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(aaaa=(IPv6Address("::ffff:8.8.8.8"),)),
    )

    assert isinstance(result, UnsafeDestination)


def test_scoped_ipv6_rejected() -> None:
    link_local_scoped = IPv6Address("fe80::1%eth0")
    public_scoped = IPv6Address("2606:4700:4700::1111%eth0")

    assert link_local_scoped.scope_id == "eth0"
    assert public_scoped.scope_id == "eth0"

    for address in (link_local_scoped, public_scoped):
        result = resolve_safe_addresses(
            canonical_hostname="example.com",
            resolver=FakeAddressResolver(aaaa=(address,)),
        )
        assert isinstance(result, UnsafeDestination)

    address = IPv6Address("fe80::1")

    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(aaaa=(address,)),
    )

    assert isinstance(result, UnsafeDestination)


def test_tunnelling_ipv6_rejected() -> None:
    addresses = (
        IPv6Address("2001:0000:0:0:0:0:c000:0201"),
        IPv6Address("2002:c000:0201::1"),
        IPv6Address("64:ff9b::808:808"),
    )

    for address in addresses:
        result = resolve_safe_addresses(
            canonical_hostname="example.com",
            resolver=FakeAddressResolver(aaaa=(address,)),
        )
        assert isinstance(result, UnsafeDestination)


def test_duplicate_address_deduplication() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a=(IPv4Address("1.1.1.1"), IPv4Address("1.1.1.1")),
            aaaa=(IPv6Address("2606:4700:4700::1111"), IPv6Address("2606:4700:4700::1111")),
        ),
    )

    assert isinstance(result, ValidatedAddressSnapshot)
    assert result.ipv4_addresses == (IPv4Address("1.1.1.1"),)
    assert result.ipv6_addresses == (IPv6Address("2606:4700:4700::1111"),)


def test_snapshot_is_immutable_and_tuples() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(a=(IPv4Address("1.1.1.1"),)),
    )

    assert isinstance(result, ValidatedAddressSnapshot)
    with pytest.raises(AttributeError):
        result.ipv4_addresses = (IPv4Address("8.8.8.8"),)
    assert isinstance(result.ipv4_addresses, tuple)
    assert isinstance(result.ipv6_addresses, tuple)


def test_a_only_hostname_accepted() -> None:
    resolver = FakeAddressResolver(a=(IPv4Address("1.1.1.1"),))

    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=resolver,
    )

    assert isinstance(result, ValidatedAddressSnapshot)
    assert resolver.a_queries == ["example.com"]
    assert resolver.aaaa_queries == ["example.com"]


def test_aaaa_only_hostname_accepted() -> None:
    resolver = FakeAddressResolver(aaaa=(IPv6Address("2606:4700:4700::1111"),))

    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=resolver,
    )

    assert isinstance(result, ValidatedAddressSnapshot)


def test_no_usable_addresses_rejected() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(),
    )

    assert isinstance(result, UnsafeDestination)


@pytest.mark.parametrize("error", [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()])
def test_nxdomain_and_no_answer_from_one_family(error: Exception) -> None:
    if isinstance(error, dns.resolver.NXDOMAIN):
        result = resolve_safe_addresses(
            canonical_hostname="example.com",
            resolver=FakeAddressResolver(
                a=(IPv4Address("1.1.1.1"),),
                aaaa_error=dns.resolver.NXDOMAIN(),
            ),
        )
    else:
        result = resolve_safe_addresses(
            canonical_hostname="example.com",
            resolver=FakeAddressResolver(
                a=(IPv4Address("1.1.1.1"),),
                aaaa_error=dns.resolver.NoAnswer(),
            ),
        )

    if isinstance(error, dns.resolver.NXDOMAIN):
        assert isinstance(result, UnsafeDestination)
    else:
        assert isinstance(result, ValidatedAddressSnapshot)


def test_nxdomain_plus_timeout_is_definitively_unsafe_in_both_orders() -> None:
    a_nxdomain = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a_error=dns.resolver.NXDOMAIN(),
            aaaa_error=dns.resolver.Timeout(),
        ),
    )
    aaaa_nxdomain = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a_error=dns.resolver.Timeout(),
            aaaa_error=dns.resolver.NXDOMAIN(),
        ),
    )

    assert isinstance(a_nxdomain, UnsafeDestination)
    assert isinstance(aaaa_nxdomain, UnsafeDestination)


def test_unsafe_address_plus_timeout_is_definitively_unsafe() -> None:
    result_a = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a=(IPv4Address("10.0.0.1"),),
            aaaa_error=dns.resolver.Timeout(),
        ),
    )
    result_aaaa = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a_error=dns.resolver.Timeout(),
            aaaa=(IPv6Address("fe80::1"),),
        ),
    )

    assert isinstance(result_a, UnsafeDestination)
    assert isinstance(result_aaaa, UnsafeDestination)


def test_nxdomain_from_both_families_rejected() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a_error=dns.resolver.NXDOMAIN(),
            aaaa_error=dns.resolver.NXDOMAIN(),
        ),
    )

    assert isinstance(result, UnsafeDestination)


def test_nxdomain_from_either_family_rejected() -> None:
    a_nxdomain = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a_error=dns.resolver.NXDOMAIN(),
            aaaa=(IPv6Address("2606:4700:4700::1111"),),
        ),
    )
    aaaa_nxdomain = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a=(IPv4Address("1.1.1.1"),),
            aaaa_error=dns.resolver.NXDOMAIN(),
        ),
    )

    assert isinstance(a_nxdomain, UnsafeDestination)
    assert isinstance(aaaa_nxdomain, UnsafeDestination)


def test_no_answer_both_families_rejected() -> None:
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a_error=dns.resolver.NoAnswer(),
            aaaa_error=dns.resolver.NoAnswer(),
        ),
    )

    assert isinstance(result, UnsafeDestination)


@pytest.mark.parametrize(
    "error",
    [
        dns.resolver.Timeout(),
        dns.resolver.LifetimeTimeout(),
        dns.resolver.NoNameservers(),
        dns.exception.Timeout(),
    ],
)
def test_temporary_failure_overrides_partial_public_result(error: Exception) -> None:
    public_a_with_temporary_aaaa = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a=(IPv4Address("1.1.1.1"),),
            aaaa_error=error,
        ),
    )
    temporary_a_with_public_aaaa = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a_error=error,
            aaaa=(IPv6Address("2606:4700:4700::1111"),),
        ),
    )

    assert isinstance(public_a_with_temporary_aaaa, TemporaryInfrastructureFailure)
    assert isinstance(temporary_a_with_public_aaaa, TemporaryInfrastructureFailure)


def test_malformed_dnspython_rdata_conversion_is_unsafe(monkeypatch) -> None:
    class MockDnspythonResolver:
        use_search_by_default = True
        timeout = 0.0
        lifetime = 0.0
        retry_servfail = True

        def __init__(self, configure: bool) -> None:
            assert configure is True

        def resolve(self, qname: str, rdtype: str, search: bool = True):
            assert search is False
            if rdtype == "A":
                return ("not-an-ipv4-address",)
            return ("not-an-ipv6-address",)

    monkeypatch.setattr(dns.resolver, "Resolver", MockDnspythonResolver)

    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=DnsAddressResolver(),
    )

    assert isinstance(result, UnsafeDestination)


def test_yxdomain_is_unsafe(monkeypatch) -> None:
    class MockDnspythonResolver:
        use_search_by_default = True
        timeout = 0.0
        lifetime = 0.0
        retry_servfail = True

        def __init__(self, configure: bool) -> None:
            assert configure is True

        def resolve(self, qname: str, rdtype: str, search: bool = True):
            assert search is False
            raise dns.resolver.YXDOMAIN

    monkeypatch.setattr(dns.resolver, "Resolver", MockDnspythonResolver)

    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=DnsAddressResolver(),
    )

    assert isinstance(result, UnsafeDestination)


def test_malformed_string_objects_are_unsafe() -> None:
    class StringResolver:
        def resolve_a(self, canonical_hostname: str):
            return ("8.8.8.8",)

        def resolve_aaaa(self, canonical_hostname: str):
            return ("2606:4700:4700::1111",)

    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=StringResolver(),
    )

    assert isinstance(result, UnsafeDestination)


def test_wrong_family_and_malformed_resolver_values_rejected() -> None:
    class WrongFamilyResolver:
        def resolve_a(self, canonical_hostname: str):
            return (IPv6Address("2606:4700:4700::1111"),)

        def resolve_aaaa(self, canonical_hostname: str):
            return (IPv4Address("1.1.1.1"),)

    class MalformedResolver:
        def resolve_a(self, canonical_hostname: str):
            return ("8.8.8.8",)

        def resolve_aaaa(self, canonical_hostname: str):
            return ("2606:4700:4700::1111",)

    assert isinstance(
        resolve_safe_addresses(
            canonical_hostname="example.com",
            resolver=WrongFamilyResolver(),
        ),
        UnsafeDestination,
    )
    assert isinstance(
        resolve_safe_addresses(
            canonical_hostname="example.com",
            resolver=MalformedResolver(),
        ),
        UnsafeDestination,
    )


def test_cname_final_addresses_are_validated(monkeypatch) -> None:
    class MockDnspythonResolver:
        use_search_by_default = True
        timeout = 0.0
        lifetime = 0.0
        retry_servfail = True

        def __init__(self, configure: bool) -> None:
            assert configure is True

        def resolve(self, qname: str, rdtype: str, search: bool = True):
            assert qname == "example.com"
            assert search is False
            if rdtype == "A":
                return (ip_address("1.1.1.1"),)
            return (ip_address("2606:4700:4700::1111"),)

    monkeypatch.setattr(dns.resolver, "Resolver", MockDnspythonResolver)

    resolver = DnsAddressResolver()
    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=resolver,
    )

    assert isinstance(result, ValidatedAddressSnapshot)
    assert resolver._resolver.use_search_by_default is False
    assert resolver._resolver.timeout == 2.0
    assert resolver._resolver.lifetime == 5.0
    assert resolver._resolver.retry_servfail is False


def test_cname_with_unsafe_final_address_is_rejected(monkeypatch) -> None:
    class MockDnspythonResolver:
        use_search_by_default = True
        timeout = 0.0
        lifetime = 0.0
        retry_servfail = True

        def __init__(self, configure: bool) -> None:
            assert configure is True

        def resolve(self, qname: str, rdtype: str, search: bool = True):
            assert qname == "example.com"
            assert search is False
            if rdtype == "A":
                return (ip_address("10.0.0.1"),)
            return (ip_address("2606:4700:4700::1111"),)

    monkeypatch.setattr(dns.resolver, "Resolver", MockDnspythonResolver)

    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=DnsAddressResolver(),
    )

    assert isinstance(result, UnsafeDestination)


@pytest.mark.parametrize("timeout", [0, -1, 2.1, float("inf"), float("nan"), True, "2"])
def test_invalid_dns_timeout_configuration_is_rejected(timeout: object) -> None:
    with pytest.raises(ValueError):
        DnsAddressResolver(timeout=timeout)  # type: ignore[arg-type]


@pytest.mark.parametrize("lifetime", [0, -1, 5.1, float("inf"), float("nan"), True, "5"])
def test_invalid_dns_lifetime_configuration_is_rejected(lifetime: object) -> None:
    with pytest.raises(ValueError):
        DnsAddressResolver(lifetime=lifetime)  # type: ignore[arg-type]


def test_unexpected_resolver_output_object_type_is_unsafe() -> None:
    class UnexpectedObjectResolver:
        def resolve_a(self, canonical_hostname: str):
            return (object(),)

        def resolve_aaaa(self, canonical_hostname: str):
            return ()

    result = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=UnexpectedObjectResolver(),
    )

    assert isinstance(result, UnsafeDestination)


def test_noncanonical_hostname_rejected_before_lookup() -> None:
    resolver = FakeAddressResolver(a=(IPv4Address("1.1.1.1"),))

    with pytest.raises(ValueError):
        resolve_safe_addresses(
            canonical_hostname="Example.com",
            resolver=resolver,
        )

    assert resolver.a_queries == []
    assert resolver.aaaa_queries == []


def test_unexpected_resolver_error_is_re_raised() -> None:
    resolver = FakeAddressResolver(
        a_error=RuntimeError("programming-error"),
    )

    with pytest.raises(RuntimeError, match="programming-error"):
        resolve_safe_addresses(
            canonical_hostname="example.com",
            resolver=resolver,
        )


def test_public_error_representations_do_not_expose_addresses() -> None:
    unsafe = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(a=(IPv4Address("10.0.0.1"),)),
    )
    temporary = resolve_safe_addresses(
        canonical_hostname="example.com",
        resolver=FakeAddressResolver(
            a=(IPv4Address("1.1.1.1"),),
            aaaa_error=dns.resolver.Timeout(),
        ),
    )

    assert "10.0.0.1" not in repr(unsafe)
    assert "10.0.0.1" not in str(TemporaryInfrastructureFailure())
    assert "1.1.1.1" not in repr(temporary)
