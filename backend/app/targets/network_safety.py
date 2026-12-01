from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import (
    AddressValueError,
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
)
from typing import Protocol, runtime_checkable

import math

import dns.exception
import dns.resolver

from app.targets.schemas import normalize_project_hostname
from app.targets.verification_contracts import (
    IPAddress,
    TemporaryInfrastructureFailure,
    UnsafeDestination,
)


DNS_ADDRESS_TIMEOUT_SECONDS = 2.0
DNS_ADDRESS_LIFETIME_SECONDS = 5.0


class MalformedDnsResponseError(ValueError):
    pass


_IPV4_DENY_NETWORKS = tuple(
    IPv4Network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "168.63.129.16/32",  # Azure platform virtual IP / host communication
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        # AS112/AMT infrastructure ranges: IANA marks these globally reachable,
        # but they are intentionally blocked by this scanner's conservative
        # public-website destination policy.
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        # AS112 Direct Delegation Anycast: deliberately blocked for the same
        # conservative infrastructure-address policy.
        "192.175.48.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    )
)

# IANA's IPv6 unicast assignments are limited to 2000::/3; outside this
# allocation, addresses are reserved/deprecated and unsuitable as public
# website destinations. The explicit blocks below supplement ipaddress and
# cover special-purpose ranges which Python 3.13.17 may classify as global.
_IPV6_DENY_NETWORKS = tuple(
    IPv6Network(cidr)
    for cidr in (
        "::/128",
        "::1/128",
        # Special-purpose, reserved, deprecated, and infrastructure-only IPv6.
        "fec0::/10",  # Deprecated IPv6 site-local prefix.
        "fe00::/9",  # Reserved IETF unicast space, adjacent to link-local.
        "3ffe::/16",  # Returned 6bone; no longer globally assignable.
        "5f00::/16",  # SRv6 SIDs: explicit infrastructure use, not public hosts.
        "2001:1::/32",  # PCP/TURN/DNS-SD anycast infrastructure.
        "2001:3::/32",  # AMT infrastructure.
        "2001:4:112::/48",  # AS112 DNS infrastructure.
        "2001:30::/28",  # Drone Remote ID protocol entity-tag prefix.
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/32",
        "2001:2::/48",
        "2001:10::/28",
        "2001:20::/28",
        "2001:db8::/32",
        # Deprecated/reserved IETF and unicast-space ranges outside 2000::/3.
        "200::/7",
        "400::/6",
        "800::/5",
        "1000::/4",
        "4000::/3",
        "6000::/3",
        "8000::/3",
        "a000::/3",
        "c000::/3",
        "e000::/4",
        "f000::/5",
        "f800::/6",
        "2002::/16",
        "3fff::/20",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


@runtime_checkable
class AddressResolver(Protocol):
    def resolve_a(self, canonical_hostname: str) -> Sequence[IPv4Address]: ...

    def resolve_aaaa(self, canonical_hostname: str) -> Sequence[IPv6Address]: ...


@dataclass(frozen=True, slots=True)
class ValidatedAddressSnapshot:
    ipv4_addresses: tuple[IPv4Address, ...]
    ipv6_addresses: tuple[IPv6Address, ...]

    @property
    def addresses(self) -> tuple[IPAddress, ...]:
        return self.ipv4_addresses + self.ipv6_addresses


class DnsAddressResolver:
    """Resolve A and AAAA records with bounded dnspython settings."""

    def __init__(
        self,
        *,
        timeout: float = DNS_ADDRESS_TIMEOUT_SECONDS,
        lifetime: float = DNS_ADDRESS_LIFETIME_SECONDS,
    ) -> None:
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout))
            or not 0 < float(timeout) <= DNS_ADDRESS_TIMEOUT_SECONDS
        ):
            raise ValueError("DNS timeout must be between 0 and 2 seconds")
        if (
            isinstance(lifetime, bool)
            or not isinstance(lifetime, (int, float))
            or not math.isfinite(float(lifetime))
            or not 0 < float(lifetime) <= DNS_ADDRESS_LIFETIME_SECONDS
        ):
            raise ValueError("DNS lifetime must be between 0 and 5 seconds")

        resolver = dns.resolver.Resolver(configure=True)
        resolver.use_search_by_default = False
        resolver.timeout = timeout
        resolver.lifetime = lifetime
        resolver.retry_servfail = False
        self._resolver = resolver

    def resolve_a(self, canonical_hostname: str) -> Sequence[IPv4Address]:
        answer = self._resolver.resolve(canonical_hostname, "A", search=False)
        values: list[IPv4Address] = []
        for rdata in answer:
            try:
                value = IPv4Address(str(rdata))
            except AddressValueError:
                raise MalformedDnsResponseError("Malformed DNS response") from None
            values.append(value)
        return tuple(values)

    def resolve_aaaa(self, canonical_hostname: str) -> Sequence[IPv6Address]:
        answer = self._resolver.resolve(canonical_hostname, "AAAA", search=False)
        values: list[IPv6Address] = []
        for rdata in answer:
            try:
                value = IPv6Address(str(rdata))
            except AddressValueError:
                raise MalformedDnsResponseError("Malformed DNS response") from None
            values.append(value)
        return tuple(values)


def _is_ipv4_safe(address: IPv4Address) -> bool:
    if not address.is_global:
        return False
    return not any(address in network for network in _IPV4_DENY_NETWORKS)


def _is_ipv6_safe(address: IPv6Address) -> bool:
    if getattr(address, "scope_id", None) is not None:
        return False
    if address.sixtofour is not None:
        return False
    if address.teredo is not None:
        return False

    if address.ipv4_mapped is not None:
        if not _is_ipv4_safe(address.ipv4_mapped):
            return False
        return False

    if not address.is_global:
        return False
    if any(address in network for network in _IPV6_DENY_NETWORKS):
        return False
    return True


def _validate_canonical_hostname(canonical_hostname: str) -> str:
    if not isinstance(canonical_hostname, str):
        raise ValueError("hostname must be a string")

    normalized = normalize_project_hostname(canonical_hostname)
    if normalized != canonical_hostname:
        raise ValueError("hostname must be canonical")
    return normalized


def _deduplicate(addresses: tuple[IPAddress, ...]) -> tuple[IPAddress, ...]:
    return tuple(dict.fromkeys(addresses))


def resolve_safe_addresses(
    *,
    canonical_hostname: str,
    resolver: AddressResolver,
) -> ValidatedAddressSnapshot | UnsafeDestination | TemporaryInfrastructureFailure:
    hostname = _validate_canonical_hostname(canonical_hostname)

    ipv4_values: tuple[IPv4Address, ...]
    ipv6_values: tuple[IPv6Address, ...]

    definitive_unsafe = False
    temporary_failure = False

    try:
        ipv4_values = tuple(resolver.resolve_a(hostname))
    except dns.resolver.NXDOMAIN:
        ipv4_values = ()
        definitive_unsafe = True
    except dns.resolver.NoAnswer:
        ipv4_values = ()
    except (
        dns.resolver.Timeout,
        dns.resolver.LifetimeTimeout,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        ipv4_values = ()
        temporary_failure = True
    except (MalformedDnsResponseError, dns.exception.FormError, dns.resolver.YXDOMAIN):
        ipv4_values = ()
        definitive_unsafe = True

    try:
        ipv6_values = tuple(resolver.resolve_aaaa(hostname))
    except dns.resolver.NXDOMAIN:
        ipv6_values = ()
        definitive_unsafe = True
    except dns.resolver.NoAnswer:
        ipv6_values = ()
    except (
        dns.resolver.Timeout,
        dns.resolver.LifetimeTimeout,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        ipv6_values = ()
        temporary_failure = True
    except (MalformedDnsResponseError, dns.exception.FormError, dns.resolver.YXDOMAIN):
        ipv6_values = ()
        definitive_unsafe = True

    if definitive_unsafe:
        return UnsafeDestination()

    for address in ipv4_values:
        if not isinstance(address, IPv4Address) or not _is_ipv4_safe(address):
            definitive_unsafe = True
            break

    for address in ipv6_values:
        if not isinstance(address, IPv6Address) or not _is_ipv6_safe(address):
            definitive_unsafe = True
            break

    if definitive_unsafe:
        return UnsafeDestination()
    if temporary_failure:
        return TemporaryInfrastructureFailure()

    if not ipv4_values and not ipv6_values:
        return UnsafeDestination()

    safe_ipv4: list[IPv4Address] = []
    safe_ipv6: list[IPv6Address] = []

    for address in ipv4_values:
        if not isinstance(address, IPv4Address):
            return UnsafeDestination()
        if not _is_ipv4_safe(address):
            return UnsafeDestination()
        safe_ipv4.append(address)

    for address in ipv6_values:
        if not isinstance(address, IPv6Address):
            return UnsafeDestination()
        if not _is_ipv6_safe(address):
            return UnsafeDestination()
        safe_ipv6.append(address)

    ipv4_snapshot = tuple(
        address
        for address in _deduplicate(tuple(safe_ipv4))
        if isinstance(address, IPv4Address)
    )
    ipv6_snapshot = tuple(
        address
        for address in _deduplicate(tuple(safe_ipv6))
        if isinstance(address, IPv6Address)
    )

    if not ipv4_snapshot and not ipv6_snapshot:
        return UnsafeDestination()

    return ValidatedAddressSnapshot(
        ipv4_addresses=ipv4_snapshot,
        ipv6_addresses=ipv6_snapshot,
    )
