import socket
import ssl
from ipaddress import IPv4Address, IPv6Address

import pytest

from app.targets.network_safety import ValidatedAddressSnapshot
from app.targets.pinned_http import (
    _SocketReader,
    PinnedHttpsClient,
    PinnedHttpsPeerMismatchError,
    PinnedHttpsResponseError,
    PinnedHttpsSnapshotError,
    PinnedHttpsTimeoutError,
)
from app.targets.verification_contracts import MAX_HTTP_VERIFICATION_RESPONSE_BYTES


class FakeRawSocket:
    def __init__(
        self,
        *,
        family: int,
        peer: str,
        connect_error: BaseException | None = None,
    ) -> None:
        self.family = family
        self.peer = peer
        self.connect_error = connect_error
        self.destination = None
        self.timeout = None
        self.closed = False
        self.sent = b""

    def settimeout(self, value) -> None:
        self.timeout = value

    def setblocking(self, mode: bool) -> None:
        return None

    def connect(self, destination) -> None:
        self.destination = destination
        if self.connect_error is not None:
            raise self.connect_error

    def getpeername(self):
        if ":" in self.peer:
            return (self.peer, 443, 0, 0)
        return (self.peer, 443)

    def sendall(self, data: bytes) -> None:
        self.sent = data

    def close(self) -> None:
        self.closed = True


class FakeTlsSocket:
    def __init__(
        self,
        *,
        peer: str,
        response: bytes = b"",
        recv_error: BaseException | None = None,
    ) -> None:
        self.peer = peer
        self.response = response
        self.recv_error = recv_error
        self.timeout = None
        self.sent = b""
        self.closed = False
        self.recv_calls: list[int] = []
        self.recv_bytes: list[bytes] = []

    def settimeout(self, value) -> None:
        self.timeout = value

    def setblocking(self, mode: bool) -> None:
        return None

    def do_handshake(self) -> None:
        return None

    def getpeername(self):
        if ":" in self.peer:
            return (self.peer, 443, 0, 0)
        return (self.peer, 443)

    def sendall(self, data: bytes) -> None:
        self.sent = data

    def do_handshake(self) -> None:
        return None

    def setblocking(self, mode: bool) -> None:
        return None

    def fileno(self) -> int:
        return -1

    def recv(self, size: int) -> bytes:
        if self.recv_error is not None:
            raise self.recv_error
        if not self.response:
            return b""
        self.recv_calls.append(size)
        data = self.response[:size]
        self.recv_bytes.append(data)
        self.response = self.response[size:]
        return data

    def close(self) -> None:
        self.closed = True


class FakeSslContext:
    def __init__(self) -> None:
        self.check_hostname = True
        self.verify_mode = ssl.CERT_REQUIRED
        self.wraps = []
        self.tls_socket = None

    def wrap_socket(self, raw_socket, *, server_hostname: str, do_handshake_on_connect: bool):
        self.wraps.append((server_hostname, do_handshake_on_connect))
        assert do_handshake_on_connect is False
        assert self.tls_socket is not None
        if hasattr(self.tls_socket, "do_handshake"):
            return self.tls_socket
        self.tls_socket.do_handshake = lambda: None
        self.tls_socket.setblocking = lambda mode: None
        return self.tls_socket


def http_response(*, status: int = 200, body: bytes = b"proof", headers: str = "") -> bytes:
    reason = "OK" if status == 200 else "Redirect"
    framing = f"Content-Length: {len(body)}\r\n" if body or status not in (204,) else ""
    return f"HTTP/1.1 {status} {reason}\r\n{framing}{headers}\r\n".encode("ascii") + body


def test_ipv4_pinned_destination_and_fixed_request() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(peer="1.1.1.1", response=http_response(body=b"proof"))
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )
    snapshot = ValidatedAddressSnapshot(
        ipv4_addresses=(IPv4Address("1.1.1.1"),),
        ipv6_addresses=(),
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=snapshot,
    )

    assert result.status_code == 200
    assert result.body == b"proof"
    assert raw.family == socket.AF_INET
    assert raw.destination == ("1.1.1.1", 443)
    assert context.wraps == [("example.com", False)]
    assert b"GET /.well-known/launchshield-verification HTTP/1.1\r\n" in tls.sent
    assert b"Host: example.com\r\n" in tls.sent
    assert b"Accept-Encoding: identity\r\n" in tls.sent
    assert b"Connection: close\r\n" in tls.sent
    assert raw.closed is True
    assert tls.closed is True


def test_ipv6_pinned_destination_tuple() -> None:
    raw = FakeRawSocket(family=socket.AF_INET6, peer="2606:4700:4700::1111")
    tls = FakeTlsSocket(peer="2606:4700:4700::1111", response=http_response(body=b"ok"))
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )
    snapshot = ValidatedAddressSnapshot(
        ipv4_addresses=(),
        ipv6_addresses=(IPv6Address("2606:4700:4700::1111"),),
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=snapshot,
    )

    assert result.body == b"ok"
    assert raw.family == socket.AF_INET6
    assert raw.destination == ("2606:4700:4700::1111", 443, 0, 0)


def test_peer_mismatch_before_tls_is_not_retried() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="10.0.0.1")
    context = FakeSslContext()

    socket_calls = 0

    def socket_factory(family, kind):
        nonlocal socket_calls
        socket_calls += 1
        return raw

    client = PinnedHttpsClient(
        socket_factory=socket_factory,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsPeerMismatchError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )

    assert socket_calls == 1
    assert raw.closed is True


def test_peer_mismatch_after_tls_is_not_retried() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(peer="10.0.0.1", response=http_response())
    context = FakeSslContext()
    context.tls_socket = tls

    socket_calls = 0

    def socket_factory(family, kind):
        nonlocal socket_calls
        socket_calls += 1
        return raw

    client = PinnedHttpsClient(
        socket_factory=socket_factory,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsPeerMismatchError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )

    assert socket_calls == 1
    assert raw.closed is True
    assert tls.closed is True


def test_redirect_is_returned_without_second_connection() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=b"HTTP/1.1 302 Redirect\r\nLocation: https://redirect.example/\r\nContent-Length: 0\r\n\r\n",
    )
    context = FakeSslContext()
    context.tls_socket = tls

    socket_calls = 0

    def socket_factory(family, kind):
        nonlocal socket_calls
        socket_calls += 1
        return raw

    client = PinnedHttpsClient(
        socket_factory=socket_factory,
        ssl_context_factory=lambda: context,
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=ValidatedAddressSnapshot(
            ipv4_addresses=(IPv4Address("1.1.1.1"),),
            ipv6_addresses=(),
        ),
    )

    assert result.status_code == 302
    assert result.body == b""
    assert socket_calls == 1


def test_exactly_256_bytes_is_accepted() -> None:
    body = b"x" * MAX_HTTP_VERIFICATION_RESPONSE_BYTES
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(peer="1.1.1.1", response=http_response(body=body))
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=ValidatedAddressSnapshot(
            ipv4_addresses=(IPv4Address("1.1.1.1"),),
            ipv6_addresses=(),
        ),
    )

    assert len(result.body) == 256


def test_257_byte_body_is_rejected() -> None:
    body = b"x" * (MAX_HTTP_VERIFICATION_RESPONSE_BYTES + 1)
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(peer="1.1.1.1", response=http_response(body=body))
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


@pytest.mark.parametrize(
    "headers",
    [
        "Content-Encoding: gzip\r\n",
        "Content-Encoding: br\r\n",
        "Content-Encoding: unknown\r\n",
    ],
)
def test_unexpected_content_encoding_is_rejected(headers: str) -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=http_response(body=b"proof", headers=headers),
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


def test_identity_encoding_is_accepted() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=http_response(body=b"proof", headers="Content-Encoding: identity\r\n"),
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=ValidatedAddressSnapshot(
            ipv4_addresses=(IPv4Address("1.1.1.1"),),
            ipv6_addresses=(),
        ),
    )

    assert result.body == b"proof"


def test_chunked_response_is_bounded() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"5\r\nproof\r\n0\r\n\r\n"
        ),
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=ValidatedAddressSnapshot(
            ipv4_addresses=(IPv4Address("1.1.1.1"),),
            ipv6_addresses=(),
        ),
    )

    assert result.body == b"proof"


def test_malformed_framing_is_rejected() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n",
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


def test_empty_snapshot_is_rejected() -> None:
    client = PinnedHttpsClient()

    with pytest.raises(PinnedHttpsSnapshotError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(ipv4_addresses=(), ipv6_addresses=()),
        )


def test_invalid_timeout_configuration_is_rejected() -> None:
    with pytest.raises(ValueError):
        PinnedHttpsClient(connect_timeout=0)
    with pytest.raises(ValueError):
        PinnedHttpsClient(read_timeout=6)
    with pytest.raises(ValueError):
        PinnedHttpsClient(total_timeout=11)


def test_proxy_environment_is_not_used(monkeypatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8080")
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:1080")

    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(peer="1.1.1.1", response=http_response(body=b"proof"))
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=ValidatedAddressSnapshot(
            ipv4_addresses=(IPv4Address("1.1.1.1"),),
            ipv6_addresses=(),
        ),
    )

    assert result.body == b"proof"
    assert raw.destination == ("1.1.1.1", 443)


def test_connect_timeout_retries_up_to_three_attempts() -> None:
    created = []

    def socket_factory(family, kind):
        raw = FakeRawSocket(
            family=family,
            peer="1.1.1.1",
            connect_error=socket.timeout(),
        )
        created.append(raw)
        return raw

    client = PinnedHttpsClient(
        socket_factory=socket_factory,
        ssl_context_factory=lambda: FakeSslContext(),
    )

    with pytest.raises(PinnedHttpsTimeoutError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(
                    IPv4Address("1.1.1.1"),
                    IPv4Address("1.0.0.1"),
                ),
                ipv6_addresses=(),
            ),
        )

    assert len(created) == 2


def test_extremely_long_content_length_is_rejected() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: " + b"9" * 30 + b"\r\n\r\n"
        ),
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


@pytest.mark.parametrize(
    "header",
    [
        b"Bad(Name): value\r\n",
        b"Bad@Name: value\r\n",
        b"Bad Name: value\r\n",
    ],
)
def test_invalid_header_name_is_rejected(header: bytes) -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=b"HTTP/1.1 200 OK\r\n" + header + b"\r\n",
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


@pytest.mark.parametrize(
    "header",
    [
        b" X-Folded: value\r\n",
        b"\tX-Folded: value\r\n",
    ],
)
def test_folded_header_is_rejected(header: bytes) -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=b"HTTP/1.1 200 OK\r\n" + header + b"\r\n",
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


@pytest.mark.parametrize("control", [b"\x00", b"\x01", b"\x0b", b"\x7f"])
def test_control_character_in_header_value_is_rejected(control: bytes) -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=b"HTTP/1.1 200 OK\r\nX-Test: bad" + control + b"value\r\n\r\n",
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


@pytest.mark.parametrize("trailer", [b"X-Good: value", b"Content-Length: 5", b"Transfer-Encoding: chunked", b"Bad(Name): value"])
def test_malformed_or_prohibited_trailer_is_rejected(trailer: bytes) -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"5\r\nproof\r\n0\r\n" + trailer + b"\r\n\r\n"
        ),
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    if trailer.startswith(b"X-Good:"):
        result = client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )
        assert result.body == b"proof"
    else:
        with pytest.raises(PinnedHttpsResponseError):
            client.fetch_verification_file(
                canonical_hostname="example.com",
                snapshot=ValidatedAddressSnapshot(
                    ipv4_addresses=(IPv4Address("1.1.1.1"),),
                    ipv6_addresses=(),
                ),
            )


def test_handshake_reuses_absolute_deadline(monkeypatch) -> None:
    now = [100.0]

    class DeadlineTlsSocket(FakeTlsSocket):
        def do_handshake(self) -> None:
            now[0] += 11.0
            raise ssl.SSLWantReadError()

    tls = DeadlineTlsSocket(peer="1.1.1.1")
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    context = FakeSslContext()
    context.tls_socket = tls

    monkeypatch.setattr(
        "app.targets.pinned_http.select.select",
        lambda reads, writes, errors, timeout: (reads, [], []),
    )

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
        clock=lambda: now[0],
    )

    with pytest.raises(PinnedHttpsTimeoutError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


def test_deadline_expiring_after_socket_creation_prevents_connect() -> None:
    now = [100.0]
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")

    def create_socket(family, kind):
        now[0] += 11.0
        return raw

    client = PinnedHttpsClient(
        socket_factory=create_socket,
        clock=lambda: now[0],
    )

    with pytest.raises(PinnedHttpsTimeoutError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )

    assert raw.destination is None
    assert raw.closed


def test_deadline_expiring_before_request_prevents_send() -> None:
    now = [100.0]
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(peer="1.1.1.1")
    context = FakeSslContext()
    context.tls_socket = tls
    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
        clock=lambda: now[0],
    )

    def expire_after_tls_peer_check(sock, selected_address) -> None:
        if sock is tls:
            now[0] += 11.0

    client._verify_peer = expire_after_tls_peer_check

    with pytest.raises(PinnedHttpsTimeoutError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )

    assert tls.sent == b""
    assert tls.closed


def test_deadline_expiring_after_successful_handshake_is_rejected() -> None:
    now = [100.0]

    class ExpiredAfterHandshakeSocket(FakeTlsSocket):
        def do_handshake(self) -> None:
            now[0] += 11.0

    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = ExpiredAfterHandshakeSocket(peer="1.1.1.1")
    context = FakeSslContext()
    context.tls_socket = tls
    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
        clock=lambda: now[0],
    )

    with pytest.raises(PinnedHttpsTimeoutError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )

    assert tls.sent == b""
    assert tls.closed


def test_header_reader_stops_at_header_terminator_before_body() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 4\r\n"
            b"\r\n"
            b"proo"
        ),
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=ValidatedAddressSnapshot(
            ipv4_addresses=(IPv4Address("1.1.1.1"),),
            ipv6_addresses=(),
        ),
    )

    assert result.body == b"proo"
    assert tls.recv_calls
    assert sum(tls.recv_calls) >= len(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
    assert not tls.recv_bytes or all(chunk != b"proo" for chunk in tls.recv_bytes[:-1])


def test_body_is_not_pulled_past_header_terminator_into_header_buffer() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 4\r\n"
            b"\r\n"
            b"test"
        ),
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    result = client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=ValidatedAddressSnapshot(
            ipv4_addresses=(IPv4Address("1.1.1.1"),),
            ipv6_addresses=(),
        ),
    )

    assert result.body == b"test"

    boundary_tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 4\r\n"
            b"\r\n"
            b"test"
        ),
    )
    reader = _SocketReader(
        boundary_tls,
        read_timeout=5.0,
        deadline=110.0,
        clock=lambda: 100.0,
    )
    header_block = reader.read_until(b"\r\n\r\n", 8192)

    assert header_block == (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 4\r\n"
        b"\r\n"
    )
    assert bytes(reader.buffer) == b""
    assert boundary_tls.response == b"test"


def test_header_size_limit_is_enforced() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=b"HTTP/1.1 200 OK\r\nX: " + b"x" * 9000 + b"\r\n\r\n",
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


def test_read_timeout_retries_temporary_failure() -> None:
    created_tls = []

    tls_peers = iter(("1.1.1.1", "1.0.0.1"))

    class TimeoutContext(FakeSslContext):
        def wrap_socket(self, raw_socket, *, server_hostname: str, do_handshake_on_connect: bool):
            tls = FakeTlsSocket(peer=next(tls_peers), recv_error=socket.timeout())
            created_tls.append(tls)
            return tls

    raw_sockets = []

    peers = iter(("1.1.1.1", "1.0.0.1"))

    def socket_factory(family, kind):
        peer = next(peers)
        raw = FakeRawSocket(family=family, peer=peer)
        raw_sockets.append(raw)
        return raw

    client = PinnedHttpsClient(
        socket_factory=socket_factory,
        ssl_context_factory=TimeoutContext,
    )

    with pytest.raises(PinnedHttpsTimeoutError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(
                    IPv4Address("1.1.1.1"),
                    IPv4Address("1.0.0.1"),
                ),
                ipv6_addresses=(),
            ),
        )

    assert len(created_tls) == 2
    assert all(raw.closed for raw in raw_sockets)
    assert all(tls.closed for tls in created_tls)


def test_maximum_three_connection_attempts() -> None:
    created = []

    def socket_factory(family, kind):
        raw = FakeRawSocket(
            family=family,
            peer="1.1.1.1",
            connect_error=socket.timeout(),
        )
        created.append(raw)
        return raw

    client = PinnedHttpsClient(
        socket_factory=socket_factory,
        ssl_context_factory=lambda: FakeSslContext(),
    )

    with pytest.raises(PinnedHttpsTimeoutError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(
                    IPv4Address("1.1.1.1"),
                    IPv4Address("1.0.0.1"),
                    IPv4Address("1.0.0.2"),
                ),
                ipv6_addresses=(),
            ),
        )

    assert len(created) == 3


def test_conflicting_framing_is_rejected() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 5\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nproof\r\n0\r\n\r\n"
        ),
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


def test_malformed_chunk_is_rejected() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(
        peer="1.1.1.1",
        response=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n",
    )
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    with pytest.raises(PinnedHttpsResponseError):
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )


def test_unsafe_scoped_and_malformed_snapshot_rejected() -> None:
    client = PinnedHttpsClient()

    scoped = ValidatedAddressSnapshot(
        ipv4_addresses=(),
        ipv6_addresses=(IPv6Address("fe80::1"),),
    )
    with pytest.raises(Exception) as scoped_error:
        client.fetch_verification_file(canonical_hostname="example.com", snapshot=scoped)
    assert "fe80" not in repr(scoped_error.value)

    unsafe = ValidatedAddressSnapshot(
        ipv4_addresses=(IPv4Address("10.0.0.1"),),
        ipv6_addresses=(),
    )
    with pytest.raises(Exception) as unsafe_error:
        client.fetch_verification_file(canonical_hostname="example.com", snapshot=unsafe)
    assert "10.0.0.1" not in repr(unsafe_error.value)

    with pytest.raises(Exception) as malformed_error:
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=object(),
        )
    assert "object" not in repr(malformed_error.value)


def test_tls_context_requires_verification(monkeypatch) -> None:
    class InsecureContext:
        check_hostname = False
        verify_mode = ssl.CERT_NONE

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: FakeRawSocket(family=family, peer="1.1.1.1"),
        ssl_context_factory=lambda: InsecureContext(),
    )

    with pytest.raises(Exception) as error:
        client.fetch_verification_file(
            canonical_hostname="example.com",
            snapshot=ValidatedAddressSnapshot(
                ipv4_addresses=(IPv4Address("1.1.1.1"),),
                ipv6_addresses=(),
            ),
        )

    assert "CERT_NONE" not in repr(error.value)


def test_no_dns_or_hostname_socket_destination() -> None:
    raw = FakeRawSocket(family=socket.AF_INET, peer="1.1.1.1")
    tls = FakeTlsSocket(peer="1.1.1.1", response=http_response(body=b"proof"))
    context = FakeSslContext()
    context.tls_socket = tls

    client = PinnedHttpsClient(
        socket_factory=lambda family, kind: raw,
        ssl_context_factory=lambda: context,
    )

    client.fetch_verification_file(
        canonical_hostname="example.com",
        snapshot=ValidatedAddressSnapshot(
            ipv4_addresses=(IPv4Address("1.1.1.1"),),
            ipv6_addresses=(),
        ),
    )

    assert raw.destination == ("1.1.1.1", 443)
    assert "example.com" not in str(raw.destination)


def test_safe_errors_do_not_expose_sensitive_values() -> None:
    error = PinnedHttpsPeerMismatchError()

    assert "1.1.1.1" not in repr(error)
    assert "example.com" not in str(error)
