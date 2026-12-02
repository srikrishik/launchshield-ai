import math
import select
import socket
import ssl
import time
from collections.abc import Callable, Sequence
from ipaddress import IPv4Address, IPv6Address, ip_address

from app.targets.network_safety import (
    ValidatedAddressSnapshot,
    _is_ipv4_safe,
    _is_ipv6_safe,
)
from app.targets.schemas import normalize_project_hostname
from app.targets.verification_contracts import (
    MAX_HTTP_VERIFICATION_RESPONSE_BYTES,
    PinnedHttpResponse,
)


PINNED_HTTPS_PORT = 443
PINNED_HTTP_PATH = b"/.well-known/launchshield-verification"
PINNED_HTTP_CONNECT_TIMEOUT = 3.0
PINNED_HTTP_READ_TIMEOUT = 5.0
PINNED_HTTP_TOTAL_DEADLINE = 10.0
MAX_HTTP_HEADER_BYTES = 8192
MAX_CONTENT_LENGTH_DIGITS = 20
MAX_CONNECTION_ATTEMPTS = 3

HTTP_TOKEN_CHARS = frozenset(
    b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)
PROHIBITED_TRAILER_FIELDS = frozenset(
    {
        "authorization",
        "connection",
        "content-length",
        "content-range",
        "cookie",
        "host",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "range",
        "set-cookie",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "www-authenticate",
    }
)


def _parse_header_field(line: bytes) -> tuple[str, str]:
    if not line or line.startswith((b" ", b"\t")):
        raise PinnedHttpsResponseError()
    if b":" not in line:
        raise PinnedHttpsResponseError()
    name, value = line.split(b":", 1)
    if not name:
        raise PinnedHttpsResponseError()
    if any(byte not in HTTP_TOKEN_CHARS for byte in name):
        raise PinnedHttpsResponseError()

    value = value.strip(b" \t")
    for byte in value:
        if byte == 9:
            continue
        if byte < 32 or byte == 127:
            raise PinnedHttpsResponseError()
    try:
        name_text = name.decode("ascii").lower()
        value_text = value.decode("ascii")
    except UnicodeDecodeError:
        raise PinnedHttpsResponseError() from None
    return name_text, value_text


class PinnedHttpsError(Exception):
    safe_message = "HTTPS verification request could not be completed."

    def __init__(self) -> None:
        super().__init__(self.safe_message)


class PinnedHttpsPeerMismatchError(PinnedHttpsError):
    safe_message = "HTTPS verification peer could not be verified."


class PinnedHttpsTimeoutError(PinnedHttpsError):
    safe_message = "HTTPS verification request timed out."


class PinnedHttpsSnapshotError(PinnedHttpsError):
    safe_message = "HTTPS verification address snapshot is invalid."


class PinnedHttpsResponseError(PinnedHttpsError):
    safe_message = "HTTPS verification response was invalid."


class PinnedHttpsTransportError(PinnedHttpsError):
    safe_message = "HTTPS verification transport is unavailable."


class _MalformedResponseError(Exception):
    pass


class _TemporaryTransportError(Exception):
    pass


class _SocketReader:
    def __init__(
        self,
        socket_object,
        *,
        read_timeout: float,
        deadline: float,
        clock: Callable[[], float],
    ) -> None:
        self.socket = socket_object
        self.read_timeout = read_timeout
        self.deadline = deadline
        self.clock = clock
        self.buffer = bytearray()

    def _remaining(self) -> float:
        remaining = self.deadline - self.clock()
        if remaining <= 0:
            raise _TemporaryTransportError()
        return remaining

    def _recv(self, size: int) -> bytes:
        remaining = self._remaining()
        self.socket.settimeout(min(self.read_timeout, remaining))
        try:
            data = self.socket.recv(size)
        except (socket.timeout, TimeoutError):
            raise _TemporaryTransportError() from None
        except ssl.SSLCertVerificationError:
            raise PinnedHttpsTransportError() from None
        except ssl.SSLWantReadError:
            raise _TemporaryTransportError() from None
        except ssl.SSLWantWriteError:
            raise _TemporaryTransportError() from None
        except ssl.SSLError:
            raise _TemporaryTransportError() from None
        except OSError:
            raise _TemporaryTransportError() from None
        if not data:
            raise _MalformedResponseError()
        return data

    def read_until(self, separator: bytes, limit: int) -> bytes:
        while True:
            index = self.buffer.find(separator)
            if index >= 0:
                end = index + len(separator)
                if end > limit:
                    raise _MalformedResponseError()
                result = bytes(self.buffer[:end])
                del self.buffer[:end]
                return result
            if len(self.buffer) > limit:
                raise _MalformedResponseError()
            chunk = self._recv(1)
            self.buffer.extend(chunk)

    def read_line(self, limit: int) -> bytes:
        result = self.read_until(b"\r\n", limit)
        return result[:-2]

    def read_exact(self, size: int) -> bytes:
        if size < 0 or size > MAX_HTTP_VERIFICATION_RESPONSE_BYTES:
            raise _MalformedResponseError()
        result = bytearray()
        while len(result) < size:
            if self.buffer:
                take = min(size - len(result), len(self.buffer))
                result.extend(self.buffer[:take])
                del self.buffer[:take]
                continue
            remaining = size - len(result)
            chunk = self._recv(min(257, remaining))
            if len(chunk) > remaining:
                raise _MalformedResponseError()
            result.extend(chunk)
        return bytes(result)

    def read_close_delimited(self, limit: int) -> bytes:
        if limit < 0 or limit > MAX_HTTP_VERIFICATION_RESPONSE_BYTES:
            raise _MalformedResponseError()
        body = bytearray()
        if self.buffer:
            body.extend(self.buffer)
            self.buffer.clear()
        while len(body) <= limit:
            remaining = self.deadline - self.clock()
            if remaining <= 0:
                raise _TemporaryTransportError()
            self.socket.settimeout(min(self.read_timeout, remaining))
            try:
                chunk = self.socket.recv(min(257, limit + 1 - len(body)))
            except (socket.timeout, TimeoutError, ssl.SSLError, OSError):
                raise _TemporaryTransportError() from None
            if not chunk:
                break
            body.extend(chunk)
            if len(body) > limit:
                raise _MalformedResponseError()
        if len(body) > limit:
            raise _MalformedResponseError()
        return bytes(body)


class PinnedHttpsClient:
    """Direct, pinned HTTPS transport for the fixed verification endpoint."""

    def __init__(
        self,
        *,
        socket_factory: Callable[[int, int], object] = socket.socket,
        ssl_context_factory: Callable[[], ssl.SSLContext] = ssl.create_default_context,
        connect_timeout: float = PINNED_HTTP_CONNECT_TIMEOUT,
        read_timeout: float = PINNED_HTTP_READ_TIMEOUT,
        total_timeout: float = PINNED_HTTP_TOTAL_DEADLINE,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._validate_timeout("connect timeout", connect_timeout, 3.0)
        self._validate_timeout("read timeout", read_timeout, 5.0)
        self._validate_timeout("total timeout", total_timeout, 10.0)

        self._socket_factory = socket_factory
        self._ssl_context_factory = ssl_context_factory
        self._connect_timeout = float(connect_timeout)
        self._read_timeout = float(read_timeout)
        self._total_timeout = float(total_timeout)
        self._clock = clock

    @staticmethod
    def _validate_timeout(name: str, value: object, maximum: float) -> None:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(float(value))
            or not 0 < float(value) <= maximum
        ):
            raise ValueError(f"Invalid {name}")

    @staticmethod
    def _remaining_deadline(deadline: float, clock: Callable[[], float]) -> float:
        remaining = deadline - clock()
        if remaining <= 0:
            raise _TemporaryTransportError()
        return remaining

    def _handshake_with_deadline(
        self,
        *,
        context: ssl.SSLContext,
        raw_socket,
        hostname: str,
        deadline: float,
    ):
        try:
            raw_socket.setblocking(False)
        except (AttributeError, OSError):
            raise PinnedHttpsTransportError() from None

        tls_socket = context.wrap_socket(
            raw_socket,
            server_hostname=hostname,
            do_handshake_on_connect=False,
        )

        try:
            while True:
                remaining = self._remaining_deadline(deadline, self._clock)
                try:
                    tls_socket.do_handshake()
                    self._remaining_deadline(deadline, self._clock)
                    break
                except ssl.SSLWantReadError:
                    readable, _, _ = select.select([tls_socket], [], [], remaining)
                    if not readable:
                        raise _TemporaryTransportError()
                except ssl.SSLWantWriteError:
                    _, writable, _ = select.select([], [tls_socket], [], remaining)
                    if not writable:
                        raise _TemporaryTransportError()
                except ssl.SSLCertVerificationError:
                    raise PinnedHttpsTransportError() from None
                except ssl.SSLError:
                    raise _TemporaryTransportError() from None
                except (socket.timeout, TimeoutError, OSError):
                    raise _TemporaryTransportError() from None

            tls_socket.setblocking(False)
            remaining = self._remaining_deadline(deadline, self._clock)
            tls_socket.settimeout(min(self._read_timeout, remaining))
            self._remaining_deadline(deadline, self._clock)
            return tls_socket
        except BaseException:
            try:
                tls_socket.close()
            except OSError:
                pass
            raise

    def fetch_verification_file(
        self,
        *,
        canonical_hostname: str,
        snapshot: ValidatedAddressSnapshot,
    ) -> PinnedHttpResponse:
        hostname = self._validate_hostname(canonical_hostname)
        addresses = self._validate_snapshot(snapshot)

        deadline = self._clock() + self._total_timeout
        last_temporary_error = False

        for attempt_number, selected_address in enumerate(addresses[:MAX_CONNECTION_ATTEMPTS]):
            if attempt_number >= MAX_CONNECTION_ATTEMPTS:
                break
            if self._clock() >= deadline:
                raise PinnedHttpsTimeoutError()

            raw_socket = None
            tls_socket = None
            try:
                family = socket.AF_INET if isinstance(selected_address, IPv4Address) else socket.AF_INET6
                raw_socket = self._socket_factory(family, socket.SOCK_STREAM)
                self._remaining_deadline(deadline, self._clock)
                raw_socket.settimeout(
                    min(self._connect_timeout, self._remaining_deadline(deadline, self._clock))
                )

                destination = (
                    (str(selected_address), PINNED_HTTPS_PORT)
                    if isinstance(selected_address, IPv4Address)
                    else (str(selected_address), PINNED_HTTPS_PORT, 0, 0)
                )
                self._remaining_deadline(deadline, self._clock)
                raw_socket.connect(destination)

                self._verify_peer(raw_socket, selected_address)

                context = self._ssl_context_factory()
                if getattr(context, "check_hostname", False) is not True:
                    raise PinnedHttpsTransportError()
                if getattr(context, "verify_mode", None) != ssl.CERT_REQUIRED:
                    raise PinnedHttpsTransportError()

                tls_socket = self._handshake_with_deadline(
                    context=context,
                    raw_socket=raw_socket,
                    hostname=hostname,
                    deadline=deadline,
                )

                self._verify_peer(tls_socket, selected_address)

                request = (
                    b"GET /.well-known/launchshield-verification HTTP/1.1\r\n"
                    + b"Host: " + hostname.encode("ascii") + b"\r\n"
                    + b"Accept-Encoding: identity\r\n"
                    + b"Connection: close\r\n"
                    + b"\r\n"
                )
                remaining = self._remaining_deadline(deadline, self._clock)
                tls_socket.settimeout(min(self._read_timeout, remaining))
                self._remaining_deadline(deadline, self._clock)
                tls_socket.sendall(request)

                reader = _SocketReader(
                    tls_socket,
                    read_timeout=self._read_timeout,
                    deadline=deadline,
                    clock=self._clock,
                )
                status_code, headers = self._read_headers(reader)
                body = self._read_body(reader, status_code, headers)
                return PinnedHttpResponse(status_code=status_code, body=body)

            except PinnedHttpsPeerMismatchError:
                raise
            except PinnedHttpsSnapshotError:
                raise
            except PinnedHttpsResponseError:
                raise
            except PinnedHttpsTransportError:
                raise
            except ssl.SSLCertVerificationError:
                raise PinnedHttpsTransportError() from None
            except ssl.SSLWantReadError:
                last_temporary_error = True
            except ssl.SSLWantWriteError:
                last_temporary_error = True
            except (socket.timeout, TimeoutError, ssl.SSLError, OSError):
                last_temporary_error = True
            except _TemporaryTransportError:
                last_temporary_error = True
            finally:
                if tls_socket is not None:
                    try:
                        tls_socket.close()
                    except OSError:
                        pass
                if raw_socket is not None:
                    try:
                        raw_socket.close()
                    except OSError:
                        pass

        if last_temporary_error:
            raise PinnedHttpsTimeoutError()
        raise PinnedHttpsTransportError()

    @staticmethod
    def _validate_hostname(canonical_hostname: str) -> str:
        if not isinstance(canonical_hostname, str):
            raise PinnedHttpsSnapshotError()
        normalized = normalize_project_hostname(canonical_hostname)
        if normalized != canonical_hostname:
            raise PinnedHttpsSnapshotError()
        return normalized

    @staticmethod
    def _validate_snapshot(snapshot: ValidatedAddressSnapshot) -> tuple[IPv4Address | IPv6Address, ...]:
        if not isinstance(snapshot, ValidatedAddressSnapshot):
            raise PinnedHttpsSnapshotError()
        if not isinstance(snapshot.ipv4_addresses, tuple) or not isinstance(snapshot.ipv6_addresses, tuple):
            raise PinnedHttpsSnapshotError()
        if not snapshot.ipv4_addresses and not snapshot.ipv6_addresses:
            raise PinnedHttpsSnapshotError()

        addresses: list[IPv4Address | IPv6Address] = []
        for address in snapshot.ipv4_addresses:
            if not isinstance(address, IPv4Address):
                raise PinnedHttpsSnapshotError()
            if not _is_ipv4_safe(address):
                raise PinnedHttpsSnapshotError()
            if address not in addresses:
                addresses.append(address)

        for address in snapshot.ipv6_addresses:
            if not isinstance(address, IPv6Address):
                raise PinnedHttpsSnapshotError()
            if getattr(address, "scope_id", None) is not None:
                raise PinnedHttpsSnapshotError()
            if not _is_ipv6_safe(address):
                raise PinnedHttpsSnapshotError()
            if address not in addresses:
                addresses.append(address)

        return tuple(addresses)

    @staticmethod
    def _verify_peer(socket_object, selected_address: IPv4Address | IPv6Address) -> None:
        try:
            peer = socket_object.getpeername()
        except (AttributeError, OSError):
            raise PinnedHttpsPeerMismatchError() from None
        peer_text = peer[0] if isinstance(peer, tuple) else None
        if not isinstance(peer_text, str):
            raise PinnedHttpsPeerMismatchError()
        try:
            peer_address = ip_address(peer_text)
        except ValueError:
            raise PinnedHttpsPeerMismatchError() from None
        if peer_address != selected_address:
            raise PinnedHttpsPeerMismatchError()

    def _read_headers(
        self,
        reader: _SocketReader,
    ) -> tuple[int, dict[str, list[str]]]:
        try:
            header_block = reader.read_until(b"\r\n\r\n", MAX_HTTP_HEADER_BYTES)
        except _MalformedResponseError:
            raise PinnedHttpsResponseError() from None

        lines = header_block[:-4].split(b"\r\n")
        if not lines:
            raise PinnedHttpsResponseError()
        try:
            status_line = lines[0].decode("ascii")
        except UnicodeDecodeError:
            raise PinnedHttpsResponseError() from None

        if any(ord(character) < 32 or ord(character) == 127 for character in status_line):
            raise PinnedHttpsResponseError()
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or parts[0] not in ("HTTP/1.1", "HTTP/1.0"):
            raise PinnedHttpsResponseError()
        status_text = parts[1]
        if len(status_text) != 3 or not status_text.isascii() or not status_text.isdigit():
            raise PinnedHttpsResponseError()
        try:
            status_code = int(status_text)
        except ValueError:
            raise PinnedHttpsResponseError() from None
        if status_code < 200 or status_code > 599:
            raise PinnedHttpsResponseError()

        headers: dict[str, list[str]] = {}
        for line in lines[1:]:
            name_text, value_text = _parse_header_field(line)
            headers.setdefault(name_text, []).append(value_text)

        return status_code, headers

    def _read_body(
        self,
        reader: _SocketReader,
        status_code: int,
        headers: dict[str, list[str]],
    ) -> bytes:
        encodings = headers.get("content-encoding", [])
        if len(encodings) > 1:
            raise PinnedHttpsResponseError()
        if encodings:
            if encodings[0].strip().lower() != "identity":
                raise PinnedHttpsResponseError()

        transfer_encodings = headers.get("transfer-encoding", [])
        content_lengths = headers.get("content-length", [])
        if transfer_encodings and content_lengths:
            raise PinnedHttpsResponseError()

        if transfer_encodings:
            if len(transfer_encodings) != 1:
                raise PinnedHttpsResponseError()
            if transfer_encodings[0].strip().lower() != "chunked":
                raise PinnedHttpsResponseError()
            return self._read_chunked(reader)

        if content_lengths:
            if len(content_lengths) != 1:
                raise PinnedHttpsResponseError()
            value = content_lengths[0].strip()
            if len(value) == 0 or len(value) > MAX_CONTENT_LENGTH_DIGITS:
                raise PinnedHttpsResponseError()
            if not value.isascii() or not value.isdigit():
                raise PinnedHttpsResponseError()
            try:
                length = int(value, 10)
            except (ValueError, OverflowError):
                raise PinnedHttpsResponseError() from None
            if length > MAX_HTTP_VERIFICATION_RESPONSE_BYTES:
                raise PinnedHttpsResponseError()
            if status_code in range(100, 200) or status_code in (204, 304):
                return b""
            try:
                return reader.read_exact(length)
            except _MalformedResponseError:
                raise PinnedHttpsResponseError() from None

        if status_code in range(100, 200) or status_code in (204, 304):
            return b""
        try:
            return reader.read_close_delimited(MAX_HTTP_VERIFICATION_RESPONSE_BYTES)
        except _MalformedResponseError:
            raise PinnedHttpsResponseError() from None

    def _read_chunked(self, reader: _SocketReader) -> bytes:
        body = bytearray()
        while True:
            try:
                line = reader.read_line(1024)
            except _MalformedResponseError:
                raise PinnedHttpsResponseError() from None
            if b";" in line:
                raise PinnedHttpsResponseError()
            if not line or len(line) > 16:
                raise PinnedHttpsResponseError()
            if any(character not in b"0123456789abcdefABCDEF" for character in line):
                raise PinnedHttpsResponseError()
            try:
                size = int(line, 16)
            except (ValueError, OverflowError):
                raise PinnedHttpsResponseError() from None
            if size == 0:
                try:
                    self._read_chunk_trailers(reader)
                except _MalformedResponseError:
                    raise PinnedHttpsResponseError() from None
                return bytes(body)
            if len(body) + size > MAX_HTTP_VERIFICATION_RESPONSE_BYTES:
                raise PinnedHttpsResponseError()
            try:
                body.extend(reader.read_exact(size))
                if reader.read_exact(2) != b"\r\n":
                    raise PinnedHttpsResponseError()
            except _MalformedResponseError:
                raise PinnedHttpsResponseError() from None

    def _read_chunk_trailers(self, reader: _SocketReader) -> None:
        trailer_limit = 8192
        received = 0
        while True:
            if trailer_limit - received <= 0:
                raise _MalformedResponseError()
            line = reader.read_line(trailer_limit - received)
            received += len(line) + 2
            if received > trailer_limit:
                raise _MalformedResponseError()
            if line == b"":
                return
            try:
                name_text, _value_text = _parse_header_field(line)
            except PinnedHttpsResponseError:
                raise _MalformedResponseError() from None
            if name_text in PROHIBITED_TRAILER_FIELDS:
                raise _MalformedResponseError()
