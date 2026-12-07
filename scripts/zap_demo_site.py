"""Local fixture used only by the opt-in passive ZAP demonstration."""

from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from time import monotonic
from types import MappingProxyType

LOOPBACK = "127.0.0.1"
PAGES = MappingProxyType({
    "/": b"<!doctype html><html lang='en'><title>Passive demo</title><p>LaunchShield demo</p></html>",
    "/about": b"<!doctype html><html lang='en'><title>About</title><p>Static demo page</p></html>",
})


class DemoSite(ThreadingHTTPServer):
    allow_reuse_address = False

    def __init__(self) -> None:
        super().__init__((LOOPBACK, 0), _DemoHandler)
        self._lock = Lock()
        self._requested: set[str] = set()
        self._served: set[str] = set()
        self._unexpected = False
        self._first_request_at: float | None = None

    @property
    def origin(self) -> str:
        return f"http://{LOOPBACK}:{self.server_port}"

    @property
    def urls(self) -> tuple[str, ...]:
        return tuple(self.origin + path for path in PAGES)

    def authorize(self, url: str) -> None:
        if url not in self.urls:
            raise ValueError("Only URLs from this run's project-owned demonstration site are permitted.")

    def request_state(self) -> tuple[int, bool]:
        with self._lock:
            return len(self._served), self._unexpected

    def first_request_at(self) -> float | None:
        with self._lock:
            return self._first_request_at

    def _reserve_page(self, path: str) -> bool:
        with self._lock:
            if path not in PAGES or path in self._requested:
                return False
            if self._first_request_at is None:
                self._first_request_at = monotonic()
            self._requested.add(path)
            return True

    def handle_error(self, request, client_address) -> None:
        with self._lock:
            self._unexpected = True


class _DemoHandler(BaseHTTPRequestHandler):
    server: DemoSite

    def setup(self) -> None:
        self.request.settimeout(2)
        super().setup()

    def log_message(self, format: str, *args: object) -> None:
        pass

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        with self.server._lock:
            self.server._unexpected = True
        super().send_error(code, "Request outside the demonstration scope")

    def do_GET(self) -> None:
        if (
            self.headers.get_all("Host") != [f"{LOOPBACK}:{self.server.server_port}"]
            or self.requestline.split()[1] != self.path
            or not self.server._reserve_page(self.path)
        ):
            self.send_error(404)
            return

        body = PAGES[self.path]
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        with self.server._lock:
            self.wfile.write(body)
            self.server._served.add(self.path)


@contextmanager
def open_demo_site() -> Iterator[DemoSite]:
    with DemoSite() as site:
        thread = Thread(target=site.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield site
        finally:
            site.shutdown()
            thread.join(timeout=2)
            if thread.is_alive():
                raise RuntimeError("The demonstration listener did not stop.")
