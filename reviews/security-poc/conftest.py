"""Shared helpers for the security proof tests.

The tests import the module under review from palo_alto_panos/src. Every
value is a dummy. Network use is limited to TLS servers that these helpers
start on 127.0.0.1; nothing else is contacted.
"""

import shutil
import socket
import ssl
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable, List, Optional

import pytest

# Write no bytecode next to the module under review.
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "palo_alto_panos" / "src"))

from palo_alto_panos.contract import Context, Credentials  # noqa: E402
from palo_alto_panos.transport import WireFailure, WireResponse  # noqa: E402

DUMMY_KEY = "DUMMYKEYabcdefghijklmnopqrstuvwxyz0123456789"
DUMMY_PEM = "-----BEGIN CERTIFICATE-----\nZHVtbXk=\n-----END CERTIFICATE-----\n"


def make_context(
    mgmt_url: str = "https://192.0.2.10",
    ca_pem: str = DUMMY_PEM,
    credentials: Optional[Credentials] = None,
    deadline_seconds: float = 10.0,
    vendor_options: Optional[dict] = None,
) -> Context:
    """Return a connection context made of dummy values."""
    options = {"rest_version": "v11.1", "commit_admin": "ep-svc"}
    if vendor_options:
        options.update(vendor_options)
    return Context(
        vendor="palo_alto_panos",
        mgmt_url=mgmt_url,
        credentials=credentials or Credentials(kind="api_key", api_key=DUMMY_KEY),
        ca_pem=ca_pem,
        deadline_seconds=deadline_seconds,
        vendor_options=options,
    )


class FakeWire:
    """A wire that records each request and replays canned answers."""

    def __init__(self, answers: List[object]) -> None:
        self.answers = list(answers)
        self.sent: List[dict] = []

    def send(self, url, method, headers, body, timeout):
        self.sent.append(
            {"url": url, "method": method, "headers": dict(headers), "body": body}
        )
        if not self.answers:
            return WireFailure("unreachable", "no canned answer", False)
        return self.answers.pop(0)


def fake_factory(wire: FakeWire) -> Callable[[str, str], FakeWire]:
    """Return a wire factory that always hands out the given wire."""
    return lambda ca_pem, floor: wire


def json_answer(status: int, text: str) -> WireResponse:
    """Return a canned JSON answer."""
    return WireResponse(status, {"content-type": "application/json"}, text.encode())


def xml_answer(text: str, status: int = 200) -> WireResponse:
    """Return a canned XML answer."""
    return WireResponse(status, {"content-type": "application/xml"}, text.encode())


# ---------------------------------------------------------------------------
# Certificates and a loopback TLS server
# ---------------------------------------------------------------------------

_LEAF_EXT = """basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
"""


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    """Create a dummy CA and a server certificate for 127.0.0.1."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed")
    d = tmp_path_factory.mktemp("pki")

    def run(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=d)

    curve = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")
    run("req", "-x509", *curve, "-keyout", "ca.key", "-out", "ca.pem",
        "-days", "2", "-subj", "/CN=poc-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-new", *curve, "-keyout", "leaf.key", "-out", "leaf.csr",
        "-subj", "/CN=127.0.0.1")
    (d / "leaf.ext").write_text(_LEAF_EXT)
    run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "leaf.pem", "-days", "2",
        "-extfile", "leaf.ext")
    return {
        "ca_pem": (d / "ca.pem").read_text(),
        "cert": str(d / "leaf.pem"),
        "key": str(d / "leaf.key"),
    }


class TlsServer:
    """A one-thread TLS server on 127.0.0.1 that hands each connection over.

    `handler(conn, head)` receives the TLS socket and the request head.
    """

    def __init__(self, pki, handler, max_version=None) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pki["cert"], pki["key"])
        if max_version is not None:
            context.maximum_version = max_version
        self.context = context
        self.handler = handler
        self.versions: List[str] = []
        self.heads: List[bytes] = []
        self.connections = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                raw, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            self.connections += 1
            try:
                raw.settimeout(30)
                conn = self.context.wrap_socket(raw, server_side=True)
            except (ssl.SSLError, OSError):
                raw.close()
                continue
            try:
                self.versions.append(conn.version() or "")
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    head += chunk
                self.heads.append(head)
                self.handler(conn, head)
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        self.sock.close()
        self.thread.join(timeout=5)


class CountingListener:
    """A plain TCP listener on 127.0.0.1 that only counts connections."""

    def __init__(self) -> None:
        self.connections = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                raw, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            self.connections += 1
            raw.close()

    def close(self) -> None:
        self._stop.set()
        self.sock.close()
        self.thread.join(timeout=5)


def http_answer(status_line: str, body: bytes, extra: str = "") -> bytes:
    """Build a complete HTTP/1.1 answer."""
    return (
        f"HTTP/1.1 {status_line}\r\nContent-Length: {len(body)}\r\n"
        f"Connection: close\r\n{extra}\r\n"
    ).encode() + body
