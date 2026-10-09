"""The real `urllib` wire against a TLS server on the loopback interface.

These tests prove the transport hardening (A.2.12, A.2.13) with real TLS
handshakes and without any other machine: the server runs in this process
on 127.0.0.1 and its certificate is made by the `openssl` command when the
tests start. The private key exists only in a temporary directory under the
module's own folder and is deleted when the tests end. Without an `openssl`
command the tests are skipped.

The server thread belongs to the test; the module itself starts no thread.
"""

from __future__ import annotations

import http.server
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Iterator, List, Tuple

import pytest

from palo_alto_panos.transport import UrllibWire, WireFailure, WireResponse

OPENSSL = shutil.which("openssl")
pytestmark = pytest.mark.skipif(OPENSSL is None, reason="no openssl command found")

SCRATCH_PARENT = Path(__file__).resolve().parents[2] / ".test-tmp"


def make_certificate(folder: Path, name: str) -> Tuple[Path, Path]:
    """Create a throwaway self-signed certificate for `localhost`."""
    key, cert = folder / f"{name}.key", folder / f"{name}.pem"
    subprocess.run(
        [
            str(OPENSSL),
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return key, cert


class Handler(http.server.BaseHTTPRequestHandler):
    """Answer `/redirect` with a 302 and everything else with JSON."""

    seen: List[str] = []

    def do_GET(self) -> None:
        """Serve one request and remember its path."""
        Handler.seen.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/followed")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b'{"@status":"success"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        """Keep the test output quiet."""


class Lab:
    """A loopback TLS server and the certificates around it."""

    def __init__(self, folder: Path, highest: ssl.TLSVersion) -> None:
        key, cert = make_certificate(folder, "server")
        _, other = make_certificate(folder, "other")
        self.ca_pem = cert.read_text(encoding="ascii")
        self.other_ca_pem = other.read_text(encoding="ascii")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.maximum_version = highest
        context.load_cert_chain(str(cert), str(key))
        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str, host: str = "localhost") -> str:
        """Return the URL of a path on the loopback server."""
        return f"https://{host}:{self.port}{path}"

    def stop(self) -> None:
        """Stop the server and wait for its thread."""
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def start_lab(highest: ssl.TLSVersion) -> Iterator[Lab]:
    """Run a loopback server for one test and clean up after it."""
    SCRATCH_PARENT.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=SCRATCH_PARENT))
    Handler.seen = []
    lab = Lab(folder, highest)
    try:
        yield lab
    finally:
        lab.stop()
        shutil.rmtree(folder, ignore_errors=True)
        if not any(SCRATCH_PARENT.iterdir()):
            SCRATCH_PARENT.rmdir()


@pytest.fixture()
def lab() -> Iterator[Lab]:
    """A loopback server that speaks TLS 1.3."""
    yield from start_lab(ssl.TLSVersion.TLSv1_3)


@pytest.fixture()
def old_lab() -> Iterator[Lab]:
    """A loopback server that speaks nothing newer than TLS 1.2."""
    yield from start_lab(ssl.TLSVersion.TLSv1_2)


def test_supplied_ca_bundle_verifies_the_server(lab: Lab) -> None:
    """A.2.12: with the right bundle the request succeeds over TLS 1.3."""
    outcome = UrllibWire(lab.ca_pem).send(lab.url("/ok"), "GET", {}, None, 5.0)
    assert isinstance(outcome, WireResponse)
    assert outcome.status == 200
    assert outcome.body == b'{"@status":"success"}'


def test_wrong_ca_bundle_is_a_tls_failure(lab: Lab) -> None:
    """P12: a certificate that does not chain to the bundle is refused."""
    outcome = UrllibWire(lab.other_ca_pem).send(lab.url("/ok"), "GET", {}, None, 5.0)
    assert isinstance(outcome, WireFailure)
    assert outcome.kind == "tls"
    assert Handler.seen == []


def test_host_name_is_checked_against_the_certificate(lab: Lab) -> None:
    """A.2.12: the right bundle does not excuse the wrong host name."""
    url = lab.url("/ok", host="127.0.0.1")
    outcome = UrllibWire(lab.ca_pem).send(url, "GET", {}, None, 5.0)
    assert isinstance(outcome, WireFailure)
    assert outcome.kind == "tls"
    assert Handler.seen == []


def test_redirect_is_not_followed(lab: Lab) -> None:
    """A.2.13: the 302 comes back as an answer; the target is never asked."""
    outcome = UrllibWire(lab.ca_pem).send(lab.url("/redirect"), "GET", {}, None, 5.0)
    assert isinstance(outcome, WireResponse)
    assert outcome.status == 302
    assert outcome.headers["location"] == "/followed"
    assert Handler.seen == ["/redirect"]


def test_proxy_settings_of_the_environment_are_ignored(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A.2.13: a proxy in the environment that leads nowhere changes nothing."""
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    outcome = UrllibWire(lab.ca_pem).send(lab.url("/ok"), "GET", {}, None, 5.0)
    assert isinstance(outcome, WireResponse)
    assert outcome.status == 200


def test_closed_port_is_unreachable_and_provably_unsent(lab: Lab) -> None:
    """P12: a refused connection is UNREACHABLE and carried nothing."""
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    outcome = UrllibWire(lab.ca_pem).send(
        f"https://localhost:{port}/ok", "GET", {}, None, 5.0
    )
    assert isinstance(outcome, WireFailure)
    assert (outcome.kind, outcome.sent) == ("unreachable", False)


def test_default_floor_refuses_a_server_limited_to_tls_1_2(old_lab: Lab) -> None:
    """The house floor: no TLS 1.2 unless the context asks for it."""
    outcome = UrllibWire(old_lab.ca_pem).send(old_lab.url("/ok"), "GET", {}, None, 5.0)
    assert isinstance(outcome, WireFailure)
    assert outcome.kind == "tls"
    assert Handler.seen == []


def test_lowered_floor_reaches_a_server_limited_to_tls_1_2(old_lab: Lab) -> None:
    """`tls_min_version: 1.2` still verifies and uses an AEAD suite."""
    wire = UrllibWire(old_lab.ca_pem, "1.2")
    outcome = wire.send(old_lab.url("/ok"), "GET", {}, None, 5.0)
    assert isinstance(outcome, WireResponse)
    assert outcome.status == 200
