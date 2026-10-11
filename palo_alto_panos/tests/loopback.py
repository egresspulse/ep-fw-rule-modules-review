"""Loopback TLS servers for the tests that need a real handshake.

Every server here listens on 127.0.0.1 only and lives in a thread of the test
process; the module under test itself starts no thread. Certificates are made
by the `openssl` command in a temporary folder under the module's own folder
and deleted afterwards; their private keys never leave that folder.

The `openssl` command is required. Without it these tests fail with a clear
message: a skipped test counts as a failed one (A.9.2).
"""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator, List, Optional, Tuple

SCRATCH_PARENT = Path(__file__).resolve().parents[1] / ".test-tmp"


def openssl_command() -> str:
    """Return the path of `openssl`, failing the test when there is none."""
    found = shutil.which("openssl")
    assert found is not None, "the loopback tests need the openssl command"
    return found


def make_certificate(
    folder: Path, name: str, host: str = "localhost"
) -> Tuple[Path, Path]:
    """Create a throwaway self-signed certificate for one host name."""
    key, cert = folder / f"{name}.key", folder / f"{name}.pem"
    subprocess.run(
        [
            openssl_command(),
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
            f"/CN={host}",
            "-addext",
            f"subjectAltName=DNS:{host}",
        ],
        check=True,
        capture_output=True,
    )
    return key, cert


def loopback_address() -> Tuple[int, Any]:
    """Return the family and socket address that `localhost` resolves to first.

    The module connects to the first address a name resolves to (OD-ADDR).
    A test server must therefore listen on that address, whichever family
    the machine prefers: Linux hosts usually answer 127.0.0.1 first, macOS
    answers ::1 first.
    """
    family, _, _, _, sockaddr = socket.getaddrinfo(
        "localhost", 0, type=socket.SOCK_STREAM
    )[0]
    return family, sockaddr


def bound_host(sockaddr: Any) -> str:
    """Return the address of `sockaddr` as a URL host (brackets for IPv6)."""
    address = str(sockaddr[0])
    return f"[{address}]" if ":" in address else address


def scratch_folder() -> Iterator[Path]:
    """Yield a fresh folder for key material and remove it afterwards."""
    SCRATCH_PARENT.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=SCRATCH_PARENT))
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        if SCRATCH_PARENT.exists() and not any(SCRATCH_PARENT.iterdir()):
            SCRATCH_PARENT.rmdir()


Behaviour = Callable[[socket.socket, "SlowTlsServer"], None]

# What a handler of the test server may meet when the client gives up.
_SERVER_FAULTS = (OSError, ssl.SSLError)


class SlowTlsServer:
    """A TLS 1.3 server on the loopback address that answers as slowly as told.

    `behaviour(raw_socket, server)` handles one accepted TCP connection; the
    helpers below build the usual slow answers. `stop` ends every handler
    within a fraction of a second.
    """

    def __init__(self, folder: Path, behaviour: Behaviour) -> None:
        """Make a certificate for `localhost` and start listening."""
        key, cert = make_certificate(folder, "slow")
        self.ca_pem = cert.read_text(encoding="ascii")
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(str(cert), str(key))
        self.behaviour = behaviour
        self.connections = 0
        self.requests: List[bytes] = []
        self.opened: List[ssl.SSLSocket] = []
        self.stopping = threading.Event()
        family, sockaddr = loopback_address()
        self.listener = socket.socket(family, socket.SOCK_STREAM)
        self.listener.bind(sockaddr)
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.address = str(self.listener.getsockname()[0])
        self.host = bound_host(self.listener.getsockname())
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def url(self, host: str = "localhost") -> str:
        """Return the base URL of the server."""
        return f"https://{host}:{self.port}"

    def _loop(self) -> None:
        """Accept connections until stopped; one handler at a time."""
        while not self.stopping.is_set():
            try:
                raw, _ = self.listener.accept()
            except OSError:
                continue
            self.connections += 1
            try:
                raw.settimeout(10)
                self.behaviour(raw, self)
            except _SERVER_FAULTS:
                pass
            finally:
                for opened in self.opened:
                    opened.close()
                self.opened.clear()
                raw.close()

    def wait(self, seconds: float) -> bool:
        """Sleep, but return True at once when the server is stopping."""
        return self.stopping.wait(seconds)

    def handshake(self, raw: socket.socket) -> Optional[ssl.SSLSocket]:
        """Complete the TLS handshake and read the request head."""
        tls = self.context.wrap_socket(raw, server_side=True)
        self.opened.append(tls)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = tls.recv(4096)
            if not chunk:
                return None
            head += chunk
        self.requests.append(head)
        return tls

    def stop(self) -> None:
        """Stop accepting and end the handler thread."""
        self.stopping.set()
        self.listener.close()
        self.thread.join(timeout=5)


def slow_handshake(raw: socket.socket, server: SlowTlsServer) -> None:
    """Accept the TCP connection, then wait before any TLS byte."""
    server.wait(5.0)


def drip_header(raw: socket.socket, server: SlowTlsServer) -> None:
    """Send the status line, then one header byte every 0.1 seconds."""
    tls = server.handshake(raw)
    if tls is None:
        return
    tls.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
    for _ in range(100):
        if server.wait(0.1):
            return
        tls.sendall(b"a")


def drip_body(raw: socket.socket, server: SlowTlsServer) -> None:
    """Send whole headers, then one body byte every 0.1 seconds."""
    tls = server.handshake(raw)
    if tls is None:
        return
    tls.sendall(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        b"Content-Length: 100\r\nConnection: close\r\n\r\n"
    )
    for _ in range(100):
        if server.wait(0.1):
            return
        tls.sendall(b" ")


def silent(raw: socket.socket, server: SlowTlsServer) -> None:
    """Read the request and never answer."""
    if server.handshake(raw) is not None:
        server.wait(5.0)


def timed(call: Callable[[], object]) -> Tuple[object, float]:
    """Run a call; return its result and the seconds it took."""
    started = time.monotonic()
    result = call()
    return result, time.monotonic() - started
