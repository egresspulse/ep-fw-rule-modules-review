"""F1: a slow answer holds a call far past its deadline_seconds budget.

Lower-trust party: the firewall (or anything on the path that terminates TLS
with a certificate the CA bundle accepts). It controls the pace of its answer.
Control that should stop it: A.2.11 (every method returns before its budget
expires). `_read_bounded` checks the clock only after each 64 KiB read, and
one read of `http.client` keeps reading until it has 64 KiB or the declared
length; the socket timeout bounds each single receive, not the whole read.
The header lines are read the same way before `_read_bounded` is reached.
"""

import time

import pytest

from conftest import TlsServer, make_context

from palo_alto_panos import PaloAltoPanosAdapter

DEADLINE = 1.0
DRIP_BYTES = 24
DRIP_PAUSE = 0.25  # below the socket timeout, so no single receive times out


def _drip_body(conn, head):
    conn.sendall(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        + f"Content-Length: {DRIP_BYTES}\r\nConnection: close\r\n\r\n".encode()
    )
    for _ in range(DRIP_BYTES):
        time.sleep(DRIP_PAUSE)
        conn.sendall(b" ")


def _drip_header(conn, head):
    conn.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
    for _ in range(DRIP_BYTES):
        time.sleep(DRIP_PAUSE)
        conn.sendall(b"a")
    conn.sendall(b"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")


@pytest.mark.parametrize("handler", [_drip_body, _drip_header], ids=["body", "header"])
def test_slow_answer_outlives_the_deadline(pki, handler):
    server = TlsServer(pki, handler)
    try:
        ctx = make_context(
            mgmt_url=f"https://127.0.0.1:{server.port}",
            ca_pem=pki["ca_pem"],
            deadline_seconds=DEADLINE,
        )
        started = time.monotonic()
        result = PaloAltoPanosAdapter().health_check(ctx)
        elapsed = time.monotonic() - started
    finally:
        server.close()
    print(
        f"deadline_seconds={DEADLINE} elapsed={elapsed:.2f}s "
        f"error_class={result.error_class} detail={result.error_detail!r}"
    )
    # The budget was 1 second; the call took about DRIP_BYTES * DRIP_PAUSE.
    assert elapsed > 4 * DEADLINE
