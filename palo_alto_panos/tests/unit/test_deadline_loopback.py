"""OD-DEADLINE: a slow firewall cannot hold a call past its deadline.

Security finding F1 and conformance finding 4: the pilot handed the whole
remaining budget to each blocking step and checked the clock only between
body chunks, so a peer that sent its header or its body one byte at a time
held a call six times past its deadline. These tests run a real TLS server on
the loopback address that is slow in each phase and measure the whole public method.

The deadline is a constructor argument of the adapter (default 30 seconds);
a context that carries `deadline_seconds` is VALIDATION.
"""

from __future__ import annotations

import inspect
import socket
from pathlib import Path
from typing import Any, Iterator, List, Tuple

import pytest
from loopback import (
    Behaviour,
    SlowTlsServer,
    drip_body,
    drip_header,
    scratch_folder,
    silent,
    slow_handshake,
    timed,
)
from support import FAKE_API_KEY, LoopbackAdapter, make_context

from palo_alto_panos import PaloAltoPanosAdapter, transport
from palo_alto_panos.contract import Context
from palo_alto_panos.transport import UrllibWire, WireFailure

DEADLINE = 1.0
SLOW_PHASES = [slow_handshake, drip_header, drip_body, silent]


@pytest.fixture()
def folder() -> Iterator[Path]:
    """A scratch folder for the server's certificate."""
    yield from scratch_folder()


def _serve(folder: Path, behaviour: Behaviour) -> SlowTlsServer:
    """Start a slow server."""
    return SlowTlsServer(folder, behaviour)


def _context(server: SlowTlsServer) -> Context:
    """A context that points at the loopback server."""
    return make_context(mgmt_url=server.url(), ca_pem=server.ca_pem)


@pytest.mark.parametrize("behaviour", SLOW_PHASES, ids=lambda b: b.__name__)
def test_wire_returns_by_its_timeout_whatever_phase_is_slow(
    folder: Path, behaviour: Behaviour
) -> None:
    """OD-DEADLINE: the wire's timeout bounds the whole exchange."""
    server = _serve(folder, behaviour)
    try:
        wire = UrllibWire(server.ca_pem)
        outcome, elapsed = timed(
            lambda: wire.send(server.url() + "/x", "GET", {}, None, DEADLINE)
        )
    finally:
        server.stop()
    assert isinstance(outcome, WireFailure)
    assert outcome.kind == "timeout"
    assert elapsed < DEADLINE + 0.05


@pytest.mark.parametrize("behaviour", SLOW_PHASES, ids=lambda b: b.__name__)
def test_public_method_returns_before_its_deadline(
    folder: Path, behaviour: Behaviour
) -> None:
    """OD-DEADLINE, A.2.11: the call returns within the adapter's deadline.

    The pilot returned after about six seconds with a one second budget for
    a slow header and a slow body.
    """
    server = _serve(folder, behaviour)
    try:
        adapter = _adapter(deadline_seconds=DEADLINE)
        result, elapsed = timed(lambda: adapter.health_check(_context(server)))
    finally:
        server.stop()
    assert getattr(result, "error_class") == "TIMEOUT"
    assert getattr(result, "retryable") is True
    assert elapsed < DEADLINE


def test_name_resolution_that_outlasts_the_deadline_is_a_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OD-DEADLINE: no connection follows a lookup that ended too late.

    `getaddrinfo` takes no timeout; the module checks the deadline before
    and after the lookup. The lookup here takes 0.3 seconds against a budget
    of 0.1 and returns a closed port: had the module connected, the outcome
    would be UNREACHABLE.
    """
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    calls: List[Tuple[Any, ...]] = []

    def slow_lookup(*args: Any, **kwargs: Any) -> Any:
        """Take longer than the deadline to answer."""
        calls.append(args)
        import time as clock

        clock.sleep(0.3)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ]

    monkeypatch.setattr(transport.socket, "getaddrinfo", slow_lookup)
    outcome = UrllibWire(_any_pem()).send(
        f"https://fw.lab.example:{port}/x", "GET", {}, None, 0.1
    )
    assert calls
    assert isinstance(outcome, WireFailure)
    assert (outcome.kind, outcome.sent) == ("timeout", False)


def test_context_that_carries_a_deadline_is_validation() -> None:
    """OD-DEADLINE: the deadline is not a value of the context."""
    from support import ScriptedWire, adapter_with

    wire = ScriptedWire([])
    adapter = adapter_with(wire)
    ctx = make_context(deadline_seconds=25)
    result = adapter.health_check(ctx)
    assert result.error_class == "VALIDATION"
    assert "deadline_seconds" in (result.error_detail or "")
    assert wire.sent == []


def test_deadline_is_a_constructor_argument_of_thirty_seconds() -> None:
    """OD-DEADLINE: set when the adapter is built, default 30 seconds."""
    parameter = inspect.signature(PaloAltoPanosAdapter).parameters["deadline_seconds"]
    assert parameter.default == 30.0
    with pytest.raises(ValueError):
        PaloAltoPanosAdapter(deadline_seconds=0)
    with pytest.raises(ValueError):
        PaloAltoPanosAdapter(deadline_seconds=float("inf"))


def _adapter(**kwargs: Any) -> PaloAltoPanosAdapter:
    """Return an adapter with the real wire that may reach the loopback address."""
    return LoopbackAdapter(**kwargs)


def _any_pem() -> str:
    """Return a loadable CA certificate (never used to connect)."""
    from support import LOADABLE_CA_PEM

    assert FAKE_API_KEY
    return LOADABLE_CA_PEM
