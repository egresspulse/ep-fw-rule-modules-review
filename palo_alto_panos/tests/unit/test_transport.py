"""Unit tests for the transport: retry arithmetic, deadline, hardening.

No test here opens a connection to another machine. The wire is scripted,
except in the tests of `UrllibWire`, which inspect its opener or let its
opener raise the exceptions a real connection would.
"""

from __future__ import annotations

import http.client
import inspect
import io
import json
import logging
import socket
import ssl
import urllib.error
import urllib.request
from email.message import Message
from typing import Any, List, Optional

import pytest
import support
from support import (
    BASE_URL,
    LOADABLE_CA_PEM,
    FakeClock,
    ScriptedWire,
    json_answer,
)

from palo_alto_panos import transport
from palo_alto_panos.transport import (
    Deadline,
    HttpRequest,
    Transport,
    UrllibWire,
    WireFailure,
    WireResponse,
    backoff_ceiling,
    parse_retry_after,
    retry_delay,
    should_retry,
)

GET = HttpRequest("GET", "/restapi/v11.1/Policies/SecurityRules", label="read rule")
COMMIT = HttpRequest("POST", "/api/", retry_ambiguous=False, label="commit")
TIMED_OUT = WireFailure("timeout", "no answer")
REFUSED = WireFailure("unreachable", "refused", sent=False)
RESET = WireFailure("unreachable", "reset", sent=True)
BAD_CERT = WireFailure("tls", "certificate did not verify", sent=False)


def make_transport(wire: ScriptedWire, clock: FakeClock) -> Transport:
    """Return a transport whose jitter always draws the upper bound."""
    return Transport(
        wire,
        BASE_URL,
        clock=clock,
        sleep=clock.sleep,
        jitter=lambda low, high: high,
        secrets=set(),
        log_fields={"request_id": "r-1", "method": "verify_status"},
    )


# --- arithmetic ---------------------------------------------------------------


def test_backoff_ceiling_is_base_one_factor_two_cap_eight() -> None:
    """A.7: 1, 2, 4, 8 seconds, then capped at 8."""
    assert [backoff_ceiling(n) for n in range(1, 7)] == [1.0, 2.0, 4.0, 8.0, 8.0, 8.0]


def test_retry_delay_uses_full_jitter_between_zero_and_the_ceiling() -> None:
    """A.7: the wait is drawn from the whole range below the ceiling."""
    drawn: List[Any] = []

    def jitter(low: float, high: float) -> float:
        """Return the upper bound, so waits are predictable."""
        drawn.append((low, high))
        return high / 2

    assert retry_delay(1, None, jitter) == 0.5
    assert retry_delay(2, None, jitter) == 1.0
    assert drawn == [(0.0, 1.0), (0.0, 2.0)]


def test_retry_after_is_honoured_over_the_backoff() -> None:
    """A.7: a `Retry-After` value replaces the drawn wait."""

    def never(low: float, high: float) -> float:
        """Fail the test: no wait may happen."""
        raise support.refuse("jitter must not be drawn")

    assert retry_delay(1, 3.0, never) == 3.0
    assert retry_delay(2, 0.0, never) == 0.0


def test_parse_retry_after() -> None:
    """Seconds, an HTTP date, and values that cannot be read."""
    assert parse_retry_after("5", 0.0) == 5.0
    assert parse_retry_after(" 12 ", 0.0) == 12.0
    assert parse_retry_after(None, 0.0) is None
    assert parse_retry_after("soon", 0.0) is None
    assert parse_retry_after("-3", 0.0) is None
    date = "Fri, 09 Oct 2026 10:00:10 GMT"
    now = 1791540000.0  # 2026-10-09T10:00:00Z
    assert parse_retry_after(date, now) == 10.0
    assert parse_retry_after(date, now + 60) == 0.0


@pytest.mark.parametrize(
    ("outcome", "idempotent", "commit"),
    [
        (TIMED_OUT, True, False),
        (RESET, True, False),
        (REFUSED, True, True),
        (BAD_CERT, False, False),
        (WireResponse(429), True, True),
        (WireResponse(500), True, False),
        (WireResponse(503), True, False),
        (WireResponse(200), False, False),
        (WireResponse(302), False, False),
        (WireResponse(400), False, False),
        (WireResponse(404), False, False),
    ],
)
def test_should_retry(outcome: Any, idempotent: bool, commit: bool) -> None:
    """A.7: transient faults are retried; a commit only when it never left."""
    assert should_retry(outcome, GET) is idempotent
    assert should_retry(outcome, COMMIT) is commit


def test_deadline_remaining_and_shortened() -> None:
    """The budget counts down on the injected clock."""
    clock = FakeClock()
    deadline = Deadline(clock, 25)
    shorter = deadline.shortened(5)
    assert deadline.remaining() == 25
    assert shorter.remaining() == 20
    clock.now += 21
    assert deadline.remaining() == 4
    assert shorter.remaining() == -1


# --- the retry loop ------------------------------------------------------------


def test_success_is_one_attempt_without_a_wait() -> None:
    """The common case: one request, no sleep."""
    clock = FakeClock()
    wire = ScriptedWire([json_answer(200, {})])
    reply = make_transport(wire, clock).send(GET, Deadline(clock, 25), {"A": "b"})
    assert (reply.status, reply.attempts, reply.failure) == (200, 1, None)
    assert clock.sleeps == []
    assert wire.sent[0][1] == BASE_URL + "/restapi/v11.1/Policies/SecurityRules"
    assert wire.sent[0][2] == {"A": "b"}


def test_at_most_three_attempts_with_growing_waits() -> None:
    """A.7: three attempts, waits of at most 1 and 2 seconds between them."""
    clock = FakeClock()
    wire = ScriptedWire([json_answer(503, {})] * 5)
    reply = make_transport(wire, clock).send(GET, Deadline(clock, 25), {})
    assert reply.status == 503
    assert reply.attempts == 3
    assert len(wire.sent) == 3
    assert clock.sleeps == [1.0, 2.0]


def test_transient_fault_then_success() -> None:
    """A retry that succeeds returns the success."""
    clock = FakeClock()
    wire = ScriptedWire([TIMED_OUT, REFUSED, json_answer(200, {})])
    reply = make_transport(wire, clock).send(GET, Deadline(clock, 25), {})
    assert (reply.status, reply.attempts) == (200, 3)


def test_non_transient_answers_are_not_repeated() -> None:
    """A 4xx, a redirect and a certificate fault are returned at once."""
    for outcome in (json_answer(400, {}), WireResponse(302), BAD_CERT):
        clock = FakeClock()
        wire = ScriptedWire([outcome])
        reply = make_transport(wire, clock).send(GET, Deadline(clock, 25), {})
        assert reply.attempts == 1
        assert clock.sleeps == []


def test_commit_is_not_repeated_when_its_fate_is_unknown() -> None:
    """A commit that may have arrived is never sent a second time."""
    for outcome in (TIMED_OUT, RESET, WireResponse(500)):
        clock = FakeClock()
        wire = ScriptedWire([outcome])
        reply = make_transport(wire, clock).send(COMMIT, Deadline(clock, 25), {})
        assert reply.attempts == 1
        assert len(wire.sent) == 1


def test_commit_is_repeated_when_it_provably_never_left() -> None:
    """A refused connection carried nothing, so repeating is safe."""
    clock = FakeClock()
    wire = ScriptedWire([REFUSED, WireResponse(200)])
    reply = make_transport(wire, clock).send(COMMIT, Deadline(clock, 25), {})
    assert (reply.status, reply.attempts) == (200, 2)


def test_retry_after_header_sets_the_wait() -> None:
    """A.7: `Retry-After` is honoured when present."""
    clock = FakeClock()
    limited = WireResponse(429, {"retry-after": "3"})
    wire = ScriptedWire([limited, json_answer(200, {})])
    reply = make_transport(wire, clock).send(GET, Deadline(clock, 25), {})
    assert reply.status == 200
    assert clock.sleeps == [3.0]


def test_retry_after_beyond_the_budget_is_timeout_without_sleeping() -> None:
    """A.7: when the budget cannot cover the wait the call ends at once."""
    clock = FakeClock()
    limited = WireResponse(429, {"retry-after": "60"})
    wire = ScriptedWire([limited, json_answer(200, {})])
    reply = make_transport(wire, clock).send(GET, Deadline(clock, 25), {})
    assert reply.failure == "deadline"
    assert reply.attempts == 1
    assert clock.sleeps == []
    assert len(wire.sent) == 1


def test_no_attempt_starts_without_budget() -> None:
    """A.2.11: a spent budget sends nothing."""
    clock = FakeClock()
    wire = ScriptedWire([json_answer(200, {})])
    deadline = Deadline(clock, 0.1)
    reply = make_transport(wire, clock).send(GET, deadline, {})
    assert (reply.failure, reply.attempts) == ("deadline", 0)
    assert wire.sent == []


def test_slow_failures_end_in_timeout_before_the_budget_is_spent() -> None:
    """A.2.11, A.7: retries stop when the budget cannot cover another one."""
    clock = FakeClock()
    start = clock.now
    wire = ScriptedWire([TIMED_OUT] * 3, clock=clock, cost=4.0)
    reply = make_transport(wire, clock).send(GET, Deadline(clock, 10), {})
    assert reply.failure in ("deadline", "timeout")
    assert clock.now - start <= 10
    assert sum(clock.sleeps) <= 10
    # Each attempt was given only what was left of the budget.
    assert wire.timeouts[0] == 10 - transport.RETURN_MARGIN_SECONDS
    assert all(
        later < earlier for earlier, later in zip(wire.timeouts, wire.timeouts[1:])
    )


def test_the_wait_before_a_retry_never_passes_the_deadline() -> None:
    """With 1.2 seconds left a wait of 1 second would leave no attempt."""
    clock = FakeClock()
    wire = ScriptedWire([json_answer(503, {})] * 3)
    reply = make_transport(wire, clock).send(GET, Deadline(clock, 1.2), {})
    assert reply.failure == "deadline"
    assert clock.sleeps == []
    assert len(wire.sent) == 1


def test_request_encoding() -> None:
    """Query values are percent-encoded; bodies carry their content type."""
    request = HttpRequest(
        "POST",
        "/api/",
        query=(("type", "op"), ("cmd", "<show><jobs><id>4</id></jobs></show>")),
    )
    assert request.target() == (
        "/api/?type=op&cmd=%3Cshow%3E%3Cjobs%3E%3Cid%3E4%3C%2Fid%3E"
        "%3C%2Fjobs%3E%3C%2Fshow%3E"
    )
    assert request.encoded_body() == (None, None)
    with_json = HttpRequest("POST", "/x", json_body={"a": [1]})
    assert with_json.encoded_body() == (b'{"a":[1]}', "application/json")
    assert with_json.target() == "/x"


def test_log_line_carries_the_fields_of_a8(caplog: pytest.LogCaptureFixture) -> None:
    """A.8: request id, method, HTTP method, path, status, elapsed time."""
    clock = FakeClock()
    wire = ScriptedWire([TIMED_OUT, json_answer(200, {})], clock=clock, cost=0.25)
    request = HttpRequest(
        "GET", "/restapi/v11.1/x", query=(("name", "EP-r"),), label="read"
    )
    with caplog.at_level(logging.INFO, logger=transport.LOGGER_NAME):
        make_transport(wire, clock).send(request, Deadline(clock, 25), {})
    lines = [json.loads(record.getMessage()) for record in caplog.records]
    assert len(lines) == 2
    assert lines[0]["status"] is None and lines[0]["failure"] == "timeout"
    final = lines[1]
    assert final["request_id"] == "r-1"
    assert final["method"] == "verify_status"
    assert final["http_method"] == "GET"
    assert final["path"] == "/restapi/v11.1/x"
    assert final["status"] == 200
    assert final["elapsed_ms"] == 250
    assert final["attempt"] == 2
    assert "name=EP-r" not in caplog.text  # the query is not logged at INFO


# --- the urllib wire -----------------------------------------------------------


@pytest.fixture()
def wire(monkeypatch: pytest.MonkeyPatch) -> UrllibWire:
    """Return a wire whose TLS context is a default one.

    Building the real context needs a real CA certificate; these tests are
    about the opener, so the context builder is replaced.
    """
    monkeypatch.setattr(
        transport,
        "build_tls_context",
        lambda ca_pem: ssl.create_default_context(),
    )
    return UrllibWire("unused")


def test_opener_has_no_redirect_and_no_proxy_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A.2.13: nothing in the opener can follow a redirect or use a proxy."""
    monkeypatch.setenv("HTTPS_PROXY", "http://192.0.2.99:3128")
    monkeypatch.setenv("https_proxy", "http://192.0.2.99:3128")
    monkeypatch.setattr(
        transport,
        "build_tls_context",
        lambda ca_pem: ssl.create_default_context(),
    )
    built = UrllibWire("unused")
    kinds = {type(handler) for handler in built.handlers}
    assert kinds == {
        transport.BoundedHTTPSHandler,
        urllib.request.HTTPDefaultErrorHandler,
        urllib.request.HTTPErrorProcessor,
        urllib.request.UnknownHandler,
    }
    for handler in built.handlers:
        assert not isinstance(handler, urllib.request.ProxyHandler)
        assert not isinstance(handler, urllib.request.HTTPRedirectHandler)
        assert not isinstance(handler, urllib.request.HTTPHandler)


def fake_open(result: Any) -> Any:
    """Return a stand-in for `OpenerDirector.open` that raises or returns."""

    def opened(request: Any, timeout: Optional[float] = None) -> Any:
        """Return the canned answer instead of a connection."""
        if isinstance(result, BaseException):
            raise result
        return result

    return opened


class FakeAnswer(io.BytesIO):
    """A minimal HTTP answer object."""

    status = 200

    def __init__(self, body: bytes) -> None:
        """Keep the canned answer."""
        super().__init__(body)
        self.headers = Message()
        self.headers["Content-Type"] = "application/json"


def test_wire_returns_status_headers_and_body(
    wire: UrllibWire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 2xx answer comes back whole, header names in lower case."""
    monkeypatch.setattr(wire._opener, "open", fake_open(FakeAnswer(b'{"a":1}')))
    outcome = wire.send(BASE_URL + "/x", "GET", {}, None, 5.0)
    assert outcome == WireResponse(
        200, {"content-type": "application/json"}, b'{"a":1}'
    )


def http_error(code: int, body: bytes, **headers: str) -> urllib.error.HTTPError:
    """Build the exception urllib raises for a status outside 2xx."""
    message = Message()
    for name, value in headers.items():
        message[name] = value
    return urllib.error.HTTPError(
        BASE_URL + "/x", code, "reason", message, io.BytesIO(body)
    )


def test_redirect_is_returned_as_an_answer_not_followed(
    wire: UrllibWire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A.2.13: a 3xx is an answer with its status; no second request."""
    error = http_error(302, b"", Location="https://192.0.2.50/elsewhere")
    monkeypatch.setattr(wire._opener, "open", fake_open(error))
    outcome = wire.send(BASE_URL + "/x", "GET", {}, None, 5.0)
    assert isinstance(outcome, WireResponse)
    assert outcome.status == 302
    assert outcome.headers["location"] == "https://192.0.2.50/elsewhere"


def test_error_status_keeps_its_body(
    wire: UrllibWire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The vendor's error code travels in the body of a 4xx answer."""
    monkeypatch.setattr(wire._opener, "open", fake_open(http_error(404, b'{"code":5}')))
    outcome = wire.send(BASE_URL + "/x", "GET", {}, None, 5.0)
    assert outcome == WireResponse(404, {}, b'{"code":5}')


@pytest.mark.parametrize(
    ("raised", "kind", "sent"),
    [
        (
            urllib.error.URLError(ssl.SSLCertVerificationError(1, "bad cert")),
            "tls",
            False,
        ),
        (urllib.error.URLError(ssl.SSLError(1, "handshake failure")), "tls", False),
        (
            urllib.error.URLError(ConnectionRefusedError(61, "refused")),
            "unreachable",
            False,
        ),
        (
            urllib.error.URLError(socket.gaierror(8, "unknown host")),
            "unreachable",
            False,
        ),
        (urllib.error.URLError(TimeoutError("timed out")), "timeout", True),
        (urllib.error.URLError(ConnectionResetError(54, "reset")), "unreachable", True),
        (urllib.error.URLError("unknown url type"), "unreachable", False),
        (TimeoutError("timed out"), "timeout", True),
        (ConnectionResetError(54, "reset"), "unreachable", True),
        (http.client.RemoteDisconnected("closed"), "unreachable", True),
        (ssl.SSLCertVerificationError(1, "bad cert"), "tls", False),
    ],
)
def test_transport_exceptions_become_failures(
    wire: UrllibWire,
    monkeypatch: pytest.MonkeyPatch,
    raised: BaseException,
    kind: str,
    sent: bool,
) -> None:
    """A.7: a transport fault is an outcome, never an exception.

    Section 1.5: a certificate that does not verify is TLS; a refused or
    reset connection and a failed name lookup are UNREACHABLE; no answer in
    time is TIMEOUT.
    """
    monkeypatch.setattr(wire._opener, "open", fake_open(raised))
    outcome = wire.send(BASE_URL + "/x", "GET", {}, None, 5.0)
    assert isinstance(outcome, WireFailure)
    assert (outcome.kind, outcome.sent) == (kind, sent)


def test_plain_http_is_never_spoken(wire: UrllibWire) -> None:
    """A.2.12: the wire refuses a URL that is not https."""
    outcome = wire.send("http://fw.lab.example/x", "GET", {}, None, 5.0)
    assert outcome == WireFailure("unreachable", "only https is spoken", False)


class Trickle:
    """An answer body that arrives slowly, one chunk per read."""

    status = 200
    headers = Message()

    def __init__(self, clock: List[float]) -> None:
        """Keep the canned answer."""
        self._clock = clock

    def read(self, size: int) -> bytes:
        """Return the canned body."""
        self._clock[0] += 2.0
        return b"x"

    def __enter__(self) -> "Trickle":
        """Enter the context of the canned answer."""
        return self

    def __exit__(self, *args: object) -> None:
        """Leave the context; nothing to close."""
        return None


def test_body_that_trickles_past_the_timeout_is_a_timeout(
    wire: UrllibWire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A.2.11: the whole answer is bounded, not only each read."""
    now = [100.0]
    monkeypatch.setattr(transport.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(wire._opener, "open", fake_open(Trickle(now)))
    outcome = wire.send(BASE_URL + "/x", "GET", {}, None, 5.0)
    assert isinstance(outcome, WireFailure)
    assert outcome.kind == "timeout"


def test_tls_context_rejects_what_is_not_a_certificate() -> None:
    """A bundle the library cannot load never yields a usable context."""
    with pytest.raises(ssl.SSLError):
        transport.build_tls_context("not a certificate")


def test_tls_context_speaks_tls_1_3_only_and_has_no_floor_option() -> None:
    """OD-TLS: the context negotiates TLS 1.3 and nothing else.

    Security finding F2: the pilot offered a 1.2 floor. The builder now takes
    the CA bundle only, so no caller can lower the version.
    """
    context = transport.build_tls_context(LOADABLE_CA_PEM)
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert list(inspect.signature(transport.build_tls_context).parameters) == ["ca_pem"]
    assert list(inspect.signature(UrllibWire).parameters) == ["ca_pem", "address"]
    assert not hasattr(transport, "TLS_FLOORS")
