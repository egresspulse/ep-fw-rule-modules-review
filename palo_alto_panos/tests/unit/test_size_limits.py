"""OD-SIZE: the fixed ceilings on answers, lists and returned strings.

Security finding F5 and item N5: an answer far below the pilot's 64 MiB read
cap made `json.loads` build objects worth many times its size, and text from
the answer was returned with no length limit. The ceilings of OD-SIZE are 4
MiB per answer, 10,000 entries per list and 1,024 characters per returned
string; an answer over a ceiling is VENDOR_ERROR and is never cut and read.
"""

from __future__ import annotations

import io
import ssl
import tracemalloc
from email.message import Message
from typing import Any, Optional

import pytest
from support import (
    RULE,
    FakeClock,
    ScriptedWire,
    adapter_with,
    block_payload,
    json_answer,
    make_context,
    rest_entries,
    xml_answer,
)

from palo_alto_panos import transport
from palo_alto_panos.transport import (
    Deadline,
    HttpRequest,
    Transport,
    UrllibWire,
    WireFailure,
    WireResponse,
)

# The ceiling of OD-SIZE, written out so that this test also runs, and
# fails, against a module that has no such ceiling.
CAP = 4 * 1024 * 1024


def test_the_ceilings_are_the_decided_values() -> None:
    """OD-SIZE: 4 MiB, 10,000 entries, 1,024 characters."""
    from palo_alto_panos import limits

    assert limits.MAX_ANSWER_BYTES == CAP
    assert limits.MAX_LIST_ENTRIES == 10_000
    assert limits.MAX_RETURNED_CHARACTERS == 1024


def _wire(monkeypatch: pytest.MonkeyPatch, answer: Any) -> UrllibWire:
    """Return a real wire whose opener hands back the given answer."""
    monkeypatch.setattr(
        transport, "build_tls_context", lambda ca_pem: ssl.create_default_context()
    )
    built = UrllibWire("unused")

    def opened(*args: Any, **kwargs: Any) -> Any:
        """Return the canned answer instead of a connection."""
        return answer

    monkeypatch.setattr(built._opener, "open", opened)
    return built


class Answer(io.BytesIO):
    """A minimal HTTP answer object with optional headers."""

    status = 200

    def __init__(self, body: bytes, **headers: str) -> None:
        """Keep the canned body."""
        super().__init__(body)
        self.headers = Message()
        for name, value in headers.items():
            self.headers[name.replace("_", "-")] = value
        self.reads = 0

    def read(self, size: Optional[int] = -1) -> bytes:
        """Count the reads, then read as a byte stream does."""
        self.reads += 1
        return super().read(size)


def test_answer_over_the_ceiling_is_refused_not_cut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OD-SIZE: one byte over 4 MiB is a failure, never a cut body."""
    answer = Answer(b"x" * (CAP + 1))
    outcome = _wire(monkeypatch, answer).send("https://192.0.2.1/x", "GET", {}, None, 5)
    assert isinstance(outcome, WireFailure)
    assert outcome.kind == "oversize"


def test_announced_length_over_the_ceiling_is_refused_unread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OD-SIZE: a Content-Length over 4 MiB is refused before any read."""
    answer = Answer(b"{}", Content_Length=str(CAP + 1))
    outcome = _wire(monkeypatch, answer).send("https://192.0.2.1/x", "GET", {}, None, 5)
    assert isinstance(outcome, WireFailure)
    assert outcome.kind == "oversize"
    assert answer.reads == 0


def test_answer_at_the_ceiling_is_read_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    """OD-SIZE: exactly 4 MiB is still an answer."""
    answer = Answer(b"x" * CAP)
    outcome = _wire(monkeypatch, answer).send("https://192.0.2.1/x", "GET", {}, None, 5)
    assert isinstance(outcome, WireResponse)
    assert len(outcome.body) == CAP


def test_any_wire_answer_over_the_ceiling_is_refused_and_not_repeated() -> None:
    """OD-SIZE: the transport refuses an oversize answer of any wire, once."""
    clock = FakeClock()
    wire = ScriptedWire([WireResponse(200, {}, b"x" * (CAP + 1))])
    reply = Transport(
        wire,
        "https://fw.lab.example",
        clock=clock,
        sleep=clock.sleep,
        jitter=lambda low, high: high,
        secrets=set(),
        log_fields={},
    ).send(HttpRequest("GET", "/x"), Deadline(clock, 25), {})
    assert reply.failure == "oversize"
    assert len(wire.sent) == 1


def test_oversize_answer_costs_no_parse(caplog: pytest.LogCaptureFixture) -> None:
    """Security finding F5: an answer over 4 MiB is refused before parsing.

    The pilot parsed a 4 MiB body of empty JSON objects and took about 25
    times its size in memory. The whole call must now allocate less than the
    body itself.
    """
    body = ('{"result":{"entry":[' + "{}," * (CAP // 3) + "{}]}}").encode("ascii")
    assert len(body) > CAP
    wire = ScriptedWire([WireResponse(200, {}, body)])
    adapter = adapter_with(wire)
    ctx = make_context()
    tracemalloc.start()
    result = adapter.health_check(ctx)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert result.succeeded is False
    assert result.error_class == "VENDOR_ERROR"
    assert peak < len(body)


def _many_rules(count: int) -> Any:
    """Build a list answer of `count` foreign rules."""
    entries = [
        {"@name": f"rule-{n}", "source": {"member": ["any"]}, "action": "allow"}
        for n in range(count)
    ]
    return rest_entries(entries)


def test_list_over_ten_thousand_entries_is_vendor_error() -> None:
    """OD-SIZE: a rule list of 10,001 entries is refused, not cut."""
    rule = {"@name": RULE, "source": {"member": ["EP-src"]}, "action": "drop"}
    wire = ScriptedWire([rest_entries([rule]), _many_rules(10_001)])
    result = adapter_with(wire).remove_block_rule(make_context(), RULE)
    assert result.succeeded is False
    assert result.error_class == "VENDOR_ERROR"
    assert "10000" in (result.error_detail or "")


def test_returned_strings_are_cut_to_1024_characters() -> None:
    """OD-SIZE, security item N5: firewall text returned is at most 1024."""
    message = "m" * 5000
    wire = ScriptedWire([json_answer(400, {"code": 3, "message": message})])
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "VALIDATION"
    assert result.error_detail is not None
    assert 0 < len(result.error_detail) <= 1024
    assert 0 < len(result.vendor_response.excerpt) <= 1024


def test_observed_member_names_are_cut_to_1024_characters() -> None:
    """OD-SIZE: a member name read from the firewall is cut when returned."""
    long_name = "n" * 3000
    running = xml_answer(
        "<response status='success'><result>"
        f"<entry name='{RULE}'><source><member>{long_name}</member></source>"
        "<action>drop</action></entry></result></response>"
    )
    result = adapter_with(ScriptedWire([running])).verify_status(
        make_context(), block_payload()
    )
    assert result.observed is not None
    assert all(len(name) <= 1024 for name in result.observed.source)
    assert result.observed.source[0] == "n" * 1024
