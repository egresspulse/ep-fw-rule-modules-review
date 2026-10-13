"""OD-LIST-FAULT and section 1.2: how `list_managed_rules` reports a fault.

The pilot raised `IncompleteListError` for every failure, a transient one
included (conformance finding 14), and asked for further pages with paging
parameters no vendor page documents. These tests do not import the result
type, so that they run, and fail, against the pilot as well.
"""

from __future__ import annotations

from typing import Any, Dict

from support import (
    RULE,
    FakeClock,
    ScriptedWire,
    adapter_with,
    json_answer,
    make_context,
)

from palo_alto_panos.transport import WireFailure

REFUSED = WireFailure("unreachable", "refused", sent=False)


def rule_entry(name: str = RULE) -> Dict[str, Any]:
    """Build a minimal rule entry."""
    return {"@name": name, "action": "drop"}


def test_list_is_one_request_and_a_partial_answer_is_a_failed_result() -> None:
    """Section 1.2, OD-LIST-FAULT: one list call; a short answer is a fault.

    The pilot asked for further pages with `limit` and `offset`, which no
    vendor page documents (V1.14), and raised `IncompleteListError`.
    """
    short = json_answer(
        200,
        {
            "@status": "success",
            "result": {
                "@count": "2",
                "@total-count": "3",
                "entry": [rule_entry(), rule_entry("x")],
            },
        },
    )
    wire = ScriptedWire([short])
    listed = adapter_with(wire).list_managed_rules(make_context())
    assert len(wire.sent) == 1
    assert (listed.succeeded, listed.error_class) == (False, "VENDOR_ERROR")
    assert listed.rules == []
    assert "partial" in (listed.error_detail or "")


def test_list_fault_is_a_result_with_its_class_not_an_exception() -> None:
    """OD-LIST-FAULT, conformance finding 14: no exception for a vendor fault.

    The pilot raised `IncompleteListError` even for a transient fault, which
    A.7 forbids.
    """
    clock = FakeClock()
    wire = ScriptedWire([REFUSED] * 3, clock=clock)
    listed = adapter_with(wire, clock).list_managed_rules(make_context())
    assert type(listed).__name__ == "ListResult"
    assert (listed.succeeded, listed.error_class) == (False, "UNREACHABLE")
    assert listed.retryable is True
    assert listed.rules == []
    assert listed.request_id
