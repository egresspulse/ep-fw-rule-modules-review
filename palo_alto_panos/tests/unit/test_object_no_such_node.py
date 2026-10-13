"""Conformance R2-C4 (D2): "No such node" on an object read is not a CONFLICT.

The object xpath is not verified, and "No such node" answers a wrong path
as well as a missing object. The pilot of C1 took it for "object missing",
a settled CONFLICT, also right after a commit that succeeded. It is now an
unsettled VENDOR_ERROR: after a commit the result is `in_force_unproven`,
retryable; before a commit VENDOR_ERROR.
"""

from __future__ import annotations

from typing import Any

from fakefw import NO_SUCH_NODE, FakeFirewall, xml_answer
from support import RULE, adapter_with, block_payload, make_context
from synthetic import block_in_force


def _wrong_object_path(request: Any) -> bool:
    """Match the operational read of one object in force."""
    cmd = request.query.get("cmd", "")
    return request.is_xml("op", "<running><xpath>") and (
        "/address/entry[" in cmd or "/service/entry[" in cmd
    )


def test_after_a_commit_it_is_in_force_unproven() -> None:
    """D2: the commit succeeded, the proof is missing; nothing is undone."""
    fw = FakeFirewall()
    fw.fail(_wrong_object_path, xml_answer(NO_SUCH_NODE))
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state, result.retryable) == (
        False,
        "in_force_unproven",
        True,
    )
    assert result.error_class == "VENDOR_ERROR"
    assert result.activation_id is not None
    assert fw.running.rule(RULE) is not None


def test_before_a_commit_and_in_verify_it_is_vendor_error() -> None:
    """No commit was sent: VENDOR_ERROR, never CONFLICT."""
    for call in ("apply", "verify"):
        fw = FakeFirewall()
        block_in_force(fw)
        fw.fail(_wrong_object_path, xml_answer(NO_SUCH_NODE))
        adapter = adapter_with(fw)
        if call == "apply":
            result = adapter.apply_block_rule(
                make_context(), block_payload(activate=False)
            )
        else:
            result = adapter.verify_status(make_context(), block_payload())
        assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
        assert "No such node" in (result.error_detail or "")
        assert fw.commits() == []
