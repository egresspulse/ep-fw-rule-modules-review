"""M1 and decision D2: a failed read-back never hides a block in force.

The pilot reported a plain failure when the commit succeeded and the
read-back was refused, although the block was in force. The module now
returns state `in_force_unproven`: `succeeded: false`, `retryable: true`
(meaning: call verify_status again), the class of the failed read, the job
id in `activation_id`, and nothing undone (A.7, P14).
"""

from __future__ import annotations

from typing import Any

import pytest
from fakefw import FakeFirewall, rest_error, xml_answer
from support import RULE, adapter_with, block_payload, make_context
from synthetic import block_in_force

from palo_alto_panos.transport import WireFailure

REFUSAL = xml_answer("API Error: Type [op] not authorized for user role.", 403)
TIMED_OUT = WireFailure("timeout", "no answer within the socket timeout")


def _refuse_running_reads(fw: FakeFirewall, answer: Any) -> Any:
    """Refuse every read of the running configuration from now on."""
    return fw.fail(lambda r: r.is_xml("op", "<running>"), answer)


@pytest.mark.parametrize(
    "answer, error_class",
    [
        (REFUSAL, "PERMISSION_DENIED"),
        (TIMED_OUT, "TIMEOUT"),
        (rest_error(13, "Internal Error", status=500), "VENDOR_ERROR"),
    ],
    ids=["refused", "timed-out", "unreadable"],
)
def test_commit_succeeded_and_read_back_failed_is_in_force_unproven(
    answer: Any, error_class: str
) -> None:
    """D2, P14: in_force_unproven, retryable, the job id, no delete."""
    fw = FakeFirewall()
    fw.next_job = 41
    original = fw._commit

    def commit_then_refuse_reads(admin: str, cmd: str) -> Any:
        """Refuse the reads that follow the commit."""
        outcome = original(admin, cmd)
        _refuse_running_reads(fw, answer)
        return outcome

    fw._commit = commit_then_refuse_reads  # type: ignore[method-assign]
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert result.succeeded is False
    assert result.state == "in_force_unproven"
    assert result.retryable is True
    assert result.error_class == error_class
    assert result.activation_id == "41"
    assert "activation succeeded" in (result.error_detail or "")
    assert not any(r.method == "DELETE" for r in fw.received)
    assert fw.running.rule(RULE) is not None
    fw.faults.clear()
    later = adapter_with(fw).verify_status(make_context(), block_payload())
    assert (later.succeeded, later.state) == (True, "enforced")


def test_removal_activated_with_its_proof_missing_is_in_force_unproven() -> None:
    """A.7, 1.5: after a removal the state means "removed, proof missing"."""
    fw = FakeFirewall()
    block_in_force(fw)
    original = fw._commit

    def commit_then_refuse_reads(admin: str, cmd: str) -> Any:
        """Refuse the reads that follow the commit."""
        outcome = original(admin, cmd)
        _refuse_running_reads(fw, REFUSAL)
        return outcome

    fw._commit = commit_then_refuse_reads  # type: ignore[method-assign]
    result = adapter_with(fw).remove_block_rule(make_context(), RULE)
    assert (result.succeeded, result.state) == (False, "in_force_unproven")
    assert result.retryable is True
    assert result.error_class == "PERMISSION_DENIED"
    assert "absence" in (result.error_detail or "")
    assert fw.running.rule(RULE) is None
    assert fw.candidate.rule(RULE) is None
