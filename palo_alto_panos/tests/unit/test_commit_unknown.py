"""OD-COMMIT-UNKNOWN: a commit request whose fate nobody knows.

The commit was sent and no answer came back (or a 5xx, or a 2xx the module
cannot read): the firewall may or may not have queued a job. The Client
decided: the module does not repeat the commit and undoes nothing; it
returns the fault with `retryable: true`, the names it staged in
`created_objects` and `error_detail`, and `retry_after_seconds` (a
constructor argument, default 900), after which the Client's platform
settles the state with `verify_status`. The module keeps no record of it.
"""

from __future__ import annotations

from fakefw import FakeFirewall, no_answer, rest_error
from support import RULE, FakeClock, adapter_with, block_payload, make_context
from synthetic import block_in_force

from palo_alto_panos import PaloAltoPanosAdapter

STAGED = ["EP-src-10-0-1-10", "EP-dst-blocked-a-lab-example", "EP-svc-tcp-443", RULE]


def _commit_without_answer(fw: FakeFirewall) -> None:
    """Every commit request is sent and gets no answer."""
    fw.fail(lambda r: r.is_xml("commit"), no_answer())


def test_commit_without_an_answer_is_sent_once_and_nothing_is_undone() -> None:
    """OD-COMMIT-UNKNOWN: no repeat, no undo, retry_after_seconds 900."""
    fw = FakeFirewall()
    _commit_without_answer(fw)
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert result.succeeded is False
    assert result.error_class == "TIMEOUT"
    assert result.retryable is True
    assert result.retry_after_seconds == 900
    assert result.created_objects == STAGED
    assert all(name in (result.error_detail or "") for name in STAGED)
    assert len(fw.commits()) == 1
    assert not any(r.method == "DELETE" for r in fw.received)
    assert fw.candidate.rule(RULE) is not None


def test_commit_answered_with_a_server_fault_is_of_unknown_fate() -> None:
    """A 5xx after the commit left: the same, as VENDOR_ERROR, retryable."""
    fw = FakeFirewall()
    fw.fail(lambda r: r.is_xml("commit"), rest_error(13, "Internal", status=502))
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.error_class, result.retryable) == ("VENDOR_ERROR", True)
    assert result.retry_after_seconds == 900
    assert len(fw.commits()) == 1
    assert not any(r.method == "DELETE" for r in fw.received)


def test_retry_after_is_a_constructor_argument() -> None:
    """The Client sets the interval when it builds the adapter."""
    fw = FakeFirewall()
    _commit_without_answer(fw)
    clock = FakeClock()
    adapter = PaloAltoPanosAdapter(
        lambda ca_pem, address: fw,
        retry_after_seconds=120,
        resolver=lambda host, port, left: ["192.0.2.10"],
        clock=clock,
        sleep=clock.sleep,
    )
    adapter._proven = adapter_with(fw)._proven
    result = adapter.apply_block_rule(make_context(), block_payload())
    assert result.retry_after_seconds == 120


def test_removal_whose_commit_has_no_answer_names_the_staged_deletions() -> None:
    """OD-COMMIT-UNKNOWN applies to a removal as well: nothing restored."""
    fw = FakeFirewall()
    block_in_force(fw)
    _commit_without_answer(fw)
    result = adapter_with(fw).remove_block_rule(make_context(), RULE)
    assert (result.error_class, result.retryable) == ("TIMEOUT", True)
    assert result.retry_after_seconds == 900
    assert RULE in result.created_objects
    assert fw.candidate.rule(RULE) is None
    assert len(fw.commits()) == 1


def test_other_results_carry_no_retry_after() -> None:
    """A.7: `retry_after_seconds` is null except for a commit of unknown fate."""
    fw = FakeFirewall()
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert result.retry_after_seconds is None
    fw.commit_lock = "admin2"
    locked = adapter_with(fw).remove_block_rule(make_context(), RULE)
    assert locked.retry_after_seconds is None
