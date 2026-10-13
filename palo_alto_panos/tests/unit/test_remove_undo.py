"""OD-REMOVE-UNDO (conformance finding 5): a failed removal leaves nothing staged.

The pilot registered no undo for a removal: when its commit was refused (a
lock) or a later step failed, the deletions stayed in the candidate
configuration for the next commit of anyone. The Client decided: retry the
commit with an incremental backoff inside the deadline; when the attempts
are used up, restore the rule at its former position and the objects it
deleted, and return LOCKED or ACTIVATION_FAILED, retryable. A person's lock
is never taken or broken.
"""

from __future__ import annotations

from typing import Any

from fakefw import OTHER_ADMIN, FakeFirewall, allow_rule, rest_error
from support import RULE, FakeClock, adapter_with, make_context
from synthetic import block_in_force, written_objects

OBJECTS = sorted(entry["@name"] for _, entry in written_objects())


def _block_between_two_rules(fw: FakeFirewall) -> None:
    """The block in force, between two rules of the customer's."""
    fw.add_running_rule(allow_rule("first", **{"from": {"member": ["dmz"]}}))
    block_in_force(fw)
    fw.add_running_rule(allow_rule("last", **{"from": {"member": ["dmz"]}}))
    order = ["first", RULE, "last"]
    for config in (fw.candidate, fw.running):
        config.rules.sort(key=lambda entry: order.index(entry["@name"]))


def test_commit_lock_that_outlasts_the_attempts_restores_the_rule_in_place() -> None:
    """LOCKED, retryable; three commits with waits 2 and 4; all restored."""
    fw = FakeFirewall()
    _block_between_two_rules(fw)
    fw.commit_lock = OTHER_ADMIN
    clock = FakeClock()
    result = adapter_with(fw, clock, 30).remove_block_rule(make_context(), RULE)
    assert (result.succeeded, result.error_class, result.retryable) == (
        False,
        "LOCKED",
        True,
    )
    assert len(fw.commits()) == 3
    assert clock.sleeps == [2.0, 4.0]
    assert fw.candidate.names() == ["first", RULE, "last"]
    assert sorted(fw.candidate.addresses) + sorted(fw.candidate.services) == sorted(
        OBJECTS
    )
    assert fw.commit_lock == OTHER_ADMIN
    commands = [r.query.get("cmd", "") for r in fw.received if r.path == "/api/"]
    assert not any("-lock" in cmd for cmd in commands)


def test_lock_released_during_the_backoff_lets_the_removal_finish() -> None:
    """The second attempt succeeds once the person has released the lock."""
    fw = FakeFirewall()
    block_in_force(fw)
    fw.commit_lock = OTHER_ADMIN
    clock = FakeClock()
    original = clock.sleep

    def release(seconds: float) -> None:
        """Release the lock after the first refusal."""
        original(seconds)
        fw.commit_lock = None

    clock.sleep = release  # type: ignore[method-assign]
    adapter = adapter_with(fw, clock, 30)
    result = adapter.remove_block_rule(make_context(), RULE)
    assert (result.succeeded, result.state) == (True, "absent")
    assert len(fw.commits()) == 2
    assert fw.running.rule(RULE) is None


def test_failed_commit_jobs_restore_the_removal_as_activation_failed() -> None:
    """ACTIVATION_FAILED, retryable; the rule and objects are back."""
    fw = FakeFirewall()
    _block_between_two_rules(fw)
    fw.job_result = "FAIL"
    result = adapter_with(fw, FakeClock(), 30).remove_block_rule(make_context(), RULE)
    assert (result.error_class, result.retryable) == ("ACTIVATION_FAILED", True)
    assert fw.candidate.names() == ["first", RULE, "last"]
    assert fw.candidate.rule(RULE) == fw.running.rule(RULE)


def test_refused_delete_before_the_commit_restores_what_was_deleted() -> None:
    """A.2.8: a removal that fails part of the way takes its deletes back."""
    fw = FakeFirewall()
    block_in_force(fw)
    fw.fail(
        lambda r: r.method == "DELETE" and r.query.get("name") == "EP-svc-tcp-443",
        rest_error(7, "Forbidden", status=403),
    )
    result = adapter_with(fw).remove_block_rule(make_context(), RULE)
    assert result.error_class == "PERMISSION_DENIED"
    assert fw.candidate.rule(RULE) is not None
    assert sorted(fw.candidate.addresses) + sorted(fw.candidate.services) == sorted(
        OBJECTS
    )
    assert fw.commits() == []


def test_attempts_are_constructor_arguments() -> None:
    """OD-REMOVE-UNDO: attempts, first delay and factor are set at build time."""
    from palo_alto_panos import PaloAltoPanosAdapter

    fw = FakeFirewall()
    block_in_force(fw)
    fw.commit_lock = OTHER_ADMIN
    clock = FakeClock()
    adapter: Any = PaloAltoPanosAdapter(
        lambda ca_pem, address: fw,
        remove_commit_attempts=4,
        remove_commit_first_delay=1.0,
        remove_commit_factor=3.0,
        resolver=lambda host, port, left: ["192.0.2.10"],
        clock=clock,
        sleep=clock.sleep,
        deadline_seconds=60,
    )
    adapter._proven = adapter_with(fw)._proven
    result = adapter.remove_block_rule(make_context(), RULE)
    assert result.error_class == "LOCKED"
    assert clock.sleeps == [1.0, 3.0, 9.0]
    assert len(fw.commits()) == 4
