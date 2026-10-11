"""OD-ACTIVATE and OD-BATCH (conformance finding 13, M5).

The pilot's `activate()` reported `enforced` after the job, and after
"There are no changes to commit.", without reading anything back, and a
failed batch left its rules staged without naming them. Now `activate()`
lists the managed rules after the job and reads each back from the running
configuration (content and position); `enforced` only when every one is
proved, otherwise the first fault with each unproved rule named. When the
activation step fails the batch stays staged and every managed rule that is
staged and not in force is named.
"""

from __future__ import annotations

from typing import Any, List

from fakefw import ADMIN, OTHER_ADMIN, FakeFirewall, allow_rule
from support import adapter_with, block_payload, make_context

RULES = ["EP-batch-a", "EP-batch-b", "EP-batch-c"]


def _payload(index: int) -> Any:
    """A block payload of its own for each batch rule."""
    number = 10 + index
    return block_payload(
        rule_name=RULES[index],
        request_id=f"batch-{index}",
        source={
            "kind": "ip",
            "value": f"10.0.1.{number}",
            "object_name": f"EP-src-10-0-1-{number}",
        },
        activate=False,
    )


def _stage_three(fw: FakeFirewall) -> List[Any]:
    """Stage three block rules with activate false."""
    adapter = adapter_with(fw)
    payloads = [_payload(index) for index in range(3)]
    for payload in payloads:
        assert adapter.apply_block_rule(make_context(), payload).state == "staged"
    return payloads


def test_one_commit_then_every_managed_rule_is_read_back() -> None:
    """P7, OD-ACTIVATE: one job, then the rulebase in force is read."""
    fw = FakeFirewall()
    payloads = _stage_three(fw)
    received = len(fw.received)
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.state) == (True, "enforced")
    assert result.activation_id is not None
    later = fw.received[received:]
    assert sum(1 for r in later if r.is_xml("commit")) == 1
    assert any(r.is_xml("op", "/rulebase/security/rules</xpath>") for r in later)
    for payload in payloads:
        state = adapter_with(fw).verify_status(make_context(), payload).state
        assert state == "enforced"


def test_rule_in_force_that_differs_is_not_reported_enforced() -> None:
    """OD-ACTIVATE: a managed rule in force that differs is named."""
    fw = FakeFirewall()
    _stage_three(fw)
    rules_node = "/rulebase/security/rules</xpath>"

    def narrowed(request: Any) -> Any:
        """Narrow the rule as another administrator."""
        entry = fw.running.rule(RULES[1])
        assert entry is not None
        saved = dict(entry)
        entry["from"] = {"member": ["trust"]}
        answer = fw._answer(request)
        entry.clear()
        entry.update(saved)
        return answer

    fw.fail(lambda r: r.is_xml("op", rules_node), narrowed)
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert RULES[1] in (result.error_detail or "")
    assert RULES[0] not in (result.error_detail or "")


def test_nothing_to_commit_gets_the_same_proof() -> None:
    """OD-ACTIVATE: "no changes" with a managed rule not in force fails.

    A second administrator staged a rule under the managed prefix; the
    module's partial commit does not carry it, so it is not in force.
    """
    fw = FakeFirewall()
    fw.stage_as(OTHER_ADMIN, lambda config: config.rules.append(allow_rule("EP-other")))
    result = adapter_with(fw).activate(make_context())
    assert result.succeeded is False
    assert "EP-other" in (result.error_detail or "")
    assert fw.commits()


def test_failed_job_leaves_the_batch_staged_and_names_it() -> None:
    """OD-BATCH, M5: ACTIVATION_FAILED, retryable, each staged rule named."""
    fw = FakeFirewall()
    _stage_three(fw)
    fw.job_result = "FAIL"
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.error_class, result.retryable) == (
        False,
        "ACTIVATION_FAILED",
        True,
    )
    assert sorted(result.created_objects) == RULES
    for name in RULES:
        assert name in (result.error_detail or "")
        assert fw.candidate.rule(name) is not None
    assert not any(r.method == "DELETE" for r in fw.received)
    assert fw.staged_by(ADMIN)


def test_commit_lock_leaves_the_batch_staged_and_names_it() -> None:
    """OD-BATCH: a refused commit leaves the batch staged as well."""
    fw = FakeFirewall()
    _stage_three(fw)
    fw.commit_lock = OTHER_ADMIN
    result = adapter_with(fw).activate(make_context())
    assert (result.error_class, result.retryable) == ("LOCKED", True)
    assert sorted(result.created_objects) == RULES


def test_read_back_that_fails_after_the_job_is_in_force_unproven() -> None:
    """D2 for activate(): the commit succeeded, the proof is missing."""
    fw = FakeFirewall()
    _stage_three(fw)
    original = fw._commit

    def commit_then_refuse(admin: str, cmd: str) -> Any:
        """Answer the commit, then refuse later reads."""
        outcome = original(admin, cmd)
        fw.fail(
            lambda r: r.is_xml("op", "<running>"),
            fw_refusal(),
        )
        return outcome

    fw._commit = commit_then_refuse  # type: ignore[method-assign]
    result = adapter_with(fw).activate(make_context())
    assert (result.state, result.retryable) == ("in_force_unproven", True)
    assert result.error_class == "PERMISSION_DENIED"


def fw_refusal() -> Any:
    """The plain-text role refusal of the narrow role."""
    from fakefw import xml_answer

    return xml_answer("API Error: Type [op] not authorized for user role.", 403)
