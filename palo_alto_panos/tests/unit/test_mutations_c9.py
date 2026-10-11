"""Conformance C9 (A.9): five changes to the module that no test noticed.

Each test below fails when one of these mutations is applied to the
source, and passes on the module as it is:

(a) `_in_force` ignores the content of the rule in force;
(b) `activate()` ignores an allow rule above a managed deny rule;
(c) the position check ignores where the pass rule of a provider block sits;
(d) the job wait ignores the deadline;
(e) "No such node" on the rulebase node reads as an empty rulebase.
"""

from __future__ import annotations

from typing import Any

from fakefw import ADMIN, FakeFirewall, allow_rule, rest_error, xml_answer
from support import (
    RULE,
    FakeClock,
    ScriptedWire,
    adapter_with,
    block_payload,
    make_context,
    provider_payload,
)
from synthetic import block_in_force, provider_in_force

from palo_alto_panos.adapter import JOB_POLL_SECONDS

PASS = "EP-provider-a-pass"
DENY = "EP-provider-a-deny"
NO_SUCH_NODE = xml_answer(
    '<response status="error"><msg><line>No such node</line></msg></response>'
)


def test_a_rule_in_force_with_other_content_is_not_enforced() -> None:
    """(a): candidate as planned, running narrowed: staged, not enforced."""
    fw = FakeFirewall()
    block_in_force(fw)

    def narrow(config: Any) -> None:
        """Narrow the rule in force; the candidate keeps the plan."""
        entry = config.rule(RULE)
        entry["from"] = {"member": ["trust"]}

    narrow(fw.running)
    fw.dirty[("rule", RULE)] = ADMIN
    result = adapter_with(fw).apply_block_rule(
        make_context(), block_payload(activate=False)
    )
    assert (result.succeeded, result.state) == (True, "staged")
    assert result.already_present is True


def test_activate_with_an_allow_rule_above_a_deny_rule_is_conflict() -> None:
    """(b): an enabled allow rule that overlaps the traffic, not managed."""
    fw = FakeFirewall()
    payload = block_payload(activate=False)
    assert adapter_with(fw).apply_block_rule(make_context(), payload).state == "staged"
    for config in (fw.candidate, fw.running):
        config.rules.insert(0, allow_rule("customer-allow"))
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert "below allow rule customer-allow" in (result.error_detail or "")


def test_pass_rule_below_its_deny_rule_is_conflict_on_apply() -> None:
    """(c): no traffic conflict for the deny rule; the pass rule's place."""
    fw = FakeFirewall()
    provider_in_force(fw)
    for config in (fw.candidate, fw.running):
        entry = config.rule(PASS)
        config.rules.remove(entry)
        config.rules.insert(config.names().index(DENY) + 1, entry)
    result = adapter_with(fw).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20", "10.0.1.21"])
    )
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert PASS in (result.error_detail or "")


def test_a_job_that_keeps_running_ends_the_call_within_the_deadline() -> None:
    """(d): TIMEOUT, `activating`, a bounded number of polls."""
    clock = FakeClock()
    fw = FakeFirewall(clock=clock, cost=0.05)
    fw.job_polls = 10**6
    start = clock.now
    result = adapter_with(fw, clock).apply_block_rule(make_context(), block_payload())
    assert (result.state, result.error_class, result.retryable) == (
        "activating",
        "TIMEOUT",
        True,
    )
    assert "is still running" in (result.error_detail or "")
    polls = sum(1 for r in fw.received if r.is_xml("op", "<show><jobs><id>"))
    assert polls <= 25.0 / JOB_POLL_SECONDS + 1
    assert clock.now - start <= 25.0


def test_no_such_node_on_the_rulebase_node_never_confirms_a_removal() -> None:
    """(e): candidate 404, rule and node "No such node": VENDOR_ERROR."""
    candidate_absent = rest_error(5, "Object Not Present", 7, status=404)
    wire = ScriptedWire([candidate_absent, NO_SUCH_NODE, NO_SUCH_NODE])
    result = adapter_with(wire).remove_block_rule(make_context(), RULE)
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert result.state != "absent"
