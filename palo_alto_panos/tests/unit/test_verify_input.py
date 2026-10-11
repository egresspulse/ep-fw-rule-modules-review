"""OD-VERIFY-INPUT: `verify_status` takes the rule payload and compares.

The pilot's `verify_status` took a rule name and could only say whether a
rule of that name existed. With the payload the module compares the rule it
finds with what it would write, in force and staged alike, and a rule that
differs is CONFLICT with `observed` filled (A.4.6). The payload's
`activate` is ignored and nothing is written.
"""

from __future__ import annotations

from fakefw import ADMIN, FakeFirewall
from support import adapter_with, block_payload, make_context
from synthetic import block_in_force, staged_block, written_rule

OTHER_DESTINATION = {
    "kind": "fqdn",
    "value": "blocked-b.lab.example",
    "object_name": "EP-dst-blocked-b-lab-example",
}


def test_rule_in_force_as_asked_is_enforced() -> None:
    """A.4.6: the payload's rule in force is `enforced`; nothing written."""
    fw = FakeFirewall()
    block_in_force(fw)
    for activate in (True, False):
        payload = block_payload(activate=activate)
        result = adapter_with(fw).verify_status(make_context(), payload)
        assert (result.succeeded, result.state) == (True, "enforced")
    assert fw.writes() == []


def test_rule_in_force_with_another_destination_is_conflict() -> None:
    """A.4.6: a rule of that name that differs is CONFLICT, observed filled."""
    fw = FakeFirewall()
    block_in_force(fw)
    payload = block_payload(destination=OTHER_DESTINATION)
    result = adapter_with(fw).verify_status(make_context(), payload)
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "CONFLICT"
    assert result.observed is not None
    assert result.observed.destination == ["EP-dst-blocked-a-lab-example"]
    assert fw.writes() == []


def test_staged_rule_that_differs_is_conflict() -> None:
    """A.4.6: the staged rule is compared as well."""
    fw = FakeFirewall()
    staged_block(fw)
    payload = block_payload(destination=OTHER_DESTINATION)
    result = adapter_with(fw).verify_status(make_context(), payload)
    assert result.error_class == "CONFLICT"
    assert result.observed is not None


def test_disabled_rule_in_force_is_conflict() -> None:
    """A.4.6, D3: a disabled rule is a rule that differs."""
    fw = FakeFirewall()
    block_in_force(fw)
    fw.stage_as(ADMIN, lambda config: None)
    entry = written_rule()
    entry["disabled"] = "yes"
    fw.running.rules[0] = entry
    result = adapter_with(fw).verify_status(make_context(), block_payload())
    assert result.error_class == "CONFLICT"
    assert result.observed is not None and result.observed.enabled is False
