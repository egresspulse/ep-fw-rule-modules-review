"""M2 and decision D3: a narrower rule must not read as enforced.

The pilot compared source, destination, service and action. A rule of the
block's name that a person narrowed to one zone or one application, limited
in time or switched off, read as `already_present` and `enforced` while it
blocked less than the payload asks. Section 1.2 "Match on PAN-OS" compares
every match field; any difference is CONFLICT with `observed` filled and the
differing field named. Each test drives a whole public method against the
fake firewall.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from fakefw import FakeFirewall
from support import adapter_with, block_payload, make_context
from synthetic import written_objects, written_rule

NARROWED = [
    ({"from": {"member": ["trust"]}}, "from"),
    ({"to": {"member": ["untrust"]}}, "to"),
    ({"negate-source": "yes"}, "negate-source"),
    ({"negate-destination": "yes"}, "negate-destination"),
    ({"source-user": {"member": ["corp-alice"]}}, "source-user"),
    ({"application": {"member": ["ssl"]}}, "application"),
    ({"category": {"member": ["social-networking"]}}, "category"),
    ({"source-hip": {"member": ["managed"]}}, "source-hip"),
    ({"destination-hip": {"member": ["managed"]}}, "destination-hip"),
    ({"schedule": "office-hours"}, "schedule"),
    ({"action": "deny"}, "action"),
    ({"disabled": "yes"}, "disabled"),
    # Conformance C5: two more fields that change what a rule blocks.
    ({"rule-type": "intrazone"}, "rule-type"),
    ({"rule-type": "interzone"}, "rule-type"),
    ({"icmp-unreachable": "yes"}, "icmp-unreachable"),
    # Conformance R2-C2: fields 1.2 does not list that also narrow a rule.
    ({"source-device": {"member": ["phones"]}}, "source-device"),
    ({"destination-device": {"member": ["printers"]}}, "destination-device"),
    ({"source-imsi": {"member": ["001010123456789"]}}, "source-imsi"),
    ({"source-imei": {"member": ["490154203237518"]}}, "source-imei"),
    ({"source-nw-slice": {"member": ["slice-1"]}}, "source-nw-slice"),
    ({"target": {"devices": {"entry": "fw-2"}}}, "target"),
]


def _firewall_with(changes: Dict[str, Any]) -> FakeFirewall:
    """A firewall where the block's rule is in force, narrowed by `changes`."""
    fw = FakeFirewall()
    for kind, entry in written_objects():
        fw.add_object(kind, entry)
    rule = written_rule()
    rule.update(changes)
    fw.add_running_rule(rule)
    return fw


@pytest.mark.parametrize("changes, field", NARROWED, ids=[f for _, f in NARROWED])
def test_apply_meets_a_narrowed_rule_with_conflict(
    changes: Dict[str, Any], field: str
) -> None:
    """A.2.5, A.2.14: apply_block_rule on a narrowed rule is CONFLICT."""
    fw = _firewall_with(changes)
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "CONFLICT"
    assert result.already_present is False
    assert result.observed is not None
    assert field in (result.error_detail or "")
    assert fw.writes() == []


@pytest.mark.parametrize("changes, field", NARROWED, ids=[f for _, f in NARROWED])
def test_verify_meets_a_narrowed_rule_with_conflict(
    changes: Dict[str, Any], field: str
) -> None:
    """A.4.6: verify_status on a narrowed rule is CONFLICT, never enforced."""
    fw = _firewall_with(changes)
    result = adapter_with(fw).verify_status(make_context(), block_payload())
    assert result.error_class == "CONFLICT"
    assert result.state == "failed"
    assert result.observed is not None
    assert field in (result.error_detail or "")


def test_rule_as_written_is_already_present_and_enforced() -> None:
    """The same rule as the module writes it is still `already_present`."""
    fw = _firewall_with({})
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")
    assert result.already_present is True
    assert fw.writes() == []


@pytest.mark.parametrize(
    "changes",
    [
        {"rule-type": "universal"},
        {"icmp-unreachable": "no"},
        {"source-device": {"member": ["any"]}},
        {"target": {"negate": "no"}},
    ],
)
def test_explicit_defaults_of_the_c5_fields_still_match(
    changes: Dict[str, Any],
) -> None:
    """C5: "universal" and "no" are what an absent field means."""
    fw = _firewall_with(changes)
    result = adapter_with(fw).verify_status(make_context(), block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")
