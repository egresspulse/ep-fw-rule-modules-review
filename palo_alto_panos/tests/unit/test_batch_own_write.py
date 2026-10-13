"""Conformance R2-C1 (OD-ACTIVATE, M2): activate() compares with its own write.

The proof of a batch compared each managed rule in force with the same
rule in the candidate only. A person who narrowed or switched off a
managed drop rule in both configurations left activate() reporting
`enforced`. Each rule in force is now also compared with what the module
writes for its names; any difference is CONFLICT naming the field.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from fakefw import FakeFirewall
from support import RULE, adapter_with, make_context
from synthetic import block_in_force, provider_in_force

CHANGES = [
    ({"disabled": "yes"}, "disabled"),
    ({"application": {"member": ["ssl"]}}, "application"),
    ({"from": {"member": ["trust"]}}, "from"),
    ({"negate-source": "yes"}, "negate-source"),
    ({"action": "reset-both"}, "action"),
]


@pytest.mark.parametrize("changes, named", CHANGES)
def test_rule_changed_in_both_configurations_is_conflict(
    changes: Dict[str, Any], named: str
) -> None:
    """R2-C1: the same change in candidate and running is not enforced."""
    fw = FakeFirewall()
    block_in_force(fw)
    for config in (fw.candidate, fw.running):
        rule = config.rule(RULE)
        assert rule is not None
        rule.update(changes)
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert named in (result.error_detail or "")


def test_clean_rule_and_provider_block_stay_enforced() -> None:
    """R2-C1: the module's own rules, a pass rule with several sources too."""
    fw = FakeFirewall()
    block_in_force(fw)
    provider_in_force(fw)
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.state) == (True, "enforced")
