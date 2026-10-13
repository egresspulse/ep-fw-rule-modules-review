"""Conformance C4 (OD-ACTIVATE): only a paired pass rule is exempt.

The pilot's proof of a batch skipped every managed allow rule and exempted
any rule with the managed prefix directly above a drop rule. A managed
allow rule for the same traffic above a block then let `activate()` report
`enforced`, and a pass rule that had moved away from its deny rule was
never noticed. Now only the pass rule of a provider block is exempt:
directly above, with the deny rule's destinations and services, the deny
rule dropping traffic from any source, and in force as staged. Every
managed allow rule must sit directly ahead of its deny rule.
"""

from __future__ import annotations

from typing import Any

from fakefw import FakeFirewall, allow_rule
from support import adapter_with, block_payload, make_context
from synthetic import provider_in_force

PASS = "EP-provider-a-pass"
DENY = "EP-provider-a-deny"


def _both(fw: FakeFirewall, entry: Any, before: str) -> None:
    """Put a rule in candidate and running, directly above another rule.

    Where the other rule is not in force yet, the rule goes on top.
    """
    for config in (fw.candidate, fw.running):
        names = config.names()
        index = names.index(before) if before in names else 0
        config.rules.insert(index, dict(entry))


def test_managed_allow_rule_above_a_block_is_conflict() -> None:
    """C4: a prefixed allow rule for the same traffic is not a pass rule."""
    fw = FakeFirewall()
    payload = block_payload(activate=False)
    staged = adapter_with(fw).apply_block_rule(make_context(), payload)
    assert staged.state == "staged"
    _both(fw, allow_rule("EP-wide-allow"), payload["rule_name"])
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert "EP-wide-allow" in (result.error_detail or "")


def test_provider_block_in_place_is_proved() -> None:
    """C4: the paired pass rule directly above its deny rule is exempt."""
    fw = FakeFirewall()
    provider_in_force(fw)
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.state) == (True, "enforced")


def test_pass_rule_away_from_its_deny_rule_is_conflict() -> None:
    """C4, C9 (c): a rule between them that matches no traffic of the block."""
    fw = FakeFirewall()
    provider_in_force(fw)
    _both(fw, allow_rule("between", **{"from": {"member": ["dmz"]}}), DENY)
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert PASS in (result.error_detail or "")


def test_pass_rule_below_its_deny_rule_is_conflict() -> None:
    """C4, C9 (c): no traffic conflict for the deny rule, but no exemption."""
    fw = FakeFirewall()
    provider_in_force(fw)
    for config in (fw.candidate, fw.running):
        entry = config.rule(PASS)
        assert entry is not None
        config.rules.remove(entry)
        config.rules.insert(config.names().index(DENY) + 1, entry)
    result = adapter_with(fw).activate(make_context())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert "not directly ahead of its deny rule" in (result.error_detail or "")
