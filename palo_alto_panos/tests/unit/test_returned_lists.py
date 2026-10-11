"""Security item R2-S-F6: member lists and refusal details are bounded.

The pilot returned every member of a rule in `observed` and in
`ManagedRule` (700,000 sources came back), and the detail of a refused
context uncut. A member list over 10,000 entries is now VENDOR_ERROR, and
the detail of a refused context is cut to 1,024 characters.
"""

from __future__ import annotations

from fakefw import FakeFirewall
from support import RULE, adapter_with, block_payload, make_context
from synthetic import block_in_force

from palo_alto_panos.limits import MAX_LIST_ENTRIES, MAX_RETURNED_CHARACTERS

MANY = {"member": [f"EP-src-{i}" for i in range(MAX_LIST_ENTRIES + 1)]}


def _with_many_sources() -> FakeFirewall:
    """A firewall whose block rule holds more sources than the ceiling."""
    fw = FakeFirewall()
    block_in_force(fw)
    for config in (fw.candidate, fw.running):
        rule = config.rule(RULE)
        assert rule is not None
        rule["source"] = MANY
    return fw


def test_observed_with_too_many_members_is_vendor_error() -> None:
    """verify_status: the rule read in force is refused, not returned."""
    result = adapter_with(_with_many_sources()).verify_status(
        make_context(), block_payload()
    )
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert result.observed is None


def test_managed_rule_with_too_many_members_is_vendor_error() -> None:
    """list_managed_rules: no rules are returned."""
    result = adapter_with(_with_many_sources()).list_managed_rules(make_context())
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert result.rules == []


def test_detail_of_a_refused_context_is_cut() -> None:
    """A context with a 5,000-character unknown field name."""
    ctx = make_context(**{"x" * 5000: 1})
    result = adapter_with(FakeFirewall()).verify_status(ctx, block_payload())
    assert result.error_class == "VALIDATION"
    assert len(result.error_detail or "") <= MAX_RETURNED_CHARACTERS
