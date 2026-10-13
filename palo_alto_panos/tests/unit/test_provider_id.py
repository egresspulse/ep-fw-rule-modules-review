"""OD-PROVIDER-ID: a provider block is named by its two rules.

The pilot returned a JSON text naming both rules as the `rule_id` and took
it back in `remove_provider_block`. The Client decided that the Rules Engine
passes both names, and that the `rule_id` of a provider block is the name of
its deny rule.
"""

from __future__ import annotations

from fakefw import FakeFirewall
from support import adapter_with, make_context, provider_payload
from synthetic import provider_in_force

DENY = "EP-provider-a-deny"
PASS = "EP-provider-a-pass"


def test_apply_provider_block_returns_the_deny_rule_name_as_rule_id() -> None:
    """OD-PROVIDER-ID: `rule_id` is the deny rule's name."""
    fw = FakeFirewall()
    payload = provider_payload(["10.0.1.20"])
    result = adapter_with(fw).apply_provider_block(make_context(), payload)
    assert result.succeeded is True
    assert result.rule_id == DENY
    assert result.rule_name == DENY


def test_remove_provider_block_takes_both_rule_names() -> None:
    """OD-PROVIDER-ID: `remove_provider_block(ctx, rule_name, pass_rule_name)`."""
    fw = FakeFirewall()
    provider_in_force(fw)
    result = adapter_with(fw).remove_provider_block(make_context(), DENY, PASS)
    assert (result.succeeded, result.state) == (True, "absent")
    assert result.rule_id == DENY
    assert fw.running.rule(DENY) is None
    assert fw.running.rule(PASS) is None
