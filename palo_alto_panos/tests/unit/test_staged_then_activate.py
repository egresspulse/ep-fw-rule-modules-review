"""Decision D4 (conformance finding 3, P2): staged, then asked to activate.

The pilot returned `staged` and `already_present` without a commit when a
rule that was only staged was applied again with `activate: true`, so a
half-finished block could wait for anyone's next commit. The same payload
with `activate: true` now commits in that call and reads the rule back: no
write request, exactly one commit, state `enforced`.
"""

from __future__ import annotations

from fakefw import FakeFirewall
from support import RULE, adapter_with, block_payload, make_context, provider_payload


def test_staged_rule_applied_again_with_activate_true_is_committed() -> None:
    """P2, second half: no write and exactly one commit; `enforced`."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    first = adapter.apply_block_rule(make_context(), block_payload(activate=False))
    assert (first.succeeded, first.state) == (True, "staged")
    assert fw.running.rule(RULE) is None
    received = len(fw.received)
    second = adapter.apply_block_rule(make_context(), block_payload(activate=True))
    later = fw.received[received:]
    rest_writes = [
        r for r in later if r.path.startswith("/restapi/") and r.method != "GET"
    ]
    commits = [r for r in later if r.is_xml("commit")]
    assert (second.succeeded, second.state) == (True, "enforced")
    assert second.already_present is True
    assert second.activation_id is not None
    assert rest_writes == []
    assert len(commits) == 1
    assert fw.running.rule(RULE) is not None


def test_staged_rule_applied_again_with_activate_false_stays_staged() -> None:
    """A.6: `activate: false` stages only; nothing is committed."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    again = adapter.apply_block_rule(make_context(), block_payload(activate=False))
    assert (again.succeeded, again.state, again.already_present) == (
        True,
        "staged",
        True,
    )
    assert fw.commits() == []


def test_staged_provider_block_applied_again_with_activate_true_is_committed() -> None:
    """D4 for the provider block (A.4.7)."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    payload = provider_payload(["10.0.1.20"], activate=False)
    assert adapter.apply_provider_block(make_context(), payload).state == "staged"
    payload["activate"] = True
    result = adapter.apply_provider_block(make_context(), payload)
    assert (result.succeeded, result.state) == (True, "enforced")
    assert len(fw.commits()) == 1
