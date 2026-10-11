"""Conformance C2 (A.2.8): a change of unknown fate to the pass rule is undone.

The pilot registered the undo of a `PUT` or `DELETE` of the pass rule, and of
the delete of an address the pass rule no longer used, only after a
successful answer. A request that reached the firewall and got no answer
left its change staged and unnamed. The undo is now registered when the
request succeeded or its fate is unknown; addresses come back before the
pass rule.
"""

from __future__ import annotations

import copy
from typing import Any, Callable, List

from fakefw import FakeFirewall, Request, no_answer
from support import adapter_with, make_context, provider_payload
from synthetic import provider_in_force

from palo_alto_panos.transport import WireOutcome

PASS = "EP-provider-a-pass"
DENY = "EP-provider-a-deny"
DROPPED = "EP-src-10-0-1-21"


def _applied_unseen(fw: FakeFirewall) -> Callable[[Request], WireOutcome]:
    """Apply the request on the fake, then lose its answer."""

    def answer(request: Request) -> WireOutcome:
        """Let the change happen; the answer never arrives."""
        fw._answer(request)
        return no_answer()

    return answer


def _snapshot(fw: FakeFirewall) -> List[Any]:
    """Return the candidate rules and addresses, for comparison."""
    return [copy.deepcopy(fw.candidate.rules), copy.deepcopy(fw.candidate.addresses)]


def test_put_of_the_pass_rule_with_an_unknown_fate_is_undone() -> None:
    """C2: the PUT may have changed the rule; the undo puts it back."""
    fw = FakeFirewall()
    provider_in_force(fw)
    before = _snapshot(fw)
    fw.fail(lambda r: r.method == "PUT" and PASS in r.url, _applied_unseen(fw))
    result = adapter_with(fw).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"])
    )
    assert result.succeeded is False
    assert _snapshot(fw) == before
    assert fw.commits() == []


def test_delete_of_the_pass_rule_with_an_unknown_fate_is_undone() -> None:
    """C2: an emptied exempt list; the DELETE got no answer."""
    fw = FakeFirewall()
    provider_in_force(fw)
    fw.fail(lambda r: r.method == "DELETE" and PASS in r.url, _applied_unseen(fw))
    result = adapter_with(fw).apply_provider_block(make_context(), provider_payload([]))
    assert result.succeeded is False
    assert fw.candidate.names()[:2] == [PASS, DENY]
    assert fw.commits() == []


def test_delete_of_an_unused_address_with_an_unknown_fate_is_undone() -> None:
    """C2: the address a changed pass rule no longer uses comes back first."""
    fw = FakeFirewall()
    provider_in_force(fw)
    before = _snapshot(fw)
    fw.fail(lambda r: r.method == "DELETE" and DROPPED in r.url, _applied_unseen(fw))
    result = adapter_with(fw).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"])
    )
    assert result.succeeded is False
    assert _snapshot(fw) == before
    assert fw.commits() == []
