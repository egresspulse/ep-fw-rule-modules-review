"""OD-UNDO-BUDGET: every writing call keeps a share of its deadline for undo.

The Client chose option (a): a share set at integration, default 20 percent.
The forward steps stop when only that share is left, the undo steps run in
it, and whatever the module could not undo, rule or object, is named in
`error_detail` and in `created_objects`. The pilot held back 25 percent, at
most five seconds, and named only the objects it left.
"""

from __future__ import annotations

import inspect

import pytest
from fakefw import FakeFirewall, rest_error
from support import (
    RULE,
    FakeClock,
    adapter_with,
    block_payload,
    make_context,
)

from palo_alto_panos import PaloAltoPanosAdapter
from palo_alto_panos.transport import RETURN_MARGIN_SECONDS


class TimedFirewall(FakeFirewall):
    """A fake firewall that records the timeout of every request."""

    def __init__(self) -> None:
        """Keep the clock the wire advances."""
        super().__init__()
        self.timeouts: list = []

    def send(self, url, method, headers, body, timeout):  # type: ignore[no-untyped-def]
        """Record the timeout, then answer as the fake does."""
        self.timeouts.append(timeout)
        return super().send(url, method, headers, body, timeout)


def test_default_share_is_twenty_percent_of_the_deadline() -> None:
    """OD-UNDO-BUDGET: a 10 s call gives its forward steps 8 s."""
    parameter = inspect.signature(PaloAltoPanosAdapter).parameters["undo_share"]
    assert parameter.default == 0.2
    fw = TimedFirewall()
    adapter_with(fw, FakeClock(), 10).apply_block_rule(make_context(), block_payload())
    assert fw.timeouts[0] == pytest.approx(8 - RETURN_MARGIN_SECONDS)


def test_share_is_a_constructor_argument() -> None:
    """The Client sets the share when it builds the adapter."""
    fw = TimedFirewall()
    clock = FakeClock()
    adapter = PaloAltoPanosAdapter(
        lambda ca_pem, address: fw,
        deadline_seconds=10,
        undo_share=0.5,
        resolver=lambda host, port, left: ["192.0.2.10"],
        clock=clock,
        sleep=clock.sleep,
    )
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    assert fw.timeouts[0] == pytest.approx(5 - RETURN_MARGIN_SECONDS)
    with pytest.raises(ValueError):
        PaloAltoPanosAdapter(undo_share=1.0)


def test_rule_left_behind_by_the_undo_is_named_in_both_places() -> None:
    """OD-UNDO-BUDGET: leftovers are named, the rule included.

    The move is refused, so the call undoes; the delete of the rule is
    refused at every attempt, so the rule stays, and the objects it still
    uses cannot be deleted either. All four must be named.
    """
    fw = FakeFirewall()
    fw.fail(
        lambda r: r.target().startswith("POST") and ":move" in r.path,
        rest_error(3, "Invalid Command", 17),
    )
    fw.fail(
        lambda r: r.is_rest("DELETE", "Policies/SecurityRules"),
        rest_error(2, "Unknown internal server error", status=500),
    )
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert result.succeeded is False
    left = [RULE, "EP-svc-tcp-443", "EP-dst-blocked-a-lab-example", "EP-src-10-0-1-10"]
    assert result.created_objects == left
    assert f"not undone: {', '.join(left)}" in (result.error_detail or "")
    assert fw.candidate.rule(RULE) is not None
