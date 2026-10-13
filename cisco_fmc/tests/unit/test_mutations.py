"""Tests that kill the mutation probes of `tests/mutation_probes.py` (A.9).

A.9: a test is evidence only when it fails if the behavior it names is
absent. Each test here names the probe it kills; `tests/mutation_probes.py`
applies each probe to a scratch copy of the module and proves the named
test red. The other probes are killed by tests in test_rules.py,
test_deploy.py and test_health.py, named in the probe list.
"""

from __future__ import annotations

from typing import Any

from fakefmc import FakeFmc
from support import (
    RULE,
    FakeClock,
    adapter_with,
    block_payload,
    json_answer,
    make_context,
)

from cisco_fmc import CiscoFmcAdapter
from support import fake_resolver


def test_m1_the_read_back_compares_content() -> None:
    """M1: a rule changed during the deployment is CONFLICT, not enforced."""
    fmc = FakeFmc()

    def finish_and_disable(request: Any) -> Any:
        """Let the task end, then disable the rule as a person might."""
        answer = fmc._answer(request)
        rule = fmc.rule(RULE)
        if rule is not None:
            rule["enabled"] = False
        return answer

    fmc.fail(lambda r: "/job/taskstatuses/" in r.path, finish_and_disable)
    result = adapter_with(fmc).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert result.activation_id is not None


def test_m2_activate_finds_an_allow_rule_above() -> None:
    """M2: an enabled ALLOW rule above a managed BLOCK rule fails activate."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    fmc.add_rule({"name": "allow-all", "action": "ALLOW"}, index=0)
    result = adapter.activate(make_context())
    assert result.error_class == "CONFLICT"
    assert "allow-all" in (result.error_detail or "")


def test_m4_the_task_wait_stops_at_the_deadline() -> None:
    """M4: a task that never ends is still running at the deadline."""
    fmc = FakeFmc()
    fmc.task_polls = 10**6
    clock = FakeClock()
    result = adapter_with(fmc, clock, deadline_seconds=60.0).apply_block_rule(
        make_context(), block_payload()
    )
    assert result.state == "activating"
    assert "is still running" in (result.error_detail or "")
    assert clock.now - 1000.0 <= 60.0


def test_m6_the_undo_gets_the_share_kept_for_it() -> None:
    """M6: the forward steps spent their budget; the undo still runs."""
    fmc = FakeFmc()
    clock = FakeClock()

    def slow_refusal(request: Any) -> Any:
        """Spend the forward budget, then refuse the rule create."""
        clock.now += 85.0
        from fakefmc import error

        return error(400, "Invalid object reference.")

    fmc.fail(
        lambda r: r.method == "POST" and r.path.endswith("/accessrules"), slow_refusal
    )
    adapter = CiscoFmcAdapter(
        lambda ca, address: fmc,
        deadline_seconds=100.0,
        undo_share=0.2,
        resolver=fake_resolver,
        clock=clock,
        sleep=clock.sleep,
        jitter=lambda low, high: high,
    )
    result = adapter.apply_block_rule(make_context(), block_payload(activate=False))
    assert result.error_class == "VALIDATION"
    assert result.created_objects == []
    assert fmc.object_named("EP-src-10.0.1.10") is None


def test_m7_the_read_back_gets_the_whole_deadline() -> None:
    """M7: a deployment that used the forward budget is still proved."""
    fmc = FakeFmc()
    clock = FakeClock()
    spent = {"done": False}

    def slow_task(request: Any) -> Any:
        """Answer the task read late, once."""
        if not spent["done"]:
            spent["done"] = True
            clock.now += 79.9
        return fmc._answer(request)

    fmc.fail(lambda r: "/job/taskstatuses/" in r.path, slow_task)
    adapter = CiscoFmcAdapter(
        lambda ca, address: fmc,
        deadline_seconds=100.0,
        resolver=fake_resolver,
        clock=clock,
        sleep=clock.sleep,
        jitter=lambda low, high: high,
    )
    fmc.task_polls = 0
    result = adapter.apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")


def test_m10_a_page_without_a_count_is_a_fault() -> None:
    """M10: a list answer that states no count is never taken whole."""
    fmc = FakeFmc()
    fmc.fail("accesspolicies", json_answer(200, {"items": fmc.policies}))
    result = adapter_with(fmc).health_check(make_context())
    assert result.error_class == "VENDOR_ERROR"
    assert "states no count" in (result.error_detail or "")


def test_m11_a_pass_rule_pairs_only_with_its_destination() -> None:
    """M11: a managed ALLOW rule above with another destination is no pair."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    fmc.add_rule(
        {
            "name": "EP-unrelated-pass",
            "action": "ALLOW",
            "destinationNetworks": {"objects": [{"id": "x", "name": "EP-elsewhere"}]},
        },
        index=0,
    )
    result = adapter.activate(make_context())
    assert result.error_class == "CONFLICT"
    assert "EP-unrelated-pass" in (result.error_detail or "")
