"""M3, A.2.14 and A.4.7: a moved rule must not read as enforced.

The pilot never read the rule order after placing a rule, so a block that a
second administrator moved below an allow rule for the same traffic still
read as `already_present` and `enforced`, and an existing pass rule of a
provider block was accepted wherever it sat (conformance finding 19). The
module now checks the position wherever it checks content: after the move
and before any commit (in the candidate order of the REST list), for a rule
already present, in the read-back and in `verify_status` (in the order of
the rulebase in force).
"""

from __future__ import annotations

from typing import Any, Dict

import pytest

from fakefw import ADMIN, OTHER_ADMIN, FakeFirewall, allow_rule
from support import (
    RULE,
    adapter_with,
    block_payload,
    make_context,
    provider_payload,
)
from synthetic import provider_in_force

from palo_alto_panos import translate

LAB_ALLOW = "lab-allow-outbound"
PASS = "EP-provider-a-pass"
DENY = "EP-provider-a-deny"


def _move_in_force(fw: FakeFirewall, name: str, index: int) -> None:
    """Move a rule as a second administrator and commit that change."""

    def change(config: Any) -> None:
        """Move the rule in the candidate configuration."""
        entry = config.rule(name)
        config.rules.remove(entry)
        config.rules.insert(index, entry)

    fw.stage_as(OTHER_ADMIN, change)
    fw.commit_as(OTHER_ADMIN)


def test_block_moved_below_an_allow_rule_is_conflict_for_apply_and_verify() -> None:
    """P3: a matching rule moved below an allow rule for the same traffic.

    The lab's `lab-allow-outbound` allows trust to untrust, any to any; the
    block has zones `any`, so a block below it is CONFLICT.
    """
    fw = FakeFirewall()
    fw.add_running_rule(allow_rule(LAB_ALLOW))
    adapter = adapter_with(fw)
    first = adapter.apply_block_rule(make_context(), block_payload())
    assert (first.succeeded, first.state) == (True, "enforced")
    assert fw.running.names() == [RULE, LAB_ALLOW]
    _move_in_force(fw, RULE, 1)
    again = adapter.apply_block_rule(make_context(), block_payload())
    verified = adapter.verify_status(make_context(), block_payload())
    for result in (again, verified):
        assert (result.succeeded, result.error_class) == (False, "CONFLICT")
        assert LAB_ALLOW in (result.error_detail or "")
        assert result.observed is not None
        assert result.already_present is False
    assert fw.commits() == fw.commits()[:1]


def test_placement_below_an_allow_rule_is_conflict_before_any_commit() -> None:
    """Section 1.2 step 4: the check after the move; the staging is undone."""
    fw = FakeFirewall()
    fw.add_running_rule(allow_rule(LAB_ALLOW))
    fw.add_running_rule(allow_rule("customer-anchor", **{"from": {"member": ["dmz"]}}))
    ctx = make_context(placement={"mode": "before", "anchor": "customer-anchor"})
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert fw.commits() == []
    assert fw.candidate.names() == [LAB_ALLOW, "customer-anchor"]
    assert fw.staged_by(ADMIN) == []
    assert fw.candidate.addresses == {}


def test_allow_rule_that_cannot_match_does_not_stop_the_block() -> None:
    """Section 1.2: other zones, a disjoint source or another service."""
    fw = FakeFirewall()
    fw.add_running_rule(allow_rule("other-zones", **{"from": {"member": ["dmz"]}}))
    fw.add_running_rule(
        allow_rule("other-source", source={"member": ["192.168.0.0/16"]})
    )
    fw.add_running_rule(allow_rule("web-only", service={"member": ["service-http"]}))
    fw.add_running_rule(allow_rule("switched-off", disabled="yes"))
    ctx = make_context(
        vendor_options={
            "rest_version": "v11.1",
            "commit_admin": ADMIN,
            "from_zones": ["trust"],
            "to_zones": ["untrust"],
        },
        placement={"mode": "before", "anchor": "switched-off"},
    )
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")


def test_read_back_with_an_allow_rule_above_is_conflict_and_not_undone() -> None:
    """A.2.6, A.2.14: the order in force is read after the commit."""
    fw = FakeFirewall()
    rules_node = "/rulebase/security/rules</xpath>"

    def order_with_allow_on_top(request: Any) -> Any:
        """Answer the node read with an allow rule on top."""
        fw.running.rules.insert(0, allow_rule("late-allow"))
        answer = fw._answer(request)
        fw.running.rules.pop(0)
        return answer

    fw.fail(lambda r: r.is_xml("op", rules_node), order_with_allow_on_top)
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert "late-allow" in (result.error_detail or "")
    assert result.activation_id is not None
    assert fw.running.rule(RULE) is not None
    assert not any(r.method == "DELETE" for r in fw.received)


def test_pass_rule_that_is_not_directly_ahead_is_conflict() -> None:
    """A.4.7, conformance finding 19: the pass rule's place is checked."""
    fw = FakeFirewall()
    provider_in_force(fw)
    fw.add_running_rule(allow_rule("between", **{"from": {"member": ["dmz"]}}), 1)
    payload = provider_payload(["10.0.1.20", "10.0.1.21"])
    result = adapter_with(fw).apply_provider_block(make_context(), payload)
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert PASS in (result.error_detail or "")
    assert fw.writes() == []


def test_provider_block_in_place_is_already_present() -> None:
    """A.4.7: the pass rule directly ahead of the deny rule is no conflict."""
    fw = FakeFirewall()
    provider_in_force(fw)
    payload = provider_payload(["10.0.1.20", "10.0.1.21"])
    result = adapter_with(fw).apply_provider_block(make_context(), payload)
    assert (result.succeeded, result.state, result.already_present) == (
        True,
        "enforced",
        True,
    )
    assert fw.running.names() == [PASS, DENY]


def _traffic() -> translate.Traffic:
    """Return the traffic of the test block."""
    settings = translate.settings_from_context(make_context())
    return translate.block_traffic(
        settings, translate.plan_block(block_payload(), settings)
    )


def _view(**fields: Any) -> translate.RuleView:
    """Return the view of an allow rule with the given fields."""
    entry: Dict[str, Any] = allow_rule("above", **fields)
    return translate.rule_view(entry)


def test_may_allow_same_traffic_reads_only_the_rules_own_fields() -> None:
    """Section 1.2: what can and cannot be shown from the rule's fields."""
    traffic = _traffic()
    assert translate.may_allow_same_traffic(_view(), traffic) is True
    assert translate.may_allow_same_traffic(_view(action="deny"), traffic) is False
    assert translate.may_allow_same_traffic(_view(disabled="yes"), traffic) is False
    disjoint = _view(source={"member": ["192.168.1.0/24", "10.9.9.9/32"]})
    assert translate.may_allow_same_traffic(disjoint, traffic) is False
    ipv6 = _view(source={"member": ["2001:db8::1", "2001:db8::5-2001:db8::9"]})
    assert translate.may_allow_same_traffic(ipv6, traffic) is False
    overlapping = _view(source={"member": ["10.0.0.0/8"]})
    assert translate.may_allow_same_traffic(overlapping, traffic) is True
    ranged = _view(source={"member": ["10.0.1.1-10.0.1.20"]})
    assert translate.may_allow_same_traffic(ranged, traffic) is True
    named = _view(source={"member": ["corp-servers"]})
    assert translate.may_allow_same_traffic(named, traffic) is True
    negated = _view(source={"member": ["192.168.1.0/24"]}, **{"negate-source": "yes"})
    assert translate.may_allow_same_traffic(negated, traffic) is True
    fqdn_destination = _view(destination={"member": ["203.0.113.0/24"]})
    assert translate.may_allow_same_traffic(fqdn_destination, traffic) is True
    http_only = _view(service={"member": ["service-http"]})
    assert translate.may_allow_same_traffic(http_only, traffic) is False
    https = _view(service={"member": ["service-https"]})
    assert translate.may_allow_same_traffic(https, traffic) is True
    app_default = _view(service={"member": ["application-default"]})
    assert translate.may_allow_same_traffic(app_default, traffic) is True


@pytest.mark.parametrize("member", ["10.9.9.9", "192.168.1.1-192.168.1.20"])
def test_bare_ipv4_member_may_be_an_object_name(member: str) -> None:
    """C6: "10.9.9.9" may name an object holding anything: a possible match.

    The pilot read it as the address written out and cleared an allow rule
    above the block whose object of that name held the blocked source.
    """
    rule = _view(source={"member": [member]})
    assert translate.may_allow_same_traffic(rule, _traffic()) is True
