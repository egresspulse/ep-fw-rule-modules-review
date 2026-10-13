"""Decision D1 and the proof of absence: how the module reads what is in force.

Conformance finding 6: the pilot read the running configuration with
`type=config&action=show`, which the narrow role of section 1.6 (XML API
`commit` and `op` only) is refused with HTTP 403 (VERIFIED on PAN-OS 11.1.15).
The module now reads with the operational command `show config running` and
an xpath without `/config/`, and proves absence by the read of the rulebase
node: "No such node" answers a missing rule and a wrong path alike (M4).
These tests run against `FakeFirewall` with the narrow role.
"""

from __future__ import annotations

from typing import List

from fakefw import ADMIN, FakeFirewall, rest_error
from support import (
    RULE,
    ScriptedWire,
    adapter_with,
    block_payload,
    make_context,
    xml_answer,
)
from synthetic import block_in_force

NO_SUCH_NODE = xml_answer(
    '<response status="error"><msg><line>No such node</line></msg></response>'
)
NODE_LISTING_RULE = xml_answer(
    "<response status='success'><result><rules>"
    f"<entry name='{RULE}'><action>drop</action></entry>"
    "</rules></result></response>"
)


def _types(fw: FakeFirewall) -> List[str]:
    """Return the XML API types of every request the firewall received."""
    return [r.query.get("type", "") for r in fw.received if r.path == "/api/"]


def test_read_back_works_under_the_narrow_role() -> None:
    """D1: apply and verify reach `enforced` with `commit` and `op` only."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    applied = adapter.apply_block_rule(make_context(), block_payload())
    assert (applied.succeeded, applied.state) == (True, "enforced")
    verified = adapter.verify_status(make_context(), block_payload())
    assert (verified.succeeded, verified.state) == (True, "enforced")
    assert "config" not in _types(fw)
    reads = [r.query["cmd"] for r in fw.received if r.is_xml("op", "<running>")]
    assert reads
    assert all(
        "<xpath>devices/entry[@name='localhost.localdomain']" in r for r in reads
    )
    assert not any("/config/" in r for r in reads)


def test_no_such_node_while_the_rulebase_lists_the_rule_is_not_absent() -> None:
    """M4: a wrong path must not confirm a removal.

    The read of the rule answers "No such node" while the rulebase node in
    force lists the rule. The pilot took the first answer for absence and
    reported the removal done.
    """
    candidate_absent = rest_error(5, "Object Not Present", 7, status=404)
    wire = ScriptedWire([candidate_absent, NO_SUCH_NODE, NODE_LISTING_RULE])
    result = adapter_with(wire).remove_block_rule(make_context(), RULE)
    assert result.succeeded is False
    assert result.state != "absent"
    assert result.error_class == "VENDOR_ERROR"


def test_verify_status_is_absent_only_after_the_rulebase_read() -> None:
    """Section 1.3: absent needs the rulebase node read to succeed."""
    fw = FakeFirewall()
    result = adapter_with(fw).verify_status(make_context(), block_payload())
    assert (result.succeeded, result.state) == (True, "absent")
    assert any(r.is_xml("op", "/rulebase/security/rules</xpath>") for r in fw.received)


def test_failed_rulebase_read_is_never_absent() -> None:
    """Section 1.3: when the node read fails the result is the fault's class."""
    fw = FakeFirewall()
    fw.fail(
        lambda r: r.is_xml("op", "/rulebase/security/rules</xpath>"),
        rest_error(13, "Internal Error", status=500),
    )
    for call in ("verify", "remove"):
        adapter = adapter_with(fw)
        if call == "verify":
            result = adapter.verify_status(make_context(), block_payload())
        else:
            result = adapter.remove_block_rule(make_context(), RULE)
        assert result.succeeded is False
        assert result.state != "absent"


def test_missing_vsys_is_never_absent() -> None:
    """P5: with a vsys that does not exist, neither method says `absent`."""
    fw = FakeFirewall()
    ctx = make_context(vendor_options={"rest_version": "v11.1", "vsys": "vsys9"})
    adapter = adapter_with(fw)
    removed = adapter.remove_block_rule(
        make_context(
            vendor_options={
                "rest_version": "v11.1",
                "vsys": "vsys9",
                "commit_admin": ADMIN,
            }
        ),
        RULE,
    )
    verified = adapter.verify_status(ctx, block_payload())
    for result in (removed, verified):
        assert result.succeeded is False
        assert result.state != "absent"


def test_health_check_sends_the_read_of_the_rulebase_node() -> None:
    """A.4.3, P14: health_check sends the read the read-back rests on."""
    fw = FakeFirewall()
    block_in_force(fw)
    result = adapter_with(fw).health_check(make_context())
    assert result.succeeded is True
    assert any(r.is_xml("op", "/rulebase/security/rules</xpath>") for r in fw.received)
    assert fw.writes() == []


def test_health_check_fails_when_the_rulebase_read_is_refused() -> None:
    """A.4.3: an account that cannot read back fails at the health check."""
    fw = FakeFirewall()
    refusal = xml_answer("API Error: Type [op] not authorized for user role.", 403)
    fw.fail(lambda r: r.is_xml("op", "<running>"), refusal)
    result = adapter_with(fw).health_check(make_context())
    assert result.succeeded is False
    assert result.error_class == "PERMISSION_DENIED"
