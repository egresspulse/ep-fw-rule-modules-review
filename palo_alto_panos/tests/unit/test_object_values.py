"""Conformance C1 (M2): the values of a rule's objects count, not only names.

The pilot compared the member names of a rule. An administrator who changed
the value of a referenced address or service object and committed still got
`enforced` from `verify_status`, from an apply of a rule already present and
from the read-back. Now each object of the plan is read (in force with the
operational read, staged with a REST read) and compared with its planned
value; a difference or a missing object is CONFLICT naming the object, with
`observed` filled.
"""

from __future__ import annotations

from typing import Any, Dict

from fakefw import FakeFirewall, xml_answer
from support import (
    DST_OBJECT,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    adapter_with,
    block_payload,
    make_context,
)
from synthetic import block_in_force


def _change(fw: FakeFirewall, kind: str, name: str, **fields: Any) -> None:
    """Change an object in candidate and running, as a committed change."""
    for config in (fw.candidate, fw.running):
        entry: Dict[str, Any] = dict(config.objects(kind)[name])
        entry.update(fields)
        config.objects(kind)[name] = entry


def test_verify_status_sees_a_changed_source_address() -> None:
    """C1: the rule in force refers to an object whose value changed."""
    fw = FakeFirewall()
    block_in_force(fw)
    _change(fw, "address", SRC_OBJECT, **{"ip-netmask": "10.9.9.9/32"})
    result = adapter_with(fw).verify_status(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert SRC_OBJECT in (result.error_detail or "")
    assert result.observed is not None


def test_verify_status_sees_a_changed_service_port() -> None:
    """C1: the same for the service object."""
    fw = FakeFirewall()
    block_in_force(fw)
    _change(fw, "service", SVC_OBJECT, protocol={"tcp": {"port": "8443"}})
    result = adapter_with(fw).verify_status(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert SVC_OBJECT in (result.error_detail or "")


def test_verify_status_with_no_such_node_for_an_object_is_vendor_error() -> None:
    """C1, R2-C4: "No such node" for an object proves nothing: VENDOR_ERROR."""
    fw = FakeFirewall()
    block_in_force(fw)
    del fw.running.addresses[DST_OBJECT]
    result = adapter_with(fw).verify_status(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert DST_OBJECT in (result.error_detail or "")


def test_verify_status_of_a_staged_rule_sees_a_changed_staged_object() -> None:
    """C1: for a staged rule the candidate objects are compared."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    staged = adapter.apply_block_rule(make_context(), block_payload(activate=False))
    assert staged.state == "staged"
    entry = dict(fw.candidate.addresses[SRC_OBJECT], **{"ip-netmask": "10.9.9.9/32"})
    fw.candidate.addresses[SRC_OBJECT] = entry
    result = adapter.verify_status(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert SRC_OBJECT in (result.error_detail or "")
    assert result.observed is not None


def test_apply_of_a_present_rule_with_another_object_in_force_is_not_enforced() -> None:
    """C1: the already-present path reads the objects in force too.

    The candidate holds the planned value (so nothing is written) and the
    running configuration another one: the call does not report the block
    in force; the read-back after its commit finds the difference.
    """
    fw = FakeFirewall()
    block_in_force(fw)
    entry = dict(fw.running.addresses[SRC_OBJECT], **{"ip-netmask": "10.9.9.9/32"})
    fw.running.addresses[SRC_OBJECT] = entry
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert SRC_OBJECT in (result.error_detail or "")
    assert result.state != "enforced"
    assert fw.writes() == fw.commits()


def test_read_back_with_another_object_value_is_conflict_not_unproven() -> None:
    """C1: a completed read of an object that differs settles the call."""
    fw = FakeFirewall()
    other = xml_answer(
        "<response status='success'><result>"
        f"<entry name='{SRC_OBJECT}'><ip-netmask>10.9.9.9/32</ip-netmask></entry>"
        "</result></response>"
    )
    fw.fail(lambda r: r.is_xml("op", f"/address/entry[@name='{SRC_OBJECT}']"), other)
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state, result.error_class) == (
        False,
        "failed",
        "CONFLICT",
    )
    assert result.retryable is False
    assert result.activation_id is not None
    assert fw.running.rule(RULE) is not None
