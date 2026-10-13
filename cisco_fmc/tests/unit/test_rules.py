"""Objects and rules against the fake Management Center (2.2, A.2.5, A.2.14).

These cases stage only (`activate: false`); deployment is in
tests/unit/test_deploy.py.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from fakefmc import OTHER_ADMIN, FakeFmc, error
from support import (
    DST_OBJECT,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    adapter_with,
    block_payload,
    make_context,
    options,
    provider_payload,
)

OWN = [SRC_OBJECT, DST_OBJECT, SVC_OBJECT]


def staged(**changes: Any) -> Dict[str, Any]:
    """Return a block payload that stages only."""
    return block_payload(activate=False, **changes)


def allow(name: str, **fields: Any) -> Dict[str, Any]:
    """Build an enabled ALLOW rule with no restriction (any)."""
    entry: Dict[str, Any] = {"name": name, "action": "ALLOW", "enabled": True}
    entry.update(fields)
    return entry


def test_a_new_rule_is_staged_with_its_objects() -> None:
    """Objects created, rule created at index 1, state staged, UUID returned."""
    fmc = FakeFmc()
    result = adapter_with(fmc).apply_block_rule(make_context(), staged())
    assert (result.succeeded, result.state) == (True, "staged")
    rule = fmc.rule(RULE)
    assert rule is not None and result.rule_id == rule["id"]
    assert fmc.rule_names()[0] == RULE
    assert set(result.created_objects) == set(OWN)
    assert fmc.deployments() == []
    for name in OWN:
        assert fmc.object_named(name) is not None
    assert rule["action"] == "BLOCK" and rule["logBegin"] is True


def test_the_same_request_again_writes_nothing() -> None:
    """C2, A.2.5: already_present, the same rule_id, reads only."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    first = adapter.apply_block_rule(make_context(), staged())
    sent = len(fmc.writes())
    again = adapter.apply_block_rule(make_context(), staged())
    assert (again.succeeded, again.state, again.already_present) == (
        True,
        "staged",
        True,
    )
    assert again.rule_id == first.rule_id
    assert len(fmc.writes()) == sent


def test_a_rule_with_another_destination_is_conflict_with_no_write() -> None:
    """C3, A.2.14: CONFLICT, observed filled, nothing written."""
    fmc = FakeFmc()
    fmc.add_object("hosts", {"name": "EP-other", "value": "10.9.9.9"})
    other = list(fmc.objects["hosts"].values())[0]
    fmc.add_rule(
        {
            "name": RULE,
            "action": "BLOCK",
            "destinationNetworks": {
                "objects": [{"id": other["id"], "name": "EP-other", "type": "Host"}]
            },
        }
    )
    result = adapter_with(fmc).apply_block_rule(make_context(), staged())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert result.observed is not None and result.observed.destination == ["EP-other"]
    assert "destinations" in (result.error_detail or "")
    assert fmc.writes() == []


@pytest.mark.parametrize(
    "fields",
    [
        {"enabled": False},
        {"applications": {"applications": [{"name": "HTTP"}]}},
        {"action": "BLOCK_RESET"},
    ],
    ids=["disabled", "narrowed", "reset"],
)
def test_an_edited_copy_is_conflict(fields: Dict[str, Any]) -> None:
    """A.2.14: a disabled, narrowed or resetting copy is never present."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.apply_block_rule(make_context(), staged())
    rule = fmc.rule(RULE)
    assert rule is not None
    rule.update(fields)
    result = adapter.apply_block_rule(make_context(), staged())
    assert result.error_class == "CONFLICT"


def test_an_object_with_another_value_is_conflict() -> None:
    """A.6: an object of that name with another value; nothing written."""
    fmc = FakeFmc()
    fmc.add_object("hosts", {"name": SRC_OBJECT, "value": "10.0.1.99"})
    result = adapter_with(fmc).apply_block_rule(make_context(), staged())
    assert result.error_class == "CONFLICT"
    assert fmc.writes() == []


def test_an_object_the_filter_misses_is_conflict_not_absent() -> None:
    """M4, V2.4: the create meets "already exists"; CONFLICT, undone."""
    fmc = FakeFmc()
    fmc.add_object("fqdns", {"name": DST_OBJECT, "value": "blocked-a.lab.example"})
    fmc.fail(
        lambda r: r.method == "GET" and "object/fqdns" in r.path,
        fake_page([]),
    )
    result = adapter_with(fmc).apply_block_rule(make_context(), staged())
    assert result.error_class == "CONFLICT"
    assert fmc.object_named(SRC_OBJECT) is None


def fake_page(items: Any) -> Any:
    """Build a list page holding the given items."""
    from support import json_answer

    return json_answer(200, {"items": items, "paging": {"count": len(items)}})


def test_the_filter_is_not_taken_for_an_exact_match() -> None:
    """V2.4: a substring hit of the filter is not the object."""
    fmc = FakeFmc()
    fmc.add_object("hosts", {"name": SRC_OBJECT + "-old", "value": "10.0.1.10"})
    result = adapter_with(fmc).apply_block_rule(make_context(), staged())
    assert result.succeeded
    assert SRC_OBJECT in result.created_objects


def test_a_locked_policy_is_locked_with_no_write() -> None:
    """C8, 2.5: another user's lock; LOCKED, retryable, nothing written."""
    fmc = FakeFmc()
    fmc.locks[fmc.policy_id] = OTHER_ADMIN
    result = adapter_with(fmc).apply_block_rule(make_context(), staged())
    assert (result.error_class, result.retryable) == ("LOCKED", True)
    assert OTHER_ADMIN in (result.error_detail or "")
    assert fmc.writes() == []


def test_the_module_s_own_lock_is_no_obstacle() -> None:
    """A lock held by the module's own account does not stop the call."""
    fmc = FakeFmc()
    from fakefmc import ADMIN

    fmc.locks[fmc.policy_id] = ADMIN
    assert adapter_with(fmc).apply_block_rule(make_context(), staged()).succeeded


def test_a_failed_rule_create_leaves_no_object() -> None:
    """C9: a fault after the objects and before the rule; all undone."""
    fmc = FakeFmc()
    fmc.fail(
        lambda r: r.method == "POST" and r.path.endswith("/accessrules"),
        error(400, "Invalid object reference."),
    )
    result = adapter_with(fmc).apply_block_rule(make_context(), staged())
    assert (result.succeeded, result.error_class) == (False, "VALIDATION")
    for name in OWN:
        assert fmc.object_named(name) is None
    assert result.created_objects == []


def test_placement_before_an_anchor() -> None:
    """C4: directly ahead of the anchor rule."""
    fmc = FakeFmc()
    fmc.add_rule({"name": "first", "action": "BLOCK"})
    fmc.add_rule({"name": "anchor", "action": "BLOCK"})
    ctx = make_context(placement={"mode": "before", "anchor": "anchor"})
    assert adapter_with(fmc).apply_block_rule(ctx, staged()).succeeded
    assert fmc.rule_names() == ["first", RULE, "anchor"]


def test_a_missing_anchor_is_not_found_with_nothing_left() -> None:
    """C4: NOT_FOUND before any write."""
    fmc = FakeFmc()
    ctx = make_context(placement={"mode": "before", "anchor": "nowhere"})
    result = adapter_with(fmc).apply_block_rule(ctx, staged())
    assert result.error_class == "NOT_FOUND"
    assert fmc.writes() == []


def test_placement_in_a_category() -> None:
    """C4: the rule lands in the named category."""
    fmc = FakeFmc()
    fmc.categories[fmc.policy_id] = ["EP-blocks"]
    ctx = make_context(placement={"mode": "container", "container": "EP-blocks"})
    assert adapter_with(fmc).apply_block_rule(ctx, staged()).succeeded
    rule = fmc.rule(RULE)
    assert rule is not None and rule.get("_category") == "EP-blocks"


def test_a_missing_category_is_not_found_with_nothing_left() -> None:
    """C4: NOT_FOUND before any write."""
    fmc = FakeFmc()
    ctx = make_context(placement={"mode": "container", "container": "EP-none"})
    assert adapter_with(fmc).apply_block_rule(ctx, staged()).error_class == "NOT_FOUND"
    assert fmc.writes() == []


def test_an_allow_rule_above_is_conflict_and_the_rule_goes_again() -> None:
    """A.2.14: placed below an allow rule for the same traffic; undone."""
    fmc = FakeFmc()
    fmc.add_rule(allow("allow-all"))
    fmc.add_rule({"name": "anchor", "action": "BLOCK"})
    ctx = make_context(placement={"mode": "before", "anchor": "anchor"})
    result = adapter_with(fmc).apply_block_rule(ctx, staged())
    assert result.error_class == "CONFLICT"
    assert "allow-all" in (result.error_detail or "")
    assert fmc.rule(RULE) is None
    for name in OWN:
        assert fmc.object_named(name) is None


def test_zones_are_written_and_a_missing_zone_is_not_found() -> None:
    """2.2: zones by name; a zone the list lacks is NOT_FOUND, no write."""
    fmc = FakeFmc()
    ctx = make_context(vendor_options=options(source_zones=["inside"]))
    assert adapter_with(fmc).apply_block_rule(ctx, staged()).succeeded
    rule = fmc.rule(RULE)
    assert rule is not None
    assert rule["sourceZones"]["objects"][0]["name"] == "inside"
    fmc = FakeFmc()
    ctx = make_context(vendor_options=options(destination_zones=["nowhere"]))
    assert adapter_with(fmc).apply_block_rule(ctx, staged()).error_class == "NOT_FOUND"
    assert fmc.writes() == []


def test_a_provider_block_is_staged_with_the_pass_rule_ahead() -> None:
    """C10, A.4.7: ALLOW pass rule directly ahead of the BLOCK rule."""
    fmc = FakeFmc()
    payload = provider_payload(["10.0.1.20", "10.0.1.21"], activate=False)
    result = adapter_with(fmc).apply_provider_block(make_context(), payload)
    assert (result.succeeded, result.state) == (True, "staged")
    assert result.rule_id == "EP-provider-a-deny"
    assert fmc.rule_names()[:2] == ["EP-provider-a-pass", "EP-provider-a-deny"]
    deny = fmc.rule("EP-provider-a-deny")
    assert deny is not None and "sourceNetworks" not in deny


def test_a_changed_exempt_list_is_one_put_of_the_pass_rule() -> None:
    """A.4.7: the deny rule is never touched; the dropped object goes."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    payload = provider_payload(["10.0.1.20", "10.0.1.21"], activate=False)
    adapter.apply_provider_block(make_context(), payload)
    deny_id = fmc.rule("EP-provider-a-deny")["id"]  # type: ignore[index]
    before = len(fmc.writes())
    payload = provider_payload(["10.0.1.20"], activate=False)
    result = adapter.apply_provider_block(make_context(), payload)
    assert result.succeeded
    later = fmc.writes()[before:]
    assert [w.split(" ")[0] for w in later] == ["PUT", "DELETE"]
    assert "accessrules" in later[0] and "object/hosts" in later[1]
    assert fmc.rule("EP-provider-a-deny")["id"] == deny_id  # type: ignore[index]
    assert fmc.object_named("EP-src-10.0.1.21") is None


def test_an_empty_exempt_list_deletes_the_pass_rule() -> None:
    """A.4.7: the deny rule alone."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"], activate=False)
    )
    result = adapter.apply_provider_block(
        make_context(), provider_payload([], activate=False)
    )
    assert result.succeeded
    assert fmc.rule("EP-provider-a-pass") is None
    assert fmc.object_named("EP-src-10.0.1.20") is None


def test_a_pass_rule_moved_away_is_conflict() -> None:
    """Carry-over conformance 19: an existing pass rule's place is checked."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    payload = provider_payload(["10.0.1.20"], activate=False)
    adapter.apply_provider_block(make_context(), payload)
    rules = fmc.rules[fmc.policy_id]
    moved = rules.pop(0)
    rules.append(moved)
    result = adapter.apply_provider_block(make_context(), payload)
    assert result.error_class == "CONFLICT"
