"""The acceptance scenarios, written once for any `Bench`.

`tests/acceptance/test_lab.py` runs every scenario against a real PAN-OS
firewall; `tests/unit/test_scenarios_offline.py` runs the same functions
against `FakeFirewall`, so the logic of each scenario (and of the bench
under it) is exercised without a network in every default run.

Each scenario names its own rules and objects with its own tag under the
run prefix, asserts the exact result fields it is about, and removes what it
made in a `finally` (the session clean-up of the bench is the safety net).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Any, Dict, Iterable, List, Tuple

from bench import Bench, BenchError, Seen, strip_run

from palo_alto_panos import ObservedRule
from palo_alto_panos.redact import _spellings, redact
from palo_alto_panos.transport import LOGGER_NAME, WireFailure

UNREACHABLE = WireFailure("unreachable", "fault injected by the test", False)


def expect(result: Any, **fields: Any) -> None:
    """Assert that a result holds exactly these values in these fields."""
    found = {name: getattr(result, name) for name in fields}
    assert found == fields, f"{type(result).__name__}: {found} != {fields}"


def observed_of(payload: Dict[str, Any], enabled: bool = True) -> ObservedRule:
    """Return the `observed` value a rule written from `payload` reads as."""
    return ObservedRule(
        source=[payload["source"]["object_name"]],
        destination=[payload["destination"]["object_name"]],
        service=[payload["service"]["object_name"]],
        action="drop",
        enabled=enabled,
    )


def gone(bench: Bench, items: Iterable[Tuple[str, str]]) -> None:
    """Assert that no item is in the candidate (REST read by name)."""
    for kind, name in items:
        assert bench.own.candidate(kind, name) is None, f"{kind} {name} is staged"


def gone_from_running(bench: Bench, items: Iterable[Tuple[str, str]]) -> None:
    """Assert that no item is in the running configuration."""
    for kind, name in items:
        assert name not in bench.own.running_names(kind), f"{kind} {name} in force"


def everything_of(bench: Bench, payload: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Return the rule and the objects a payload names."""
    found = [("rule", str(payload["rule_name"]))]
    if "pass_rule_name" in payload:
        found.append(("rule", str(payload["pass_rule_name"])))
    return found + bench.objects_of(payload)


def remove_quietly(bench: Bench, *names: str) -> None:
    """Remove rules of this run through the module, ignoring the result."""
    for name in names:
        bench.adapter.remove_block_rule(bench.context(), name)


def running_order(bench: Bench) -> List[str]:
    """Return the rule names in force, in rulebase order."""
    return bench.own.running_names("rule")


# ----------------------------------------------------------------------
# Scenarios 1 to 9 of the brief
# ----------------------------------------------------------------------


def health_check_reads(bench: Bench) -> None:
    """A.4.3, V1.11: read-only; the three fields are recorded."""
    result = bench.adapter.health_check(bench.context())
    bench.note(
        "V1.11 system information",
        {
            "model": result.model,
            "serial": result.serial,
            "software_version": result.software_version,
        },
    )
    expect(result, succeeded=True, retryable=False, error_class=None)
    assert bench.recorder.writes() == []
    assert result.software_version, "the software version was not read"
    assert _node_read_recorded(bench), "health_check sent no rulebase node read"


def _node_read_recorded(bench: Bench) -> bool:
    """Tell whether the recording holds the read of the rulebase node."""
    return any(
        seen.is_op("/rulebase/security/rules</xpath>") for seen in bench.recorder.seen
    )


def scenario_1_add_block(bench: Bench) -> None:
    """1: a block with placement top is enforced; verify_status agrees."""
    payload, ctx = bench.block("s1"), bench.context()
    name = payload["rule_name"]
    try:
        result = bench.adapter.apply_block_rule(ctx, payload)
        expect(
            result,
            request_id=payload["request_id"],
            succeeded=True,
            state="enforced",
            rule_id=name,
            rule_name=name,
            already_present=False,
            retryable=False,
            error_class=None,
            error_detail=None,
            retry_after_seconds=None,
        )
        assert result.activation_id, "an enforced block names its commit job"
        assert sorted(result.created_objects) == sorted(
            object_name for _, object_name in bench.objects_of(payload)
        )
        assert running_order(bench)[0] == name
        # R2-C6: the firewall's own policy match puts the test traffic on
        # the block (no traffic is sent).
        settings = bench.settings
        verdict = bench.second.policy_match(
            settings.sources[0], settings.destination, 443
        )
        assert verdict == name, verdict
        verified = bench.adapter.verify_status(ctx, payload)
        expect(
            verified,
            request_id=payload["request_id"],
            succeeded=True,
            state="enforced",
            rule_id=name,
            rule_name=name,
            retryable=False,
            error_class=None,
            error_detail=None,
            observed=observed_of(payload),
        )
    finally:
        remove_quietly(bench, name)


def scenario_2_same_request_again(bench: Bench) -> None:
    """2: the same request again is already_present, with no write or commit."""
    payload, ctx = bench.block("s2"), bench.context()
    try:
        first = bench.adapter.apply_block_rule(ctx, payload)
        expect(first, succeeded=True, state="enforced")
        bench.recorder.forget()
        second = bench.adapter.apply_block_rule(ctx, payload)
        expect(
            second,
            succeeded=True,
            state="enforced",
            rule_id=first.rule_id,
            already_present=True,
            error_class=None,
            created_objects=[],
        )
        assert bench.recorder.writes() == []
        assert bench.recorder.commits() == []
    finally:
        remove_quietly(bench, payload["rule_name"])


def _conflicts(bench: Bench, payload: Dict[str, Any], named: str) -> None:
    """Assert CONFLICT from apply and verify, observed filled, no write."""
    ctx = bench.context()
    bench.recorder.forget()
    again = bench.adapter.apply_block_rule(ctx, payload)
    verified = bench.adapter.verify_status(ctx, payload)
    for result in (again, verified):
        expect(
            result,
            succeeded=False,
            state="failed",
            error_class="CONFLICT",
            retryable=False,
            already_present=False,
            rule_name=payload["rule_name"],
        )
        assert named in (result.error_detail or ""), result.error_detail
        assert result.observed is not None
        assert result.observed.source == [payload["source"]["object_name"]]
    assert bench.recorder.writes() == []


def scenario_3_moved_copy(bench: Bench) -> None:
    """3a: moved below an allow rule for the same traffic: CONFLICT."""
    payload = bench.block("s3m")
    name, anchor = payload["rule_name"], bench.settings.anchor
    try:
        first = bench.adapter.apply_block_rule(bench.context(), payload)
        expect(first, succeeded=True, state="enforced")
        bench.second.move_rule(name, "after", anchor)
        bench.second_commit()
        order = running_order(bench)
        assert order.index(name) > order.index(anchor)
        _conflicts(bench, payload, anchor)
    finally:
        remove_quietly(bench, name)


def scenario_3_narrowed_copy(bench: Bench) -> None:
    """3b: from-zone narrowed to one zone by another administrator: CONFLICT."""
    payload = bench.block("s3n")
    name = payload["rule_name"]
    try:
        first = bench.adapter.apply_block_rule(bench.context(), payload)
        expect(first, succeeded=True, state="enforced")
        entry = bench.second.candidate("rule", name)
        assert entry is not None
        entry["from"] = {"member": [bench.settings.from_zone]}
        bench.second.replace_rule(entry)
        bench.second_commit()
        _conflicts(bench, payload, "from")
    finally:
        remove_quietly(bench, name)


# P3 (conformance C10): copies another administrator edited in other ways.
P3_EDITS: Dict[str, Tuple[Dict[str, Any], str]] = {
    "destination": ({"destination": {"member": ["203.0.113.9"]}}, "destination"),
    "application": ({"application": {"member": ["ssl"]}}, "application"),
    "disabled": ({"disabled": "yes"}, "disabled"),
}


def scenario_3_edited_copy(bench: Bench, edit: str) -> None:
    """3c (C10): another destination, one application, or switched off."""
    fields, named = P3_EDITS[edit]
    payload = bench.block(f"s3{edit[:3]}")
    name = payload["rule_name"]
    try:
        first = bench.adapter.apply_block_rule(bench.context(), payload)
        expect(first, succeeded=True, state="enforced")
        entry = bench.second.candidate("rule", name)
        assert entry is not None
        entry.update(fields)
        bench.second.replace_rule(entry)
        bench.second_commit()
        _conflicts(bench, payload, named)
    finally:
        remove_quietly(bench, name)


def scenario_4_remove(bench: Bench) -> None:
    """4: remove is absent, objects gone from candidate and running; twice."""
    payload, ctx = bench.block("s4"), bench.context()
    name = payload["rule_name"]
    applied = bench.adapter.apply_block_rule(ctx, payload)
    expect(applied, succeeded=True, state="enforced")
    removed = bench.adapter.remove_block_rule(ctx, name)
    expect(
        removed,
        succeeded=True,
        state="absent",
        rule_id=name,
        retryable=False,
        error_class=None,
        error_detail=None,
    )
    assert removed.activation_id, "the removal names its commit job"
    gone(bench, everything_of(bench, payload))
    gone_from_running(bench, everything_of(bench, payload))
    bench.recorder.forget()
    again = bench.adapter.remove_block_rule(ctx, name)
    expect(
        again,
        succeeded=True,
        state="absent",
        rule_id=name,
        retryable=False,
        error_class=None,
    )
    assert bench.recorder.writes() == []


def scenario_5_staged_then_activate(bench: Bench) -> None:
    """5 (D4): staged first; the same payload with activate true commits it."""
    staged_payload = bench.block("s5", activate=False)
    name, ctx = staged_payload["rule_name"], bench.context()
    try:
        staged = bench.adapter.apply_block_rule(ctx, staged_payload)
        expect(
            staged,
            succeeded=True,
            state="staged",
            rule_id=name,
            already_present=False,
            activation_id=None,
            error_class=None,
        )
        assert bench.own.candidate("rule", name) is not None
        assert name not in running_order(bench)
        bench.recorder.forget()
        enforced = bench.adapter.apply_block_rule(ctx, bench.block("s5"))
        expect(
            enforced,
            succeeded=True,
            state="enforced",
            rule_id=name,
            already_present=True,
            error_class=None,
            created_objects=[],
        )
        assert enforced.activation_id
        assert len(bench.recorder.commits()) == 1
        assert bench.recorder.writes() == bench.recorder.commits()
    finally:
        remove_quietly(bench, name)


def scenario_6_list_managed_rules(bench: Bench) -> None:
    """6: the list holds exactly this run's rules, with their fields."""
    first, second = bench.block("s6a"), bench.block("s6b", activate=False)
    ctx = bench.context()
    try:
        expect(bench.adapter.apply_block_rule(ctx, first), state="enforced")
        expect(bench.adapter.apply_block_rule(ctx, second), state="staged")
        listed = bench.adapter.list_managed_rules(ctx)
        expect(listed, succeeded=True, retryable=False, error_class=None)
        names = [rule.name for rule in listed.rules]
        assert sorted(names) == sorted(bench.own.candidate_names("rule"))
        assert {first["rule_name"], second["rule_name"]} <= set(names)
        assert all(name.startswith(bench.settings.prefix) for name in names)
        for payload in (first, second):
            rule = next(r for r in listed.rules if r.name == payload["rule_name"])
            expect(
                rule,
                rule_id=payload["rule_name"],
                source=[payload["source"]["object_name"]],
                destination=[payload["destination"]["object_name"]],
                action="drop",
                enabled=True,
            )
    finally:
        remove_quietly(bench, first["rule_name"], second["rule_name"])


def _module_took_no_lock(bench: Bench) -> None:
    """Assert that the module sent no request about a lock."""
    assert not [seen for seen in bench.recorder.seen if seen.is_op("-lock>")]


def scenario_7_lock(bench: Bench, kind: str) -> None:
    """7: a lock of the second administrator: LOCKED, retryable, kept, clean."""
    payload, ctx = bench.block(f"s7{kind[:3]}"), bench.context()
    bench.take_lock(kind)
    try:
        assert bench.holds_lock(kind)
        result = bench.adapter.apply_block_rule(ctx, payload)
        expect(
            result,
            succeeded=False,
            state="failed",
            error_class="LOCKED",
            retryable=True,
            already_present=False,
            activation_id=None,
        )
        assert bench.holds_lock(kind), "the lock must still be held"
        gone(bench, everything_of(bench, payload))
        _module_took_no_lock(bench)
    finally:
        bench.release_locks()
    assert not bench.holds_lock(kind)


def scenario_8_fqdn_destination(bench: Bench) -> None:
    """8: an FQDN destination is an fqdn address object, enforced."""
    settings = bench.settings
    destination = {
        "kind": "fqdn",
        "value": settings.fqdn,
        "object_name": bench.name("s8", "dst"),
    }
    payload = bench.block("s8", destination=destination)
    try:
        result = bench.adapter.apply_block_rule(bench.context(), payload)
        expect(result, succeeded=True, state="enforced", error_class=None)
        staged = bench.own.candidate("address", destination["object_name"])
        assert staged is not None
        assert staged.get("fqdn") == settings.fqdn
        assert "ip-netmask" not in staged
        running = bench.own.running_entry("address", destination["object_name"])
        assert running is not None
        assert running.findtext("fqdn") == settings.fqdn
    finally:
        remove_quietly(bench, payload["rule_name"])


def scenario_9_missing_zone(bench: Bench) -> None:
    """9 (V1.13): a zone that does not exist; the class is recorded."""
    payload = bench.block("s9")
    # Conformance R2-C8: a zone name of at most 31 characters (PAN-OS's
    # documented limit for a zone), still different for every run.
    zone = "nozone-" + bench.settings.run_id.rsplit("-", 1)[-1]
    assert len(zone) <= 31, zone
    ctx = bench.context(options={"from_zones": [zone]})
    result = bench.adapter.apply_block_rule(ctx, payload)
    bench.note(
        "V1.13 missing zone",
        {
            "zone": zone,
            "zone_length": len(zone),
            "error_class": result.error_class,
            "state": result.state,
            "retryable": result.retryable,
            "error_detail": result.error_detail,
            "http_status": result.vendor_response.http_status,
            "vendor_code": result.vendor_response.vendor_code,
        },
    )
    assert result.succeeded is False
    assert result.state == "failed"
    gone(bench, everything_of(bench, payload))


# ----------------------------------------------------------------------
# Criteria of section 1.6 kept from the integration suite
# ----------------------------------------------------------------------


def p4_placement(bench: Bench) -> None:
    """P4: before an anchor is directly ahead; a missing anchor is NOT_FOUND."""
    anchor = bench.settings.anchor
    payload = bench.block("p4")
    ahead = bench.context(placement={"mode": "before", "anchor": anchor})
    try:
        result = bench.adapter.apply_block_rule(ahead, payload)
        expect(result, succeeded=True, state="enforced", error_class=None)
        order = running_order(bench)
        assert order.index(payload["rule_name"]) + 1 == order.index(anchor)
        missing = bench.context(
            placement={"mode": "before", "anchor": bench.name("p4", "noanchor")}
        )
        other = bench.block("p4x")
        bench.recorder.forget()
        refused = bench.adapter.apply_block_rule(missing, other)
        expect(
            refused,
            succeeded=False,
            state="failed",
            error_class="NOT_FOUND",
            retryable=False,
        )
        assert bench.recorder.writes() == []
        gone(bench, everything_of(bench, other))
    finally:
        remove_quietly(bench, payload["rule_name"])


def p5_shared_object_stays(bench: Bench) -> None:
    """P5 and A.4.5: an object another rule uses stays; the others go."""
    first = bench.block("p5a")
    second = bench.block("p5b", destination=dict(first["destination"]))
    ctx = bench.context()
    try:
        for payload in (first, second):
            expect(bench.adapter.apply_block_rule(ctx, payload), state="enforced")
        removed = bench.adapter.remove_block_rule(ctx, first["rule_name"])
        expect(removed, succeeded=True, state="absent", error_class=None)
        shared = first["destination"]["object_name"]
        assert bench.own.candidate("address", shared) is not None
        assert shared in bench.own.running_names("address")
        gone(
            bench,
            [
                ("rule", first["rule_name"]),
                ("address", first["source"]["object_name"]),
                ("service", first["service"]["object_name"]),
            ],
        )
    finally:
        remove_quietly(bench, second["rule_name"])


def p5_object_of_an_unmanaged_rule_stays(bench: Bench) -> None:
    """P5, A.4.5 (C10): an object a rule outside the managed prefix uses.

    The context's managed prefix is the run prefix plus "-m"; the other rule
    carries the run prefix only (so the bench may still clean it up) and is
    therefore not managed. Removing the block leaves the object in place.
    """
    managed = bench.settings.prefix + "-m"
    ctx = bench.context(managed_prefix=managed)
    payload = bench.block("m-p5o")
    foreign = bench.name("p5o", "foreign")
    shared = payload["source"]["object_name"]
    try:
        expect(bench.adapter.apply_block_rule(ctx, payload), state="enforced")
        bench.second.create_rule(
            {
                "@name": foreign,
                "from": {"member": ["any"]},
                "to": {"member": ["any"]},
                "source": {"member": [shared]},
                "destination": {"member": ["any"]},
                "application": {"member": ["any"]},
                "service": {"member": ["application-default"]},
                "action": "deny",
                "disabled": "yes",
            }
        )
        bench.second_commit()
        removed = bench.adapter.remove_block_rule(ctx, payload["rule_name"])
        expect(removed, succeeded=True, state="absent", error_class=None)
        assert bench.own.candidate("address", shared) is not None
        assert shared in bench.own.running_names("address")
    finally:
        remove_quietly(bench, payload["rule_name"])
        bench.second.delete("rule", foreign)
        bench.second_commit()


def p5_missing_vsys_is_never_absent(bench: Bench) -> None:
    """P5 (C10): with a vsys that does not exist, nothing reads as absent."""
    ctx = bench.context(options={"vsys": "vsys9"})
    payload = bench.block("p5v")
    for result in (
        bench.adapter.verify_status(ctx, payload),
        bench.adapter.remove_block_rule(ctx, payload["rule_name"]),
    ):
        assert result.succeeded is False
        assert result.state != "absent"
    assert bench.recorder.writes() == []


def _stage_other_rule(bench: Bench, other: str) -> None:
    """Stage a disabled rule as the second administrator, uncommitted."""
    bench.second.create_rule(
        {
            "@name": other,
            "from": {"member": ["any"]},
            "to": {"member": ["any"]},
            "source": {"member": ["any"]},
            "destination": {"member": ["any"]},
            "application": {"member": ["any"]},
            "service": {"member": ["application-default"]},
            "action": "deny",
            "disabled": "yes",
        }
    )


def p8_blocked_by_another_administrator(bench: Bench) -> None:
    """P8 (blocked_commit_policy, default undo_and_retry).

    PAN-OS 11.1.15 refuses the module's partial commit (code 13) while the
    second administrator has an uncommitted change in the same rulebase.
    The default policy takes the call's own change back and sends no other
    commit: failed, BLOCKED_BY_OTHER_ADMIN, retryable, the administrator and
    the rule named, nothing of the run left in the candidate, and the
    second administrator's change still staged and not in force.
    """
    other = bench.name("p8", "other")
    payload = bench.block("p8")
    _stage_other_rule(bench, other)
    try:
        result = bench.adapter.apply_block_rule(bench.context(), payload)
        expect(
            result,
            succeeded=False,
            state="failed",
            error_class="BLOCKED_BY_OTHER_ADMIN",
            retryable=True,
            activation_id=None,
        )
        detail = result.error_detail or ""
        assert bench.settings.wide_admin in detail, detail
        assert other in detail, detail
        gone(bench, everything_of(bench, payload))
        assert bench.own.candidate("rule", other) is not None
        assert other not in running_order(bench)
        assert payload["rule_name"] not in running_order(bench)
    finally:
        bench.second.delete("rule", other)
        bench.second_commit()
        remove_quietly(bench, payload["rule_name"])


def p8_blocked_keep_staged(bench: Bench) -> None:
    """P8 (blocked_commit_policy keep_staged).

    The same block as P8 with keep_staged: no commit beyond the refused
    partial one, state staged, BLOCKED_BY_OTHER_ADMIN, retryable, the
    administrator and the rule named, and the run's rule staged and not in
    force. Once the second administrator has taken the change back and
    committed, the same payload with activate true is enforced.
    """
    other = bench.name("p8k", "other")
    payload = bench.block("p8k")
    ctx = bench.context(options={"blocked_commit_policy": "keep_staged"})
    _stage_other_rule(bench, other)
    try:
        result = bench.adapter.apply_block_rule(ctx, payload)
        expect(
            result,
            succeeded=False,
            state="staged",
            error_class="BLOCKED_BY_OTHER_ADMIN",
            retryable=True,
            activation_id=None,
            committed_for_others=None,
        )
        detail = result.error_detail or ""
        assert bench.settings.wide_admin in detail, detail
        assert other in detail, detail
        assert bench.own.candidate("rule", payload["rule_name"]) is not None
        assert payload["rule_name"] not in running_order(bench)
        assert other not in running_order(bench)
        bench.second.delete("rule", other)
        bench.second_commit()
        again = bench.adapter.apply_block_rule(ctx, payload)
        expect(again, succeeded=True, state="enforced", already_present=True)
        assert payload["rule_name"] in running_order(bench)
    finally:
        if bench.second.candidate("rule", other) is not None:
            bench.second.delete("rule", other)
            bench.second_commit()
        remove_quietly(bench, payload["rule_name"])


def p6_deleted_by_hand(bench: Bench) -> None:
    """P6: a rule another administrator deleted and committed is absent."""
    payload, ctx = bench.block("p6"), bench.context()
    name = payload["rule_name"]
    expect(bench.adapter.apply_block_rule(ctx, payload), state="enforced")
    bench.second.delete("rule", name)
    bench.second_commit()
    verified = bench.adapter.verify_status(ctx, payload)
    expect(
        verified,
        succeeded=True,
        state="absent",
        error_class=None,
        observed=None,
    )


def p7_staged_batch(bench: Bench) -> None:
    """P7 (OD-ACTIVATE): three staged rules, one activate, one commit.

    The batch has a managed prefix of its own (R2-C9), so that rules other
    scenarios of the run leave behind are not part of what activate()
    proves.
    """
    payloads = [bench.block(f"p7-{n}", activate=False) for n in "abc"]
    ctx = bench.context(managed_prefix=bench.name("p7"))
    try:
        for payload in payloads:
            expect(bench.adapter.apply_block_rule(ctx, payload), state="staged")
        bench.recorder.forget()
        result = bench.adapter.activate(ctx)
        expect(result, succeeded=True, state="enforced", error_class=None)
        assert result.activation_id
        assert len(bench.recorder.commits()) == 1
        assert bench.recorder.writes() == bench.recorder.commits()
        for payload in payloads:
            expect(bench.adapter.verify_status(ctx, payload), state="enforced")
    finally:
        remove_quietly(bench, *(payload["rule_name"] for payload in payloads))


def p9_clean_failure(bench: Bench) -> None:
    """P9 (finding 1): the rule create is refused on every attempt.

    The fault holds for every attempt, so the transport's retries cannot
    carry the request through. The test fails if the call succeeds; the
    DELETE requests and a candidate read by name prove the objects went.
    """
    payload = bench.block("p9", activate=False)
    name = payload["rule_name"]
    rules_path = f"/restapi/{bench.settings.rest_version}/Policies/SecurityRules"

    def rule_create(seen: Seen) -> bool:
        """Match every attempt of this rule's create."""
        return (
            seen.method == "POST"
            and seen.path == rules_path
            and seen.fields.get("name") == name
        )

    refusal = bench.recorder.refuse(rule_create, UNREACHABLE)
    try:
        result = bench.adapter.apply_block_rule(bench.context(), payload)
    finally:
        bench.recorder.clear()
    if result.succeeded:
        raise BenchError("P9: the call succeeded; the injected fault did not hold")
    expect(
        result,
        succeeded=False,
        state="failed",
        error_class="UNREACHABLE",
        retryable=True,
        created_objects=[],
    )
    assert refusal.hits >= 1
    deleted = [
        s.fields.get("name") for s in bench.recorder.seen if s.method == "DELETE"
    ]
    for kind, object_name in bench.objects_of(payload):
        assert object_name in deleted, f"no DELETE of {kind} {object_name}"
    gone(bench, everything_of(bench, payload))


def p10_provider_block(bench: Bench) -> None:
    """P10 (finding 10): two exempt sources pass, a third is dropped.

    Traffic is judged by the firewall's own `test security-policy-match`
    (no workload needed). Removing one exemption is a PUT of the pass rule
    only; then that source is dropped too.
    """
    settings = bench.settings
    first, second, third = settings.sources
    deny, allow = bench.name("p10", "deny"), bench.name("p10", "pass")

    def exempt(address: str, part: str) -> Dict[str, str]:
        """Return an exempt source of this scenario."""
        return {"kind": "ip", "value": address, "object_name": bench.name("p10", part)}

    payload = bench.block("p10", rule_name=deny, pass_rule_name=allow)
    del payload["source"]
    payload["exempt_sources"] = [exempt(first, "src1"), exempt(second, "src2")]
    ctx = bench.context()
    destination = settings.destination
    try:
        result = bench.adapter.apply_provider_block(ctx, payload)
        expect(result, succeeded=True, state="enforced", rule_id=deny)
        verdicts = [
            bench.second.policy_match(s, destination, 443)
            for s in (first, second, third)
        ]
        assert verdicts == [allow, allow, deny], verdicts
        narrowed = dict(payload, exempt_sources=payload["exempt_sources"][:1])
        bench.recorder.forget()
        changed = bench.adapter.apply_provider_block(ctx, narrowed)
        expect(changed, succeeded=True, state="enforced", rule_id=deny)
        rest_writes = [
            seen
            for seen in bench.recorder.seen
            if seen.is_write() and not seen.is_commit()
        ]
        assert any(
            seen.method == "PUT" and seen.fields.get("name") == allow
            for seen in rest_writes
        )
        assert not [seen for seen in rest_writes if seen.fields.get("name") == deny]
        verdicts = [
            bench.second.policy_match(s, destination, 443)
            for s in (first, second, third)
        ]
        assert verdicts == [allow, deny, deny], verdicts
    finally:
        bench.adapter.remove_provider_block(ctx, deny, allow)


def p11_authentication(bench: Bench) -> None:
    """P11 (finding 10): a key that is not valid and an unknown account.

    With an API key the module cannot renew: AUTH_FAILED with no keygen.
    With a user and password that the firewall refuses: AUTH_FAILED after
    exactly one keygen request.
    """
    settings = bench.settings
    wrong_key = bench.context(
        credentials={"kind": "api_key", "api_key": f"{settings.prefix}-not-a-key"}
    )
    result = bench.adapter.verify_status(wrong_key, bench.block("p11"))
    expect(result, succeeded=False, error_class="AUTH_FAILED", retryable=False)
    assert not [s for s in bench.recorder.seen if s.fields.get("type") == "keygen"]
    bench.recorder.forget()
    unknown = bench.context(
        credentials={
            "kind": "user_password",
            "username": bench.name("p11", "nouser"),
            "password": f"{settings.prefix}-not-a-password",
        },
        vendor_options={
            "rest_version": settings.rest_version,
            "vsys": settings.vsys,
        },
    )
    signed = bench.new_adapter().authenticate(unknown)
    expect(signed, succeeded=False, error_class="AUTH_FAILED", retryable=False)
    keygens = [s for s in bench.recorder.seen if s.fields.get("type") == "keygen"]
    assert len(keygens) == 1


def p14_read_back_refused(bench: Bench) -> None:
    """P14 (D2): the read-back is refused after a commit that succeeded."""
    payload, ctx = bench.block("p14"), bench.context()
    name = payload["rule_name"]
    committed = {"seen": False}

    def read_after_commit(seen: Seen) -> bool:
        """Match the reads in force sent after the commit."""
        if seen.is_commit():
            committed["seen"] = True
            return False
        return committed["seen"] and seen.is_op("<running>")

    bench.recorder.refuse(read_after_commit, UNREACHABLE)
    try:
        try:
            result = bench.adapter.apply_block_rule(ctx, payload)
        finally:
            bench.recorder.clear()
        expect(
            result,
            succeeded=False,
            state="in_force_unproven",
            retryable=True,
            error_class="UNREACHABLE",
        )
        assert result.activation_id
        assert not [s for s in bench.recorder.seen if s.method == "DELETE"]
        assert name in running_order(bench)
        verified = bench.adapter.verify_status(ctx, payload)
        expect(verified, succeeded=True, state="enforced", error_class=None)
        bench.recorder.forget()
        health = bench.adapter.health_check(ctx)
        expect(health, succeeded=True, error_class=None)
        assert _node_read_recorded(bench), "health_check sent no node read (D2)"
    finally:
        remove_quietly(bench, name)


def v121_probe(bench: Bench) -> Dict[str, Any]:
    """V1.21: what the candidate read answers for each key (no key shown)."""
    settings = bench.settings
    admins = [settings.admin, settings.wide_admin]
    probes = {
        "module key": bench.own.admin_probe(admins),
        "wide key": bench.second.admin_probe(admins),
    }
    bench.note("V1.21 probe", probes)
    for probe in probes.values():
        assert probe["status"] in ("success", "error"), probe
    narrow = probes["module key"]
    if not narrow["proof_holds"].get(settings.admin):
        answer = json.dumps(redact(narrow, settings.secrets()))[:1000]
        raise BenchError(
            f"V1.21 candidate read does not prove {settings.admin} owns the "
            f"narrow key; every commit will be VALIDATION: {answer}"
        )
    return probes


def v121_commit_for_another(bench: Bench) -> Dict[str, Any]:
    """V1.21, second half: a partial commit naming another administrator.

    The wide key stages one object of this run; the narrow key then sends a
    partial commit naming the wide account. What PAN-OS answers is recorded
    (whether it refuses, and who the job's user is). Afterwards the wide
    account commits its own change and the clean-up removes the object.
    """
    settings = bench.settings
    name = bench.name("v121", "obj")
    bench.second.create_object(
        "address", {"@name": name, "ip-netmask": "192.0.2.99/32"}
    )
    try:
        answer = bench.own.commit_answer(settings.wide_admin)
        answer["object_in_force_after"] = name in bench.own.running_names("address")
    finally:
        bench.second_commit()
    bench.note("V1.21 partial commit naming another administrator", answer)
    assert answer["status"] in ("success", "error"), answer
    return answer


def v121_job_user(bench: Bench) -> Dict[str, Any]:
    """V1.21 candidate: the user field of a job the narrow key starts."""
    found = bench.own.job_user_of("<validate><full></full></validate>")
    bench.note("V1.21 job user of validate full (narrow key)", found)
    assert found["status"] in ("success", "error"), found
    return found


class _Lines(logging.Handler):
    """Keep log lines in memory, never shown, for the key check."""

    def __init__(self) -> None:
        """Collect every line at DEBUG and above."""
        super().__init__(logging.DEBUG)
        self.lines: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        """Keep one formatted line."""
        self.lines.append(self.format(record))


def p12_no_key_in_debug_lines(bench: Bench) -> None:
    """P12, A.8 (C10): no key, in any A.8 spelling, in lines, result or recording.

    The lines are kept in memory and never printed; a failure names only
    which key leaked.
    """
    settings = bench.settings
    handler = _Lines()
    logger = logging.getLogger(LOGGER_NAME)
    old_level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        payload = bench.block("p12")
        applied = bench.adapter.apply_block_rule(bench.context(), payload)
        bench.adapter.remove_block_rule(bench.context(), payload["rule_name"])
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
    expect(applied, succeeded=True, state="enforced")
    assert handler.lines, "the module wrote no debug line"
    places = {
        "log lines": "\n".join(handler.lines),
        "result": json.dumps(applied.to_dict()),
        "recording": json.dumps(bench.recorder.exchanges),
    }
    keys = (("narrow", settings.key), ("wide", settings.wide_key))
    leaked = [
        f"{label} key in {where}"
        for label, key in keys
        for where, text in places.items()
        if any(form in text for form in _spellings(key))
    ]
    assert leaked == [], f"a key reached: {leaked}"


def p13_scope(bench: Bench) -> None:
    """P13 (finding 8): outside the run prefix, nothing changed at all.

    The whole running configuration is exported before, during and after a
    block's life; every entry and member of the run is cut out, and the
    three remainders must be identical (a changed member, action or order
    of any other entry fails). The exports hold password hashes and keys
    (device facts), so the notes keep SHA-256 digests and the run's own
    names, never the exports.
    """
    prefix = bench.settings.prefix
    payload = bench.block("p13")
    name = payload["rule_name"]
    before = bench.own.running_export()
    applied = bench.adapter.apply_block_rule(bench.context(), payload)
    expect(applied, succeeded=True, state="enforced")
    during = bench.own.running_export()
    removed = bench.adapter.remove_block_rule(bench.context(), name)
    expect(removed, succeeded=True, state="absent")
    after = bench.own.running_export()
    kept = [strip_run(text, prefix) for text in (before, during, after)]
    bench.note(
        "P13 scope",
        {
            "sha256 outside the run": [
                hashlib.sha256(text.encode("utf-8")).hexdigest() for text in kept
            ],
            "run names during": sorted(
                set(re.findall(rf'name="({re.escape(prefix)}[^"]*)"', during))
            ),
        },
    )
    assert name in during and name not in after
    assert kept[0] == kept[1] == kept[2], "a change outside the run prefix"
