"""Pure translation: payloads, bodies, object values, rule views (2.4, A.2.14)."""

from __future__ import annotations

from typing import Any, Dict

import pytest
from support import block_payload, make_context, options, provider_payload

from cisco_fmc import translate
from cisco_fmc.translate import (
    ObjectSpec,
    RuleView,
    Traffic,
    ValidationFailure,
    blocker_above,
    object_differences,
    plan_block,
    plan_provider_block,
    rule_body,
    rule_view,
)


def settings(**changes: Any) -> translate.Settings:
    """Return the settings of the test context."""
    return translate.settings_from_context(make_context(**changes))


def test_the_plan_of_a_block() -> None:
    """Host source, FQDN destination with dnsResolution, a TCP port object."""
    plan = plan_block(block_payload(), settings())
    kinds = [(spec.kind, spec.name, spec.value) for spec in plan.objects]
    assert kinds == [
        ("hosts", "EP-src-10.0.1.10", "10.0.1.10"),
        ("fqdns", "EP-dst-blocked-a.lab.example", "blocked-a.lab.example"),
        ("protocolportobjects", "EP-svc-tcp-443", "443"),
    ]
    assert plan.objects[1].dns_resolution == "IPV4_AND_IPV6"
    assert plan.rule.action == "BLOCK"


def test_the_object_bodies() -> None:
    """Fact sheet 3 and V2.3 (assumed port body)."""
    host, fqdn, port = plan_block(block_payload(), settings()).objects
    assert host.body() == {
        "name": "EP-src-10.0.1.10",
        "type": "Host",
        "value": "10.0.1.10",
        "description": "EP managed",
    }
    assert fqdn.body()["dnsResolution"] == "IPV4_AND_IPV6"
    assert port.body() == {
        "name": "EP-svc-tcp-443",
        "type": "ProtocolPortObject",
        "description": "EP managed",
        "protocol": "TCP",
        "port": "443",
    }
    cidr = plan_block(
        block_payload(
            destination={
                "kind": "cidr",
                "value": "198.51.100.0/24",
                "object_name": "EP-n",
            }
        ),
        settings(),
    ).objects[1]
    assert cidr.body()["type"] == "Network" and cidr.body()["overridable"] is False


def test_the_rule_body() -> None:
    """Section 2.4: BLOCK, enabled, logBegin, events to FMC, the comment."""
    plan = plan_block(block_payload(ttl_seconds=3600), settings())
    ids = {spec.name: f"id-{n}" for n, spec in enumerate(plan.objects)}
    zone = [{"id": "z1", "name": "inside", "type": "SecurityZone"}]
    body = rule_body(plan.rule, ids, (zone, []))
    assert body["action"] == "BLOCK" and body["enabled"] is True
    assert body["logBegin"] is True and body["logEnd"] is False
    assert body["sendEventsToFMC"] is True
    assert body["sourceNetworks"]["objects"][0] == {
        "id": "id-0",
        "name": "EP-src-10.0.1.10",
        "type": "Host",
    }
    assert body["destinationNetworks"]["objects"][0]["type"] == "FQDN"
    assert body["sourceZones"] == {"objects": zone}
    assert "destinationZones" not in body
    assert body["newComments"] == ["ticket=1234 ttl=3600s"]


REFUSED: Dict[str, Dict[str, Any]] = {
    "schema": {"schema_version": "2.0"},
    "action": {"action": "allow"},
    "prefix": {"rule_name": "XX-rule"},
    "space": {"rule_name": "EP- rule"},
    "semicolon": {"rule_name": "EP-rule;"},
    "too long": {"rule_name": "EP-" + "a" * 62},
    "source kind": {"source": {"kind": "fqdn", "value": "a.b", "object_name": "EP-s"}},
    "source value": {
        "source": {"kind": "ip", "value": "10.0.1", "object_name": "EP-s"}
    },
    "fqdn underscore": {
        "destination": {"kind": "fqdn", "value": "a_b.example", "object_name": "EP-d"}
    },
    "fqdn literal": {
        "destination": {"kind": "fqdn", "value": "10.0.0.1", "object_name": "EP-d"}
    },
    "cidr": {
        "destination": {"kind": "cidr", "value": "10.0.0.0", "object_name": "EP-d"}
    },
    "protocol": {"service": {"protocol": "icmp", "port": 1, "object_name": "EP-p"}},
    "port": {"service": {"protocol": "tcp", "port": 0, "object_name": "EP-p"}},
    "port bool": {"service": {"protocol": "tcp", "port": True, "object_name": "EP-p"}},
    "comment": {"comment": "x" * 1025},
    "comment control": {"comment": "a\nb"},
    "ttl": {"ttl_seconds": -1},
    "huge ttl": {"ttl_seconds": 10**4400},
    "tags": {"tags": "t1"},
    "activate": {"activate": "yes"},
    "unknown": {"priority": 1},
    "one name twice": {
        "source": {"kind": "ip", "value": "10.0.1.10", "object_name": "EP-svc-tcp-443"}
    },
}


@pytest.mark.parametrize("change", list(REFUSED.values()), ids=list(REFUSED))
def test_a_refused_payload(change: Dict[str, Any]) -> None:
    """A.6: every unacceptable value is VALIDATION before any request."""
    with pytest.raises(ValidationFailure):
        plan_block(block_payload(**change), settings())


def test_stage_only_refuses_activate_true() -> None:
    """A.2.5 against stage_only: the call could never end in force."""
    staged = settings(vendor_options=options(deploy_policy="stage_only"))
    with pytest.raises(ValidationFailure):
        plan_block(block_payload(activate=True), staged)
    assert plan_block(block_payload(activate=False), staged).activate is False


def test_the_plan_of_a_provider_block() -> None:
    """A deny rule with no source; a pass rule with the exempt sources."""
    plan = plan_provider_block(provider_payload(["10.0.1.20", "10.0.1.21"]), settings())
    assert plan.deny.sources == () and plan.deny.action == "BLOCK"
    assert plan.allow is not None and plan.allow.action == "ALLOW"
    assert [s.value for s in plan.allow.sources] == ["10.0.1.20", "10.0.1.21"]
    empty = plan_provider_block(provider_payload([]), settings())
    assert empty.allow is None


@pytest.mark.parametrize(
    ("spec", "entry", "differing"),
    [
        (
            ObjectSpec("hosts", "n", "10.0.0.1"),
            {"type": "Host", "value": "10.0.0.1/32"},
            [],
        ),
        (
            ObjectSpec("hosts", "n", "10.0.0.1"),
            {"type": "Host", "value": "10.0.0.2"},
            ["value"],
        ),
        (
            ObjectSpec("hosts", "n", "10.0.0.1"),
            {"type": "Network", "value": "10.0.0.1"},
            ["type"],
        ),
        (
            ObjectSpec("networks", "n", "10.0.0.0/24"),
            {"type": "Network", "value": "10.0.0.7/24"},
            [],
        ),
        (
            ObjectSpec("fqdns", "n", "a.example", dns_resolution="IPV4_ONLY"),
            {"type": "FQDN", "value": "A.Example", "dnsResolution": "IPV6_ONLY"},
            ["dnsResolution"],
        ),
        (
            ObjectSpec("protocolportobjects", "n", "443", protocol="TCP"),
            {"type": "ProtocolPortObject", "protocol": "UDP", "port": "443"},
            ["protocol"],
        ),
        (ObjectSpec("hosts", "n", "10.0.0.1"), "text", ["entry"]),
    ],
)
def test_object_differences(spec: ObjectSpec, entry: Any, differing: Any) -> None:
    """A.6: the same address in two spellings is the same value."""
    assert object_differences(spec, entry) == differing


def view(name: str, action: str = "ALLOW", **fields: Any) -> RuleView:
    """Build a rule view for the position tests."""
    values: Dict[str, Any] = {
        "rule_id": name,
        "name": name,
        "action": action,
        "enabled": True,
        "sources": (),
        "destinations": (),
        "ports": (),
        "source_zones": (),
        "destination_zones": (),
        "narrowing": (),
        "index": None,
        "category": None,
    }
    values.update(fields)
    return RuleView(**values)


TRAFFIC = Traffic(
    source="10.0.1.10",
    destination=ObjectSpec("hosts", "EP-d", "198.51.100.7"),
    source_object="EP-s",
    source_zones=("inside",),
    destination_zones=(),
)


@pytest.mark.parametrize(
    ("above", "blocks"),
    [
        (view("any"), True),
        (view("disabled", enabled=False), False),
        (view("block", action="BLOCK"), False),
        (view("monitor", action="MONITOR"), False),
        (view("trust", action="TRUST"), True),
        (view("other zone", source_zones=("dmz",)), False),
        (view("same zone", source_zones=("inside",)), True),
        (view("literal miss", sources=("literal:10.9.0.0/16",)), False),
        (view("literal hit", sources=("literal:10.0.0.0/16",)), True),
        (view("object", sources=("Some-Group",)), True),
        (view("dst literal miss", destinations=("literal:203.0.113.0/24",)), False),
    ],
)
def test_the_position_check(above: RuleView, blocks: bool) -> None:
    """A.2.14: only a provable miss lets a passing rule sit above."""
    order = [above, view("EP-rule", action="BLOCK")]
    found = blocker_above(order, "EP-rule", TRAFFIC, None)
    assert (found == above.name) is blocks


def test_the_pass_rule_is_exempt_only_directly_above() -> None:
    """A.4.7: the pass rule of a provider block, directly above, is exempt."""
    deny = view("EP-deny", action="BLOCK")
    exempt = view("EP-pass")
    assert blocker_above([exempt, deny], "EP-deny", TRAFFIC, "EP-pass") is None
    gap = [exempt, view("EP-x", action="BLOCK"), deny]
    assert blocker_above(gap, "EP-deny", TRAFFIC, "EP-pass") == "EP-pass"


def test_a_rule_view_reads_members_and_narrowing() -> None:
    """Object names, literals, zones, narrowing fields, index and category."""
    entry = {
        "id": "r1",
        "name": "EP-r",
        "action": "BLOCK",
        "enabled": False,
        "sourceNetworks": {
            "objects": [{"name": "EP-s", "id": "1"}],
            "literals": [{"type": "Host", "value": "10.0.0.1"}],
        },
        "applications": {"applications": [{"name": "HTTP"}]},
        "metadata": {"ruleIndex": 4, "category": "EP"},
    }
    found = rule_view(entry)
    assert found is not None
    assert found.sources == ("EP-s", "literal:10.0.0.1")
    assert found.narrowing == ("applications",)
    assert (found.index, found.category, found.enabled) == (4, "EP", False)
    assert rule_view({"name": "no id"}) is None
