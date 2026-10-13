"""The lab acceptance suite (Part 2, section 2.6): C1 to C12 where a lab reaches.

Marked `lab` and deselected by default. Run from `cisco_fmc/` with

    pytest -m lab -W error -p no:cacheprovider tests/acceptance

and the variables FMC_LAB_URL, FMC_LAB_CA_FILE, FMC_LAB_USER_FILE and
FMC_LAB_PASSWORD_FILE (see docs/README.md). A missing variable fails every
test; nothing here skips. Every name made is `EP-ACCEPT-<run id>-...`; the
session fixture removes all of it through the module.

Out of reach here, and listed open in docs/verification-report.md: the
traffic and connection-event proofs of C1 and C10 (no workload), the
deletion by a person in C6, C8 and the permission proof of C11 (a second
account), the rate burst of C11 and the export comparison of C13.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import secrets
import time
from typing import Any, Dict, List

import pytest
from lab_bench import Bench
from loopback import make_certificate, scratch_folder

from cisco_fmc import assumptions
from cisco_fmc.transport import LOGGER_NAME

pytestmark = pytest.mark.lab


def queries(bench: Bench, method: str, ending: str, since: int = 0) -> List[Any]:
    """Return the query pairs of the recorded requests whose path ends so."""
    return [
        dict(e["request"]["query"])
        for e in bench.exchanges[since:]
        if e["request"]["method"] == method and e["request"]["path"].endswith(ending)
    ]


def managed_names(bench: Bench) -> List[str]:
    """Return the names of the managed rules in policy order."""
    listed = bench.adapter.list_managed_rules(bench.context())
    assert listed.succeeded, listed.error_detail
    return [rule.name for rule in listed.rules]


def staged(bench: Bench, tag: str, octet: int, **changes: Any) -> Dict[str, Any]:
    """Apply a block with `activate: false` and return its payload."""
    payload = bench.block(tag, octet, activate=False, **changes)
    result = bench.adapter.apply_block_rule(bench.context(), payload)
    assert result.succeeded and result.state == "staged", result.error_detail
    return payload


def provider(bench: Bench, exempt: List[str]) -> Dict[str, Any]:
    """Return the provider block payload of this run for the exempt hosts."""
    payload = bench.block(
        "c10-deny",
        pass_rule_name=bench.name("c10-pass"),
        exempt_sources=[
            {"kind": "ip", "value": address, "object_name": bench.name("ex", address)}
            for address in exempt
        ],
    )
    del payload["source"]
    return payload


def test_lab_variables_are_set(lab: Bench) -> None:
    """The settings were read; the secrets are not part of their text."""
    assert lab.settings.url.startswith("https://")
    assert lab.settings.devices and all(lab.settings.devices)
    assert lab.settings.password not in repr(lab.settings)


def test_health_check(bench: Bench) -> None:
    """A.4.3: read-only, and the reads of the read-back answer."""
    result = bench.adapter.health_check(bench.context())
    assert result.succeeded, result.error_detail
    assert result.software_version
    assert bench.writes() == []


def test_v210_refreshes(bench: Bench) -> None:
    """V2.10, C11: three refreshes, then a new token; the first adapter lives on."""
    ctx = bench.context()
    second = bench.new_adapter(bench.settings.deadline)
    assert second.authenticate(ctx).verified
    for _ in range(4):
        assert second.refresh_session(ctx).verified
    auth = [
        e["request"]["path"].rsplit("/", 1)[-1]
        for e in bench.exchanges
        if "/auth/" in e["request"]["path"]
    ]
    assert auth == ["generatetoken"] + ["refreshtoken"] * 3 + ["generatetoken"]
    # Whether a second token ends the first one is recorded here: the first
    # adapter must still succeed, with one new token if its own was ended.
    assert bench.adapter.health_check(ctx).succeeded


def test_c11_wrong_password(bench: Bench) -> None:
    """C11: a wrong password is AUTH_FAILED, not retryable (one attempt only)."""
    adapter = bench.new_adapter(bench.settings.deadline)
    wrong = "wrong-" + secrets.token_hex(8)
    result = adapter.health_check(bench.context(password=wrong))
    assert result.error_class == "AUTH_FAILED"
    assert not result.retryable


def test_c1_apply(bench: Bench) -> None:
    """C1: enforced after the task; verify_status agrees."""
    payload = bench.block("c1", 11)
    result = bench.adapter.apply_block_rule(bench.context(), payload)
    assert result.succeeded and result.state == "enforced", result.error_detail
    assert result.rule_id and result.activation_id
    assert queries(bench, "POST", "/deployment/deploymentrequests")
    verified = bench.adapter.verify_status(bench.context(), payload)
    assert verified.state == "enforced", verified.error_detail
    assert verified.rule_id == result.rule_id


def test_c12_no_secret_in_logs_or_recordings(
    bench: Bench, caplog: pytest.LogCaptureFixture
) -> None:
    """C12, A.8: no password, Basic value or token in a log line or recording."""
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        assert bench.adapter.health_check(bench.context()).succeeded
        bench.adapter.verify_status(bench.context(), bench.block("c1", 11))
    assert bench.tokens, "no token answer was recorded"
    raw = f"{bench.settings.user}:{bench.settings.password}".encode("utf-8")
    hidden = [
        bench.settings.password,
        base64.b64encode(raw).decode("ascii"),
        *bench.tokens,
    ]
    logged = "\n".join(record.getMessage() for record in caplog.records)
    recorded = json.dumps(bench.exchanges)
    assert caplog.records
    for secret in hidden:
        assert secret not in logged
        assert secret not in recorded


def test_c2_idempotent(bench: Bench) -> None:
    """C2: the same call again writes nothing and deploys nothing."""
    payload = bench.block("c2", 21)
    first = bench.adapter.apply_block_rule(bench.context(), payload)
    assert first.state == "enforced", first.error_detail
    mark = len(bench.exchanges)
    again = bench.adapter.apply_block_rule(bench.context(), payload)
    assert again.succeeded and again.already_present
    assert again.rule_id == first.rule_id
    assert bench.writes(mark) == []


def test_c3_conflict(bench: Bench) -> None:
    """C3: a rule of the name with another destination is CONFLICT, no write."""
    staged(bench, "c3", 31)
    other = {
        "kind": "fqdn",
        "value": "other.acceptance.example",
        "object_name": bench.name("c3", "dst"),
    }
    mark = len(bench.exchanges)
    result = bench.adapter.apply_block_rule(
        bench.context(), bench.block("c3", 31, activate=False, destination=other)
    )
    assert result.error_class == "CONFLICT", result.error_detail
    assert bench.writes(mark) == []


def test_c4_placement(bench: Bench) -> None:
    """C4: top at index 1, before an anchor, in a category; missing is NOT_FOUND."""
    mark = len(bench.exchanges)
    top = staged(bench, "c4-top", 41)
    assert queries(bench, "POST", "/accessrules", mark) == [
        {"insertBefore": str(assumptions.FIRST_RULE_INDEX)}
    ]
    assert managed_names(bench)[0] == top["rule_name"]

    before = {"mode": "before", "anchor": top["rule_name"]}
    ahead = bench.block("c4-before", 42, activate=False)
    result = bench.adapter.apply_block_rule(bench.context(placement=before), ahead)
    assert result.state == "staged", result.error_detail
    names = managed_names(bench)
    assert names.index(ahead["rule_name"]) + 1 == names.index(top["rule_name"])

    mark = len(bench.exchanges)
    inside = {"mode": "container", "container": bench.settings.category}
    boxed = bench.block("c4-category", 43, activate=False)
    in_category = bench.adapter.apply_block_rule(bench.context(placement=inside), boxed)
    assert in_category.state == "staged", in_category.error_detail
    assert in_category.rule_id is not None
    assert queries(bench, "POST", "/accessrules", mark) == [
        {"category": bench.settings.category}
    ]

    for placement in (
        {"mode": "before", "anchor": bench.name("no-such-anchor")},
        {"mode": "container", "container": bench.name("no-such-category")},
    ):
        mark = len(bench.exchanges)
        missing = bench.block("c4-missing", 44, activate=False)
        result = bench.adapter.apply_block_rule(
            bench.context(placement=placement), missing
        )
        assert result.error_class == "NOT_FOUND", result.error_detail
        assert bench.writes(mark) == []

    # Out of the way of activate(): a rule in a category may sit below an
    # allow rule of the lab policy (F27). The removals are deployed later.
    removed = bench.adapter.remove_block_rule(
        bench.context(deploy_policy="stage_only"), in_category.rule_id
    )
    assert removed.succeeded, removed.error_detail


def test_c5_remove(bench: Bench) -> None:
    """C5: rule and unshared object gone; shared objects stay; again is success."""
    gone = bench.block("c5a", 51)
    kept = bench.block("c5b", 52)
    first = bench.adapter.apply_block_rule(bench.context(), gone)
    assert first.state == "enforced", first.error_detail
    assert bench.adapter.apply_block_rule(bench.context(), kept).state == "enforced"
    assert first.rule_id is not None

    removed = bench.adapter.remove_block_rule(bench.context(), first.rule_id)
    assert removed.succeeded, removed.error_detail
    assert bench.adapter.verify_status(bench.context(), gone).state == "absent"
    # The shared destination and service objects remain: the kept rule
    # still matches with its objects' values.
    assert bench.adapter.verify_status(bench.context(), kept).state == "enforced"
    # The unshared source object is gone: the same block makes it again.
    again = bench.adapter.apply_block_rule(
        bench.context(), bench.block("c5a", 51, activate=False)
    )
    assert gone["source"]["object_name"] in again.created_objects

    second = bench.adapter.remove_block_rule(bench.context(), first.rule_id)
    assert second.succeeded, second.error_detail


def test_c6_list_across_pages(bench: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    """C6: more than 25 managed rules, read in pages of 10, all listed."""
    made = [staged(bench, f"c6-{n:02d}", 100 + n)["rule_name"] for n in range(26)]
    monkeypatch.setattr(assumptions, "PAGE_LIMIT", 10)
    mark = len(bench.exchanges)
    names = managed_names(bench)
    assert set(made) <= set(names)
    offsets = {q["offset"] for q in queries(bench, "GET", "/accessrules", mark)}
    assert {"0", "10", "20"} <= offsets


def test_c7_staged_batch(bench: Bench) -> None:
    """C7: three staged rules, one activate(), one deployment, all enforced."""
    payloads = [staged(bench, f"c7-{n}", 70 + n) for n in range(3)]
    mark = len(bench.exchanges)
    result = bench.adapter.activate(bench.context())
    assert result.succeeded and result.state == "enforced", result.error_detail
    assert len(queries(bench, "POST", "/deployment/deploymentrequests", mark)) == 1
    for payload in payloads:
        state = bench.adapter.verify_status(bench.context(), payload).state
        assert state == "enforced"


def test_c9_clean_failure(bench: Bench) -> None:
    """C9: a rule create refused after the objects leaves none of them."""
    destination = {
        "kind": "fqdn",
        "value": "c9.acceptance.example",
        "object_name": bench.name("c9", "dst"),
    }
    payload = bench.block("c9", 91, destination=destination)
    bench.refuse = lambda method, path: method == "POST" and path.endswith(
        "/accessrules"
    )
    result = bench.adapter.apply_block_rule(bench.context(), payload)
    bench.refuse = None
    assert result.state == "failed" and result.error_class == "VALIDATION"
    assert result.created_objects == []
    # Both objects of the call were removed: the same block makes them again.
    again = bench.adapter.apply_block_rule(
        bench.context(), bench.block("c9", 91, activate=False, destination=destination)
    )
    assert again.succeeded, again.error_detail
    for key in ("source", "destination"):
        assert payload[key]["object_name"] in again.created_objects


def test_c10_provider_block(bench: Bench) -> None:
    """C10: the pass rule ahead of the deny rule, changed in place, removed."""
    ctx = bench.context()
    first = bench.adapter.apply_provider_block(
        ctx, provider(bench, ["192.0.2.201", "192.0.2.202"])
    )
    assert first.state == "enforced", first.error_detail
    names = managed_names(bench)
    deny, allow = bench.name("c10-deny"), bench.name("c10-pass")
    assert names.index(allow) + 1 == names.index(deny)

    mark = len(bench.exchanges)
    changed = bench.adapter.apply_provider_block(
        ctx, provider(bench, ["192.0.2.201", "192.0.2.202", "192.0.2.203"])
    )
    assert changed.state == "enforced", changed.error_detail
    rule_writes = [w for w in bench.writes(mark) if "/accessrules" in w]
    assert len(rule_writes) == 1 and rule_writes[0].startswith("PUT ")

    removed = bench.adapter.remove_provider_block(ctx, deny, allow)
    assert removed.succeeded, removed.error_detail
    assert not {deny, allow} & set(managed_names(bench))


def test_c12_wrong_ca_is_tls(bench: Bench) -> None:
    """C12: a CA bundle that did not sign the certificate is TLS."""
    with contextlib.contextmanager(scratch_folder)() as folder:
        _, other = make_certificate(folder, "other-ca", "other.example")
        pem = other.read_text(encoding="ascii")
    adapter = bench.new_adapter(60.0)
    result = adapter.health_check(bench.context(ca_pem=pem))
    assert result.error_class == "TLS", result.error_detail


def test_c12_unreachable_within_the_deadline(bench: Bench) -> None:
    """C12: a refusing address is UNREACHABLE before the deadline ends."""
    deadline = 20.0
    adapter = bench.new_adapter(deadline)
    started = time.monotonic()
    result = adapter.health_check(bench.context(mgmt_url=bench.settings.refusing_url))
    elapsed = time.monotonic() - started
    assert result.error_class == "UNREACHABLE", result.error_detail
    assert elapsed <= deadline + 1.0
