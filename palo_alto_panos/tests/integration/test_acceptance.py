"""Integration tests: one per acceptance criterion P1 to P13 of section 1.6.

These tests need a lab PAN-OS firewall and the lab commands described in
`lab.py`. Without `PANOS_LAB_URL` every test is skipped. They have never
been run: no firewall was available when they were written. Each test saves
its recorded exchanges under `tests/recordings/lab/`.

Run them with:

    python -m pytest -m integration tests/integration
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Iterator, List

import pytest
from lab import (
    LAB_URL,
    PREFIX,
    SKIP_REASON,
    Session,
    admin2,
    context,
    env,
    export_names,
    payload,
    reaches,
    run,
    secrets,
)

from palo_alto_panos.transport import LOGGER_NAME

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not LAB_URL, reason=SKIP_REASON),
]

RULE_A = "EP-it-rule-a"
RULE_B = "EP-it-rule-b"
RULE_C = "EP-it-rule-c"
DENY = "EP-it-provider-deny"
PASS = "EP-it-provider-pass"


@pytest.fixture()
def session() -> Iterator[Session]:
    """A fresh adapter; every rule a test may leave is removed afterwards."""
    current = Session()
    yield current
    adapter, ctx = current.adapter, context()
    for rule in adapter.list_managed_rules(ctx):
        if rule.name in (DENY, PASS):
            continue
        adapter.remove_block_rule(ctx, rule.rule_id)
    handle = f'{{"deny_rule":"{DENY}","pass_rule":"{PASS}"}}'
    adapter.remove_provider_block(ctx, handle)
    adapter.close(ctx)


def source_a() -> str:
    """Return the address of the workload that gets blocked."""
    return env("PANOS_LAB_SOURCE_A")


def source_b() -> str:
    """Return the address of the workload that stays unblocked."""
    return env("PANOS_LAB_SOURCE_B")


def blocked() -> str:
    """Return the destination the tests block."""
    return env("PANOS_LAB_BLOCKED_FQDN")


def test_p1_apply(session: Session) -> None:
    """P1: enforced; the source is cut off from the one destination only."""
    result = session.adapter.apply_block_rule(
        context(), payload(RULE_A, source_a(), blocked())
    )
    session.wire.save("P1")
    assert result.succeeded and result.state == "enforced"
    assert not reaches(source_a(), blocked())
    assert reaches(source_a(), env("PANOS_LAB_OPEN_FQDN"))
    assert reaches(source_b(), blocked())
    assert run("PANOS_LAB_LOG_CMD", RULE_A).returncode == 0


def test_p2_idempotent(session: Session) -> None:
    """P2: the same call again writes nothing and does not commit."""
    first = session.adapter.apply_block_rule(
        context(), payload(RULE_A, source_a(), blocked())
    )
    session.forget()
    second = session.adapter.apply_block_rule(
        context(), payload(RULE_A, source_a(), blocked())
    )
    session.wire.save("P2")
    assert second.succeeded and second.already_present
    assert second.rule_id == first.rule_id
    assert session.wire.writes() == []


def test_p3_conflict(session: Session) -> None:
    """P3: the same name with another destination is CONFLICT, unwritten."""
    session.adapter.apply_block_rule(context(), payload(RULE_A, source_a(), blocked()))
    session.forget()
    other = payload(RULE_A, source_a(), env("PANOS_LAB_OPEN_FQDN"))
    result = session.adapter.apply_block_rule(context(), other)
    session.wire.save("P3")
    assert result.error_class == "CONFLICT"
    assert session.wire.writes() == []


def test_p4_placement(session: Session) -> None:
    """P4: top is first; before is directly ahead; a missing anchor is NOT_FOUND."""
    adapter = session.adapter
    adapter.apply_block_rule(context(), payload(RULE_A, source_a(), blocked()))
    names = export_rule_order()
    assert names[0] == RULE_A
    anchor = env("PANOS_LAB_ANCHOR")
    ahead = context(placement={"mode": "before", "anchor": anchor})
    adapter.apply_block_rule(ahead, payload(RULE_B, source_b(), blocked()))
    names = export_rule_order()
    assert names.index(RULE_B) + 1 == names.index(anchor)
    missing = context(placement={"mode": "before", "anchor": "no-such-rule-anywhere"})
    session.forget()
    result = adapter.apply_block_rule(missing, payload(RULE_C, source_a(), blocked()))
    session.wire.save("P4")
    assert result.error_class == "NOT_FOUND"
    assert session.wire.writes() == []
    assert adapter.verify_status(context(), RULE_C).state == "absent"


def export_rule_order() -> List[str]:
    """Return the security rule names of the export, in rulebase order."""
    exported = run("PANOS_LAB_EXPORT_CMD").stdout
    start = exported.index("<security>")
    end = exported.index("</security>", start)
    section = exported[start:end]
    return re.findall(r'<entry name="([^"]*)"', section)


def test_p5_remove(session: Session) -> None:
    """P5: absent; unshared objects gone, a shared one stays; twice is fine."""
    adapter, ctx = session.adapter, context()
    adapter.apply_block_rule(ctx, payload(RULE_A, source_a(), blocked()))
    adapter.apply_block_rule(ctx, payload(RULE_B, source_b(), blocked()))
    session.forget()
    result = adapter.remove_block_rule(ctx, RULE_A)
    assert result.succeeded and result.state == "absent"
    names = export_names()
    assert RULE_A not in names
    assert payload(RULE_A, source_a(), blocked())["source"]["object_name"] not in names
    assert payload(RULE_B, source_b(), blocked())["destination"]["object_name"] in names
    again = adapter.remove_block_rule(ctx, RULE_A)
    session.wire.save("P5")
    assert again.succeeded and again.state == "absent"


def test_p6_verify_and_list(session: Session) -> None:
    """P6: enforced; absent after a manual delete; the list is exact."""
    adapter, ctx = session.adapter, context()
    adapter.apply_block_rule(ctx, payload(RULE_A, source_a(), blocked()))
    adapter.apply_block_rule(ctx, payload(RULE_B, source_b(), blocked()))
    assert adapter.verify_status(ctx, RULE_A).state == "enforced"
    listed = {rule.name for rule in adapter.list_managed_rules(ctx)}
    assert {RULE_A, RULE_B} <= listed
    assert all(name.startswith(PREFIX) for name in listed)
    expected = {name for name in export_rule_order() if name.startswith(PREFIX)}
    assert listed == expected
    assert admin2("delete-rule-and-commit", RULE_A)
    result = adapter.verify_status(ctx, RULE_A)
    session.wire.save("P6")
    assert result.state == "absent"


def test_p7_staged_batch(session: Session) -> None:
    """P7: three staged rules, one activate, one job, all enforced."""
    adapter, ctx = session.adapter, context()
    for name, source in (
        (RULE_A, source_a()),
        (RULE_B, source_b()),
        (RULE_C, source_a()),
    ):
        fqdn = blocked() if name != RULE_C else env("PANOS_LAB_OPEN_FQDN")
        staged = adapter.apply_block_rule(
            ctx, payload(name, source, fqdn, activate=False)
        )
        assert staged.state == "staged"
    session.forget()
    result = adapter.activate(ctx)
    session.wire.save("P7")
    assert result.succeeded and result.activation_id
    commits = [w for w in session.wire.writes() if "type=commit" in w]
    assert len(commits) == 1
    for name in (RULE_A, RULE_B, RULE_C):
        assert adapter.verify_status(ctx, name).state == "enforced"


def test_p8_a_person_is_not_disturbed(session: Session) -> None:
    """P8: another administrator's change stays staged; locks are respected."""
    adapter, ctx = session.adapter, context()
    assert admin2("stage-change")
    try:
        result = adapter.apply_block_rule(ctx, payload(RULE_A, source_a(), blocked()))
        assert result.state == "enforced"
        assert admin2("has-staged-change")
    finally:
        admin2("discard-change")
    for kind in ("config", "commit"):
        assert admin2(f"take-{kind}-lock")
        try:
            session.forget()
            locked = adapter.apply_block_rule(
                ctx, payload(RULE_B, source_b(), blocked())
            )
            session.wire.save(f"P8-{kind}-lock")
            assert locked.error_class == "LOCKED"
            assert locked.retryable is True
            assert admin2("holds-lock", kind)
            for exchange in session.wire.exchanges:
                assert "lock" not in exchange["request"]["url"].lower().split("?")[-1]
        finally:
            admin2(f"drop-{kind}-lock")
        assert adapter.verify_status(ctx, RULE_B).state == "absent"
        names = export_names()
        assert (
            payload(RULE_B, source_b(), blocked())["source"]["object_name"] not in names
        )


def test_p9_clean_failure(session: Session) -> None:
    """P9: a failure after the objects exist leaves no object behind."""
    adapter, ctx = session.adapter, context()
    adapter.health_check(ctx)
    session.wire.fail_next_matching = "POST " + env("PANOS_LAB_URL") + "/restapi/"
    session.wire.fail_next_matching += env("PANOS_LAB_REST_VERSION")
    session.wire.fail_next_matching += "/Policies/SecurityRules?"
    session.forget()
    wanted = payload(RULE_A, source_a(), blocked(), activate=False)
    result = adapter.apply_block_rule(ctx, wanted)
    session.wire.save("P9")
    assert not result.succeeded
    assert result.created_objects == []
    for kind in ("source", "destination"):
        deleted = [
            e["request"]["url"]
            for e in session.wire.exchanges
            if e["request"]["method"] == "DELETE"
        ]
        assert any(wanted[kind]["object_name"] in url for url in deleted)
    assert adapter.verify_status(ctx, RULE_A).state == "absent"


def test_p10_provider_block(session: Session) -> None:
    """P10: exempt sources pass; removing one is a PUT of the pass rule."""
    adapter, ctx = session.adapter, context()
    base = payload(DENY, source_a(), blocked())
    del base["source"]
    base["pass_rule_name"] = PASS
    both = dict(base)
    both["exempt_sources"] = [
        payload("x", source_a(), blocked())["source"],
        payload("x", source_b(), blocked())["source"],
    ]
    assert adapter.apply_provider_block(ctx, both).state == "enforced"
    assert reaches(source_a(), blocked())
    assert reaches(source_b(), blocked())
    one = dict(base)
    one["exempt_sources"] = both["exempt_sources"][:1]
    session.forget()
    changed = adapter.apply_provider_block(ctx, one)
    session.wire.save("P10")
    assert changed.state == "enforced"
    writes = session.wire.writes()
    assert any(w.startswith("PUT ") and PASS in w for w in writes)
    assert not any(DENY in w and "/restapi/" in w for w in writes)
    assert reaches(source_a(), blocked())
    assert not reaches(source_b(), blocked())


def test_p11_authentication(session: Session) -> None:
    """P11: a dead key is AUTH_FAILED; a lesser role is PERMISSION_DENIED."""
    adapter = session.adapter
    options = dict(context().vendor_options)
    options["commit_admin"] = env("PANOS_LAB_USER")
    revoked = context(
        credentials={"kind": "api_key", "api_key": env("PANOS_LAB_REVOKED_KEY")},
        vendor_options=options,
    )
    result = adapter.apply_block_rule(revoked, payload(RULE_A, source_a(), blocked()))
    assert result.error_class == "AUTH_FAILED"
    lesser = context(
        credentials={
            "kind": "user_password",
            "username": env("PANOS_LAB_LOW_USER"),
            "password": env("PANOS_LAB_LOW_PASSWORD"),
        }
    )
    denied = adapter.apply_block_rule(lesser, payload(RULE_A, source_a(), blocked()))
    session.wire.save("P11")
    assert denied.error_class == "PERMISSION_DENIED"


def test_p12_transport(session: Session, caplog: pytest.LogCaptureFixture) -> None:
    """P12: wrong bundle is TLS; a dead address is UNREACHABLE; no secret leaks."""
    adapter = session.adapter
    other_bundle = Path(env("PANOS_LAB_OTHER_CA_FILE")).read_text(encoding="ascii")
    wrong = adapter.health_check(context(ca_pem=other_bundle))
    assert wrong.error_class == "TLS"
    nowhere = adapter.health_check(
        context(mgmt_url="https://192.0.2.1", deadline_seconds=10)
    )
    assert nowhere.error_class in ("UNREACHABLE", "TIMEOUT")
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        adapter.apply_block_rule(context(), payload(RULE_A, source_a(), blocked()))
    session.wire.save("P12")
    for secret in secrets():
        assert secret not in caplog.text


def test_p13_scope(session: Session) -> None:
    """P13: only names with the managed prefix were added, changed or removed."""
    before = export_names()
    adapter, ctx = session.adapter, context()
    adapter.apply_block_rule(ctx, payload(RULE_A, source_a(), blocked()))
    during = export_names()
    adapter.remove_block_rule(ctx, RULE_A)
    after = export_names()
    session.wire.save("P13")
    assert all(name.startswith(PREFIX) for name in during - before)
    assert all(name.startswith(PREFIX) for name in before ^ after)
