"""blocked_commit_policy, default undo_and_retry (decided 2026-10-12).

PAN-OS 11.1.15 refuses the module's partial commit with code 13 while
another administrator has an uncommitted change in the same rulebase
(measured 2026-10-11). The fake firewall answers the same. The default
policy takes back the call's own change through the clean-failure path,
sends no further commit, and returns failed, BLOCKED_BY_OTHER_ADMIN,
retryable, with the administrators and the rule names in the detail.
"""

from __future__ import annotations

from typing import List

from fakefw import OTHER_ADMIN, FakeFirewall, allow_rule
from support import (
    DST_OBJECT,
    FAKE_API_KEY,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    adapter_with,
    block_payload,
    make_context,
    provider_payload,
    xml_answer,
)

OTHER_RULE = "change-of-admin2"


def blocked_firewall() -> FakeFirewall:
    """A firewall where the other administrator has an uncommitted rule."""
    fw = FakeFirewall()
    fw.stage_as(
        OTHER_ADMIN,
        lambda config: config.rules.append(
            allow_rule(OTHER_RULE, action="deny", disabled="yes")
        ),
    )
    return fw


def own_names_in_candidate(fw: FakeFirewall, names: List[str]) -> List[str]:
    """Return the names of `names` the candidate holds, rule or object."""
    held = set(fw.candidate.names())
    held |= set(fw.candidate.addresses) | set(fw.candidate.services)
    return [name for name in names if name in held]


def test_apply_block_rule_blocked_is_undone_and_retryable() -> None:
    """Failed, the class, retryable; nothing of the call left; one commit."""
    fw = blocked_firewall()
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert result.retryable is True
    assert result.activation_id is None
    detail = result.error_detail or ""
    assert OTHER_ADMIN in detail and OTHER_RULE in detail
    assert "undo_and_retry" in detail and "not undone" not in detail
    assert own_names_in_candidate(fw, [RULE, SRC_OBJECT, DST_OBJECT, SVC_OBJECT]) == []
    assert result.created_objects == []
    assert len(fw.commits()) == 1
    assert "partial" in fw.commits()[0]
    assert fw.candidate.rule(OTHER_RULE) is not None
    assert fw.running.rule(OTHER_RULE) is None
    assert fw.staged_by(OTHER_ADMIN) == [("rule", OTHER_RULE)]


def test_apply_block_rule_succeeds_once_the_other_change_is_committed() -> None:
    """The retry the class asks for: enforced after the other commit."""
    fw = blocked_firewall()
    adapter = adapter_with(fw)
    first = adapter.apply_block_rule(make_context(), block_payload())
    assert first.error_class == "BLOCKED_BY_OTHER_ADMIN"
    fw.commit_as(OTHER_ADMIN)
    second = adapter.apply_block_rule(make_context(), block_payload())
    assert (second.succeeded, second.state) == (True, "enforced")
    assert fw.running.rule(RULE) is not None


def test_apply_provider_block_blocked_is_undone() -> None:
    """Both rules and every object of the call are taken back."""
    fw = blocked_firewall()
    payload = provider_payload(["10.0.1.20"])
    result = adapter_with(fw).apply_provider_block(make_context(), payload)
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert result.retryable is True
    assert OTHER_ADMIN in (result.error_detail or "")
    names = [payload["rule_name"], payload["pass_rule_name"], "EP-src-10-0-1-20"]
    assert own_names_in_candidate(fw, names) == []
    assert len(fw.commits()) == 1


def test_activate_blocked_names_the_batch_that_stays_staged() -> None:
    """activate() stages nothing itself: same class, the batch is named."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    staged = adapter.apply_block_rule(make_context(), block_payload(activate=False))
    assert staged.state == "staged"
    fw.stage_as(
        OTHER_ADMIN,
        lambda config: config.rules.append(
            allow_rule(OTHER_RULE, action="deny", disabled="yes")
        ),
    )
    result = adapter.activate(make_context())
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert result.retryable is True
    detail = result.error_detail or ""
    assert OTHER_ADMIN in detail and OTHER_RULE in detail
    assert "the batch stays staged" in detail
    assert result.created_objects == [RULE]
    assert fw.candidate.rule(RULE) is not None
    assert len(fw.commits()) == 1


def test_verify_status_meeting_code_13_returns_the_class() -> None:
    """verify_status sends no commit; an answer with code 13 is the class."""
    fw = blocked_firewall()
    adapter = adapter_with(fw)
    blocked = (
        "<response status='error' code='13'><msg><line>This operation is "
        "blocked because of following changes by other administrators:</line>"
        f"<line>{OTHER_RULE} modified by {OTHER_ADMIN} in vsys vsys1 rulebase "
        "security rules</line></msg></response>"
    )
    fw.fail(lambda r: r.is_xml("op", f"[@name='{RULE}']"), xml_answer(blocked))
    result = adapter.verify_status(make_context(), block_payload())
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert result.retryable is True
    assert OTHER_ADMIN in (result.error_detail or "")
    assert fw.commits() == []


def test_remove_block_rule_blocked_restores_the_rule() -> None:
    """A removal blocked by another administrator is taken back."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    applied = adapter.apply_block_rule(make_context(), block_payload())
    assert applied.state == "enforced"
    fw.stage_as(
        OTHER_ADMIN,
        lambda config: config.rules.append(
            allow_rule(OTHER_RULE, action="deny", disabled="yes")
        ),
    )
    before = len(fw.commits())
    result = adapter.remove_block_rule(make_context(), RULE)
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert result.retryable is True
    assert fw.candidate.rule(RULE) is not None
    assert len(fw.commits()) == before + 1


def test_the_blocked_detail_is_redacted() -> None:
    """A.8: a secret in the device's list never reaches the detail."""
    fw = FakeFirewall()
    blocked = (
        "<response status='error' code='13'><msg><line>This operation is "
        "blocked because of following changes by other administrators:</line>"
        f"<line>{FAKE_API_KEY} modified by {OTHER_ADMIN} in vsys vsys1 rulebase "
        "security rules</line></msg></response>"
    )
    fw.fail("type=commit", xml_answer(blocked))
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert FAKE_API_KEY not in (result.error_detail or "")
    assert FAKE_API_KEY not in result.vendor_response.excerpt
    assert OTHER_ADMIN in (result.error_detail or "")
