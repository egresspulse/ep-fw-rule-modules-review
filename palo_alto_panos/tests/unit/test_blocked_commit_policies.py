"""blocked_commit_policy: keep_staged and full_commit_with_consent.

Decided by the Client on 2026-10-12. keep_staged leaves the change in the
candidate and sends no commit (state staged); the next call with activate
true retries. full_commit_with_consent sends one full commit only when the
context also carries blocked_commit_consent true; the consent covers every
pending change on the device. It names the administrators the device listed
in committed_for_others, with may_include_unlisted true, since a change the
device did not list is committed too; without the consent it behaves as
undo_and_retry and says so. Any other value is VALIDATION. Neither of the
first two policies ever sends a full commit.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from fakefw import ADMIN, OTHER_ADMIN, FakeFirewall, allow_rule
from support import (
    DST_OBJECT,
    FAKE_USER,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    adapter_with,
    block_payload,
    make_context,
    provider_payload,
)

from palo_alto_panos import Context

OTHER_RULE = "change-of-admin2"
THIRD_ADMIN = "admin3"
THIRD_OBJECT = "object-of-admin3"
FULL_COMMIT = "<commit></commit>"


def context(**options: Any) -> Context:
    """Return the test context with these vendor options added."""
    vendor_options: Dict[str, Any] = {
        "rest_version": "v11.1",
        "commit_admin": FAKE_USER,
    }
    vendor_options.update(options)
    return make_context(vendor_options=vendor_options)


def stage_other(fw: FakeFirewall) -> None:
    """Stage an uncommitted rule as the other administrator."""
    fw.stage_as(
        OTHER_ADMIN,
        lambda config: config.rules.append(
            allow_rule(OTHER_RULE, action="deny", disabled="yes")
        ),
    )


def blocked_firewall() -> FakeFirewall:
    """A firewall where the other administrator has an uncommitted rule."""
    fw = FakeFirewall()
    stage_other(fw)
    return fw


def full_commits(fw: FakeFirewall) -> int:
    """Return how many full commits the firewall received."""
    return sum(1 for r in fw.received if r.is_xml("commit", FULL_COMMIT))


# --- keep_staged -------------------------------------------------------------


def test_keep_staged_leaves_the_change_and_sends_no_other_commit() -> None:
    """State staged, the class, retryable; the change stays in the candidate."""
    fw = blocked_firewall()
    ctx = context(blocked_commit_policy="keep_staged")
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.succeeded, result.state) == (False, "staged")
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert result.retryable is True
    detail = result.error_detail or ""
    assert OTHER_ADMIN in detail and OTHER_RULE in detail
    assert "keep_staged" in detail
    assert fw.candidate.rule(RULE) is not None
    assert fw.running.rule(RULE) is None
    assert set(result.created_objects) >= {RULE, SRC_OBJECT, DST_OBJECT, SVC_OBJECT}
    assert len(fw.commits()) == 1 and full_commits(fw) == 0
    assert result.committed_for_others is None
    assert result.may_include_unlisted is None
    assert ("rule", RULE) in fw.staged_by(ADMIN)


def test_keep_staged_then_activate_true_retries_the_commit() -> None:
    """The next call with activate true commits once the block is gone."""
    fw = blocked_firewall()
    ctx = context(blocked_commit_policy="keep_staged")
    adapter = adapter_with(fw)
    assert adapter.apply_block_rule(ctx, block_payload()).state == "staged"
    again = adapter.apply_block_rule(ctx, block_payload())
    assert (again.state, again.error_class) == ("staged", "BLOCKED_BY_OTHER_ADMIN")
    fw.commit_as(OTHER_ADMIN)
    third = adapter.apply_block_rule(ctx, block_payload())
    assert (third.succeeded, third.state) == (True, "enforced")
    assert third.already_present is True
    assert fw.running.rule(RULE) is not None
    assert full_commits(fw) == 0


def test_keep_staged_activate_names_the_batch() -> None:
    """activate() under keep_staged: staged, the batch named."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    ctx = context(blocked_commit_policy="keep_staged")
    assert adapter.apply_block_rule(ctx, block_payload(activate=False)).succeeded
    stage_other(fw)
    result = adapter.activate(ctx)
    assert (result.succeeded, result.state) == (False, "staged")
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert result.created_objects == [RULE]
    assert full_commits(fw) == 0


def test_keep_staged_provider_block() -> None:
    """Both rules stay staged; no full commit."""
    fw = blocked_firewall()
    payload = provider_payload(["10.0.1.20"])
    ctx = context(blocked_commit_policy="keep_staged")
    result = adapter_with(fw).apply_provider_block(ctx, payload)
    assert (result.state, result.error_class) == ("staged", "BLOCKED_BY_OTHER_ADMIN")
    assert fw.candidate.rule(payload["rule_name"]) is not None
    assert fw.candidate.rule(payload["pass_rule_name"]) is not None
    assert full_commits(fw) == 0


# --- full_commit_with_consent -----------------------------------------------


def test_full_commit_with_consent_commits_everyone_and_names_them() -> None:
    """One partial commit refused, one full commit; enforced; others named."""
    fw = blocked_firewall()
    ctx = context(
        blocked_commit_policy="full_commit_with_consent",
        blocked_commit_consent=True,
    )
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")
    assert result.error_class is None
    assert result.committed_for_others == [OTHER_ADMIN]
    assert result.may_include_unlisted is True
    assert result.activation_id is not None
    assert len(fw.commits()) == 2 and full_commits(fw) == 1
    assert "partial" in fw.commits()[0]
    assert fw.running.rule(RULE) is not None
    assert fw.running.rule(OTHER_RULE) is not None
    assert fw.dirty == {}
    assert result.to_dict()["committed_for_others"] == [OTHER_ADMIN]
    assert result.to_dict()["may_include_unlisted"] is True


def test_full_commit_takes_an_unlisted_change_along_and_says_so() -> None:
    """S7, C2 part B: consent covers every pending change on the device.

    A third administrator's address object is pending; the device's refusal
    lists rule changes only. The full commit takes the object along too:
    committed_for_others names the listed administrator alone, and the
    result carries may_include_unlisted true.
    """
    fw = blocked_firewall()
    entry = {"@name": THIRD_OBJECT, "ip-netmask": "192.0.2.77"}
    fw.add_object("address", entry, running=False)
    fw.dirty[("address", THIRD_OBJECT)] = THIRD_ADMIN
    ctx = context(
        blocked_commit_policy="full_commit_with_consent",
        blocked_commit_consent=True,
    )
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")
    assert result.committed_for_others == [OTHER_ADMIN]
    assert result.may_include_unlisted is True
    assert THIRD_ADMIN not in (result.error_detail or "")
    assert THIRD_OBJECT in fw.running.objects("address")
    assert fw.dirty == {}
    assert result.to_dict()["may_include_unlisted"] is True


def test_full_commit_job_that_fails_names_nobody() -> None:
    """A failed full-commit job committed nothing: no committed_for_others."""
    fw = blocked_firewall()
    fw.job_result = "FAIL"
    ctx = context(
        blocked_commit_policy="full_commit_with_consent",
        blocked_commit_consent=True,
    )
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.succeeded, result.error_class) == (False, "ACTIVATION_FAILED")
    assert result.committed_for_others is None
    assert result.may_include_unlisted is None
    assert full_commits(fw) == 1


def test_full_commit_activate_with_consent() -> None:
    """activate() under the policy with consent: enforced, others named."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    ctx = context(
        blocked_commit_policy="full_commit_with_consent",
        blocked_commit_consent=True,
    )
    assert adapter.apply_block_rule(ctx, block_payload(activate=False)).succeeded
    stage_other(fw)
    result = adapter.activate(ctx)
    assert (result.succeeded, result.state) == (True, "enforced")
    assert result.committed_for_others == [OTHER_ADMIN]
    assert result.may_include_unlisted is True
    assert full_commits(fw) == 1


@pytest.mark.parametrize("consent", [None, False])
def test_full_commit_without_consent_behaves_as_undo_and_retry(
    consent: Any,
) -> None:
    """No consent field, or false: undone, failed, and the detail says so."""
    fw = blocked_firewall()
    options: Dict[str, Any] = {"blocked_commit_policy": "full_commit_with_consent"}
    if consent is not None:
        options["blocked_commit_consent"] = consent
    result = adapter_with(fw).apply_block_rule(context(**options), block_payload())
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert result.retryable is True
    detail = result.error_detail or ""
    assert "without vendor_options.blocked_commit_consent true" in detail
    assert "behaves as undo_and_retry" in detail
    assert fw.candidate.rule(RULE) is None
    assert full_commits(fw) == 0
    assert result.committed_for_others is None
    assert result.may_include_unlisted is None


def test_consent_alone_does_not_send_a_full_commit() -> None:
    """The consent field under the default policy changes nothing."""
    fw = blocked_firewall()
    ctx = context(blocked_commit_consent=True)
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.state, result.error_class) == ("failed", "BLOCKED_BY_OTHER_ADMIN")
    assert full_commits(fw) == 0


def test_removal_keeps_undo_and_retry_whatever_the_policy() -> None:
    """A removal restores what it deleted and never sends a full commit."""
    fw = FakeFirewall()
    adapter = adapter_with(fw)
    ctx = context(
        blocked_commit_policy="full_commit_with_consent",
        blocked_commit_consent=True,
    )
    assert adapter.apply_block_rule(ctx, block_payload()).state == "enforced"
    stage_other(fw)
    result = adapter.remove_block_rule(ctx, RULE)
    assert (result.state, result.error_class) == ("failed", "BLOCKED_BY_OTHER_ADMIN")
    assert "remove_block_rule always behaves as undo_and_retry" in (
        result.error_detail or ""
    )
    assert fw.candidate.rule(RULE) is not None
    assert full_commits(fw) == 0


# --- validation ---------------------------------------------------------------


@pytest.mark.parametrize(
    "options",
    [
        {"blocked_commit_policy": "full_commit"},
        {"blocked_commit_policy": ""},
        {"blocked_commit_policy": None},
        {"blocked_commit_policy": 1},
        {"blocked_commit_consent": "true"},
        {"blocked_commit_consent": 1},
    ],
)
def test_other_values_are_validation(options: Dict[str, Any]) -> None:
    """Any other value is VALIDATION, before any request."""
    fw = FakeFirewall()
    result = adapter_with(fw).apply_block_rule(context(**options), block_payload())
    assert (result.succeeded, result.error_class) == (False, "VALIDATION")
    assert fw.received == []


@pytest.mark.parametrize(
    "policy", ["undo_and_retry", "keep_staged", "full_commit_with_consent"]
)
def test_unblocked_commit_is_the_same_under_every_policy(policy: str) -> None:
    """Nobody else staged anything: one partial commit, enforced."""
    fw = FakeFirewall()
    ctx = context(blocked_commit_policy=policy, blocked_commit_consent=True)
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")
    assert result.committed_for_others is None
    assert result.may_include_unlisted is None
    assert len(fw.commits()) == 1 and full_commits(fw) == 0
