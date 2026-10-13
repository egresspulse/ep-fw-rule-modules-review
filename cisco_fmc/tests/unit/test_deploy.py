"""Deployment, read-back, the blocked case, undo, activate(), verify, list.

Part 2, 2.2 and 2.5; Part A, A.2.5 to A.2.8, OD-COMMIT-BLOCKED, OD-BATCH,
OD-ACTIVATE; docs/design.md for how the two are joined.
"""

from __future__ import annotations

from typing import Any

import pytest
from fakefmc import OTHER_ADMIN, FakeFmc, error
from support import (
    DST_OBJECT,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    FakeClock,
    adapter_with,
    block_payload,
    json_answer,
    make_context,
    options,
    provider_payload,
)

from cisco_fmc.transport import WireFailure

OWN = [SRC_OBJECT, DST_OBJECT, SVC_OBJECT]
CONSENT = {
    "blocked_commit_policy": "full_commit_with_consent",
    "blocked_commit_consent": True,
}


def context(**changes: Any) -> Any:
    """Return the test context with these vendor options."""
    return make_context(vendor_options=options(**changes))


def deploy_bodies(fmc: FakeFmc) -> Any:
    """Return the bodies of the deployment requests received."""
    return [request.json() for request in fmc.deployments()]


def test_apply_deploys_and_reads_back() -> None:
    """C1: enforced after the task; the request is never forced."""
    fmc = FakeFmc()
    result = adapter_with(fmc).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")
    assert result.activation_id is not None
    (body,) = deploy_bodies(fmc)
    assert body["forceDeploy"] is False and body["ignoreWarning"] is False
    assert body["deviceList"] == [fmc.device_id]
    assert body["type"] == "DeploymentRequest"
    assert fmc.pending_users() == []
    assert result.committed_for_others is None
    assert result.may_include_unlisted is None


def test_a_staged_rule_applied_with_activate_true_is_deployed() -> None:
    """A.2.5, D4: no write, one deployment, enforced, already_present."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    writes = len(fmc.writes())
    result = adapter.apply_block_rule(make_context(), block_payload())
    assert (result.state, result.already_present) == ("enforced", True)
    assert [w.split()[0] for w in fmc.writes()[writes:]] == ["POST"]
    assert len(fmc.deployments()) == 1


def test_an_enforced_rule_again_sends_reads_only() -> None:
    """C2: already present and in force: no write, no deployment."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    first = adapter.apply_block_rule(make_context(), block_payload())
    writes = len(fmc.writes())
    again = adapter.apply_block_rule(make_context(), block_payload())
    assert (again.state, again.already_present, again.rule_id) == (
        "enforced",
        True,
        first.rule_id,
    )
    assert len(fmc.writes()) == writes


def test_another_user_s_change_blocks_and_the_call_is_undone() -> None:
    """C8, OD-COMMIT-BLOCKED default undo_and_retry: no deployment, undone."""
    fmc = FakeFmc()
    fmc.stage_as(OTHER_ADMIN)
    result = adapter_with(fmc).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (False, "failed")
    assert (result.error_class, result.retryable) == ("ACTIVATION_BLOCKED", True)
    assert OTHER_ADMIN in (result.error_detail or "")
    assert fmc.deployments() == []
    assert fmc.rule(RULE) is None
    for name in OWN:
        assert fmc.object_named(name) is None


def test_keep_staged_leaves_the_rule_staged() -> None:
    """C8 as Part 2 wrote it: staged, ACTIVATION_BLOCKED, no deployment."""
    fmc = FakeFmc()
    fmc.stage_as(OTHER_ADMIN)
    ctx = context(blocked_commit_policy="keep_staged")
    result = adapter_with(fmc).apply_block_rule(ctx, block_payload())
    assert (result.succeeded, result.state) == (False, "staged")
    assert result.error_class == "ACTIVATION_BLOCKED"
    assert fmc.rule(RULE) is not None
    assert fmc.deployments() == []
    assert set(OWN) <= set(result.created_objects)


def test_consent_deploys_and_names_the_other_users() -> None:
    """OD-COMMIT-BLOCKED with consent: enforced, the others named."""
    fmc = FakeFmc()
    fmc.stage_as(OTHER_ADMIN)
    result = adapter_with(fmc).apply_block_rule(context(**CONSENT), block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")
    assert result.committed_for_others == [OTHER_ADMIN]
    assert result.may_include_unlisted is True
    assert fmc.pending_users() == []


def test_consent_policy_without_the_consent_field_says_so() -> None:
    """Without blocked_commit_consent it behaves as undo_and_retry."""
    fmc = FakeFmc()
    fmc.stage_as(OTHER_ADMIN)
    ctx = context(blocked_commit_policy="full_commit_with_consent")
    result = adapter_with(fmc).apply_block_rule(ctx, block_payload())
    assert result.error_class == "ACTIVATION_BLOCKED"
    assert "without vendor_options.blocked_commit_consent" in (
        result.error_detail or ""
    )
    assert fmc.deployments() == [] and fmc.rule(RULE) is None


def test_deploy_all_with_the_consent_deploys() -> None:
    """deploy_all is accepted with the consent and deploys others' changes."""
    fmc = FakeFmc()
    fmc.stage_as(OTHER_ADMIN)
    ctx = context(deploy_policy="deploy_all", **CONSENT)
    result = adapter_with(fmc).apply_block_rule(ctx, block_payload())
    assert result.state == "enforced"
    assert result.committed_for_others == [OTHER_ADMIN]


def test_an_unnamed_pending_change_counts_as_another_user_s() -> None:
    """V2.7, fail closed: a pending entry with no readable user blocks."""
    fmc = FakeFmc()
    fmc.fail(
        lambda r: r.path.endswith("deployment/deployabledevices"),
        json_answer(
            200,
            {
                "items": [
                    {
                        "version": "1",
                        "device": {"id": fmc.device_id, "name": "ftd-1"},
                        "isDeploying": False,
                    }
                ],
                "paging": {"count": 1},
            },
        ),
    )
    result = adapter_with(fmc).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "ACTIVATION_BLOCKED"
    assert "does not name" in (result.error_detail or "")


def test_stage_only_never_deploys_and_verify_sees_a_person_s_deployment() -> None:
    """C8: stage_only; then a person deploys; verify_status says enforced."""
    fmc = FakeFmc()
    ctx = context(deploy_policy="stage_only")
    adapter = adapter_with(fmc)
    result = adapter.apply_block_rule(ctx, block_payload(activate=False))
    assert result.state == "staged"
    assert adapter.verify_status(ctx, block_payload()).state == "staged"
    assert adapter.activate(ctx).error_class == "VALIDATION"
    assert fmc.deployments() == []
    fmc.deploy_all()
    verified = adapter.verify_status(ctx, block_payload())
    assert (verified.succeeded, verified.state) == (True, "enforced")


def test_a_failed_deployment_is_activation_failed_and_undone() -> None:
    """2.5, carry-over F20: the call's own change is taken back."""
    fmc = FakeFmc()
    fmc.task_result = "FAILED"
    result = adapter_with(fmc).apply_block_rule(make_context(), block_payload())
    assert (result.error_class, result.retryable) == ("ACTIVATION_FAILED", True)
    assert result.activation_id is not None
    assert fmc.rule(RULE) is None
    for name in OWN:
        assert fmc.object_named(name) is None


def test_a_task_still_running_at_the_deadline_is_activating() -> None:
    """Carry-over F19: activating, TIMEOUT, the task id; nothing undone."""
    fmc = FakeFmc()
    fmc.task_polls = 10**6
    clock = FakeClock()
    result = adapter_with(fmc, clock, deadline_seconds=60.0).apply_block_rule(
        make_context(), block_payload()
    )
    assert (result.state, result.error_class) == ("activating", "TIMEOUT")
    assert result.activation_id is not None
    assert fmc.rule(RULE) is not None


def test_a_deployment_request_without_an_answer_is_not_repeated() -> None:
    """Carry-over F18: not repeated, nothing undone, retry_after set."""
    fmc = FakeFmc()
    fmc.fail(
        lambda r: r.path.endswith("deploymentrequests"),
        WireFailure("timeout", "no answer", True),
    )
    result = adapter_with(fmc).apply_block_rule(make_context(), block_payload())
    assert result.retry_after_seconds == 900
    assert result.retryable is True
    assert len(fmc.deployments()) == 1
    assert fmc.rule(RULE) is not None
    assert RULE in result.created_objects


def test_a_read_back_that_fails_is_in_force_unproven() -> None:
    """A.2.6, D2: the task succeeded, the read-back did not complete."""
    fmc = FakeFmc()
    reads = {"n": 0}

    def after_deploy(request: Any) -> Any:
        """Refuse the rule list once the deployment has been sent."""
        return error(503, "busy")

    fmc.fail(
        lambda r: bool(fmc.deployments())
        and r.method == "GET"
        and r.path.endswith("/accessrules")
        and reads.update(n=reads["n"] + 1) is None,
        after_deploy,
    )
    result = adapter_with(fmc).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (False, "in_force_unproven")
    assert result.retryable is True and result.activation_id is not None
    assert fmc.rule(RULE) is not None


def test_verify_status_states() -> None:
    """A.4.6: absent, staged, enforced; CONFLICT for a disabled copy."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    assert adapter.verify_status(make_context(), block_payload()).state == "absent"
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    staged = adapter.verify_status(make_context(), block_payload())
    assert (staged.state, staged.observed is not None) == ("staged", True)
    fmc.deploy_all()
    enforced = adapter.verify_status(make_context(), block_payload())
    rule = fmc.rule(RULE)
    assert rule is not None
    assert (enforced.state, enforced.rule_id) == ("enforced", rule["id"])
    rule["enabled"] = False
    conflict = adapter.verify_status(make_context(), block_payload())
    assert (conflict.state, conflict.error_class) == ("failed", "CONFLICT")
    assert conflict.observed is not None and conflict.observed.enabled is False
    assert fmc.deployments() == []


def test_verify_status_reports_activating_while_a_device_deploys() -> None:
    """A device listed as deploying: activating."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    fmc.deploying[fmc.device_id] = True
    assert adapter.verify_status(make_context(), block_payload()).state == "activating"


def test_list_managed_rules_reads_every_page() -> None:
    """C6, A.4.8: more than one page, every managed rule, nothing else."""
    fmc = FakeFmc()
    fmc.page_cap = 10
    for n in range(27):
        fmc.add_rule({"name": f"EP-r{n:02d}", "action": "BLOCK"})
    fmc.add_rule({"name": "other", "action": "ALLOW"})
    result = adapter_with(fmc).list_managed_rules(make_context())
    assert result.succeeded
    assert [rule.name for rule in result.rules] == [f"EP-r{n:02d}" for n in range(27)]


def test_list_managed_rules_fault_is_an_empty_failed_list() -> None:
    """OD-LIST-FAULT: a fault is succeeded false with no rules."""
    fmc = FakeFmc()
    fmc.fail("/accessrules", error(503, "busy"))
    result = adapter_with(fmc).list_managed_rules(make_context())
    assert (result.succeeded, result.rules) == (False, [])


def test_activate_deploys_a_staged_batch_once() -> None:
    """C7, OD-ACTIVATE: three staged rules, one deployment, enforced."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    for n in range(3):
        payload = block_payload(
            rule_name=f"EP-r{n}",
            source={
                "kind": "ip",
                "value": f"10.0.1.{n + 1}",
                "object_name": f"EP-s{n}",
            },
            activate=False,
        )
        assert adapter.apply_block_rule(make_context(), payload).state == "staged"
    result = adapter.activate(make_context())
    assert (result.succeeded, result.state) == (True, "enforced")
    assert len(fmc.deployments()) == 1
    for n in range(3):
        payload = block_payload(
            rule_name=f"EP-r{n}",
            source={
                "kind": "ip",
                "value": f"10.0.1.{n + 1}",
                "object_name": f"EP-s{n}",
            },
        )
        assert adapter.verify_status(make_context(), payload).state == "enforced"


@pytest.mark.parametrize("fault", ["blocked", "failed"])
def test_a_failed_activate_names_the_batch(fault: str) -> None:
    """OD-BATCH, M5: the batch stays staged and is named."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    if fault == "blocked":
        fmc.stage_as(OTHER_ADMIN)
    else:
        fmc.task_result = "FAILED"
    result = adapter.activate(make_context())
    assert result.succeeded is False
    assert result.created_objects == [RULE]
    assert "the batch stays staged" in (result.error_detail or "")
    assert fmc.rule(RULE) is not None


def test_activate_finds_a_disabled_managed_rule() -> None:
    """OD-ACTIVATE: a managed rule that is not the module's write is named."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    fmc.rule(RULE)["enabled"] = False  # type: ignore[index]
    result = adapter.activate(make_context())
    assert result.error_class == "CONFLICT"
    assert RULE in (result.error_detail or "")


def test_remove_deletes_rule_and_unshared_objects_and_deploys() -> None:
    """C5: absent; a shared object stays; a second removal is success."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    applied = adapter.apply_block_rule(make_context(), block_payload())
    shared = block_payload(
        rule_name="EP-second",
        source={"kind": "ip", "value": "10.0.1.11", "object_name": "EP-src-2"},
    )
    adapter.apply_block_rule(make_context(), shared)
    removed = adapter.remove_block_rule(make_context(), str(applied.rule_id))
    assert (removed.succeeded, removed.state) == (True, "absent")
    assert fmc.rule(RULE) is None
    assert fmc.object_named(SRC_OBJECT) is None
    assert fmc.object_named(DST_OBJECT) is not None
    assert fmc.pending_users() == []
    again = adapter.remove_block_rule(make_context(), str(applied.rule_id))
    assert (again.succeeded, again.state) == (True, "absent")


def test_a_blocked_removal_restores_the_rule() -> None:
    """The removals always restore what they deleted, whatever the policy."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    applied = adapter.apply_block_rule(make_context(), block_payload())
    fmc.stage_as(OTHER_ADMIN)
    ctx = context(blocked_commit_policy="keep_staged")
    result = adapter.remove_block_rule(ctx, str(applied.rule_id))
    assert result.error_class == "ACTIVATION_BLOCKED"
    assert "remove_block_rule always behaves as undo_and_retry" in (
        result.error_detail or ""
    )
    assert fmc.rule(RULE) is not None
    assert fmc.object_named(SRC_OBJECT) is not None
    assert fmc.deployments()[1:] == []


def test_a_rule_without_the_prefix_is_never_removed() -> None:
    """A.2.4: VALIDATION, nothing deleted."""
    fmc = FakeFmc()
    rule_id = fmc.add_rule({"name": "admin-rule", "action": "BLOCK"})
    result = adapter_with(fmc).remove_block_rule(make_context(), rule_id)
    assert result.error_class == "VALIDATION"
    assert fmc.rule("admin-rule") is not None


def test_a_provider_block_deploys_and_is_removed() -> None:
    """C10: enforced with both rules; remove_provider_block takes both."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    result = adapter.apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"])
    )
    assert (result.state, result.rule_id) == ("enforced", "EP-provider-a-deny")
    removed = adapter.remove_provider_block(
        make_context(), "EP-provider-a-deny", "EP-provider-a-pass"
    )
    assert (removed.succeeded, removed.state) == (True, "absent")
    assert fmc.rule("EP-provider-a-deny") is None
    assert fmc.rule("EP-provider-a-pass") is None
