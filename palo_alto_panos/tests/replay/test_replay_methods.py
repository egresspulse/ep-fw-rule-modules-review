"""Replay tests: every method of the interface against a recorded exchange.

Each test drives one public method against a file of
`tests/recordings/synthetic/`. The replay wire fails the test on the first
request that differs from the recording in method, path, query, key header
or body, and every test ends by checking that the whole recording was used.
The recordings are synthetic: no firewall produced them.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

import support
from support import (
    DST_OBJECT,
    FAKE_API_KEY,
    FAKE_PASSWORD,
    REQUEST_ID,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    FakeClock,
    ReplayWire,
    block_payload,
    deleted_names,
    is_write,
    make_context,
    password_context,
    provider_payload,
)

from palo_alto_panos import PaloAltoPanosAdapter

# OD-PROVIDER-ID: the rule id of a provider block is the name of its deny rule.
PROVIDER_ID = "EP-provider-a-deny"


def adapter_with(wire: Any, clock: Optional[FakeClock] = None) -> PaloAltoPanosAdapter:
    """Return a test adapter that sends the V1.21 proof as a recording shows."""
    return support.adapter_with(wire, clock, proven=False)


def writes_of(wire: ReplayWire) -> List[Tuple[str, str]]:
    """Return the requests of a replay that change the firewall."""
    return [pair for pair in wire.methods_and_paths() if is_write(*pair)]


def test_capabilities_sends_nothing() -> None:
    """A.4.1: the descriptor is static and reports the section 1.1 values."""

    def no_wire(ca_pem: str, address: str) -> ReplayWire:
        """Fail the test: no wire may be built."""
        raise support.refuse("capabilities must not build a transport")

    caps = PaloAltoPanosAdapter(no_wire).capabilities()
    assert caps.vendor == "palo_alto_panos"
    assert caps.activation_model == "commit"
    assert caps.activation_scoped_to_own_changes is True
    assert caps.supported_versions == ["11.1", "11.2", "12.1"]
    assert caps.max_rule_name_length == 63
    assert caps.max_comment_length == 1024
    assert caps.fqdn_max_resolved_addresses == 32
    assert caps.allowed_name_characters == (
        "letters, digits, spaces, hyphens, underscores"
    )


def test_authenticate_requests_one_key() -> None:
    """A.4.2: user and password are exchanged for a key with one request."""
    wire = ReplayWire("authenticate.json", api_key=None)
    result = adapter_with(wire).authenticate(password_context())
    wire.assert_finished()
    assert result.succeeded is True
    assert result.verified is True
    assert FAKE_PASSWORD not in json.dumps(result.to_dict())
    assert "FAKE-SESSION-KEY" not in json.dumps(result.to_dict())


def test_authenticate_with_api_key_sends_nothing_and_says_unverified() -> None:
    """An API key from the context is accepted without a request."""
    wire = ReplayWire("no_request.json")
    result = adapter_with(wire).authenticate(make_context())
    wire.assert_finished()
    assert result.succeeded is True
    assert result.verified is False


def test_refresh_session_repeats_the_key_request() -> None:
    """A.4.2, section 1.3: with user and password the key is requested again."""
    wire = ReplayWire("refresh_session.json", api_key=None)
    result = adapter_with(wire).refresh_session(password_context())
    wire.assert_finished()
    assert result.succeeded is True


def test_refresh_session_with_api_key_is_auth_failed_without_a_request() -> None:
    """Section 1.3: nothing to renew with means AUTH_FAILED."""
    wire = ReplayWire("no_request.json")
    result = adapter_with(wire).refresh_session(make_context())
    wire.assert_finished()
    assert result.succeeded is False
    assert result.error_class == "AUTH_FAILED"
    assert result.retryable is False


def test_health_check_is_three_read_only_requests() -> None:
    """A.4.3: model, serial and version come back; nothing is written."""
    wire = ReplayWire("health_check.json")
    result = adapter_with(wire).health_check(make_context())
    wire.assert_finished()
    assert result.succeeded is True
    assert (result.model, result.serial) == ("PA-VM", "000000000000001")
    assert result.software_version == "11.1.15"
    assert writes_of(wire) == []


def test_apply_block_rule_full_sequence() -> None:
    """A.4.4, A.2.6: enforced only after commit, job end and read-back."""
    clock = FakeClock()
    wire = ReplayWire("apply_block_rule.json")
    result = adapter_with(wire, clock).apply_block_rule(make_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "enforced"
    assert result.rule_id == RULE
    assert result.rule_name == RULE
    assert result.request_id == REQUEST_ID
    assert result.already_present is False
    assert result.activation_id == "4"
    assert result.created_objects == [SRC_OBJECT, DST_OBJECT, SVC_OBJECT]
    # One wait between the two job reads, and none longer than the poll.
    assert clock.sleeps == [2.0]


def test_apply_block_rule_twice_sends_reads_only() -> None:
    """A.2.5, P2: the second apply writes nothing and does not commit."""
    wire = ReplayWire("apply_block_rule_idempotent.json")
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is True
    assert result.already_present is True
    assert result.state == "enforced"
    assert result.rule_id == RULE
    assert result.created_objects == []
    assert writes_of(wire) == []


def test_apply_block_rule_conflict_sends_no_write() -> None:
    """A.2.5, P3: another destination under the same name is CONFLICT."""
    wire = ReplayWire("apply_block_rule_conflict.json")
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is False
    assert result.error_class == "CONFLICT"
    assert result.retryable is False
    assert result.state == "failed"
    assert result.observed is not None
    assert result.observed.destination == ["EP-dst-blocked-b-lab-example"]
    assert writes_of(wire) == []


def test_apply_block_rule_staged_sends_no_commit() -> None:
    """A.6, P7: `activate: false` stages and reports `staged`."""
    wire = ReplayWire("apply_block_rule_staged.json")
    payload = block_payload(activate=False)
    result = adapter_with(wire).apply_block_rule(make_context(), payload)
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "staged"
    assert not any("type=commit" in target for _, target in wire.methods_and_paths())


def test_clean_failure_deletes_the_objects_of_the_call() -> None:
    """A.2.8, P9: a failure after the objects exist leaves none behind."""
    wire = ReplayWire("apply_block_rule_clean_failure.json")
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is False
    assert result.error_class == "VALIDATION"
    assert result.created_objects == []
    assert deleted_names(wire.methods_and_paths()) == [
        SVC_OBJECT,
        DST_OBJECT,
        SRC_OBJECT,
    ]


def test_lock_answer_is_locked_and_nothing_is_forced() -> None:
    """A.2.7, P8: LOCKED, no unlock, no forced commit, nothing left staged."""
    wire = ReplayWire("apply_block_rule_locked.json")
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is False
    assert result.error_class == "LOCKED"
    assert result.retryable is True
    assert result.created_objects == []
    targets = [target for _, target in wire.methods_and_paths()]
    commits = [target for target in targets if "type=commit" in target]
    assert len(commits) == 1
    assert "action=partial" in commits[0]
    # The XML API is where a lock would be set, removed or overridden.
    for target in targets:
        if target.startswith("/api/"):
            assert "force" not in target
            assert "lock" not in target.lower()
    deleted = deleted_names(wire.methods_and_paths())
    assert deleted == [RULE, SVC_OBJECT, DST_OBJECT, SRC_OBJECT]


def test_failed_commit_job_is_activation_failed_and_undone() -> None:
    """Section 1.5: a failed job deletes the staged rule and objects."""
    wire = ReplayWire("apply_block_rule_commit_failed.json")
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is False
    assert result.error_class == "ACTIVATION_FAILED"
    assert result.retryable is True
    assert result.state == "failed"
    assert "Validation Error" in (result.error_detail or "")
    assert result.created_objects == []


def test_missing_anchor_is_not_found_before_any_write() -> None:
    """P4: a missing anchor is NOT_FOUND and nothing is staged."""
    wire = ReplayWire("apply_block_rule_missing_anchor.json")
    ctx = make_context(placement={"mode": "before", "anchor": "customer-allow-web"})
    result = adapter_with(wire).apply_block_rule(ctx, block_payload())
    wire.assert_finished()
    assert result.succeeded is False
    assert result.error_class == "NOT_FOUND"
    assert writes_of(wire) == []


def test_placement_before_moves_ahead_of_the_anchor() -> None:
    """P4: `mode: before` sends the move with `where=before` and the anchor."""
    wire = ReplayWire("apply_block_rule_before_anchor.json")
    ctx = make_context(placement={"mode": "before", "anchor": "customer-allow-web"})
    payload = block_payload(activate=False)
    result = adapter_with(wire).apply_block_rule(ctx, payload)
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "staged"


def test_every_commit_is_the_partial_commit_of_the_module_account() -> None:
    """Section 1.5: no recording holds a full or a forced commit.

    The replay wire has already proved that the module sends exactly these
    commits; this test pins what a commit in any recording may look like.
    """
    wanted = (
        "<commit><partial><admin><member>ep-firewall-svc</member>"
        "</admin></partial></commit>"
    )
    seen = 0
    for name in (
        "apply_block_rule.json",
        "remove_block_rule.json",
        "apply_provider_block.json",
        "remove_provider_block.json",
        "activate.json",
    ):
        for exchange in ReplayWire(name).exchanges:
            query = dict(exchange["request"].get("query", []))
            if query.get("type") == "commit":
                seen += 1
                assert query == {"type": "commit", "action": "partial", "cmd": wanted}
    assert seen == 5


def test_expired_key_is_renewed_once_then_auth_failed() -> None:
    """A.4.2, P11: one renewal, one repeat, then AUTH_FAILED."""
    wire = ReplayWire("auth_expired_key.json", api_key=None)
    result = adapter_with(wire).apply_block_rule(password_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is False
    assert result.error_class == "AUTH_FAILED"
    assert result.retryable is False
    keygens = [t for _, t in wire.methods_and_paths() if "type=keygen" in t]
    assert len(keygens) == 2  # the first sign-in and exactly one renewal
    assert "FAKE-SESSION-KEY" not in json.dumps(result.to_dict())


def test_expired_key_with_api_key_is_auth_failed_without_renewal() -> None:
    """P11: an API key cannot be renewed; the first refusal stands."""
    from support import ScriptedWire, rest_error

    wire = ScriptedWire([rest_error(16, "Unauthorized", status=401)])
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "AUTH_FAILED"
    assert len(wire.sent) == 1
    assert FAKE_API_KEY not in json.dumps(result.to_dict())


def test_renewed_key_is_used_for_the_repeated_request() -> None:
    """A.4.2: after the renewal the request is repeated with the new key."""
    wire = ReplayWire("auth_renewed_key.json", api_key=None)
    result = adapter_with(wire).verify_status(password_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "enforced"
    assert wire.key == "FAKE-SESSION-KEY-2"


def test_remove_block_rule_deletes_rule_then_unshared_objects() -> None:
    """A.4.5, P5: the shared service object stays; the rest goes."""
    wire = ReplayWire("remove_block_rule.json")
    result = adapter_with(wire).remove_block_rule(make_context(), RULE)
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "absent"
    assert result.rule_id == RULE
    assert result.activation_id == "6"
    deleted = deleted_names(wire.methods_and_paths())
    assert deleted == [RULE, SRC_OBJECT, DST_OBJECT]
    assert SVC_OBJECT not in deleted


def test_remove_block_rule_already_absent_is_success_without_a_write() -> None:
    """A.4.5, P5: a second removal is success and writes nothing."""
    wire = ReplayWire("remove_block_rule_absent.json")
    result = adapter_with(wire).remove_block_rule(make_context(), RULE)
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "absent"
    assert writes_of(wire) == []


def test_verify_status_enforced() -> None:
    """A.4.6: a rule in the running configuration is `enforced`."""
    wire = ReplayWire("verify_status_enforced.json")
    result = adapter_with(wire).verify_status(make_context(), block_payload())
    wire.assert_finished()
    assert result.state == "enforced"
    assert result.rule_id == RULE
    assert result.observed is not None
    assert result.observed.source == [SRC_OBJECT]
    assert result.observed.destination == [DST_OBJECT]
    assert result.observed.action == "drop"
    assert writes_of(wire) == []


def test_verify_status_absent() -> None:
    """A.4.6, P6: a rule in neither configuration is `absent`."""
    wire = ReplayWire("verify_status_absent.json")
    result = adapter_with(wire).verify_status(make_context(), block_payload())
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "absent"


def test_verify_status_staged() -> None:
    """A.4.6: a rule in the candidate configuration only is `staged`."""
    wire = ReplayWire("verify_status_staged.json")
    result = adapter_with(wire).verify_status(make_context(), block_payload())
    wire.assert_finished()
    assert result.state == "staged"
    assert writes_of(wire) == []


def test_list_managed_rules_returns_only_managed_rules() -> None:
    """A.4.8, P6: every rule with the prefix and no other."""
    wire = ReplayWire("list_managed_rules.json")
    listed = adapter_with(wire).list_managed_rules(make_context())
    wire.assert_finished()
    assert listed.succeeded is True
    rules = listed.rules
    assert [rule.name for rule in rules] == [RULE, "EP-10-0-1-11-t1-b2c3d4e5"]
    first = rules[0]
    assert first.rule_id == RULE
    assert first.source == [SRC_OBJECT]
    assert first.destination == [DST_OBJECT]
    assert first.action == "drop"
    assert first.enabled is True


def test_list_managed_rules_partial_list_is_an_error() -> None:
    """A.4.8: a list that does not add up is an error, never a short answer."""
    wire = ReplayWire("list_managed_rules_partial.json")
    listed = adapter_with(wire).list_managed_rules(make_context())
    wire.assert_finished()
    assert listed.error_class == "VENDOR_ERROR"
    assert listed.succeeded is False
    assert listed.rules == []


def test_apply_provider_block_places_the_pass_rule_ahead_of_the_deny_rule() -> None:
    """A.4.7, P10: one drop rule, one pass rule directly before it."""
    wire = ReplayWire("apply_provider_block.json")
    payload = provider_payload(["10.0.1.20", "10.0.1.21"])
    result = adapter_with(wire).apply_provider_block(make_context(), payload)
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "enforced"
    assert result.rule_id == PROVIDER_ID
    assert result.rule_name == "EP-provider-a-deny"
    assert result.created_objects == [
        DST_OBJECT,
        SVC_OBJECT,
        "EP-src-10-0-1-20",
        "EP-src-10-0-1-21",
    ]


def test_provider_block_changes_the_pass_rule_in_place() -> None:
    """A.4.7, P10: a changed exempt list is one PUT; the deny rule stays."""
    wire = ReplayWire("apply_provider_block_change.json")
    payload = provider_payload(["10.0.1.20"])
    result = adapter_with(wire).apply_provider_block(make_context(), payload)
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "enforced"
    pairs = wire.methods_and_paths()
    puts = [target for method, target in pairs if method == "PUT"]
    assert len(puts) == 1 and puts[0].endswith("name=EP-provider-a-pass")
    touched_deny = [
        (method, target)
        for method, target in pairs
        if target.endswith("name=EP-provider-a-deny") and is_write(method, target)
    ]
    assert touched_deny == []
    posts = [t for m, t in pairs if m == "POST" and t.startswith("/restapi/")]
    assert posts == []


def test_remove_provider_block_deletes_both_rules_and_their_objects() -> None:
    """A.4.7: pass rule, deny rule, then the objects nothing else uses."""
    wire = ReplayWire("remove_provider_block.json")
    result = adapter_with(wire).remove_provider_block(
        make_context(), "EP-provider-a-deny", "EP-provider-a-pass"
    )
    wire.assert_finished()
    assert result.succeeded is True
    assert result.state == "absent"
    deleted = deleted_names(wire.methods_and_paths())
    assert deleted == [
        "EP-provider-a-pass",
        "EP-provider-a-deny",
        "EP-src-10-0-1-20",
        "EP-src-10-0-1-21",
        DST_OBJECT,
        SVC_OBJECT,
    ]


def test_activate_is_one_commit_and_one_job() -> None:
    """A.4.9, P7: one partial commit for everything staged."""
    wire = ReplayWire("activate.json")
    result = adapter_with(wire).activate(make_context())
    wire.assert_finished()
    assert result.succeeded is True
    assert result.activation_id == "7"
    commits = [t for _, t in wire.methods_and_paths() if "type=commit" in t]
    assert len(commits) == 1


def test_activate_with_nothing_staged_is_success() -> None:
    """Section 1.3: "There are no changes to commit." is success."""
    wire = ReplayWire("activate_nothing.json")
    result = adapter_with(wire).activate(make_context())
    wire.assert_finished()
    assert result.succeeded is True
    assert result.activation_id is None


class SwitchWire:
    """A wire whose recording can be replaced between two calls."""

    def __init__(self, inner: Any) -> None:
        """Start with the given recording."""
        self.inner = inner

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> Any:
        """Pass the request to the current recording."""
        return self.inner.send(url, method, headers, body, timeout)


def test_close_sends_nothing_and_drops_the_held_key() -> None:
    """A.4.10: no request, safe twice; the next call signs in again.

    Conformance finding 18: the pilot test passed with a `close()` that did
    nothing. After `close`, the adapter is given the sign-in recording, so
    the next call must begin with a keygen request; a key still held would
    send the health check's REST list first, which the recording refuses.
    """
    first = ReplayWire("authenticate.json", api_key=None)
    wire = SwitchWire(first)
    adapter = adapter_with(wire)
    assert adapter.authenticate(password_context()).succeeded is True
    first.assert_finished()
    adapter.close(password_context())
    adapter.close(password_context())
    assert len(first.sent) == 1
    again = ReplayWire("authenticate.json", api_key=None)
    wire.inner = again
    # R2-S-F10: the refusal of the recording is VENDOR_ERROR and recorded.
    refused = adapter.health_check(password_context())
    assert refused.error_class == "VENDOR_ERROR"
    assert support.take_refusals() == ["request 2: not in the recording"]
    method, url, _, _ = again.sent[0]
    assert (method, url.split("?")[0]) == ("POST", support.BASE_URL + "/api/")
    assert again.position == 1
