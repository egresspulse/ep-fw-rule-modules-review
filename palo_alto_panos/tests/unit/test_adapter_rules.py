"""Unit tests for the adapter's rules, with a scripted wire.

These cover what the replay tests do not: refusals before any request, the
deadline budget, the edges of commit and undo, and the handling of secrets.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List

import pytest
from fakefw import ADMIN, FakeFirewall, to_xml
from support import (
    DST_OBJECT,
    FAKE_API_KEY,
    FAKE_PASSWORD,
    LOADABLE_CA_PEM,
    REQUEST_ID,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    FakeClock,
    ScriptedWire,
    Step,
    adapter_with,
    block_payload,
    deleted_names,
    is_write,
    json_answer,
    make_context,
    password_context,
    provider_payload,
    rest_absent,
    rest_done,
    rest_entries,
    rest_error,
    fake_resolver,
    xml_answer,
)

from synthetic import block_in_force, written_rule

from palo_alto_panos import (
    Context,
    ContextError,
    PaloAltoPanosAdapter,
)
from palo_alto_panos import translate as translate_module
from palo_alto_panos.transport import (
    LOGGER_NAME,
    RETURN_MARGIN_SECONDS,
    UrllibWire,
    WireFailure,
    WireResponse,
)

TIMED_OUT = WireFailure("timeout", "no answer")
REFUSED = WireFailure("unreachable", "refused", sent=False)
KEY_ANSWER = (
    "<response status='success'><result>"
    "<key>FAKE-SESSION-KEY-1</key></result></response>"
)
RUNNING_ABSENT = (
    "<response status='error'><msg><line>No such node</line></msg></response>"
)
NO_JOBS = "<response status='success'><result></result></response>"
# The rulebase node of the running configuration, holding no rule.
EMPTY_NODE = xml_answer(
    "<response status='success'><result><rules/></result></response>"
)
# A rule that is not in force: "No such node", then the proof by the node.
ABSENT_IN_FORCE = [xml_answer(RUNNING_ABSENT), EMPTY_NODE]


def commit_ok(job: int) -> WireResponse:
    """Build the documented answer of an accepted commit."""
    return xml_answer(
        f"<response status='success' code='19'><result><job>{job}</job>"
        "</result></response>"
    )


def job_xml(job: int, status: str, result: str, details: str = "") -> WireResponse:
    """Build a job status answer."""
    return xml_answer(
        f"<response status='success'><result><job><id>{job}</id>"
        f"<user>ep-firewall-svc</user><type>Commit</type><status>{status}</status>"
        f"<result>{result}</result><details><line>{details}</line></details>"
        "</job></result></response>"
    )


def rule_entry(name: str = RULE, **changes: Any) -> Dict[str, Any]:
    """Build a rule entry equal to the rule the module writes for the test.

    Every match field of section 1.2 is the one of `block_payload`; the
    keyword arguments replace fields.
    """
    entry = written_rule()
    entry["@name"] = name
    entry.update(changes)
    return entry


def running_xml(
    name: str = RULE, source: str = SRC_OBJECT, extra: str = ""
) -> WireResponse:
    """Build a running-configuration answer holding the test rule."""
    entry = rule_entry(name, source={"member": [source]})
    text = to_xml(entry)
    text = text[: -len("</entry>")] + extra + "</entry>"
    return xml_answer(f"<response status='success'><result>{text}</result></response>")


OBJECT_ENTRIES = [
    {"@name": SRC_OBJECT, "ip-netmask": "10.0.1.10/32"},
    {"@name": DST_OBJECT, "fqdn": "blocked-a.lab.example"},
    {"@name": SVC_OBJECT, "protocol": {"tcp": {"port": "443"}}},
]


def running_object(entry: Dict[str, Any]) -> WireResponse:
    """Build the read of one object in force (conformance C1)."""
    return xml_answer(
        f"<response status='success'><result>{to_xml(entry)}</result></response>"
    )


def running_objects(entries: List[Dict[str, Any]] = OBJECT_ENTRIES) -> List[Step]:
    """Build the reads of the objects of the test rule in force."""
    return [running_object(entry) for entry in entries]


# Members of a customer's own rule: nothing the module manages.
FOREIGN: Dict[str, Any] = {
    "source": {"member": ["corp-net"]},
    "destination": {"member": ["any"]},
    "service": {"member": ["service-https"]},
}


def staged_steps() -> List[Step]:
    """Answers that take `apply_block_rule` up to the commit.

    Four reads that find nothing, five writes (three objects, the rule, the
    move), and the read of the candidate order that checks the position.
    """
    return [rest_absent()] * 4 + [rest_done()] * 5 + [listing(rule_entry())]


def listing(*entries: Dict[str, Any]) -> WireResponse:
    """Build the REST list answer of the candidate rule order."""
    return rest_entries(list(entries))


def node(*entries: Dict[str, Any]) -> WireResponse:
    """Build the read of the rulebase node in force, holding these rules."""
    text = "".join(to_xml(entry) for entry in entries)
    return xml_answer(
        f"<response status='success'><result><rules>{text}</rules></result></response>"
    )


def writes(wire: ScriptedWire) -> List[Any]:
    """Return the requests that change the firewall."""
    return [pair for pair in wire.targets() if is_write(*pair)]


def deleted(wire: ScriptedWire) -> List[str]:
    """Return the names of everything a DELETE was sent for, in order."""
    return deleted_names(wire.targets())


# --- refusals before any request ------------------------------------------------


@pytest.mark.parametrize(
    "changes",
    [
        {"rule_name": "EP-" + "x" * 61},
        {"rule_name": "EP-10.0.1.10-t1"},
        {"rule_name": "not-managed"},
        {"comment": "c" * 1025},
        {
            "source": {
                "kind": "ip",
                "value": "10.0.1.10",
                "object_name": "EP-" + "s" * 61,
            }
        },
        {"schema_version": "2.0"},
        {"action": "reset"},
    ],
)
def test_unacceptable_payload_is_validation_and_sends_nothing(
    changes: Dict[str, Any],
) -> None:
    """A.2.3, A.6: a name or comment over the limit is VALIDATION, unsent."""
    wire = ScriptedWire([])
    result = adapter_with(wire).apply_block_rule(
        make_context(), block_payload(**changes)
    )
    assert result.succeeded is False
    assert result.error_class == "VALIDATION"
    assert result.retryable is False
    assert result.state == "failed"
    assert result.request_id == REQUEST_ID
    assert wire.sent == []


@pytest.mark.parametrize(
    "changes",
    [
        {"vendor_options": {"rest_version": "v11.1", "surprise": True}},
        {"vendor_options": {}},
        {"placement": {"mode": "container", "container": "c"}},
        {"credentials": {"kind": "token", "token": "FAKE-TOKEN-not-real"}},
        {"mgmt_url": "http://fw.lab.example"},
        {"vendor": "other"},
    ],
)
def test_unacceptable_context_is_validation_for_every_method(
    changes: Dict[str, Any],
) -> None:
    """A.5: the context is judged before anything is sent, in every method."""
    wire = ScriptedWire([])
    adapter = adapter_with(wire)
    ctx = make_context(**changes)
    results = [
        adapter.authenticate(ctx),
        adapter.refresh_session(ctx),
        adapter.health_check(ctx),
        adapter.apply_block_rule(ctx, block_payload()),
        adapter.remove_block_rule(ctx, RULE),
        adapter.verify_status(ctx, block_payload()),
        adapter.apply_provider_block(ctx, provider_payload([])),
        adapter.remove_provider_block(ctx, "EP-d", "EP-p"),
        adapter.activate(ctx),
    ]
    for result in results:
        assert result.succeeded is False
        assert result.error_class == "VALIDATION"
    listed = adapter.list_managed_rules(ctx)
    assert (listed.succeeded, listed.error_class) == (False, "VALIDATION")
    adapter.close(ctx)
    assert wire.sent == []


def test_commit_without_a_known_administrator_is_refused_unsent() -> None:
    """OD-COMMIT-ADMIN: with an API key the administrator must be named."""
    ctx = make_context(vendor_options={"rest_version": "v11.1"})
    wire = ScriptedWire([])
    adapter = adapter_with(wire)
    for result in (
        adapter.apply_block_rule(ctx, block_payload()),
        adapter.remove_block_rule(ctx, RULE),
        adapter.activate(ctx),
        adapter.apply_provider_block(ctx, provider_payload([])),
        adapter.verify_status(ctx, block_payload()),
        adapter.health_check(ctx),
    ):
        assert result.error_class == "VALIDATION"
        assert "commit_admin" in (result.error_detail or "")
    assert wire.sent == []


@pytest.mark.parametrize("name", ["customer-rule", "EP-bad.name", "", "EP-" + "x" * 61])
def test_names_outside_the_managed_set_are_refused_unsent(name: str) -> None:
    """A.2.4: the module touches only names with the managed prefix."""
    wire = ScriptedWire([])
    adapter = adapter_with(wire)
    assert adapter.remove_block_rule(make_context(), name).error_class == "VALIDATION"
    payload = block_payload(rule_name=name)
    assert adapter.verify_status(make_context(), payload).error_class == "VALIDATION"
    assert wire.sent == []


@pytest.mark.parametrize(
    "names",
    [("EP-d", "not-managed"), ("not-managed", "EP-p"), ("EP-same", "EP-same")],
)
def test_provider_rule_names_outside_the_managed_set_are_refused_unsent(
    names: Any,
) -> None:
    """OD-PROVIDER-ID: both names are checked as rule names; never equal."""
    wire = ScriptedWire([])
    result = adapter_with(wire).remove_provider_block(make_context(), *names)
    assert result.error_class == "VALIDATION"
    assert wire.sent == []


def test_missing_context_fields_raise_the_one_allowed_exception() -> None:
    """A.7: only a missing required field of the context is an exception."""
    for data in (
        {},
        {"vendor": "palo_alto_panos"},
        {"vendor": "v", "mgmt_url": "u", "credentials": {}, "ca_pem": "p"},
        "not an object",
    ):
        with pytest.raises(ContextError):
            Context.from_mapping(data)


@pytest.mark.parametrize(
    "changes, named",
    [
        ({"credentials": "x"}, "credentials"),
        ({"credentials": ["api_key"]}, "credentials"),
        ({"placement": 1}, "placement"),
        ({"vendor_options": 1}, "vendor_options"),
        ({"vendor_options": "v11.1"}, "vendor_options"),
    ],
)
def test_context_field_of_the_wrong_type_is_validation(
    changes: Dict[str, Any], named: str
) -> None:
    """A.7, conformance C13: present but mistyped is VALIDATION, not raised."""
    data: Dict[str, Any] = {
        "vendor": "palo_alto_panos",
        "mgmt_url": "https://fw.lab.example",
        "credentials": {"kind": "api_key", "api_key": FAKE_API_KEY},
        "ca_pem": "p",
        "vendor_options": {"rest_version": "v11.1", "commit_admin": "a"},
    }
    data.update(changes)
    ctx = Context.from_mapping(data)
    for call in (
        lambda a: a.verify_status(ctx, block_payload()),
        lambda a: a.health_check(ctx),
        lambda a: a.list_managed_rules(ctx),
    ):
        result = call(adapter_with(ScriptedWire([])))
        assert (result.succeeded, result.error_class) == (False, "VALIDATION")
        assert named in (result.error_detail or "")


def test_context_repr_holds_no_secret() -> None:
    """A context that lands in a traceback shows no credential."""
    for ctx in (make_context(), password_context()):
        text = repr(ctx)
        assert FAKE_API_KEY not in text
        assert FAKE_PASSWORD not in text


def test_unloadable_ca_bundle_is_validation_with_the_real_wire() -> None:
    """A.2.12: a bundle that is no certificate is refused; nothing connects."""
    adapter = PaloAltoPanosAdapter(resolver=fake_resolver)
    result = adapter.verify_status(make_context(), block_payload())
    assert result.error_class == "VALIDATION"
    assert "ca_pem" in (result.error_detail or "")


def test_request_id_of_the_context_is_used_and_else_one_is_generated() -> None:
    """A.5, A.8: methods without a payload still carry a request id.

    The context's `request_id` serves a method without a payload; a payload's
    own `request_id` wins; without either the module generates one.
    """
    adapter = adapter_with(FakeFirewall())
    given = adapter.remove_block_rule(make_context(request_id="ctx-request-7"), RULE)
    assert given.request_id == "ctx-request-7"
    generated = adapter.remove_block_rule(make_context(), RULE)
    assert len(generated.request_id) == 36
    payload_wins = adapter.verify_status(
        make_context(request_id="ctx-request-7"), block_payload()
    )
    assert payload_wins.request_id == REQUEST_ID


# --- the deadline budget ----------------------------------------------------------


def test_call_returns_timeout_before_the_budget_is_spent() -> None:
    """A.2.11, A.7: TIMEOUT, retryable, and never past the budget."""
    clock = FakeClock()
    start = clock.now
    wire = ScriptedWire([TIMED_OUT], clock=clock, cost=6.0, repeat_last=True)
    ctx = make_context()
    result = adapter_with(wire, clock, 20).apply_block_rule(ctx, block_payload())
    assert result.succeeded is False
    assert result.error_class == "TIMEOUT"
    assert result.retryable is True
    assert clock.now - start <= 20
    assert sum(clock.sleeps) < 20
    # Every socket timeout handed to the wire fits what was left.
    spent = 0.0
    for timeout in wire.timeouts:
        assert timeout <= 20 - spent
        spent += 6.0


def test_read_only_call_may_use_the_whole_budget() -> None:
    """No budget is held back where there is nothing to undo."""
    clock = FakeClock()
    wire = ScriptedWire([*ABSENT_IN_FORCE, rest_absent()], clock=clock)
    adapter_with(wire, clock, 20).verify_status(make_context(), block_payload())
    assert wire.timeouts[0] == 20 - RETURN_MARGIN_SECONDS


def test_writing_call_holds_back_a_share_for_the_undo() -> None:
    """OD-UNDO-BUDGET: a writing call keeps 20 percent of its deadline."""
    clock = FakeClock()
    wire = ScriptedWire([rest_absent()] * 4 + [rest_error(10, "aborted")], clock=clock)
    adapter_with(wire, clock, 20).apply_block_rule(make_context(), block_payload())
    assert wire.timeouts[0] == 16 - RETURN_MARGIN_SECONDS
    long_wire = ScriptedWire(
        [rest_absent()] * 4 + [rest_error(10, "aborted")], clock=clock
    )
    adapter_with(long_wire, clock, 100).apply_block_rule(
        make_context(), block_payload()
    )
    assert long_wire.timeouts[0] == 80 - RETURN_MARGIN_SECONDS


def test_job_still_running_at_the_end_of_the_budget_is_activating() -> None:
    """Section 1.3: state `activating` with the job id; nothing is undone."""
    clock = FakeClock()
    start = clock.now
    steps = staged_steps() + [commit_ok(4), job_xml(4, "ACT", "PEND")]
    wire = ScriptedWire(steps, clock=clock, repeat_last=True)
    result = adapter_with(wire, clock).apply_block_rule(make_context(), block_payload())
    assert result.succeeded is False
    assert result.state == "activating"
    assert result.activation_id == "4"
    assert result.error_class == "TIMEOUT"
    assert result.retryable is True
    assert clock.now - start <= 25
    assert set(clock.sleeps) == {2.0}
    assert deleted(wire) == []
    # Conformance C3: the rule that stays staged is named as well.
    assert result.created_objects == [SRC_OBJECT, DST_OBJECT, SVC_OBJECT, RULE]
    assert RULE in (result.error_detail or "")


def test_job_that_cannot_be_read_is_activating_with_the_fault_class() -> None:
    """A commit that runs is not undone because its job could not be read."""
    steps = staged_steps() + [commit_ok(4)] + [REFUSED] * 3
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert (result.state, result.error_class, result.activation_id) == (
        "activating",
        "UNREACHABLE",
        "4",
    )
    assert deleted(wire) == []


# --- commit edges ---------------------------------------------------------------


def test_commit_whose_fate_is_unknown_is_sent_once_and_nothing_is_undone() -> None:
    """A staged change that may be committing must not be deleted again."""
    wire = ScriptedWire(staged_steps() + [TIMED_OUT])
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "TIMEOUT"
    assert result.retryable is True
    commits = [t for _, t in wire.targets() if "type=commit" in t]
    assert len(commits) == 1
    assert deleted(wire) == []
    assert result.created_objects == [SRC_OBJECT, DST_OBJECT, SVC_OBJECT, RULE]
    assert result.retry_after_seconds == 900


def test_commit_that_never_left_is_retried_and_then_undone() -> None:
    """A refused connection proves nothing was committed: undo is safe."""
    wire = ScriptedWire(staged_steps() + [REFUSED] * 3 + [rest_done()] * 4)
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "UNREACHABLE"
    assert len([t for _, t in wire.targets() if "type=commit" in t]) == 3
    assert deleted(wire) == [RULE, SVC_OBJECT, DST_OBJECT, SRC_OBJECT]
    assert result.created_objects == []


def test_commit_accepted_without_a_job_id_is_vendor_error_and_kept() -> None:
    """An answer the module cannot follow up is never reported as enforced."""
    odd = xml_answer("<response status='success' code='19'><result/></response>")
    wire = ScriptedWire(staged_steps() + [odd])
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert deleted(wire) == []


def test_finished_job_with_an_unknown_result_is_not_enforced() -> None:
    """V1.6: only a known success ends in `enforced`."""
    wire = ScriptedWire(staged_steps() + [commit_ok(4), job_xml(4, "FIN", "WHATEVER")])
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert result.activation_id == "4"
    assert deleted(wire) == []


def test_nothing_to_commit_after_staging_is_a_failure_and_is_undone() -> None:
    """A wrong `commit_admin` commits nothing; the block is not claimed."""
    nothing = xml_answer(
        "<response status='success' code='19'>"
        "<msg>There are no changes to commit.</msg></response>"
    )
    steps = staged_steps() + [nothing, *ABSENT_IN_FORCE] + [rest_done()] * 4
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert deleted(wire) == [RULE, SVC_OBJECT, DST_OBJECT, SRC_OBJECT]


def test_read_back_that_differs_after_a_commit_is_not_enforced() -> None:
    """A.2.6, A.2.14: `enforced` needs the rule read back as it was written.

    A rule in force that differs from the payload is CONFLICT with the field
    named and `observed` filled; nothing is undone after the commit.
    """
    steps = staged_steps() + [
        commit_ok(4),
        job_xml(4, "FIN", "OK"),
        running_xml(source="EP-src-someone-else"),
    ]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (False, "failed")
    assert result.error_class == "CONFLICT"
    assert "differs in: source" in (result.error_detail or "")
    assert result.observed is not None
    assert result.observed.source == ["EP-src-someone-else"]
    assert result.activation_id == "4"
    assert deleted(wire) == []


def test_rule_already_staged_is_reported_staged_and_not_committed() -> None:
    """A.2.5: a rule found as asked is not written and not committed."""
    steps = [rest_entries([rule_entry()])]
    steps += [rest_entries([entry]) for entry in OBJECT_ENTRIES]
    steps += [*ABSENT_IN_FORCE, listing(rule_entry()), xml_answer(NO_JOBS)]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(
        make_context(), block_payload(activate=False)
    )
    assert result.succeeded is True
    assert (result.state, result.already_present) == ("staged", True)
    assert writes(wire) == []


def test_rule_already_staged_while_the_module_commits_is_activating() -> None:
    """A.4.6: a running commit job of the module's account is `activating`."""
    jobs = xml_answer(
        "<response status='success'><result>"
        "<job><id>3</id><user>someone-else</user><type>Commit</type>"
        "<status>ACT</status></job>"
        "<job><id>2</id><user>ep-firewall-svc</user><type>Commit</type>"
        "<status>FIN</status>"
        "<result>OK</result></job>"
        "<job><id>9</id><user>ep-firewall-svc</user><type>Commit</type>"
        "<status>ACT</status>"
        "<result>PEND</result></job></result></response>"
    )
    steps = [*ABSENT_IN_FORCE, rest_entries([rule_entry()])]
    steps += [rest_entries([entry]) for entry in OBJECT_ENTRIES]
    steps += [listing(rule_entry()), jobs]
    result = adapter_with(ScriptedWire(steps)).verify_status(
        make_context(), block_payload()
    )
    assert (result.state, result.activation_id) == ("activating", "9")


# --- conflicts and reuse ------------------------------------------------------------


def test_object_with_another_value_is_conflict_and_nothing_is_written() -> None:
    """A.6: an object of that name with a different value is CONFLICT."""
    other = {"@name": SRC_OBJECT, "ip-netmask": "10.0.1.99/32"}
    wire = ScriptedWire([rest_absent(), rest_entries([other])])
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "CONFLICT"
    assert SRC_OBJECT in (result.error_detail or "")
    assert writes(wire) == []


def test_existing_objects_are_reused_and_not_reported_as_created() -> None:
    """A.4.4: only the objects that do not exist yet are created."""
    steps = [rest_absent()]
    steps += [
        rest_entries([OBJECT_ENTRIES[0]]),
        rest_absent(),
        rest_entries([OBJECT_ENTRIES[2]]),
    ]
    steps += [rest_done()] * 3 + [listing(rule_entry())]
    wire = ScriptedWire(steps)
    payload = block_payload(activate=False)
    result = adapter_with(wire).apply_block_rule(make_context(), payload)
    assert result.succeeded is True
    assert result.created_objects == [DST_OBJECT]
    posts = [t for m, t in wire.targets() if m == "POST"]
    assert len(posts) == 3  # one object, the rule, the move


def test_reused_object_is_not_deleted_when_the_call_fails() -> None:
    """A.2.8: the undo removes what the call created and nothing else."""
    steps = [rest_absent()]
    steps += [
        rest_entries([OBJECT_ENTRIES[0]]),
        rest_absent(),
        rest_entries([OBJECT_ENTRIES[2]]),
    ]
    steps += [rest_done(), rest_error(3, "Invalid Object", 12), rest_done()]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "VALIDATION"
    assert deleted(wire) == [DST_OBJECT]


def test_create_that_meets_its_own_first_copy_is_accepted_and_owned() -> None:
    """A create repeated after a lost answer may find itself; that is ours."""
    exists = rest_error(6, "Object Not Unique", 8, status=409)
    steps = [rest_absent()] * 4
    steps += [TIMED_OUT, exists, rest_entries([OBJECT_ENTRIES[0]])]
    steps += [rest_done()] * 4 + [listing(rule_entry())]
    clock = FakeClock()
    wire = ScriptedWire(steps, clock=clock)
    payload = block_payload(activate=False)
    result = adapter_with(wire, clock).apply_block_rule(make_context(), payload)
    assert result.succeeded is True
    assert result.created_objects == [SRC_OBJECT, DST_OBJECT, SVC_OBJECT]


def test_create_that_meets_someone_elses_equal_object_reuses_it() -> None:
    """Created by another writer between read and write: reused, not owned."""
    exists = rest_error(6, "Object Not Unique", 8, status=409)
    steps = [rest_absent()] * 4
    steps += [exists, rest_entries([OBJECT_ENTRIES[0]])]
    steps += [rest_done()] * 4 + [listing(rule_entry())]
    wire = ScriptedWire(steps)
    payload = block_payload(activate=False)
    result = adapter_with(wire).apply_block_rule(make_context(), payload)
    assert result.succeeded is True
    assert result.created_objects == [DST_OBJECT, SVC_OBJECT]


def test_create_that_meets_a_different_object_is_conflict() -> None:
    """Different content under the name is CONFLICT, also after a race."""
    exists = rest_error(6, "Object Not Unique", 8, status=409)
    other = {"@name": SRC_OBJECT, "ip-netmask": "10.0.1.99/32"}
    steps = [rest_absent()] * 4 + [exists, rest_entries([other])]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "CONFLICT"
    assert deleted(wire) == []


def test_rule_create_race_is_settled_by_reading_the_rule_back() -> None:
    """The same rule created by another writer is accepted; another is not."""
    exists = rest_error(6, "Object Not Unique", 8, status=409)
    same = [rest_absent()] * 4 + [rest_done()] * 3
    same += [exists, rest_entries([rule_entry()]), rest_done(), listing(rule_entry())]
    payload = block_payload(activate=False)
    assert (
        adapter_with(ScriptedWire(same))
        .apply_block_rule(make_context(), payload)
        .succeeded
    )
    different = [rest_absent()] * 4 + [rest_done()] * 3
    different += [exists, rest_entries([rule_entry(action="allow")])] + [
        rest_done()
    ] * 3
    wire = ScriptedWire(different)
    result = adapter_with(wire).apply_block_rule(make_context(), payload)
    assert result.error_class == "CONFLICT"
    assert deleted(wire) == [SVC_OBJECT, DST_OBJECT, SRC_OBJECT]
    gone = [rest_absent()] * 4 + [rest_done()] * 3 + [exists, rest_absent()]
    gone += [rest_done()] * 3
    assert (
        adapter_with(ScriptedWire(gone))
        .apply_block_rule(make_context(), payload)
        .error_class
        == "CONFLICT"
    )


def test_create_with_an_unknown_outcome_is_undone_as_well() -> None:
    """A create that may have been applied is deleted when the call fails."""
    steps = [rest_absent()] * 4 + [rest_done()]
    steps += [json_answer(503, {})] * 3 + [rest_done()] * 2
    clock = FakeClock()
    wire = ScriptedWire(steps, clock=clock)
    result = adapter_with(wire, clock).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "VENDOR_ERROR"
    assert result.retryable is True
    assert deleted(wire) == [DST_OBJECT, SRC_OBJECT]


def test_undo_that_fails_is_reported_and_the_object_listed() -> None:
    """A.2.8: what could not be removed is named, never hidden."""
    steps = staged_steps()[:7] + [rest_error(3, "Invalid Object", 12)]
    steps += [rest_done(), rest_error(13, "Internal Error", status=500)] * 1
    steps += [json_answer(500, {})] * 2 + [rest_done()]
    clock = FakeClock()
    wire = ScriptedWire(steps, clock=clock)
    result = adapter_with(wire, clock).apply_block_rule(make_context(), block_payload())
    assert result.error_class == "VALIDATION"
    assert result.created_objects == [DST_OBJECT]
    assert f"not undone: {DST_OBJECT}" in (result.error_detail or "")


# --- placement --------------------------------------------------------------------


def move_refused() -> WireResponse:
    """Build the assumed answer of a move that changes nothing."""
    return rest_error(3, "Operation not possible", 14)


def test_move_refused_as_a_no_op_is_accepted_when_the_rule_is_in_place() -> None:
    """Assumed code 14: accepted only after the order shows the rule on top."""
    order = rest_entries([rule_entry(), rule_entry("customer-allow-web")])
    wire = ScriptedWire(staged_steps()[:8] + [move_refused(), order, order])
    payload = block_payload(activate=False)
    result = adapter_with(wire).apply_block_rule(make_context(), payload)
    assert result.succeeded is True


def test_move_refused_with_the_rule_elsewhere_fails_and_is_undone() -> None:
    """P4: a rule that is not where it belongs is not left staged."""
    order = rest_entries([rule_entry("customer-allow-web"), rule_entry()])
    steps = staged_steps()[:8] + [move_refused(), order] + [rest_done()] * 4
    wire = ScriptedWire(steps)
    payload = block_payload(activate=False)
    result = adapter_with(wire).apply_block_rule(make_context(), payload)
    assert result.succeeded is False
    assert deleted(wire) == [RULE, SVC_OBJECT, DST_OBJECT, SRC_OBJECT]


# --- vendor answers -----------------------------------------------------------------


def test_redirect_is_vendor_error_not_retryable_and_not_followed() -> None:
    """A.2.13: a 3xx answer is VENDOR_ERROR; one request, no second."""
    redirect = WireResponse(302, {"location": "https://192.0.2.50/elsewhere"}, b"")
    wire = ScriptedWire([redirect])
    result = adapter_with(wire).verify_status(make_context(), block_payload())
    assert (result.error_class, result.retryable) == ("VENDOR_ERROR", False)
    assert result.vendor_response.http_status == 302
    assert len(wire.sent) == 1
    assert wire.sent[0][1].startswith("https://fw.lab.example/")


def test_xml_answer_with_a_doctype_is_vendor_error() -> None:
    """Section 1.5: refused before parsing, reported as VENDOR_ERROR."""
    hostile = xml_answer(
        '<!DOCTYPE r [<!ENTITY a "b">]><response status="success">'
        f"<result><entry name='{RULE}'/></result></response>"
    )
    result = adapter_with(ScriptedWire([hostile])).verify_status(
        make_context(), block_payload()
    )
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert "DOCTYPE" in (result.error_detail or "")


def test_lock_on_the_first_write_is_locked_and_nothing_else_is_sent() -> None:
    """A.2.7: REST code 10 on a write ends the call; no unlock is tried."""
    wire = ScriptedWire([rest_absent()] * 4 + [rest_error(10, "Aborted", status=409)])
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert (result.error_class, result.retryable) == ("LOCKED", True)
    assert len(wire.sent) == 5


@pytest.mark.parametrize(
    ("answers", "error_class", "retryable", "sent"),
    [
        ([rest_error(7, "Forbidden", status=403)], "PERMISSION_DENIED", False, 1),
        ([rest_error(8, "Resource exhausted")], "QUOTA_EXCEEDED", False, 1),
        ([WireResponse(429, {}, b"")] * 3, "RATE_LIMITED", True, 3),
        ([REFUSED] * 3, "UNREACHABLE", True, 3),
        ([WireFailure("tls", "certificate did not verify", False)], "TLS", False, 1),
        ([rest_error(4, "Gateway timeout", status=504)] * 3, "TIMEOUT", True, 3),
        (
            [json_answer(500, {"code": 13, "message": "Internal"})] * 3,
            "VENDOR_ERROR",
            True,
            3,
        ),
        ([WireResponse(404, {}, b"<html>not found</html>")], "VENDOR_ERROR", False, 1),
    ],
)
def test_error_classes_reach_the_result(
    answers: List[Step], error_class: str, retryable: bool, sent: int
) -> None:
    """A.7: each class arrives in the result with its `retryable` value.

    The first request of `apply_block_rule` is the read of the rule; a bare
    404 there is VENDOR_ERROR and never taken for "the rule is absent".
    """
    clock = FakeClock()
    wire = ScriptedWire(answers, clock=clock)
    result = adapter_with(wire, clock).apply_block_rule(make_context(), block_payload())
    assert result.succeeded is False
    assert (result.error_class, result.retryable) == (error_class, retryable)
    assert len(wire.sent) == sent
    assert writes(wire) == []


def test_permission_denied_is_not_answered_with_a_renewal() -> None:
    """P11: missing rights are not a stale key; no key request follows."""
    steps = [xml_answer(KEY_ANSWER), rest_error(7, "Forbidden", status=403)]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(password_context(), block_payload())
    assert result.error_class == "PERMISSION_DENIED"
    assert len(wire.sent) == 2


def test_key_request_refused_is_auth_failed() -> None:
    """Section 1.5: key refused at keygen."""
    refused = xml_answer(
        "<response status='error' code='403'><result>"
        "<msg>Invalid Credential</msg></result></response>",
        status=403,
    )
    wire = ScriptedWire([refused, refused])
    adapter = adapter_with(wire)
    result = adapter.apply_block_rule(password_context(), block_payload())
    assert (result.error_class, result.retryable) == ("AUTH_FAILED", False)
    assert adapter.authenticate(password_context()).succeeded is False


def test_key_answer_without_a_key_is_vendor_error() -> None:
    """A success answer that holds no key is not a sign-in."""
    empty = xml_answer("<response status='success'><result/></response>")
    result = adapter_with(ScriptedWire([empty])).authenticate(password_context())
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert result.verified is False


def test_key_is_held_in_memory_and_reused_by_the_next_call() -> None:
    """A.2.10: one sign-in serves later calls of the same adapter."""
    steps = [xml_answer(KEY_ANSWER)] + [*ABSENT_IN_FORCE, rest_absent()] * 2
    wire = ScriptedWire(steps)
    adapter = adapter_with(wire)
    adapter.verify_status(password_context(), block_payload())
    adapter.verify_status(password_context(), block_payload())
    keygens = [t for _, t in wire.targets() if "type=keygen" in t]
    assert len(keygens) == 1
    assert wire.sent[-1][2]["X-PAN-KEY"] == "FAKE-SESSION-KEY-1"


def test_key_is_never_placed_in_a_url() -> None:
    """Section 1.3: the key travels in the header only."""
    steps = staged_steps() + [commit_ok(4), job_xml(4, "FIN", "OK"), running_xml()]
    steps += running_objects()
    steps.append(node(rule_entry()))
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.state == "enforced"
    for _, url, headers, _ in wire.sent:
        assert FAKE_API_KEY not in url
        assert headers["X-PAN-KEY"] == FAKE_API_KEY


# --- secrets --------------------------------------------------------------------------


def test_no_secret_in_any_log_line_or_result(caplog: pytest.LogCaptureFixture) -> None:
    """A.2.12, P12: password, issued key and echoed key stay out of everything."""
    echo = rest_error(
        3, f"bad header X-PAN-KEY FAKE-SESSION-KEY-1 for password {FAKE_PASSWORD}"
    )
    wire = ScriptedWire([xml_answer(KEY_ANSWER), echo])
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        result = adapter_with(wire).apply_block_rule(
            password_context(), block_payload()
        )
    assert result.error_class == "VALIDATION"
    everything = caplog.text + json.dumps(result.to_dict())
    assert FAKE_PASSWORD not in everything
    assert "FAKE-SESSION-KEY-1" not in everything
    assert "***REDACTED***" in everything
    for record in caplog.records:
        fields = json.loads(record.getMessage())
        assert fields["request_id"] == REQUEST_ID
        assert fields["method"] == "apply_block_rule"
        assert {"http_method", "path", "status", "elapsed_ms"} <= set(fields)


def test_api_key_echoed_by_the_firewall_is_redacted_in_the_result() -> None:
    """A vendor answer that repeats the key does not carry it to the caller."""
    echo = rest_error(3, f"unexpected value {FAKE_API_KEY}")
    result = adapter_with(ScriptedWire([echo])).apply_block_rule(
        make_context(), block_payload()
    )
    text = json.dumps(result.to_dict())
    assert FAKE_API_KEY not in text
    assert "***REDACTED***" in result.vendor_response.excerpt
    assert result.vendor_response.vendor_code == "3"


@pytest.mark.parametrize(
    "key",
    ["N3-SECRET-KEY-value\n", "N3-SECRET-KEY-value\r\n", "N3-SECRET-KEY-value\n "],
)
def test_api_key_with_a_line_break_at_its_end_is_validation(
    key: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Security item N3: a key ending in a line break is VALIDATION, unsent.

    The pilot's pattern ended in "$", which also matches before a final line
    break; the key reached the HTTP library, whose exception quoted it. Every
    method must now return VALIDATION without a request, and neither the
    result nor a log line may hold the key.
    """
    ctx = make_context(credentials={"kind": "api_key", "api_key": key})
    wire = ScriptedWire([])
    adapter = adapter_with(wire)
    calls = [
        lambda: adapter.health_check(ctx),
        lambda: adapter.apply_block_rule(ctx, block_payload()),
        lambda: adapter.remove_block_rule(ctx, RULE),
        lambda: adapter.activate(ctx),
        lambda: adapter.authenticate(ctx),
    ]
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        results = [call() for call in calls]
    assert wire.sent == []
    for result in results:
        assert result.error_class == "VALIDATION"
        assert "N3-SECRET-KEY" not in json.dumps(result.to_dict())
    assert "N3-SECRET-KEY" not in caplog.text


def test_wire_turns_an_unsendable_header_into_a_failure_without_the_key() -> None:
    """Security item N3, backstop: the HTTP library's refusal is not raised.

    A header value with a line break makes `http.client` raise an error that
    quotes the value. The wire returns a failure that names no value, before
    any connection is made.
    """
    wire = UrllibWire(LOADABLE_CA_PEM)
    outcome = wire.send(
        "https://192.0.2.1/api/", "POST", {"X-PAN-KEY": "N3-KEY\n"}, None, 5.0
    )
    assert isinstance(outcome, WireFailure)
    assert (outcome.kind, outcome.sent) == ("invalid", False)
    assert "N3-KEY" not in outcome.detail


# --- verify, list, health ------------------------------------------------------


def test_rule_in_force_but_disabled_is_conflict_not_enforced() -> None:
    """A switched-off rule blocks nothing and is not reported as enforced."""
    wire = ScriptedWire([running_xml(extra="<disabled>yes</disabled>")])
    result = adapter_with(wire).verify_status(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert result.observed is not None and result.observed.enabled is False


def test_running_read_that_fails_is_not_taken_for_absent() -> None:
    """An error that is not "no such rule" must not read as `absent`."""
    denied = xml_answer(
        "<response status='error' code='403'>"
        "<msg>API Error: Type [op] not authorized for user role.</msg></response>",
        403,
    )
    result = adapter_with(ScriptedWire([denied])).verify_status(
        make_context(), block_payload()
    )
    assert (result.succeeded, result.error_class) == (False, "PERMISSION_DENIED")
    assert result.state == "failed"


@pytest.mark.parametrize(
    "result_field",
    [
        {"@count": "1", "entry": [rule_entry()]},
        {"@count": "2", "@total-count": "2", "entry": [rule_entry()]},
        {"@count": "2", "@total-count": "2", "entry": [rule_entry(), rule_entry()]},
        {"@count": "1", "@total-count": "2", "entry": [rule_entry()]},
        {"entry": [rule_entry()]},
    ],
)
def test_list_that_cannot_be_proved_complete_is_an_error(
    result_field: Dict[str, Any],
) -> None:
    """A.4.8: missing or inconsistent counts and repeated names are errors."""
    answer = json_answer(200, {"@status": "success", "result": result_field})
    listed = adapter_with(ScriptedWire([answer])).list_managed_rules(make_context())
    assert (listed.succeeded, listed.rules) == (False, [])


def test_health_check_failures_and_the_version_as_read() -> None:
    """A.4.3: each request can fail; the version is returned as read."""
    denied = rest_error(7, "Forbidden", status=403)
    first = adapter_with(ScriptedWire([denied])).health_check(make_context())
    assert (first.succeeded, first.error_class) == (False, "PERMISSION_DENIED")
    listing = rest_entries([rule_entry("customer-allow-web")])
    broken = xml_answer(
        "<response status='error' code='17'><msg>Invalid command</msg></response>"
    )
    second = adapter_with(ScriptedWire([listing, broken])).health_check(make_context())
    assert (second.succeeded, second.error_class) == (False, "VALIDATION")
    old = xml_answer(
        "<response status='success'><result><system><model>PA-VM</model>"
        "<serial>000000000000002</serial><sw-version>10.2.9</sw-version>"
        "</system></result></response>"
    )
    third = adapter_with(ScriptedWire([listing, old, EMPTY_NODE])).health_check(
        make_context()
    )
    assert third.succeeded is True
    assert third.software_version == "10.2.9"
    bare = xml_answer("<response status='success'><result/></response>")
    fourth = adapter_with(ScriptedWire([listing, bare, EMPTY_NODE])).health_check(
        make_context()
    )
    assert fourth.software_version is None


# --- removal -----------------------------------------------------------------------


def test_removal_staged_earlier_is_committed_without_a_second_delete() -> None:
    """A retry of a failed removal finishes it: commit and confirm."""
    fw = FakeFirewall()
    block_in_force(fw)
    fw.stage_as(ADMIN, lambda config: config.rules.clear())
    result = adapter_with(fw).remove_block_rule(make_context(), RULE)
    assert (result.succeeded, result.state) == (True, "absent")
    deletes = [r.query["name"] for r in fw.received if r.method == "DELETE"]
    assert deletes == [SRC_OBJECT, DST_OBJECT, SVC_OBJECT]
    assert fw.running.rule(RULE) is None


def test_object_still_in_use_elsewhere_is_left_without_an_error() -> None:
    """A.4.5: PAN-OS refuses to delete what is referenced; that is fine.

    A rule outside the managed prefix uses the destination object through
    something the module cannot see (here: the firewall refuses the delete
    with cause 10); the object stays and the removal succeeds.
    """
    fw = FakeFirewall()
    block_in_force(fw)
    fw.fail(
        lambda r: r.method == "DELETE" and r.query.get("name") == DST_OBJECT,
        rest_error(3, "Reference count not zero", 10),
    )
    result = adapter_with(fw).remove_block_rule(make_context(), RULE)
    assert (result.succeeded, result.state) == (True, "absent")
    assert DST_OBJECT in fw.running.addresses
    assert SRC_OBJECT not in fw.running.addresses


def test_removal_never_deletes_what_does_not_carry_the_prefix() -> None:
    """A.2.4: members without the managed prefix are never deleted."""
    foreign = rule_entry(**FOREIGN)
    steps = [
        rest_entries([foreign]),
        rest_entries([foreign]),
        rest_done(),
        commit_ok(13),
        job_xml(13, "FIN", "OK"),
        *ABSENT_IN_FORCE,
    ]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).remove_block_rule(make_context(), RULE)
    assert result.succeeded is True
    assert deleted(wire) == [RULE]


def test_removal_that_leaves_the_rule_in_force_is_a_failure() -> None:
    """A.4.5: absence is confirmed by a read, never assumed."""
    steps = [
        rest_entries([rule_entry()]),
        rest_entries([rule_entry()]),
        rest_done(),
        rest_done(),
        rest_done(),
        rest_done(),
        commit_ok(14),
        job_xml(14, "FIN", "OK"),
        running_xml(),
    ]
    result = adapter_with(ScriptedWire(steps)).remove_block_rule(make_context(), RULE)
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")


def test_removal_refused_delete_ends_the_call() -> None:
    """A delete refused for another reason is reported, not skipped."""
    steps = [
        rest_entries([rule_entry()]),
        rest_entries([rule_entry()]),
        rest_error(7, "Forbidden", status=403),
    ]
    result = adapter_with(ScriptedWire(steps)).remove_block_rule(make_context(), RULE)
    assert result.error_class == "PERMISSION_DENIED"


# --- provider block -----------------------------------------------------------------


DENY = "EP-provider-a-deny"
PASS = "EP-provider-a-pass"
EX1 = "EP-src-10-0-1-20"


def deny_entry() -> Dict[str, Any]:
    """Build the deny rule of the provider block as the firewall holds it."""
    return rule_entry(DENY, source={"member": ["any"]})


def pass_entry(*sources: str) -> Dict[str, Any]:
    """Build the pass rule of the provider block with the given sources."""
    return rule_entry(PASS, source={"member": list(sources)}, action="allow")


def provider_reads(pass_rule: Any, exempt_found: bool = True) -> List[Step]:
    """Answers to the reads of a provider block whose deny rule exists."""
    steps: List[Step] = [rest_entries([deny_entry()]), pass_rule]
    steps += [rest_entries([OBJECT_ENTRIES[1]]), rest_entries([OBJECT_ENTRIES[2]])]
    if exempt_found:
        steps.append(rest_entries([{"@name": EX1, "ip-netmask": "10.0.1.20/32"}]))
    return steps


def test_provider_block_already_as_asked_writes_nothing() -> None:
    """A.2.5 for the provider block: reads only."""
    steps = provider_reads(rest_entries([pass_entry(EX1)]))
    running_deny = running_xml(DENY, "any")
    running_pass = xml_answer(
        "<response status='success'><result>"
        f"{to_xml(pass_entry(EX1))}</result></response>"
    )
    order = node(pass_entry(EX1), deny_entry())
    in_force = running_objects(
        [
            OBJECT_ENTRIES[1],
            OBJECT_ENTRIES[2],
            {"@name": EX1, "ip-netmask": "10.0.1.20"},
        ]
    )
    wire = ScriptedWire(steps + [running_deny, running_pass] + in_force + [order])
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"])
    )
    assert (result.succeeded, result.already_present, result.state) == (
        True,
        True,
        "enforced",
    )
    assert writes(wire) == []


def test_emptied_exempt_list_deletes_the_pass_rule_and_keeps_the_deny_rule() -> None:
    """A.4.7: an empty exempt list means the deny rule alone."""
    steps = provider_reads(rest_entries([pass_entry(EX1)]), exempt_found=False)
    steps += [
        rest_done(),
        rest_entries([deny_entry()]),
        rest_entries([{"@name": EX1, "ip-netmask": "10.0.1.20/32"}]),
        rest_done(),
        listing(deny_entry()),
    ]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload([], activate=False)
    )
    assert (result.succeeded, result.state) == (True, "staged")
    assert deleted(wire) == [PASS, EX1]
    assert DENY not in deleted(wire)


def test_failed_change_of_the_pass_rule_is_put_back_as_it_was() -> None:
    """A.2.8, P8: a lock at commit undoes the PUT with the entry as read."""
    lock = xml_answer(
        "<response status='error'><msg><line>Other administrators are holding "
        "device-wide commit locks.</line></msg></response>"
    )
    before = pass_entry(EX1, "EP-src-10-0-1-21")
    steps = provider_reads(rest_entries([before]))
    steps += [
        rest_done(),
        rest_entries([deny_entry(), pass_entry(EX1)]),
        rest_entries([{"@name": "EP-src-10-0-1-21", "ip-netmask": "10.0.1.21/32"}]),
        rest_done(),
        listing(pass_entry(EX1), deny_entry()),
        lock,
        rest_done(),
        rest_done(),
    ]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"])
    )
    assert (result.error_class, result.retryable) == ("LOCKED", True)
    undo_object, undo_rule = wire.sent[-2], wire.sent[-1]
    assert undo_object[0] == "POST" and undo_object[1].endswith("name=EP-src-10-0-1-21")
    assert undo_rule[0] == "PUT" and undo_rule[1].endswith(f"name={PASS}")
    assert undo_rule[3] is not None
    assert json.loads(undo_rule[3]) == {"entry": [before]}


def test_provider_rules_with_other_content_are_conflict() -> None:
    """A.2.5: a deny rule or a pass rule that is not ours is CONFLICT."""
    wrong_deny = [rest_entries([rule_entry(DENY)]), rest_absent()]
    wrong_deny += [rest_entries([OBJECT_ENTRIES[1]]), rest_entries([OBJECT_ENTRIES[2]])]
    wire = ScriptedWire(wrong_deny)
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload([])
    )
    assert result.error_class == "CONFLICT"
    assert writes(wire) == []
    wrong_pass = provider_reads(rest_entries([rule_entry(PASS, action="drop")]))
    wire = ScriptedWire(wrong_pass)
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"])
    )
    assert result.error_class == "CONFLICT"
    assert writes(wire) == []


def test_provider_block_without_exempt_sources_creates_the_deny_rule_alone() -> None:
    """A.4.7: no pass rule is created for an empty exempt list."""
    steps = [rest_absent()] * 4 + [rest_done()] * 4 + [listing(deny_entry())]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload([], activate=False)
    )
    assert result.succeeded is True
    posts = [t for m, t in wire.targets() if m == "POST"]
    assert len(posts) == 4  # destination, service, deny rule, move
    assert not any(PASS in target for target in posts)


def test_close_ignores_a_context_that_is_not_valid() -> None:
    """A.4.10: close never raises and never sends."""
    wire = ScriptedWire([])
    adapter_with(wire).close(make_context(vendor="other"))
    assert wire.sent == []


# --- remaining failure paths ---------------------------------------------------


def test_renewal_that_is_refused_is_auth_failed() -> None:
    """A.4.2: when the key request itself is refused the call is AUTH_FAILED."""
    refused = xml_answer(
        "<response status='error' code='403'><result>"
        "<msg>Invalid Credential</msg></result></response>",
        status=403,
    )
    steps = [
        xml_answer(KEY_ANSWER),
        rest_error(16, "Unauthorized", status=401),
        refused,
    ]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(password_context(), block_payload())
    assert (result.error_class, result.retryable) == ("AUTH_FAILED", False)
    assert len(wire.sent) == 3


def test_renewal_happens_at_most_once_per_call() -> None:
    """A.4.2: a later refusal in the same call is not renewed again."""
    unauthorized = rest_error(16, "Unauthorized", status=401)
    steps = [
        xml_answer(KEY_ANSWER),
        unauthorized,
        xml_answer(KEY_ANSWER),
        rest_absent(),
    ]
    steps += [unauthorized]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(password_context(), block_payload())
    assert result.error_class == "AUTH_FAILED"
    keygens = [t for _, t in wire.targets() if "type=keygen" in t]
    assert len(keygens) == 2
    assert len(wire.sent) == 5


def test_job_list_that_cannot_be_read_fails_the_status_instead_of_guessing() -> None:
    """A.4.6: `staged` is not reported when `activating` cannot be ruled out."""
    broken = xml_answer(
        "<response status='error' code='17'><msg>Invalid command</msg></response>"
    )
    steps = [*ABSENT_IN_FORCE, rest_entries([rule_entry()])]
    steps += [rest_entries([entry]) for entry in OBJECT_ENTRIES]
    steps += [listing(rule_entry()), broken]
    result = adapter_with(ScriptedWire(steps)).verify_status(
        make_context(), block_payload()
    )
    assert (result.succeeded, result.error_class) == (False, "VALIDATION")


def test_refused_change_of_the_pass_rule_ends_the_call_with_nothing_to_undo() -> None:
    """A.4.7: a PUT that is refused leaves the pass rule as it was."""
    steps = provider_reads(rest_entries([pass_entry(EX1, "EP-src-10-0-1-21")]))
    steps += [rest_error(7, "Forbidden", status=403)]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"])
    )
    assert result.error_class == "PERMISSION_DENIED"
    assert len(writes(wire)) == 1


def test_exempt_object_that_cannot_be_deleted_ends_the_call_and_undoes_the_put() -> (
    None
):
    """A.2.8: a failure after the PUT puts the pass rule back."""
    before = pass_entry(EX1, "EP-src-10-0-1-21")
    steps = provider_reads(rest_entries([before]))
    steps += [
        rest_done(),
        rest_entries([deny_entry(), pass_entry(EX1)]),
        rest_entries([{"@name": "EP-src-10-0-1-21", "ip-netmask": "10.0.1.21/32"}]),
        rest_error(7, "Forbidden", status=403),
        rest_done(),
    ]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"])
    )
    assert result.error_class == "PERMISSION_DENIED"
    assert wire.sent[-1][0] == "PUT"
    assert wire.sent[-1][3] is not None
    assert json.loads(wire.sent[-1][3]) == {"entry": [before]}


def test_exempt_object_still_used_or_already_gone_is_left_alone() -> None:
    """An object in use elsewhere, or gone already, is no reason to fail."""
    before = pass_entry(EX1, "EP-src-10-0-1-21", "EP-src-10-0-1-22")
    steps = provider_reads(rest_entries([before]))
    steps += [
        rest_done(),
        rest_entries([deny_entry(), pass_entry(EX1)]),
        rest_absent(),
        rest_entries([{"@name": "EP-src-10-0-1-22", "ip-netmask": "10.0.1.22/32"}]),
        rest_error(3, "Reference count not zero", 10),
        listing(pass_entry(EX1), deny_entry()),
    ]
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_provider_block(
        make_context(), provider_payload(["10.0.1.20"], activate=False)
    )
    assert (result.succeeded, result.state) == (True, "staged")


# --- findings of the security review -------------------------------------------


def test_held_key_is_not_shared_with_a_context_that_has_another_password() -> None:
    """A key obtained with one password is never used for another password."""
    steps = [xml_answer(KEY_ANSWER), *ABSENT_IN_FORCE, rest_absent()]
    steps += [
        xml_answer(
            "<response status='error' code='403'><result>"
            "<msg>Invalid Credential</msg></result></response>",
            status=403,
        )
    ]
    wire = ScriptedWire(steps)
    adapter = adapter_with(wire)
    assert adapter.verify_status(password_context(), block_payload()).succeeded is True
    other = make_context(
        credentials={
            "kind": "user_password",
            "username": "ep-firewall-svc",
            "password": "FAKE-OTHER-PASSWORD-not-real",
        },
        vendor_options={"rest_version": "v11.1"},
    )
    result = adapter.verify_status(other, block_payload())
    assert result.error_class == "AUTH_FAILED"
    assert wire.targets()[-1][1] == "/api/?type=keygen"


def deep_json(depth: int) -> WireResponse:
    """Build a JSON answer nested far deeper than any real answer."""
    return WireResponse(200, {}, b"[" * depth + b"]" * depth)


HOSTILE: List[WireResponse] = [
    deep_json(200000),
    json_answer(200, {"code": "9" * 5000, "message": "x"}),
    json_answer(200, {"code": chr(178), "message": "x"}),
    json_answer(200, {"@status": "success", "result": {"@count": "9" * 5000}}),
    json_answer(200, {"@status": "success", "result": {"@count": chr(178)}}),
    json_answer(
        200,
        {
            "@status": "success",
            "result": {
                "@count": "2",
                "@total-count": "2",
                "entry": [{"@name": []}, {"@name": {}}],
            },
        },
    ),
    json_answer(200, {"@status": "success", "result": {"entry": [{"@name": RULE}]}}),
    json_answer(200, {"@status": ["success"], "code": {"a": 1}, "details": [[[]]]}),
    json_answer(200, [1, 2, 3]),
    json_answer(200, "text"),
    WireResponse(200, {}, b"\xff\xfe\x00"),
    WireResponse(200, {}, b""),
    WireResponse(200, {"retry-after": chr(178)}, b"{}"),
    WireResponse(429, {"retry-after": "9" * 400}, b""),
    WireResponse(429, {"retry-after": chr(178) * 3}, b""),
    WireResponse(503, {"retry-after": "Fri, 31 Dec 9999 23:59:59 GMT"}, b""),
    xml_answer(
        "<response status='success'>" + "<a>" * 50000 + "</a>" * 50000 + "</response>"
    ),
    xml_answer("<response status='success' code='" + "9" * 5000 + "'/>"),
    xml_answer("<response status='error' code='" + chr(178) + "'/>"),
    xml_answer(
        "<response status='success'><result><job><id/></job><key/></result></response>"
    ),
]


@pytest.mark.parametrize("answer", HOSTILE, ids=lambda a: f"{a.status}-{len(a.body)}")
def test_no_vendor_answer_makes_a_method_raise(answer: WireResponse) -> None:
    """A.7: whatever the firewall sends, the caller gets a result.

    Each answer is served to every request of every method, including
    `list_managed_rules`, which returns a `ListResult` (OD-LIST-FAULT).
    """
    ctx = make_context()

    def fresh() -> PaloAltoPanosAdapter:
        """Return a new adapter on the same wire."""
        clock = FakeClock()
        return adapter_with(
            ScriptedWire([answer], clock=clock, repeat_last=True), clock, 30
        )

    results = [
        fresh().health_check(ctx),
        fresh().apply_block_rule(ctx, block_payload()),
        fresh().remove_block_rule(ctx, RULE),
        fresh().verify_status(ctx, block_payload()),
        fresh().apply_provider_block(ctx, provider_payload(["10.0.1.20"])),
        fresh().remove_provider_block(ctx, "EP-provider-a-deny", "EP-provider-a-pass"),
        fresh().activate(ctx),
        fresh().authenticate(password_context()),
    ]
    for result in results:
        assert isinstance(result.succeeded, bool)
        if not result.succeeded:
            assert result.error_class is not None
    listed = fresh().list_managed_rules(ctx)
    if not listed.succeeded:
        assert listed.error_class is not None


def test_huge_rule_name_is_validation_not_an_exception() -> None:
    """A caller's malformed rule name is refused, not raised."""
    wire = ScriptedWire([])
    name = "[" * 200000 + "]" * 200000
    result = adapter_with(wire).remove_provider_block(make_context(), name, name)
    assert result.error_class == "VALIDATION"
    assert wire.sent == []


def test_ca_bundle_with_non_ascii_text_is_validation() -> None:
    """A bundle the TLS library would choke on is refused before it gets there."""
    bundle = (
        "-----BEGIN CERTIFICATE-----\n" + chr(233) + "\n-----END CERTIFICATE-----\n"
    )
    adapter = PaloAltoPanosAdapter(resolver=fake_resolver)
    result = adapter.verify_status(make_context(ca_pem=bundle), block_payload())
    assert result.error_class == "VALIDATION"


def test_objects_that_carry_secrets_do_not_show_them_in_repr() -> None:
    """Settings, requests and contexts can be printed without a leak."""
    from palo_alto_panos import translate, xmlapi

    shown = [
        repr(translate.settings_from_context(make_context())),
        repr(translate.settings_from_context(password_context())),
        repr(xmlapi.keygen_request("ep-firewall-svc", FAKE_PASSWORD)),
    ]
    for text in shown:
        assert FAKE_API_KEY not in text
        assert FAKE_PASSWORD not in text


LONG_INTEGER = "1" + "0" * 5000


def test_answer_with_a_very_long_integer_is_vendor_error_after_the_undo() -> None:
    """Security item N2: an unreadable answer is VENDOR_ERROR, then undo runs.

    The rule create is answered 200 with a JSON body holding an integer of
    5001 digits, which Python refuses to convert. The pilot raised a plain
    ValueError out of the method and skipped the undo. Now the call ends with
    VENDOR_ERROR after deleting the rule (its fate is unknown) and the three
    objects it created.
    """
    long_body = WireResponse(
        200, {}, ('{"@status":"success","n":' + LONG_INTEGER + "}").encode("ascii")
    )
    steps: List[Step] = [rest_absent()] * 4 + [rest_done()] * 3 + [long_body]
    steps += [rest_done()] * 4
    wire = ScriptedWire(steps)
    result = adapter_with(wire).apply_block_rule(make_context(), block_payload())
    assert result.succeeded is False
    assert result.error_class == "VENDOR_ERROR"
    assert deleted(wire) == [RULE, SVC_OBJECT, DST_OBJECT, SRC_OBJECT]
    assert result.created_objects == []


def test_read_answer_with_a_very_long_integer_is_vendor_error() -> None:
    """Security item N2: the same answer on a read ends the call cleanly."""
    long_body = WireResponse(
        200, {}, ('{"@status":"success","n":' + LONG_INTEGER + "}").encode("ascii")
    )
    for call in ("health_check", "remove_block_rule", "activate"):
        wire = ScriptedWire([long_body], repeat_last=True)
        adapter = adapter_with(wire)
        if call == "remove_block_rule":
            result = adapter.remove_block_rule(make_context(), RULE)
        else:
            result = getattr(adapter, call)(make_context())
        assert result.succeeded is False
        assert result.error_class == "VENDOR_ERROR"


def test_huge_ttl_in_a_payload_built_in_python_is_validation() -> None:
    """Security finding F3: ttl_seconds of 5001 digits is VALIDATION, unsent."""
    wire = ScriptedWire([])
    result = adapter_with(wire).apply_block_rule(
        make_context(), block_payload(ttl_seconds=10**5000)
    )
    assert result.error_class == "VALIDATION"
    assert wire.sent == []


def test_huge_deadline_from_json_is_validation_for_every_method() -> None:
    """Security finding F3: a deadline too large for a float is VALIDATION."""
    data = json.loads(
        '{"vendor": "palo_alto_panos", "mgmt_url": "https://fw.lab.example",'
        ' "credentials": {"kind": "api_key", "api_key": "K"},'
        ' "ca_pem": "-----BEGIN CERTIFICATE-----\\nQQ==\\n-----END CERTIFICATE-----",'
        ' "vendor_options": {"rest_version": "v11.1", "commit_admin": "a"},'
        ' "deadline_seconds": 1' + "0" * 400 + "}"
    )
    ctx = Context.from_mapping(data)
    wire = ScriptedWire([])
    adapter = adapter_with(wire)
    for result in (adapter.health_check(ctx), adapter.activate(ctx)):
        assert result.error_class == "VALIDATION"
    adapter.close(ctx)
    assert wire.sent == []


def test_digit_string_rule_name_is_validation() -> None:
    """Security finding F3: a provider rule name of 5000 digits is VALIDATION."""
    wire = ScriptedWire([])
    result = adapter_with(wire).remove_provider_block(
        make_context(), "1" * 5000, "EP-provider-a-pass"
    )
    assert result.error_class == "VALIDATION"
    assert wire.sent == []


def test_unexpected_exception_is_vendor_error_without_its_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A.7 backstop: an exception inside a method becomes a result.

    The message of the exception is never copied into the result, because it
    may quote a secret; only its type name is.
    """

    def broken(*args: Any, **kwargs: Any) -> Any:
        """Raise the way a broken parser would."""
        raise RuntimeError(f"broken with {FAKE_API_KEY}")

    monkeypatch.setattr(translate_module, "plan_block", broken)
    result = adapter_with(ScriptedWire([])).apply_block_rule(
        make_context(), block_payload()
    )
    assert result.error_class == "VENDOR_ERROR"
    assert "RuntimeError" in (result.error_detail or "")
    assert FAKE_API_KEY not in json.dumps(result.to_dict())


def test_plain_text_role_refusal_is_permission_denied_without_renewal() -> None:
    """Section 1.5, VERIFIED form: HTTP 403, plain text, no status, no code.

    With a user and password, a missing privilege must not cost a key
    request: the answer is classified on its text and not renewed.
    """
    refusal = WireResponse(
        403, {}, b"API Error: Type [config] not authorized for user role."
    )
    wire = ScriptedWire([xml_answer(KEY_ANSWER), refusal])
    result = adapter_with(wire).verify_status(password_context(), block_payload())
    assert result.error_class == "PERMISSION_DENIED"
    assert result.retryable is False
    keygens = [t for t in wire.targets() if "type=keygen" in t[1]]
    assert len(keygens) == 1
