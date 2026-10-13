"""Conformance R2-C5 (A.9): nine changes to the module that no test noticed.

Each test fails when its mutation is applied and passes on the module:

(a1..a4) the four places that give a step the whole deadline back, after
the forward steps used theirs up to the share kept for the undo: the undo
itself, the read-back after a commit, the proof of activate(), and the
naming of a failed batch;
(b) the placement check after the move;
(c) the absence check of `_in_force` (D4 for a provider block whose exempt
list became empty);
(d) a success answer without a rulebase node;
(e1) the destination check of a pass rule's pairing;
(e2) a nested entry inside a rule entry of the rulebase node.
"""

from __future__ import annotations

from typing import Any, Callable

from fakefw import (
    ADMIN,
    LOCK_MESSAGE,
    OTHER_ADMIN,
    FakeFirewall,
    Request,
    allow_rule,
    rest_error,
    xml_answer,
)
from support import (
    RULE,
    FakeClock,
    ScriptedWire,
    adapter_with,
    block_payload,
    make_context,
    provider_payload,
)
from synthetic import provider_in_force

from palo_alto_panos import translate, xmlapi
from palo_alto_panos.transport import WireOutcome

# adapter_with gives a 25 s deadline; 20 percent (5 s) is kept for the undo.
PAST_THE_FORWARD_BUDGET = 21.0
PASS = "EP-provider-a-pass"
NO_SUCH_NODE = (
    '<response status="error"><msg><line>No such node</line></msg></response>'
)


def _late(
    fw: FakeFirewall, clock: FakeClock, answer: Callable[[Request], WireOutcome]
) -> Callable[[Request], WireOutcome]:
    """Give an answer, then let the forward budget run out."""

    def late(request: Request) -> WireOutcome:
        """Answer, then move the clock past the forward budget."""
        outcome = answer(request)
        clock.now += PAST_THE_FORWARD_BUDGET
        return outcome

    return late


def test_a1_the_undo_runs_after_the_forward_budget_is_spent() -> None:
    """(a1): the rule create fails late; the objects are still deleted."""
    clock = FakeClock()
    fw = FakeFirewall(clock=clock)
    refused = rest_error(13, "Internal Error", status=400)
    fw.fail(
        lambda r: r.method == "POST" and f"name={RULE}" in r.url,
        _late(fw, clock, lambda request: refused),
    )
    result = adapter_with(fw, clock).apply_block_rule(make_context(), block_payload())
    assert result.succeeded is False
    assert fw.candidate.addresses == {} and fw.candidate.services == {}
    assert result.created_objects == []


def test_a2_the_read_back_runs_after_the_forward_budget_is_spent() -> None:
    """(a2): the job ends late; the read-back still proves the rule."""
    clock = FakeClock()
    fw = FakeFirewall(clock=clock)
    fw.job_polls = 0
    fw.fail(lambda r: r.is_xml("op", "<show><jobs><id>"), _late(fw, clock, fw._answer))
    result = adapter_with(fw, clock).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.state) == (True, "enforced")


def test_a3_the_batch_proof_runs_after_the_forward_budget_is_spent() -> None:
    """(a3): activate()'s job ends late; the proof still runs."""
    clock = FakeClock()
    fw = FakeFirewall(clock=clock)
    staged = adapter_with(fw, clock).apply_block_rule(
        make_context(), block_payload(activate=False)
    )
    assert staged.state == "staged"
    fw.job_polls = 0
    fw.fail(lambda r: r.is_xml("op", "<show><jobs><id>"), _late(fw, clock, fw._answer))
    result = adapter_with(fw, clock).activate(make_context())
    assert (result.succeeded, result.state) == (True, "enforced")


def test_a4_a_failed_batch_is_named_after_the_forward_budget_is_spent() -> None:
    """(a4): the commit is refused late; the rules in force are still read."""
    clock = FakeClock()
    fw = FakeFirewall(clock=clock)
    staged = adapter_with(fw, clock).apply_block_rule(
        make_context(), block_payload(activate=False)
    )
    assert staged.state == "staged"
    locked = xml_answer(
        f"<response status='error'><msg><line>{LOCK_MESSAGE}</line></msg></response>"
    )
    fw.fail(lambda r: r.is_xml("commit"), _late(fw, clock, lambda request: locked))
    result = adapter_with(fw, clock).activate(make_context())
    assert result.error_class == "LOCKED"
    assert "staged and not in force" in (result.error_detail or "")
    assert RULE in result.created_objects


def test_b_a_move_that_leaves_the_rule_elsewhere_is_conflict() -> None:
    """(b): the move answers success, the rule stays at the bottom."""
    fw = FakeFirewall()
    fw.add_running_rule(allow_rule("other-zone", **{"from": {"member": ["dmz"]}}))
    fw.fail(lambda r: ":move" in r.path, lambda request: fw._done())
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "CONFLICT")
    assert "after the move" in (result.error_detail or "")
    assert fw.candidate.rule(RULE) is None
    assert fw.candidate.addresses == {} and fw.commits() == []


def test_c_a_pass_rule_still_in_force_is_committed_away() -> None:
    """(c), D4: exempt list emptied; the pass rule's deletion is staged only."""
    fw = FakeFirewall()
    provider_in_force(fw)

    def drop_pass(config: Any) -> None:
        """Delete the pass rule in the candidate, uncommitted."""
        config.rules.remove(config.rule(PASS))

    fw.stage_as(ADMIN, drop_pass)
    result = adapter_with(fw).apply_provider_block(make_context(), provider_payload([]))
    assert (result.succeeded, result.state) == (True, "enforced")
    assert len(fw.commits()) == 1
    assert fw.running.rule(PASS) is None
    assert OTHER_ADMIN not in str(fw.commits())


def test_d_a_success_answer_without_a_rulebase_node_is_never_absent() -> None:
    """(d), V1.16: "No such node" for the rule, then a node answer of nothing."""
    empty = xml_answer("<response status='success'><result/></response>")
    candidate_absent = rest_error(5, "Object Not Present", 7, status=404)
    wire = ScriptedWire([xml_answer(NO_SUCH_NODE), empty, candidate_absent])
    result = adapter_with(wire).verify_status(make_context(), block_payload())
    assert (result.succeeded, result.error_class) == (False, "VENDOR_ERROR")
    assert result.state != "absent"


def _view(name: str, action: str, sources: str, destination: str) -> Any:
    """A rule view with one source and one destination member."""
    return translate.rule_view(
        {
            "@name": name,
            "source": {"member": [sources]},
            "destination": {"member": [destination]},
            "service": {"member": ["EP-svc"]},
            "action": action,
        }
    )


def test_e1_pass_and_deny_with_other_destinations_are_not_paired() -> None:
    """(e1), A.4.7: the destinations must be the deny rule's."""
    deny = _view("EP-d", "drop", "any", "EP-dst-a")
    same = _view("EP-p", "allow", "EP-src", "EP-dst-a")
    other = _view("EP-p", "allow", "EP-src", "EP-dst-b")
    assert translate.pairs_as_pass_rule(same, deny) is True
    assert translate.pairs_as_pass_rule(other, deny) is False


def test_e2_a_nested_entry_inside_a_rule_is_not_a_rule() -> None:
    """(e2): only the direct entry children of the rulebase node are rules."""
    answer = xmlapi.parse_answer(
        b"<response status='success'><result><rules>"
        b"<entry name='a'><target><devices><entry name='nested'/></devices>"
        b"</target></entry><entry name='b'/></rules></result></response>"
    )
    rules = xmlapi.parse_rules_node(answer)
    assert rules is not None
    assert [rule.name for rule in rules] == ["a", "b"]
