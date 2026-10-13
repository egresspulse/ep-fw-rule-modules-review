"""Regression tests of the round-3 review (reviews/round-3-review.md).

Each test names the finding it closes. Every one failed on the code of
4ae1386 and passes with the fixes of the review.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest
from fakefw import (
    ADMIN,
    BLOCKED_ADVICE,
    BLOCKED_HEADER,
    OTHER_ADMIN,
    FakeFirewall,
    allow_rule,
    no_answer,
)
from support import (
    DST_OBJECT,
    FAKE_API_KEY,
    FAKE_USER,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    adapter_with,
    block_payload,
    json_answer,
    make_context,
    xml_answer,
)

from palo_alto_panos import Context
from palo_alto_panos.classify import classify_xml, parse_blocked_commit

FULL_COMMIT = "<commit></commit>"
OWN = [RULE, SRC_OBJECT, DST_OBJECT, SVC_OBJECT]


def context(**options: Any) -> Context:
    """Return the test context with these vendor options added."""
    vendor_options: Dict[str, Any] = {
        "rest_version": "v11.1",
        "commit_admin": FAKE_USER,
    }
    vendor_options.update(options)
    return make_context(vendor_options=vendor_options)


CONSENT = {
    "blocked_commit_policy": "full_commit_with_consent",
    "blocked_commit_consent": True,
}


def stage(fw: FakeFirewall, *names: str, admin: str = OTHER_ADMIN) -> None:
    """Stage disabled rules of these names as another administrator."""

    def change(config: Any) -> None:
        """Append the rules."""
        for name in names:
            config.rules.append(allow_rule(name, action="deny", disabled="yes"))

    fw.stage_as(admin, change)


def blocked_answer(*lines: str) -> Any:
    """Build a code-13 answer with these lines between header and advice."""
    body = "".join(
        f"<line>{line}</line>" for line in (BLOCKED_HEADER, *lines, BLOCKED_ADVICE)
    )
    return xml_answer(
        f"<response status='error' code='13'><msg>{body}</msg></response>"
    )


def partial_commit(request: Any) -> bool:
    """Match the module's partial commit."""
    return bool(request.is_xml("commit", "<partial>"))


def full_commit(request: Any) -> bool:
    """Match a full commit."""
    return bool(request.is_xml("commit", FULL_COMMIT))


def full_commits(fw: FakeFirewall) -> int:
    """Return how many full commits the firewall received."""
    return sum(1 for r in fw.received if full_commit(r))


# --- S1: committed_for_others is redacted and bounded ------------------------


def test_s1_a_secret_named_as_administrator_never_reaches_the_result() -> None:
    """S1: an administrator name that is the API key is redacted."""
    fw = FakeFirewall()
    stage(fw, "change-of-admin2")
    line = f"change-of-admin2 modified by {FAKE_API_KEY} in vsys vsys1 rulebase x"
    fw.fail(partial_commit, blocked_answer(line), times=1)
    result = adapter_with(fw).apply_block_rule(context(**CONSENT), block_payload())
    assert result.state == "enforced"
    assert result.committed_for_others is not None
    assert FAKE_API_KEY not in json.dumps(result.to_dict())


def test_s1_an_oversized_administrator_name_withholds_the_full_commit() -> None:
    """S1: a name longer than an administrator name leaves the line unread."""
    fw = FakeFirewall()
    stage(fw, "change-of-admin2")
    line = "change-of-admin2 modified by " + "A" * 200_000 + " in vsys vsys1 x"
    fw.fail(partial_commit, blocked_answer(line), times=1)
    result = adapter_with(fw).apply_block_rule(context(**CONSENT), block_payload())
    assert (result.state, result.error_class) == ("failed", "BLOCKED_BY_OTHER_ADMIN")
    assert full_commits(fw) == 0
    assert result.committed_for_others is None
    assert result.may_include_unlisted is None
    assert len(result.error_detail or "") <= 1024


# --- S2: a rule name cannot hide or misname the administrator -----------------


@pytest.mark.parametrize(
    "name", ["To proceed with the operation", "x modified by bob in z"]
)
def test_s2_a_hostile_rule_name_names_the_real_administrator(name: str) -> None:
    """S2: the device's own suffix decides who is named."""
    fw = FakeFirewall()
    stage(fw, name)
    result = adapter_with(fw).apply_block_rule(context(**CONSENT), block_payload())
    assert result.state == "enforced"
    assert result.committed_for_others == [OTHER_ADMIN]
    assert result.may_include_unlisted is True


# --- S3 / C2: no full commit for a list that cannot be read whole --------------


@pytest.mark.parametrize(
    "lines",
    [("change-of-admin2 edited by admin2",), ()],
    ids=["unparsed", "empty"],
)
def test_s3_c2_an_unreadable_list_withholds_the_full_commit(lines: Any) -> None:
    """S3, C2: no full commit; undo_and_retry; the detail says why."""
    fw = FakeFirewall()
    stage(fw, "change-of-admin2")
    fw.fail(partial_commit, blocked_answer(*lines), times=1)
    result = adapter_with(fw).apply_block_rule(context(**CONSENT), block_payload())
    assert (result.state, result.error_class) == ("failed", "BLOCKED_BY_OTHER_ADMIN")
    assert full_commits(fw) == 0
    assert "the full commit is withheld" in (result.error_detail or "")
    assert fw.running.rule("change-of-admin2") is None
    assert fw.candidate.rule(RULE) is None


# --- S4 / C5: the policy text survives the cut -----------------------------------


BUSY = [f"allow-app-tier-to-db-{n:02d}" for n in range(20)]


@pytest.mark.parametrize(
    ("options", "marker", "state"),
    [
        ({"blocked_commit_policy": "keep_staged"}, "keep_staged", "staged"),
        (
            {"blocked_commit_policy": "full_commit_with_consent"},
            "without vendor_options.blocked_commit_consent true behaves as "
            "undo_and_retry",
            "failed",
        ),
        ({}, "blocked_commit_policy undo_and_retry", "failed"),
    ],
)
def test_s4_c5_the_policy_outcome_survives_a_long_list(
    options: Dict[str, Any], marker: str, state: str
) -> None:
    """S4, C5: twenty listed changes do not push the policy text out."""
    fw = FakeFirewall()
    stage(fw, *BUSY)
    result = adapter_with(fw).apply_block_rule(context(**options), block_payload())
    detail = result.error_detail or ""
    assert result.state == state
    assert len(detail) <= 1024
    assert marker in detail


def test_s4_c5_what_was_not_undone_survives_a_long_list() -> None:
    """S4, C5, OD-UNDO-BUDGET: the names left behind stay in the detail."""
    fw = FakeFirewall()
    stage(fw, *BUSY)
    fw.fail(lambda r: r.method == "DELETE", json_answer(500, {"code": 2}))
    result = adapter_with(fw).apply_block_rule(context(), block_payload())
    detail = result.error_detail or ""
    assert len(detail) <= 1024
    assert "not undone:" in detail
    assert RULE in detail


# --- S5: no repr spelling of a secret -------------------------------------------


@pytest.mark.parametrize(
    "password",
    ["Ab'c\"DefSecret-1234", "pass\xa0wordSecret-5678", "pass\x7fwordSecret-9012"],
    ids=["quotes", "nbsp", "del"],
)
def test_s5_a_password_echoed_as_a_rule_name_is_redacted(password: str) -> None:
    """S5: the rule name is written as it came, so redaction sees it."""
    fw = FakeFirewall()
    fw.passwords[ADMIN] = password
    stage(fw, password)
    credentials = {"kind": "user_password", "username": ADMIN, "password": password}
    ctx = make_context(
        credentials=credentials, vendor_options={"rest_version": "v11.1"}
    )
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    detail = result.error_detail or ""
    pieces = [password[i : i + 8] for i in range(len(password) - 7)]
    assert [piece for piece in pieces if piece in detail] == []
    assert repr(password)[1:-1] not in detail


# --- S6 / C3: committed_for_others at the ends of the full commit ---------------


def test_s6_c3_a_full_commit_of_unknown_fate_names_the_administrators() -> None:
    """S6a, C3: no answer to the full commit: the others are named."""
    fw = FakeFirewall()
    stage(fw, "change-of-admin2")
    fw.fail(full_commit, no_answer(), times=1)
    result = adapter_with(fw).apply_block_rule(context(**CONSENT), block_payload())
    assert result.retry_after_seconds is not None
    assert result.committed_for_others == [OTHER_ADMIN]
    assert result.may_include_unlisted is True
    assert f"may also have committed the changes of: {OTHER_ADMIN}" in (
        result.error_detail or ""
    )


def test_s6_a_full_commit_with_nothing_to_commit_names_nobody() -> None:
    """S6b: "There are no changes to commit." took nobody's changes along."""
    fw = FakeFirewall()
    stage(fw, "change-of-admin2")
    nothing = xml_answer(
        "<response status='success' code='19'>"
        "<msg>There are no changes to commit.</msg></response>"
    )
    fw.fail(full_commit, nothing, times=1)
    result = adapter_with(fw).apply_block_rule(context(**CONSENT), block_payload())
    assert result.committed_for_others is None
    assert result.may_include_unlisted is None


# --- S8: what an earlier call left staged is named --------------------------------


def test_s8_a_change_left_staged_by_an_earlier_call_is_named() -> None:
    """S8: keep_staged, then the default policy: the leftovers are named."""
    fw = FakeFirewall()
    stage(fw, "change-of-admin2")
    adapter = adapter_with(fw)
    first = adapter.apply_block_rule(
        context(blocked_commit_policy="keep_staged"), block_payload()
    )
    assert first.state == "staged"
    second = adapter.apply_block_rule(context(), block_payload())
    assert (second.state, second.error_class) == ("failed", "BLOCKED_BY_OTHER_ADMIN")
    detail = second.error_detail or ""
    assert "taken back" not in detail
    assert "staged before this call and left staged" in detail
    assert set(OWN) <= set(second.created_objects)
    assert fw.candidate.rule(RULE) is not None


# --- S9: a refused full commit is reported as such -------------------------------


def test_s9_a_refused_full_commit_is_not_reported_as_missing_consent() -> None:
    """S9: the detail names the full commit and does not deny consent."""
    fw = FakeFirewall()
    stage(fw, "change-of-admin2")
    line = "change-of-admin2 modified by admin2 in vsys vsys1 rulebase security rules"
    fw.fail(full_commit, blocked_answer(line), times=1)
    result = adapter_with(fw).apply_block_rule(context(**CONSENT), block_payload())
    detail = result.error_detail or ""
    assert result.error_class == "BLOCKED_BY_OTHER_ADMIN"
    assert detail.startswith("full commit:")
    assert "without vendor_options.blocked_commit_consent" not in detail
    assert "the full commit was refused too" in detail
    assert result.committed_for_others is None
    assert result.may_include_unlisted is None


# --- C4: a lock word in a listed rule name ----------------------------------------


LOCK_WORDS: List[str] = ["test-commit-lock-rule", "allow-config-lock-svc"]


@pytest.mark.parametrize("name", LOCK_WORDS)
def test_c4_a_lock_word_in_a_rule_name_stays_blocked(name: str) -> None:
    """C4: code 13 with the blocked text is the class, whatever it lists."""
    text = (
        f"{BLOCKED_HEADER}; {name} modified by admin2 in vsys vsys1 rulebase "
        f"security rules; {BLOCKED_ADVICE}"
    )
    verdict = classify_xml(200, "error", "13", text)
    assert verdict.error_class == "BLOCKED_BY_OTHER_ADMIN"
    blocked = parse_blocked_commit("13", text)
    assert blocked is not None and blocked.administrators == ("admin2",)
    fw = FakeFirewall()
    stage(fw, name)
    ctx = context(blocked_commit_policy="keep_staged")
    result = adapter_with(fw).apply_block_rule(ctx, block_payload())
    assert (result.state, result.error_class) == ("staged", "BLOCKED_BY_OTHER_ADMIN")


# --- C6: P8 keep_staged, then the other administrator commits ---------------------


def test_c6_keep_staged_then_the_other_administrator_commits() -> None:
    """C6, P8: the other administrator commits through the fake's commit path.

    In the fake's model the other administrator's own partial commit is
    refused while the module's change is staged (not verified on a device);
    a commit that selects all administrators takes the module's change
    along, and the same call with activate true then reads it in force.
    """
    fw = FakeFirewall()
    stage(fw, "change-of-admin2")
    adapter = adapter_with(fw)
    ctx = context(blocked_commit_policy="keep_staged")
    assert adapter.apply_block_rule(ctx, block_payload()).state == "staged"
    member = f"<commit><partial><admin><member>{OTHER_ADMIN}</member></admin>"
    refused = fw._commit(OTHER_ADMIN, member + "</partial></commit>")
    assert isinstance(refused, type(xml_answer("")))
    assert b"code='13'" in refused.body
    accepted = fw._commit(OTHER_ADMIN, FULL_COMMIT)
    job = parse_job_id(accepted.body)
    fw._finish(fw.jobs[job])
    assert fw.running.rule("change-of-admin2") is not None
    again = adapter.apply_block_rule(ctx, block_payload())
    assert (again.succeeded, again.state) == (True, "enforced")


def parse_job_id(body: bytes) -> str:
    """Return the job id of a commit answer of the fake."""
    text = body.decode("ascii")
    return text.split("<job>", 1)[1].split("</job>", 1)[0]
