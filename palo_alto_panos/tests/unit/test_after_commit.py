"""Conformance C3: a failure after a commit says what stays.

(i) A commit accepted without a job id, and a job that finished with a
result that is neither success nor failure, are commits of unknown fate
(OD-COMMIT-UNKNOWN): VENDOR_ERROR, retryable, `retry_after_seconds` set, the
job id when known, and the names the commit was for. (ii) Any failure after
a commit was accepted names every rule and object of the call that stays
staged or in force, in `created_objects` and `error_detail`. A read-back
CONFLICT stays not retryable and `failed`.
"""

from __future__ import annotations

from fakefw import FakeFirewall, xml_answer
from support import (
    DST_OBJECT,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    adapter_with,
    block_payload,
    make_context,
)

PLANNED = [SRC_OBJECT, DST_OBJECT, SVC_OBJECT, RULE]


def test_commit_accepted_without_a_job_id_is_a_commit_of_unknown_fate() -> None:
    """C3 (i): retryable, dated, the staged names given."""
    fw = FakeFirewall()
    fw.fail(
        lambda r: r.is_xml("commit"),
        xml_answer("<response status='success' code='19'><result/></response>"),
    )
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class, result.retryable) == (
        False,
        "VENDOR_ERROR",
        True,
    )
    assert result.retry_after_seconds == 900
    assert sorted(result.created_objects) == sorted(PLANNED)
    assert "without a job id" in (result.error_detail or "")
    assert fw.candidate.rule(RULE) is not None


def test_job_with_an_unknown_result_is_a_commit_of_unknown_fate() -> None:
    """C3 (i): the job id is kept as `activation_id`."""
    fw = FakeFirewall()
    fw.job_result = "MAYBE"
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.succeeded, result.error_class, result.retryable) == (
        False,
        "VENDOR_ERROR",
        True,
    )
    assert result.retry_after_seconds == 900
    assert result.activation_id == "1"
    assert sorted(result.created_objects) == sorted(PLANNED)


def test_read_back_conflict_names_what_stays_and_is_not_retryable() -> None:
    """C3 (ii): after a commit, the CONFLICT names the call's rule and objects."""
    fw = FakeFirewall()
    other = xml_answer(
        "<response status='success'><result>"
        f"<entry name='{SRC_OBJECT}'><ip-netmask>10.9.9.9/32</ip-netmask></entry>"
        "</result></response>"
    )
    fw.fail(lambda r: r.is_xml("op", f"/address/entry[@name='{SRC_OBJECT}']"), other)
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert (result.state, result.error_class, result.retryable) == (
        "failed",
        "CONFLICT",
        False,
    )
    assert sorted(result.created_objects) == sorted(PLANNED)
    assert "stays staged or in force: " in (result.error_detail or "")
    assert RULE in (result.error_detail or "")
