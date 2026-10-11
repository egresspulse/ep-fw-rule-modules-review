"""Security item S-N5: vendor codes and job ids are returned only as numbers.

The pilot returned `vendor_response.vendor_code` and `activation_id` as the
answer gave them: uncut, unredacted, whatever they held (50,000 characters,
an echoed key). A code is now returned only when it is a number of at most
9 digits (else None); a job id only when it is a number of at most 20 digits.
A commit answer whose job id is not a number was "accepted without a job
id"; a job-list entry whose id is not a number is skipped.
"""

from __future__ import annotations

import json

from fakefw import FakeFirewall, json_answer, xml_answer
from support import FAKE_API_KEY, adapter_with, block_payload, make_context

from palo_alto_panos import xmlapi

EMPTY_LIST = {"@status": "success", "result": {"@total-count": "0", "@count": "0"}}


def _listed(code: object) -> object:
    """Return the vendor code of a list answer that carries `code`."""
    fw = FakeFirewall()
    body = dict(EMPTY_LIST, **{"@code": code})
    fw.fail(
        lambda r: r.is_rest("GET", "Policies/SecurityRules"), json_answer(200, body)
    )
    result = adapter_with(fw).list_managed_rules(make_context())
    assert result.succeeded is True
    return result.vendor_response.vendor_code


def test_a_numeric_code_is_returned() -> None:
    """The documented success code stays."""
    assert _listed("19") == "19"


def test_a_long_or_textual_code_is_not_returned() -> None:
    """50,000 characters, an echoed key, a structure: None."""
    assert _listed("Z" * 50000) is None
    assert _listed("x " + FAKE_API_KEY) is None
    assert _listed({"k": [1] * 3000}) is None
    assert _listed("1" * 10) is None


def test_an_xml_code_attribute_holding_a_key_is_not_returned() -> None:
    """The XML `code` attribute goes through the same check."""
    fw = FakeFirewall()
    answer = xml_answer(
        f'<response status="error" code="{FAKE_API_KEY}"><msg>m</msg></response>'
    )
    fw.fail(lambda r: r.is_xml("op"), answer)
    result = adapter_with(fw).verify_status(make_context(), block_payload())
    assert result.succeeded is False
    assert result.vendor_response.vendor_code is None
    assert FAKE_API_KEY not in json.dumps(result.to_dict())


def test_a_commit_with_a_job_id_that_is_not_a_number_has_no_job() -> None:
    """S-N5: the id is not returned; the commit has no job id."""
    fw = FakeFirewall()
    answer = xml_answer(
        "<response status='success' code='19'><result><msg><line>queued</line>"
        "</msg><job>12-" + FAKE_API_KEY + "</job></result></response>"
    )
    fw.fail(lambda r: r.is_xml("commit"), answer)
    result = adapter_with(fw).apply_block_rule(make_context(), block_payload())
    assert result.succeeded is False
    assert "without a job id" in (result.error_detail or "")
    assert result.activation_id is None


def test_job_ids_are_numbers_or_none() -> None:
    """A commit answer's id and a job list entry's id."""
    commit = xmlapi.parse_answer(
        b"<response status='success'><result><job>" + b"7" * 21 + b"</job>"
        b"</result></response>"
    )
    assert xmlapi.extract_job_id(commit) is None
    ok = xmlapi.parse_answer(
        b"<response status='success'><result><job>42</job></result></response>"
    )
    assert xmlapi.extract_job_id(ok) == "42"
    jobs = xmlapi.parse_answer(
        b"<response status='success'><result>"
        b"<job><id>abc</id><status>ACT</status></job>"
        b"<job><id>5</id><status>FIN</status></job>"
        b"</result></response>"
    )
    assert [job.job_id for job in xmlapi.parse_jobs(jobs)] == ["5"]
