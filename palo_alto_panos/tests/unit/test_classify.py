"""Unit tests for the error classification of Part 1, section 1.5 and A.7.

Every row of both tables has at least one case here. The answers are built
in the vendor's documented error shape; which HTTP status accompanies which
code is not verified (V1.7), so each case also shows that the class does not
depend on the status when the body carries a code.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import pytest

from palo_alto_panos import classify, contract
from palo_alto_panos.classify import classify_rest, classify_xml


def rest_body(
    code: int,
    message: str = "m",
    cause: Optional[int] = None,
    module: str = "panui_mgmt",
) -> Dict[str, Any]:
    """Build a REST error body in the documented shape."""
    body: Dict[str, Any] = {"code": code, "message": message}
    if cause is not None:
        causes = [{"code": cause, "module": module, "description": message}]
        body["details"] = [{"@type": "CauseInfo", "causes": causes}]
    return body


# --- the `retryable` column of A.7 -----------------------------------------


@pytest.mark.parametrize(
    ("error_class", "retryable"),
    [
        ("AUTH_FAILED", False),
        ("PERMISSION_DENIED", False),
        ("VALIDATION", False),
        ("CONFLICT", False),
        ("NOT_FOUND", False),
        ("LOCKED", True),
        ("RATE_LIMITED", True),
        ("QUOTA_EXCEEDED", False),
        ("TIMEOUT", True),
        ("UNREACHABLE", True),
        ("TLS", False),
        ("ACTIVATION_FAILED", True),
        ("ACTIVATION_BLOCKED", True),
        ("BLOCKED_BY_OTHER_ADMIN", True),
    ],
)
def test_retryable_column_of_the_error_class_table(
    error_class: str, retryable: bool
) -> None:
    """A.7: each class has the fixed `retryable` value of the table."""
    assert contract.is_retryable(error_class, 400) is retryable
    assert contract.is_retryable(error_class, 503) is retryable


def test_vendor_error_is_retryable_by_status_only() -> None:
    """A.7: VENDOR_ERROR is retryable for 5xx and for nothing else."""
    assert contract.is_retryable("VENDOR_ERROR", 500) is True
    assert contract.is_retryable("VENDOR_ERROR", 503) is True
    assert contract.is_retryable("VENDOR_ERROR", 499) is False
    assert contract.is_retryable("VENDOR_ERROR", 302) is False
    assert contract.is_retryable("VENDOR_ERROR", None) is False


def test_unknown_class_is_not_retryable() -> None:
    """A class outside the table is never retried."""
    assert contract.is_retryable("SOMETHING_ELSE", 500) is False


# --- section 1.5, REST rows -------------------------------------------------


@pytest.mark.parametrize(
    ("code", "cause", "expected"),
    [
        (16, None, "AUTH_FAILED"),
        (7, None, "PERMISSION_DENIED"),
        (3, None, "VALIDATION"),
        (3, 12, "VALIDATION"),
        (3, 17, "VALIDATION"),
        (3, 18, "VALIDATION"),
        (5, None, "NOT_FOUND"),
        (5, 7, "NOT_FOUND"),
        (5, 13, "NOT_FOUND"),
        (3, 7, "NOT_FOUND"),
        (3, 13, "NOT_FOUND"),
        (6, None, "CONFLICT"),
        (6, 8, "CONFLICT"),
        (3, 8, "CONFLICT"),
        (10, None, "LOCKED"),
        (8, None, "QUOTA_EXCEEDED"),
        (4, None, "TIMEOUT"),
        (2, None, "VENDOR_ERROR"),
        (13, None, "VENDOR_ERROR"),
        (14, None, "VENDOR_ERROR"),
        (15, None, "VENDOR_ERROR"),
        (1, None, "VENDOR_ERROR"),
        (9, None, "VENDOR_ERROR"),
        (11, None, "VENDOR_ERROR"),
        (12, None, "VENDOR_ERROR"),
        (99, None, "VENDOR_ERROR"),
        (99, 12, "VENDOR_ERROR"),
        (99, 13, "VENDOR_ERROR"),
        (99, 16, "VENDOR_ERROR"),
        (9, 7, "VENDOR_ERROR"),
        (5, 8, "NOT_FOUND"),
        (6, 7, "CONFLICT"),
    ],
)
def test_rest_error_code_rows(code: int, cause: Optional[int], expected: str) -> None:
    """Section 1.5: the REST code and the module cause decide the class."""
    for status in (200, 400, 500):
        verdict = classify_rest(status, rest_body(code, cause=cause))
        assert verdict.ok is False
        assert verdict.error_class == expected
        assert verdict.vendor_code == str(code)


def test_rest_class_does_not_follow_the_http_status() -> None:
    """Section 1.5: a 500 with code 3 is VALIDATION, not a server fault."""
    verdict = classify_rest(500, rest_body(3))
    assert verdict.error_class == "VALIDATION"
    assert verdict.retryable is False


def test_vendor_error_retryable_follows_the_status() -> None:
    """A.7: an internal error is retryable only with a 5xx status."""
    assert classify_rest(500, rest_body(13)).retryable is True
    assert classify_rest(400, rest_body(13)).retryable is False


def test_cause_of_another_module_is_not_read_as_the_documented_table() -> None:
    """The vendor's own example: cause 7 from `panui_restapi` is a bad request."""
    body = rest_body(3, "Missing Query Parameter: name", 7, module="panui_restapi")
    verdict = classify_rest(400, body)
    assert verdict.error_class == "VALIDATION"
    assert verdict.cause_codes == ()


def test_vendor_example_of_a_missing_referenced_object() -> None:
    """The vendor's published "Invalid Object" answer is VALIDATION."""
    verdict = classify_rest(400, rest_body(3, "Invalid Object", 12))
    assert verdict.error_class == "VALIDATION"
    assert verdict.cause_codes == (12,)
    assert "Invalid Object" in verdict.detail


def test_vendor_example_of_a_refused_account_is_permission_denied() -> None:
    """The knowledge base example: REST code 7 with a `panui_auth` cause."""
    body = rest_body(7, "Unauthorized", 5, module="panui_auth")
    verdict = classify_rest(403, body)
    assert verdict.error_class == "PERMISSION_DENIED"
    assert verdict.stale_key is False


def test_rest_code_16_marks_the_key_as_possibly_stale() -> None:
    """A.4.2: only an authentication refusal asks for a renewal."""
    assert classify_rest(401, rest_body(16)).stale_key is True
    assert classify_rest(403, rest_body(7)).stale_key is False


@pytest.mark.parametrize(
    "message",
    [
        "Other administrators are holding device-wide commit locks.",
        "Configuration is locked by admin2",
        "config lock held by another administrator",
    ],
)
def test_lock_text_is_locked_whatever_the_code(message: str) -> None:
    """Section 1.5: a lock held by another administrator is LOCKED."""
    for code in (3, 7, 13):
        verdict = classify_rest(400, rest_body(code, message))
        assert verdict.error_class == "LOCKED"
        assert verdict.retryable is True


def test_authentication_refusal_wins_over_lock_text() -> None:
    """A refused key is reported as such even if the text mentions a lock."""
    verdict = classify_rest(401, rest_body(16, "commit lock"))
    assert verdict.error_class == "AUTH_FAILED"


def test_rest_success_needs_both_a_2xx_status_and_a_success_body() -> None:
    """Only the documented success shape with a 2xx status is success."""
    body = {"@status": "success", "@code": "20", "msg": "command succeeded"}
    verdict = classify_rest(200, body)
    assert verdict.ok is True
    assert verdict.vendor_code == "20"
    assert classify_rest(500, body).ok is False
    assert classify_rest(200, {"@status": "error"}).ok is False
    assert classify_rest(200, {"unexpected": True}).error_class == "VENDOR_ERROR"


@pytest.mark.parametrize(
    ("status", "expected", "retryable"),
    [
        (401, "AUTH_FAILED", False),
        (403, "PERMISSION_DENIED", False),
        (429, "RATE_LIMITED", True),
        (301, "VENDOR_ERROR", False),
        (302, "VENDOR_ERROR", False),
        (404, "VENDOR_ERROR", False),
        (200, "VENDOR_ERROR", False),
        (500, "VENDOR_ERROR", True),
        (503, "VENDOR_ERROR", True),
    ],
)
def test_answer_without_a_code_falls_back_to_the_status(
    status: int, expected: str, retryable: bool
) -> None:
    """An HTML error page or an empty body is classified by status.

    A bare 404 is VENDOR_ERROR on purpose: a wrong path must never read as
    "the rule is absent". A 3xx is VENDOR_ERROR and not retryable (A.2.13).
    """
    for body in (None, "<html></html>", []):
        verdict = classify_rest(status, body)
        assert verdict.error_class == expected
        assert verdict.retryable is retryable


def test_numeric_strings_are_read_as_codes_and_booleans_are_not() -> None:
    """A code sent as a string still counts; `true` is not the code 1."""
    assert classify_rest(400, {"code": "5", "message": "x"}).error_class == "NOT_FOUND"
    assert classify_rest(400, {"code": True}).error_class == "VENDOR_ERROR"
    assert classify_rest(400, {"code": "five"}).error_class == "VENDOR_ERROR"


def test_malformed_details_are_ignored_without_an_exception() -> None:
    """Defensive: details of an unexpected shape do not break classification."""
    for details in ("text", [None], [{"causes": "x"}], [{"causes": [None, {}]}]):
        body = {"code": 3, "message": "bad", "details": details}
        assert classify_rest(400, body).error_class == "VALIDATION"


# --- section 1.5, XML rows --------------------------------------------------


@pytest.mark.parametrize(
    ("code", "expected", "stale"),
    [
        ("16", "AUTH_FAILED", True),
        ("22", "AUTH_FAILED", True),
        ("12", "VALIDATION", False),
        ("17", "VALIDATION", False),
        ("18", "VALIDATION", False),
        ("7", "NOT_FOUND", False),
        ("13", "NOT_FOUND", False),
        ("8", "CONFLICT", False),
        ("1", "VENDOR_ERROR", False),
        ("6", "VENDOR_ERROR", False),
        ("10", "VENDOR_ERROR", False),
        ("14", "VENDOR_ERROR", False),
        ("21", "VENDOR_ERROR", False),
        ("400", "VENDOR_ERROR", False),
    ],
)
def test_xml_error_code_rows(code: str, expected: str, stale: bool) -> None:
    """Section 1.5: the XML API codes map as the table says."""
    verdict = classify_xml(200, "error", code, "some text")
    assert verdict.ok is False
    assert verdict.error_class == expected
    assert verdict.stale_key is stale
    assert verdict.vendor_code == code


def test_xml_403_with_the_role_refusal_text_is_permission_denied() -> None:
    """Section 1.5, VERIFIED text: a missing privilege; no renewal.

    The pilot added `stale_key`, so a missing privilege cost a key request.
    """
    text = "API Error: Type [config] not authorized for user role."
    for status, code in ((403, "403"), (403, None), (200, "403")):
        verdict = classify_xml(status, "error", code, text)
        assert verdict.error_class == "PERMISSION_DENIED"
        assert verdict.retryable is False
        assert verdict.stale_key is False
    plain = classify_xml(403, None, None, text)
    assert plain.error_class == "PERMISSION_DENIED"


def test_xml_403_with_any_other_text_is_vendor_error() -> None:
    """OD-ERRTABLE, section 1.5: an XML 403 matching neither text."""
    for status, code in ((403, "403"), (403, None), (200, "403")):
        verdict = classify_xml(status, "error", code, "Unauthorized request")
        assert verdict.error_class == "VENDOR_ERROR"
        assert verdict.stale_key is False


def test_unnamed_rest_code_ignores_its_causes() -> None:
    """OD-ERRTABLE: the top-level code decides; causes refine code 3 only.

    The pilot read a `panui_mgmt` cause 7 under an unnamed code as
    NOT_FOUND, which could report a failed request as an absent rule.
    """
    body = {
        "code": 9,
        "message": "Failed precondition",
        "details": [{"causes": [{"code": 7, "module": "panui_mgmt"}]}],
    }
    assert classify_rest(400, body).error_class == "VENDOR_ERROR"


def test_xml_403_with_a_credential_text_is_auth_failed() -> None:
    """Assumed marker: "Invalid Credential" names a refused key."""
    verdict = classify_xml(403, "error", "403", "Invalid Credential")
    assert verdict.error_class == "AUTH_FAILED"
    assert verdict.stale_key is True


def test_key_refused_at_keygen_is_auth_failed_and_never_renewed() -> None:
    """Section 1.5: every refusal of the key request is AUTH_FAILED."""
    for status, code in ((403, "403"), (200, None), (401, None), (500, "13")):
        verdict = classify_xml(status, "error", code, "x", at_keygen=True)
        assert verdict.error_class == "AUTH_FAILED"
        assert verdict.stale_key is False
        assert verdict.retryable is False


def test_xml_lock_text_is_locked() -> None:
    """Section 1.5: a commit refused for a lock is LOCKED and retryable."""
    text = "Other administrators are holding device-wide commit locks."
    verdict = classify_xml(200, "error", None, text)
    assert verdict.error_class == "LOCKED"
    assert verdict.retryable is True


def test_xml_success_and_unparsed_answers() -> None:
    """Success needs a 2xx; an answer that was not XML follows its status."""
    assert classify_xml(200, "success", "19", "").ok is True
    assert classify_xml(500, "success", "19", "").ok is False
    assert classify_xml(200, None, None, "refused").error_class == "VENDOR_ERROR"
    assert classify_xml(401, None, None, "").error_class == "AUTH_FAILED"
    assert classify_xml(429, None, None, "").error_class == "RATE_LIMITED"
    assert classify_xml(502, None, None, "").retryable is True
    assert classify_xml(200, "error", None, "").error_class == "VENDOR_ERROR"
    assert "status" in classify_xml(200, "error", None, "").detail


# --- transport rows and the commit job ---------------------------------------


@pytest.mark.parametrize(
    ("kind", "expected", "retryable"),
    [
        ("timeout", "TIMEOUT", True),
        ("deadline", "TIMEOUT", True),
        ("unreachable", "UNREACHABLE", True),
        ("tls", "TLS", False),
        ("something-new", "UNREACHABLE", True),
    ],
)
def test_requests_without_an_answer(kind: str, expected: str, retryable: bool) -> None:
    """Section 1.5: no answer, refused connection and a bad certificate."""
    verdict = classify.classify_failure(kind, "detail")
    assert verdict.error_class == expected
    assert verdict.retryable is retryable
    assert verdict.detail == "detail"


@pytest.mark.parametrize(
    ("status", "result", "expected"),
    [
        ("ACT", "PEND", "running"),
        ("PEND", None, "running"),
        (None, None, "running"),
        ("FIN", "OK", "ok"),
        ("FIN", "FAIL", "failed"),
        ("FIN", "PEND", "unknown"),
        ("FIN", None, "unknown"),
    ],
)
def test_commit_job_outcomes(
    status: Optional[str], result: Optional[str], expected: str
) -> None:
    """V1.6 (assumed values): only FIN with OK counts as a finished success."""
    assert classify.classify_job(status, result) == expected


def test_failed_commit_job_is_activation_failed() -> None:
    """Section 1.5: a job that finished with a failure is ACTIVATION_FAILED."""
    verdict = classify.activation_failed("commit job 5 failed")
    assert verdict.error_class == "ACTIVATION_FAILED"
    assert verdict.retryable is True
