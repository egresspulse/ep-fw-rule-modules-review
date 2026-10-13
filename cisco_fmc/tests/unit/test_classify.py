"""The error table of Part 2, section 2.5, as `classify` reads it."""

from __future__ import annotations

from typing import Any, Optional

import pytest

from cisco_fmc import contract
from cisco_fmc.classify import (
    TASK_FAILED,
    TASK_OK,
    TASK_RUNNING,
    classify,
    classify_failure,
    classify_task,
    error_description,
)


def body(text: str) -> Any:
    """Build an error body of the documented shape."""
    return {"error": {"category": "FRAMEWORK", "messages": [{"description": text}]}}


@pytest.mark.parametrize(
    ("status", "expected", "retryable"),
    [
        (401, "AUTH_FAILED", False),
        (403, "PERMISSION_DENIED", False),
        (400, "VALIDATION", False),
        (422, "VALIDATION", False),
        (404, "VENDOR_ERROR", False),
        (405, "VENDOR_ERROR", False),
        (409, "VENDOR_ERROR", False),
        (429, "RATE_LIMITED", True),
        (500, "VENDOR_ERROR", True),
        (503, "VENDOR_ERROR", True),
        (302, "VENDOR_ERROR", False),
    ],
)
def test_status_rows(status: int, expected: str, retryable: bool) -> None:
    """Each row of the table; the status decides, there is no vendor code."""
    verdict = classify(status, body("x"))
    assert (verdict.error_class, verdict.retryable) == (expected, retryable)
    assert verdict.vendor_code is None


def test_success_is_any_2xx() -> None:
    """200, 201, 202 and 204 are success."""
    for status in (200, 201, 202, 204):
        assert classify(status, None).ok


def test_401_marks_the_token_stale() -> None:
    """A.4.2: a 401 may be cured by a new token."""
    assert classify(401, None).stale_token is True
    assert classify(403, None).stale_token is False


@pytest.mark.parametrize(
    ("text", "duplicate", "in_use"),
    [
        ("Object with name X already exists.", True, False),
        ("The object is being used and cannot be deleted.", False, True),
        ("Action is mandatory to be specified.", False, False),
    ],
)
def test_marked_texts(text: str, duplicate: bool, in_use: bool) -> None:
    """V2.5 (assumed texts): a duplicate name, an object still in use."""
    verdict = classify(400, body(text))
    assert (verdict.duplicate, verdict.in_use) == (duplicate, in_use)
    assert text in verdict.detail


@pytest.mark.parametrize(
    "value", [None, [], {"error": "x"}, {"error": {"messages": "x"}}, "text"]
)
def test_a_body_of_another_shape_gives_no_description(value: Optional[Any]) -> None:
    """Anything but the documented shape gives an empty text."""
    assert error_description(value) == ""


@pytest.mark.parametrize(
    ("status", "outcome"),
    [
        ("SUCCESS", TASK_OK),
        ("Deployed", TASK_OK),
        ("COMPLETED", TASK_OK),
        ("FAILED", TASK_FAILED),
        ("RUNNING", TASK_RUNNING),
        ("PENDING", TASK_RUNNING),
        ("SOMETHING_NEW", TASK_RUNNING),
        (None, TASK_RUNNING),
    ],
)
def test_task_outcomes(status: Optional[str], outcome: str) -> None:
    """V2.8: an unknown status is still running, never success."""
    assert classify_task(status) == outcome


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("timeout", "TIMEOUT"),
        ("deadline", "TIMEOUT"),
        ("unreachable", "UNREACHABLE"),
        ("tls", "TLS"),
        ("invalid", "VALIDATION"),
        ("oversize", "VENDOR_ERROR"),
        ("address", "VALIDATION"),
    ],
)
def test_failures_without_an_answer(kind: str, expected: str) -> None:
    """A request with no HTTP answer."""
    assert classify_failure(kind, "d").error_class == expected


def test_retryable_column_has_every_class() -> None:
    """A.7: every class of the table has its retryable value."""
    assert contract.is_retryable("ACTIVATION_BLOCKED", None) is True
    assert contract.is_retryable("BLOCKED_BY_OTHER_ADMIN", None) is True
    assert contract.is_retryable("VENDOR_ERROR", 503) is True
