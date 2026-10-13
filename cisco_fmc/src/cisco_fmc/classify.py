"""Pure functions that turn a Management Center answer into an error class.

The table of Part 2, section 2.5 is implemented here and nowhere else. The
functions take plain values (an HTTP status, a parsed JSON body) and return
a `Verdict`; they perform no input or output.

How the table is read (Part 2 carry-over, builder F6, F30, F35):

* The Management Center answers with an HTTP status and, on an error, a
  body of the form {"error": {"category": "...", "messages":
  [{"description": "..."}], "severity": "ERROR"}}. It has no numeric error
  code, so the status decides the class and `vendor_code` is never set.
* 401 is `AUTH_FAILED` and marks the token as possibly stale: the adapter
  requests a new token once and repeats the request once (A.4.2).
* 403 is `PERMISSION_DENIED`.
* 400 and 422 are `VALIDATION`. A description that says the name already
  exists, or that an object is still in use, is marked, so that the
  adapter can read it as `CONFLICT` on a create and as "leave the object"
  on a delete (V2.5, assumed texts).
* A bare 404 is `VENDOR_ERROR`, never `NOT_FOUND`: a wrong path must not
  look like a missing policy. `NOT_FOUND` comes only from the module's own
  lookup by name in a complete list (a policy, a device, an anchor, a
  category that the list does not hold).
* 429 is `RATE_LIMITED`. A 5xx is `VENDOR_ERROR`, retryable; any other
  answer, a 3xx included (A.2.13), is `VENDOR_ERROR`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Optional

from . import assumptions
from .contract import (
    AUTH_FAILED,
    PERMISSION_DENIED,
    RATE_LIMITED,
    TIMEOUT,
    TLS,
    UNREACHABLE,
    VALIDATION,
    VENDOR_ERROR,
    is_retryable,
)

# Kinds of transport failure, as transport.py names them.
FAILURE_TIMEOUT = "timeout"
FAILURE_DEADLINE = "deadline"
FAILURE_UNREACHABLE = "unreachable"
FAILURE_TLS = "tls"
# The request could not be put on the wire as built (a value the HTTP library
# refuses). Validation should have refused it first; this is the backstop.
FAILURE_INVALID = "invalid"
# An answer larger than the ceiling of OD-SIZE: refused unread.
FAILURE_OVERSIZE = "oversize"
# The address of `mgmt_url` is one the module refuses to connect to (OD-ADDR).
FAILURE_ADDRESS = "address"

_FAILURE_CLASS = {
    FAILURE_TIMEOUT: TIMEOUT,
    FAILURE_DEADLINE: TIMEOUT,
    FAILURE_UNREACHABLE: UNREACHABLE,
    FAILURE_TLS: TLS,
    FAILURE_INVALID: VALIDATION,
    FAILURE_OVERSIZE: VENDOR_ERROR,
    FAILURE_ADDRESS: VALIDATION,
}

# Outcomes of a deployment task (V2.8).
TASK_RUNNING = "running"
TASK_OK = "ok"
TASK_FAILED = "failed"

# The longest description the module reads from one error body. The detail
# is cut again to the ceiling of OD-SIZE after redaction; this only keeps a
# hostile body from making the join below large.
_DESCRIPTION_CHARACTERS = 4096


@dataclass(frozen=True)
class Verdict:
    """What one answer means.

    `stale_token` marks an answer a new token may cure (A.4.2). `duplicate`
    marks a refusal whose text says the name exists, `in_use` one whose
    text says an object is still used (V2.5, assumed texts). `vendor_code`
    stays None: the Management Center has no numeric error code, and the
    module returns vendor codes only as numbers.
    """

    ok: bool
    error_class: Optional[str] = None
    retryable: bool = False
    vendor_code: Optional[str] = None
    detail: str = ""
    stale_token: bool = False
    duplicate: bool = False
    in_use: bool = False
    http_status: Optional[int] = None


def _failed(error_class: str, http_status: Optional[int], detail: str) -> Verdict:
    """Build a failed verdict with the `retryable` value of A.7."""
    return Verdict(
        ok=False,
        error_class=error_class,
        retryable=is_retryable(error_class, http_status),
        detail=detail,
        http_status=http_status,
    )


def classify_failure(kind: str, detail: str) -> Verdict:
    """Classify a request that produced no HTTP answer."""
    error_class = _FAILURE_CLASS.get(kind, UNREACHABLE)
    return _failed(error_class, None, detail)


def error_description(body: Any) -> str:
    """Return the descriptions of a Management Center error body, joined.

    Anything that is not the documented shape gives an empty text; the
    caller then names the HTTP status instead.
    """
    if not isinstance(body, dict):
        return ""
    error = body.get("error")
    if not isinstance(error, dict):
        return ""
    messages = error.get("messages")
    if not isinstance(messages, list):
        return ""
    parts: List[str] = []
    for message in messages[:32]:
        if isinstance(message, dict):
            text = message.get("description")
            if isinstance(text, str) and text:
                parts.append(text[:_DESCRIPTION_CHARACTERS])
    return "; ".join(parts)


def _marked(text: str, markers: Any) -> bool:
    """Tell whether a text holds one of the markers, ignoring case."""
    lowered = text.lower()
    return any(marker in lowered for marker in markers)


def classify(http_status: int, body: Any) -> Verdict:
    """Classify one answer of the Management Center REST API.

    Parameters:
        http_status: the HTTP status of the answer.
        body: the parsed JSON body, or None when there was none or it was
            not JSON.

    Returns:
        A successful verdict for any 2xx answer (the caller checks that the
        body holds what it needs); otherwise the class of section 2.5.
    """
    if 200 <= http_status < 300:
        return Verdict(ok=True, http_status=http_status)
    text = error_description(body)
    detail = f"HTTP {http_status}: {text}" if text else f"HTTP {http_status}"
    if http_status == assumptions.HTTP_STATUS_STALE_TOKEN:
        verdict = _failed(AUTH_FAILED, http_status, detail)
        return Verdict(**{**verdict.__dict__, "stale_token": True})
    if http_status == assumptions.HTTP_STATUS_FORBIDDEN:
        return _failed(PERMISSION_DENIED, http_status, detail)
    if http_status == assumptions.HTTP_STATUS_RATE_LIMITED:
        return _failed(RATE_LIMITED, http_status, detail)
    if http_status in assumptions.HTTP_STATUSES_VALIDATION:
        verdict = _failed(VALIDATION, http_status, detail)
        return Verdict(
            **{
                **verdict.__dict__,
                "duplicate": _marked(text, assumptions.DUPLICATE_TEXT_MARKERS),
                "in_use": _marked(text, assumptions.IN_USE_TEXT_MARKERS),
            }
        )
    if http_status in assumptions.IN_USE_STATUSES:
        verdict = _failed(VENDOR_ERROR, http_status, detail)
        return Verdict(
            **{
                **verdict.__dict__,
                "in_use": _marked(text, assumptions.IN_USE_TEXT_MARKERS),
            }
        )
    return _failed(VENDOR_ERROR, http_status, detail)


def classify_task(status: Optional[str]) -> str:
    """Say whether a deployment task is running, succeeded or failed (V2.8).

    A status in neither list of `assumptions` is read as still running: it
    ends as `activating` at the deadline, never as `enforced`.
    """
    value = (status or "").upper()
    if value in assumptions.TASK_STATUS_OK:
        return TASK_OK
    if value in assumptions.TASK_STATUS_FAILED:
        return TASK_FAILED
    return TASK_RUNNING
