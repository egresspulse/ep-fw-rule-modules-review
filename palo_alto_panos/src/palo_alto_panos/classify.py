"""Pure functions that turn a vendor answer into an error class.

The table of Part 1, section 1.5 of the statement of work is implemented
here and nowhere else. The functions take plain values (an HTTP status, a
parsed JSON body, the attributes of an XML answer) and return a `Verdict`;
they perform no input or output.

How the table is read (OD-ERRTABLE, decided by the Client on 2026-10-11):

* The top-level REST error code decides the class. A cause code is read
  only when its module is `panui_mgmt`, and only to refine the generic bad
  request (code 3): cause 7 or 13 gives `NOT_FOUND`, cause 8 `CONFLICT`. A
  malformed request can therefore never be reported as an absent rule.
  Cause 10 ("reference count not zero") is read only by the adapter, on a
  refused delete of an object, and means "leave the object".
* A REST code the table does not name is `VENDOR_ERROR`, whatever its
  causes say.
* The row "a lock held by another administrator" is a condition, not a
  code; it is recognised by the text of the answer (V1.5, assumed).
* An XML API answer of HTTP 403 whose text says "not authorized for user
  role" is `PERMISSION_DENIED` (VERIFIED on PAN-OS 11.1.15, 2026-10-09;
  the answer carried no status and no code). The answer to an invalid,
  expired or revoked key is not yet recorded (V1.12); the module's
  candidate for it is in `assumptions.py`. Any other XML 403 is
  `VENDOR_ERROR`.
* XML code 13 whose text begins with "This operation is blocked because
  of following changes by other administrators" is
  `BLOCKED_BY_OTHER_ADMIN` (VERIFIED on PAN-OS 11.1.15, 2026-10-11): a
  partial commit refused while another administrator has uncommitted
  changes in the same rulebase. The lines "<rule> modified by <admin> in
  <location>" that follow are parsed into `Verdict.blocked`; a line that
  does not parse is kept raw and the class is still set.
* An answer without any code falls back to the HTTP status, as
  `assumptions.py` records under V1.7. A bare 404 is `VENDOR_ERROR`, never
  `NOT_FOUND`: a wrong path must not look like an absent rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any, List, Optional, Tuple

from . import assumptions
from .contract import (
    ACTIVATION_FAILED,
    AUTH_FAILED,
    BLOCKED_BY_OTHER_ADMIN,
    CONFLICT,
    LOCKED,
    NOT_FOUND,
    PERMISSION_DENIED,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
    TIMEOUT,
    TLS,
    UNREACHABLE,
    VALIDATION,
    VENDOR_ERROR,
    is_retryable,
)

_CODE = re.compile(r"^[0-9]{1,9}$")

# The module whose cause codes follow the vendor's documented error table.
MGMT_MODULE = "panui_mgmt"

# Documented in the vendor's error table: "Reference count not zero".
CAUSE_REFERENCE_COUNT = 10

# REST error codes of the vendor's table, as section 1.5 maps them.
_REST_CODE_CLASS = {
    2: VENDOR_ERROR,
    3: VALIDATION,
    4: TIMEOUT,
    5: NOT_FOUND,
    6: CONFLICT,
    7: PERMISSION_DENIED,
    8: QUOTA_EXCEEDED,
    10: LOCKED,
    13: VENDOR_ERROR,
    14: VENDOR_ERROR,
    15: VENDOR_ERROR,
    16: AUTH_FAILED,
}

# Module-level (and XML API) codes, as section 1.5 maps them.
_CAUSE_CODE_CLASS = {
    7: NOT_FOUND,
    8: CONFLICT,
    12: VALIDATION,
    13: NOT_FOUND,
    16: AUTH_FAILED,
    17: VALIDATION,
    18: VALIDATION,
    22: AUTH_FAILED,
}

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

# Outcomes of a commit job.
JOB_RUNNING = "running"
JOB_OK = "ok"
JOB_FAILED = "failed"
JOB_UNKNOWN = "unknown"


# XML code and text of a partial commit blocked by the uncommitted changes of
# other administrators. VERIFIED on PAN-OS 11.1.15, 2026-10-11:
#   This operation is blocked because of following changes by other
#   administrators:
#   <rule name> modified by <administrator> in vsys vsys1 rulebase security rules
#   To proceed with the operation, please select all of these administrators.
BLOCKED_CODE = 13
BLOCKED_PREFIX = (
    "This operation is blocked because of following changes by other administrators"
)
# The device's closing advice, skipped only when a line is exactly this
# sentence (a rule name holds no comma, so no listed line can equal it).
_BLOCKED_ADVICE = (
    "to proceed with the operation, please select all of these administrators."
)
# A rule name may hold spaces and the words "modified by"; the greedy rule
# part makes the match take the last " modified by <admin> in " of a line,
# which is the device's own. An administrator name holds no space and is
# at most 63 characters; a longer one leaves the line unparsed.
_BLOCKED_LINE = re.compile(
    r"^(?P<rule>.+) modified by (?P<admin>[^ ]{1,63}) in (?P<location>.+)$"
)
# The parser joins the `msg` and `line` elements with "; "; the device may
# also put the lines into one element, separated by line breaks.
_BLOCKED_SPLIT = re.compile(r"; |\r?\n")


@dataclass(frozen=True)
class BlockingChange:
    """One "<rule> modified by <admin> in <location>" line of a blocked commit.

    `rule`, `admin` and `location` are None when the line did not parse;
    `raw` always holds the line as the device sent it.
    """

    raw: str
    rule: Optional[str] = None
    admin: Optional[str] = None
    location: Optional[str] = None


@dataclass(frozen=True)
class BlockedCommit:
    """What the device listed when it refused a partial commit (code 13)."""

    changes: Tuple[BlockingChange, ...] = ()

    @property
    def administrators(self) -> Tuple[str, ...]:
        """Return the administrators named, each once, in the device's order."""
        named = [change.admin for change in self.changes if change.admin]
        return tuple(dict.fromkeys(named))

    @property
    def complete(self) -> bool:
        """Tell whether the device listed changes and every line parsed."""
        return bool(self.changes) and all(c.admin for c in self.changes)

    def summary(self) -> str:
        """Return the head of the detail: the refusal and the administrators."""
        admins = ", ".join(self.administrators) or "not named"
        return (
            "the partial commit is blocked by uncommitted changes of other "
            f"administrators ({admins})"
        )

    def listing(self) -> str:
        """Return the changes the device listed, each as it was read.

        The rule name is written as it came, never through `repr`, so that
        the redaction of the result sees a secret in its own spelling.
        """
        parts: List[str] = []
        for change in self.changes:
            if change.admin is None:
                parts.append(f"unparsed line: {change.raw}")
            else:
                parts.append(
                    f"rule '{change.rule}' modified by {change.admin}"
                    f" in {change.location}"
                )
        return "; ".join(parts) or "no change listed"

    def describe(self) -> str:
        """Return the detail text: the administrators and the rule names."""
        return f"{self.summary()}: {self.listing()}"


def parse_blocked_commit(code: Optional[str], text: str) -> Optional[BlockedCommit]:
    """Parse a partial commit refused for other administrators' changes.

    Returns None unless the XML code is 13 and the text begins with
    `BLOCKED_PREFIX`. Every line after the prefix other than the device's
    advice (exactly "To proceed with the operation, please select all of
    these administrators.") becomes one `BlockingChange`; a line that does
    not parse keeps only its raw text.
    """
    if _as_int(code) != BLOCKED_CODE:
        return None
    stripped = text.strip()
    if not stripped.lower().startswith(BLOCKED_PREFIX.lower()):
        return None
    tail = stripped[len(BLOCKED_PREFIX) :].lstrip(" :")
    changes: List[BlockingChange] = []
    for piece in _BLOCKED_SPLIT.split(tail):
        line = piece.strip()
        if not line or line.lower() == _BLOCKED_ADVICE:
            continue
        found = _BLOCKED_LINE.match(line)
        if found is None:
            changes.append(BlockingChange(raw=line))
            continue
        changes.append(
            BlockingChange(
                raw=line,
                rule=found.group("rule").strip(),
                admin=found.group("admin"),
                location=found.group("location").strip(),
            )
        )
    return BlockedCommit(changes=tuple(changes))


@dataclass(frozen=True)
class Verdict:
    """What one vendor answer means.

    `stale_key` marks an answer that a renewed key may cure, so that the
    adapter renews once and repeats the request once (A.4.2). `cause_codes`
    are the `panui_mgmt` cause codes of a REST error, kept for the two
    callers that need one of them (a move that changes nothing, a delete of
    an object still in use). `blocked` is set for `BLOCKED_BY_OTHER_ADMIN`
    and holds what the device listed.
    """

    ok: bool
    error_class: Optional[str] = None
    retryable: bool = False
    vendor_code: Optional[str] = None
    detail: str = ""
    stale_key: bool = False
    cause_codes: Tuple[int, ...] = ()
    blocked: Optional[BlockedCommit] = None


def _failed(
    error_class: str,
    http_status: Optional[int],
    vendor_code: Optional[str],
    detail: str,
    *,
    stale_key: bool = False,
    cause_codes: Tuple[int, ...] = (),
) -> Verdict:
    """Build a failed verdict with the `retryable` value of A.7."""
    return Verdict(
        ok=False,
        error_class=error_class,
        retryable=is_retryable(error_class, http_status),
        vendor_code=vendor_code,
        detail=detail,
        stale_key=stale_key,
        cause_codes=cause_codes,
    )


def _as_int(value: Any) -> Optional[int]:
    """Return an integer code from a JSON number or a numeric string."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    # A vendor code is a few ASCII digits. Anything longer or stranger is not
    # converted, so that a hostile answer cannot make the conversion fail.
    if isinstance(value, str) and _CODE.fullmatch(value.strip()):
        return int(value.strip())
    return None


def is_lock_text(text: str) -> bool:
    """Tell whether a vendor message speaks of a lock held by someone (V1.5)."""
    lowered = text.lower()
    return any(marker in lowered for marker in assumptions.LOCK_TEXT_MARKERS)


def classify_failure(kind: str, detail: str) -> Verdict:
    """Classify a request that produced no HTTP answer."""
    error_class = _FAILURE_CLASS.get(kind, UNREACHABLE)
    return _failed(error_class, None, None, detail)


# The text of the XML API refusal of a missing role privilege. VERIFIED on
# PAN-OS 11.1.15, 2026-10-09: "API Error: Type [config] not authorized for
# user role." with HTTP 403 and no status or code (fact sheet v2, item 11).
ROLE_REFUSAL_MARKER = "not authorized for user role"


def _classify_status(http_status: int, detail: str) -> Verdict:
    """Classify an answer that carries no vendor code, by HTTP status alone."""
    if http_status == assumptions.HTTP_STATUS_STALE_KEY:
        return _failed(AUTH_FAILED, http_status, None, detail, stale_key=True)
    if http_status == assumptions.HTTP_STATUS_FORBIDDEN:
        return _failed(PERMISSION_DENIED, http_status, None, detail)
    if http_status == assumptions.HTTP_STATUS_RATE_LIMITED:
        return _failed(RATE_LIMITED, http_status, None, detail)
    return _failed(VENDOR_ERROR, http_status, None, detail)


def _rest_causes(body: Any) -> Tuple[List[int], List[str]]:
    """Return the `panui_mgmt` cause codes and all cause texts of an error."""
    codes: List[int] = []
    texts: List[str] = []
    details = body.get("details")
    if not isinstance(details, list):
        return codes, texts
    for detail in details:
        causes = detail.get("causes") if isinstance(detail, dict) else None
        if not isinstance(causes, list):
            continue
        for cause in causes:
            if not isinstance(cause, dict):
                continue
            description = cause.get("description")
            if isinstance(description, str):
                texts.append(description)
            code = _as_int(cause.get("code"))
            if code is not None and cause.get("module") == MGMT_MODULE:
                codes.append(code)
    return codes, texts


def _rest_error_class(code: int, cause_codes: List[int], text: str) -> str:
    """Apply the table of section 1.5 to one REST error."""
    if code == 16:
        return AUTH_FAILED
    if is_lock_text(text):
        return LOCKED
    if code == 3:
        # The generic bad request is refined by a cause that names a missing
        # or a duplicate object; every other cause leaves it VALIDATION.
        for cause in cause_codes:
            if _CAUSE_CODE_CLASS.get(cause) in (NOT_FOUND, CONFLICT):
                return _CAUSE_CODE_CLASS[cause]
        return VALIDATION
    # OD-ERRTABLE: a REST code the table does not name is "any other
    # answer", whatever its causes say.
    return _REST_CODE_CLASS.get(code, VENDOR_ERROR)


def classify_rest(http_status: int, body: Any) -> Verdict:
    """Classify one answer of the REST API.

    Parameters:
        http_status: the HTTP status of the answer.
        body: the parsed JSON body, or None when the body was not JSON.

    Returns:
        A successful verdict only for a 2xx answer whose body says
        "success"; an unrecognised answer is `VENDOR_ERROR`.
    """
    if not isinstance(body, dict):
        return _classify_status(http_status, f"HTTP {http_status} without JSON")
    code = _as_int(body.get("code"))
    if code is None:
        success = str(body.get("@status", "")).lower() == "success"
        if success and 200 <= http_status < 300:
            vendor_code = body.get("@code")
            return Verdict(ok=True, vendor_code=_text_or_none(vendor_code))
        return _classify_status(
            http_status, f"HTTP {http_status} with an unrecognised body"
        )
    cause_codes, cause_texts = _rest_causes(body)
    message = body.get("message")
    texts = ([message] if isinstance(message, str) else []) + cause_texts
    text = "; ".join(texts)
    error_class = _rest_error_class(code, cause_codes, text)
    return _failed(
        error_class,
        http_status,
        str(code),
        text or f"REST error code {code}",
        stale_key=error_class == AUTH_FAILED,
        cause_codes=tuple(cause_codes),
    )


def _text_or_none(value: Any) -> Optional[str]:
    """Return a vendor code as text, or None when there is none."""
    return None if value is None else str(value)


def classify_xml(
    http_status: int,
    xml_status: Optional[str],
    xml_code: Optional[str],
    text: str,
    *,
    at_keygen: bool = False,
) -> Verdict:
    """Classify one answer of the XML API.

    Parameters:
        http_status: the HTTP status of the answer.
        xml_status: the `status` attribute of the `response` element.
        xml_code: the `code` attribute of the `response` element, if any.
        text: all message text of the answer, joined.
        at_keygen: True for the key request, where every refusal means the
            user and password were not accepted.
    """
    if xml_status == "success" and 200 <= http_status < 300:
        return Verdict(ok=True, vendor_code=xml_code)
    if at_keygen:
        # Security item R2-S-F5: an answer to the key request may carry the
        # key in any shape, also one the guard or the redaction misses; its
        # text never reaches a detail, only the HTTP status does.
        detail = f"the key request was not answered with a key (HTTP {http_status})"
        return _failed(AUTH_FAILED, http_status, None, detail)
    detail = text or f"XML API answer with status {xml_status!r}"
    code = _as_int(xml_code)
    if code in (16, 22):
        return _failed(AUTH_FAILED, http_status, xml_code, detail, stale_key=True)
    # The blocked commit first: its text lists other administrators' rule
    # names, which may hold a word of the lock markers (round 3, C4).
    blocked = parse_blocked_commit(xml_code, text)
    if blocked is not None:
        failed = _failed(BLOCKED_BY_OTHER_ADMIN, http_status, xml_code, detail)
        return replace(failed, blocked=blocked)
    if is_lock_text(text):
        return _failed(LOCKED, http_status, xml_code, detail)
    if code == 403 or http_status == 403:
        lowered = text.lower()
        if ROLE_REFUSAL_MARKER in lowered:
            # A missing privilege: a renewed key would be refused the same.
            return _failed(PERMISSION_DENIED, http_status, xml_code, detail)
        if any(mark in lowered for mark in assumptions.INVALID_KEY_MARKERS):
            return _failed(AUTH_FAILED, http_status, xml_code, detail, stale_key=True)
        # Section 1.5: an XML 403 that matches neither text is VENDOR_ERROR.
        return _failed(VENDOR_ERROR, http_status, xml_code, detail)
    if code is not None and code in _CAUSE_CODE_CLASS:
        return _failed(_CAUSE_CODE_CLASS[code], http_status, xml_code, detail)
    if code is None and xml_status is None:
        return _classify_status(http_status, detail)
    return _failed(VENDOR_ERROR, http_status, xml_code, detail)


def classify_job(job_status: Optional[str], job_result: Optional[str]) -> str:
    """Say whether a commit job is running, succeeded or failed (V1.6).

    A finished job whose result is neither a known success nor a known
    failure is `JOB_UNKNOWN`; the adapter never reports it as enforced.
    """
    if job_status not in assumptions.JOB_STATUS_FINISHED:
        return JOB_RUNNING
    if job_result in assumptions.JOB_RESULT_OK:
        return JOB_OK
    if job_result in assumptions.JOB_RESULT_FAILED:
        return JOB_FAILED
    return JOB_UNKNOWN


def activation_failed(detail: str) -> Verdict:
    """Build the verdict of a commit job that finished with a failure."""
    return _failed(ACTIVATION_FAILED, None, None, detail)
