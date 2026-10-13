"""The XML API side of the module: key, commit, job and read requests.

PAN-OS answers these requests in XML. An answer is parsed with
`xml.etree.ElementTree` only after `parse_answer` has refused every answer
that holds a document type declaration or an entity declaration (Part 1,
section 1.5): without a document type there is no entity to expand and no
external resource to fetch, which are the ways an XML answer can harm its
reader.

Requests are returned as data (`HttpRequest`); nothing here touches the
network. The API key travels in a header added by the adapter and is never
part of a URL.
"""

from __future__ import annotations

import html
import re

# False positive: parse_answer refuses every DOCTYPE and ENTITY declaration
# before this parser sees an answer, and the statement of work forbids a
# third-party parser (A.3, Part 1 section 1.5).
# nosemgrep: python.lang.security.use-defused-xml.use-defused-xml
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from . import assumptions
from .limits import MAX_ANSWER_BYTES
from .transport import KEYGEN_LABEL, HttpRequest, Pairs
from .translate import (
    MATCH_LISTS,
    NARROWING_KEYS,
    SCALAR_KEYS,
    RuleView,
    narrows,
    view_of,
)

API_PATH = "/api/"

# The vendor's documented answer of a commit that finds nothing to do.
_NOTHING_TO_COMMIT = "no changes to commit"

# Declarations that make an answer unacceptable. XML keywords are upper
# case; matching without regard to case refuses a little more than needed.
_FORBIDDEN_DECLARATION = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
# An answer must begin with '<' after optional white space (OD-XML). A byte
# order mark is not white space and is refused with everything else.
_STARTS_LIKE_XML = re.compile(r"[ \t\r\n]*<")
_JOB_ID = re.compile(r"^[0-9]{1,20}$")

# An answer over the ceiling of OD-SIZE is refused unparsed. The transport
# refuses it first; this keeps the parser safe when used on its own.
MAX_XML_BYTES = MAX_ANSWER_BYTES


class XmlRefusedError(ValueError):
    """An XML answer was refused before or during parsing."""


@dataclass(frozen=True)
class XmlAnswer:
    """A parsed XML API answer.

    `text` joins the text of every `msg` and `line` element, which is where
    PAN-OS puts what it has to say about an error.
    """

    status: Optional[str]
    code: Optional[str]
    text: str
    root: ET.Element


@dataclass(frozen=True)
class JobView:
    """One job of the firewall's job list, as far as the module reads it."""

    job_id: str
    status: Optional[str]
    result: Optional[str]
    user: Optional[str]
    job_type: Optional[str]
    details: str


def parse_answer(body: bytes) -> XmlAnswer:
    """Parse an XML API answer after the guard has accepted it.

    The checks run in this order, each before the next (OD-XML): size, NUL
    byte, strict UTF-8, first character '<', no declaration, then the parser.

    Raises:
        XmlRefusedError: the answer is too large, holds a NUL byte, is not
            UTF-8, does not begin with '<', declares a document type or an
            entity, is not well-formed, or its root is not a `response`
            element.
    """
    if len(body) > MAX_XML_BYTES:
        raise XmlRefusedError("the XML answer is larger than the module accepts")
    # OD-XML: UTF-8 only. A NUL byte never occurs in a UTF-8 XML answer but
    # fills every other code unit of UTF-16 and UTF-32; refusing it first
    # means no other encoding can slip past the checks below as "UTF-8 with
    # NUL characters" (security item N1: a UTF-16 answer without a byte
    # order mark decoded as such, hid its declarations from the guard and
    # had its entities expanded).
    if b"\x00" in body:
        raise XmlRefusedError("the XML answer holds a NUL byte")
    try:
        # Decoding first means the guard below reads the same characters the
        # parser will read; an answer in another encoding cannot hide a
        # declaration from it.
        text = body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise XmlRefusedError("the XML answer is not UTF-8") from error
    if not _STARTS_LIKE_XML.match(text):
        raise XmlRefusedError("the XML answer does not begin with '<'")
    if _FORBIDDEN_DECLARATION.search(text):
        raise XmlRefusedError("the XML answer holds a DOCTYPE or ENTITY declaration")
    try:
        # False positive: the guard above has refused every declaration.
        root = ET.fromstring(text)  # nosec B314
    except ET.ParseError as error:
        raise XmlRefusedError("the XML answer is not well-formed") from error
    if root.tag != "response":
        raise XmlRefusedError("the XML answer is not a response element")
    parts: List[str] = []
    for element in root.iter():
        if element.tag in ("msg", "line") and element.text and element.text.strip():
            parts.append(element.text.strip())
    return XmlAnswer(
        status=root.get("status"),
        code=root.get("code"),
        text="; ".join(parts),
        root=root,
    )


def _xml_text(value: str) -> str:
    """Escape a value for use as the text of an XML element."""
    return html.escape(value, quote=False)


def _post(query: Pairs, label: str, *, retry_ambiguous: bool = True) -> HttpRequest:
    """Build a POST to the XML API.

    The fields travel in the query string, or in the form body when
    `assumptions.XML_API_FIELDS_IN_QUERY` says so (NOT VERIFIED, V1.4).
    """
    if assumptions.XML_API_FIELDS_IN_QUERY:
        return HttpRequest(
            "POST", API_PATH, query=query, retry_ambiguous=retry_ambiguous, label=label
        )
    return HttpRequest(
        "POST", API_PATH, form=query, retry_ambiguous=retry_ambiguous, label=label
    )


def keygen_request(user: str, password: str) -> HttpRequest:
    """Build the key request. User and password travel in the form body."""
    return HttpRequest(
        "POST",
        API_PATH,
        query=(("type", "keygen"),),
        form=(("user", user), ("password", password)),
        label=KEYGEN_LABEL,
    )


def commit_request(admin: str) -> HttpRequest:
    """Build the partial commit limited to one administrator.

    This is the commit the module sends. The full commit
    (`full_commit_request`) is sent only under blocked_commit_policy
    "full_commit_with_consent" with the consent field set; no function
    builds a forced commit. The request is not repeated when its first copy
    may have arrived, because a second copy could start a second job.
    """
    cmd = (
        "<commit><partial><admin><member>"
        f"{_xml_text(admin)}"
        "</member></admin></partial></commit>"
    )
    query = (("type", "commit"), ("action", "partial"), ("cmd", cmd))
    return _post(query, "commit", retry_ambiguous=False)


def full_commit_request() -> HttpRequest:
    """Build the full commit: every administrator's changes (`<commit></commit>`).

    Sent only by blocked_commit_policy "full_commit_with_consent" when the
    context also carries `blocked_commit_consent: true`, after a partial
    commit was refused because of other administrators' changes. Never
    repeated when its first copy may have arrived.
    """
    query = (("type", "commit"), ("cmd", "<commit></commit>"))
    return _post(query, "full commit", retry_ambiguous=False)


def job_request(job_id: str) -> HttpRequest:
    """Build the status request of one job."""
    cmd = f"<show><jobs><id>{_xml_text(job_id)}</id></jobs></show>"
    return _post((("type", "op"), ("cmd", cmd)), "job status")


def jobs_request() -> HttpRequest:
    """Build the request that lists the firewall's jobs (assumed, V1.6)."""
    return _post((("type", "op"), ("cmd", assumptions.JOBS_ALL_CMD)), "job list")


def system_info_request() -> HttpRequest:
    """Build the system information request (assumed, V1.11)."""
    query = (("type", "op"), ("cmd", assumptions.SYSTEM_INFO_CMD))
    return _post(query, "system information")


def running_rule_request(vsys: str, rule_name: str) -> HttpRequest:
    """Build the read of one rule from the running configuration (V1.4)."""
    return _post(assumptions.running_rule_query(vsys, rule_name), "read running rule")


def running_object_request(vsys: str, kind: str, name: str) -> HttpRequest:
    """Build the read of one address or service object in force (C1)."""
    query = assumptions.running_object_query(vsys, kind, name)
    return _post(query, f"read running {kind}")


def _fields_of(element: ET.Element) -> Dict[str, Any]:
    """Return the children of an entry in the shape of a REST body.

    A child that holds `member` elements becomes `{"member": [...]}`, a
    child with children a nested mapping, any other child its text.
    """
    fields: Dict[str, Any] = {}
    for child in element:
        members = child.findall(assumptions.RUNNING_MEMBER_TAG)
        if members:
            fields[child.tag] = {"member": [(m.text or "").strip() for m in members]}
        elif len(child):
            fields[child.tag] = _fields_of(child)
        else:
            fields[child.tag] = (child.text or "").strip()
    return fields


def parse_running_object(answer: XmlAnswer, name: str) -> Optional[Dict[str, Any]]:
    """Return the fields of the object of that name an answer holds, or None."""
    for entry in answer.root.iter(assumptions.RUNNING_ENTRY_TAG):
        if entry.get("name") == name:
            return _fields_of(entry)
    return None


def rules_node_request(vsys: str) -> HttpRequest:
    """Build the read of the rulebase node in force (V1.4, V1.16).

    It proves absence (section 1.3), gives the order of the rules in force,
    and is the read `health_check` sends (A.4.3).
    """
    return _post(assumptions.rules_node_query(vsys), "read running rulebase")


def admin_proof_request() -> HttpRequest:
    """Build the read that proves who owns the API key (V1.21 candidate)."""
    return _post(assumptions.admin_proof_query(), "prove commit administrator")


def admin_proven(answer: XmlAnswer, admin: str) -> bool:
    """Tell whether the candidate read's answer proves `admin` (V1.21)."""
    return assumptions.admin_proof_holds(answer.root, admin)


def extract_key(answer: XmlAnswer) -> Optional[str]:
    """Return the API key of a key answer, or None when it holds none."""
    return _child_text(answer.root, "./result/key")


def _job_id(value: Optional[str]) -> Optional[str]:
    """Return a job id that is a number of at most 20 digits, else None.

    A job id is returned to the caller as `activation_id` and sent back in a
    command; anything but digits is not a job id (security item S-N5).
    """
    if value is None or not _JOB_ID.fullmatch(value):
        return None
    return value


def extract_job_id(answer: XmlAnswer) -> Optional[str]:
    """Return the job id of a commit answer, or None when it holds none.

    An id that is not a number counts as none: the commit was then
    "accepted without a job id".
    """
    return _job_id(_child_text(answer.root, "./result/job"))


def nothing_to_commit(answer: XmlAnswer) -> bool:
    """Tell whether a commit answer says there was nothing to commit."""
    return answer.status == "success" and _NOTHING_TO_COMMIT in answer.text.lower()


def _child_text(element: ET.Element, path: str) -> Optional[str]:
    """Return the stripped text of the first match, or None."""
    found = element.find(path)
    if found is None or found.text is None:
        return None
    text = found.text.strip()
    return text or None


def _job_view(job: ET.Element) -> Optional[JobView]:
    """Read one `job` element; None when it has no id, or one not a number."""
    job_id = _job_id(_child_text(job, "id"))
    if job_id is None:
        return None
    details = " ".join(
        line.text.strip()
        for line in job.iter("line")
        if line.text and line.text.strip()
    )
    return JobView(
        job_id=job_id,
        status=_child_text(job, "status"),
        result=_child_text(job, "result"),
        user=_child_text(job, "user"),
        job_type=_child_text(job, "type"),
        details=details,
    )


def parse_jobs(answer: XmlAnswer) -> List[JobView]:
    """Return every job an answer holds, a single job or a list."""
    views = []
    for job in answer.root.iter("job"):
        view = _job_view(job)
        if view is not None:
            views.append(view)
    return views


def parse_job(answer: XmlAnswer, job_id: str) -> Optional[JobView]:
    """Return the job with the given id, or None when the answer lacks it."""
    for view in parse_jobs(answer):
        if view.job_id == job_id:
            return view
    return None


def parse_system_info(answer: XmlAnswer) -> Dict[str, Optional[str]]:
    """Return model, serial and software version of a system answer (V1.11)."""
    system = answer.root.find(assumptions.SYSTEM_INFO_PATH)
    if system is None:
        return {"model": None, "serial": None, "software_version": None}
    return {
        "model": _child_text(system, assumptions.SYSTEM_INFO_MODEL),
        "serial": _child_text(system, assumptions.SYSTEM_INFO_SERIAL),
        "software_version": _child_text(system, assumptions.SYSTEM_INFO_VERSION),
    }


def no_such_node(answer: XmlAnswer) -> bool:
    """Tell whether an answer is the "No such node" error (VERIFIED text).

    It means "no rule of that name" or "a wrong path" alike, so it is never
    read as absence on its own (section 1.3).
    """
    return answer.status == "error" and (
        assumptions.NO_SUCH_NODE_TEXT in answer.text.lower()
    )


def _members(entry: ET.Element, tag: str) -> List[str]:
    """Return the member names under one child of a rule entry."""
    return [
        member.text.strip()
        for member in entry.findall(f"./{tag}/{assumptions.RUNNING_MEMBER_TAG}")
        if member.text and member.text.strip()
    ]


def entry_view(entry: ET.Element) -> RuleView:
    """Reduce one rule `entry` of the running configuration to its match fields.

    The XML element names are the keys of the REST rule body (assumed,
    V1.4); the scalar fields are the text of their elements (V1.15).
    """
    lists = {key: tuple(_members(entry, key)) for key in MATCH_LISTS}
    scalars = {key: _child_text(entry, key) for key in SCALAR_KEYS}
    narrowing = []
    for key in NARROWING_KEYS:
        child = entry.find(key)
        if child is None:
            continue
        value: Any = _fields_of(child) if len(child) else (child.text or "")
        if narrows(value):
            narrowing.append(key)
    return view_of(entry.get("name") or "", lists, scalars, tuple(narrowing))


def parse_running_rule(answer: XmlAnswer, rule_name: str) -> Optional[RuleView]:
    """Return the named rule of a one-rule answer, or None when it lacks it."""
    result = answer.root.find("./result")
    if result is None:
        return None
    for entry in result.iter(assumptions.RUNNING_ENTRY_TAG):
        if entry.get("name") == rule_name:
            return entry_view(entry)
    return None


def parse_rules_node(answer: XmlAnswer) -> Optional[List[RuleView]]:
    """Return the rules of a rulebase node answer in order, or None.

    None means the answer holds no rulebase node and proves nothing (V1.16).
    Only the direct `entry` children of the node are rules.
    """
    node = answer.root.find(assumptions.RULES_NODE_PATH)
    if node is None:
        return None
    return [
        entry_view(entry)
        for entry in node
        if entry.tag == assumptions.RUNNING_ENTRY_TAG
    ]
