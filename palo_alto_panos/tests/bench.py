"""The test bench shared by the acceptance suite and its offline mirror.

A `Bench` holds everything one acceptance scenario needs besides the module:

- the module's adapter, built on a `RecordingWire` that keeps every exchange
  (redacted), counts writes and commits, and injects faults that hold for
  every attempt of a request;
- a `Client` that speaks to the same firewall with its own API key: as the
  module's own account for reads and the clean-up, and as "a second
  administrator" (the wide key) for locks, moves, edits and commits;
- the names of this run: every object and rule is named
  `EP-ACCEPT-<run id>-...`, and the context's `managed_prefix` is that run
  prefix, so the bench never touches anything else.

The same bench drives a real PAN-OS firewall (`tests/acceptance/`) and the
in-memory `FakeFirewall` (`tests/unit/test_scenarios_offline.py`); only the
wire under it differs. Nothing here prints or logs an API key, and no key
ever travels in a URL: it is sent in the `X-PAN-KEY` header only.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)
from urllib.parse import parse_qsl, urlsplit
from xml.etree import ElementTree as ET  # nosec B405 - answers parsed by xmlapi

from palo_alto_panos import Context, PaloAltoPanosAdapter, assumptions
from palo_alto_panos.redact import _spellings, redact, redact_and_cut
from palo_alto_panos.transport import (
    LOGGER_NAME,
    HttpRequest,
    Wire,
    WireFailure,
    WireOutcome,
    WireResponse,
)
from palo_alto_panos.xmlapi import XmlAnswer, XmlRefusedError, parse_answer

RUN_PREFIX_ROOT = "EP-ACCEPT-"
KIND_RESOURCES = {
    "rule": "Policies/SecurityRules",
    "address": "Objects/Addresses",
    "service": "Objects/Services",
}
LAB_MARKER = "RECEIVED FROM A FIREWALL"
# The read of the whole running configuration (P13) and the elements of a
# configuration that hold secrets; neither may reach a recording (S-N3).
EXPORT_CMD = "<show><config><running></running></config></show>"
# Any start tag of those elements, with attributes, spaces or self-closed,
# in any case (security item R2-S-F9).
CONFIG_SECRET_TAG = re.compile(r"(?i)<(phash|private-key|bind-password)[\s/>]")
FAKE_MARKER = "SYNTHETIC (FakeFirewall, no firewall was contacted)"


class BenchError(AssertionError):
    """The bench could not do what a scenario asked; the test fails."""


# The variables of the acceptance suite. The first four have no default; a
# missing one fails every lab test with this list (never a skip).
REQUIRED_VARIABLES = (
    ("PANOS_LAB_URL", "https URL of the management interface"),
    ("PANOS_LAB_CA_FILE", "PEM file of the CA that signed its certificate"),
    ("PANOS_LAB_KEY_FILE", "file holding the API key of the narrow role"),
    ("PANOS_LAB_WIDE_KEY_FILE", "file holding the API key of the wide role"),
)
OPTIONAL_VARIABLES = (
    ("PANOS_LAB_ADMIN", "ep-firewall-svc", "account of the narrow key"),
    ("PANOS_LAB_WIDE_ADMIN", "ep-firewall-svc-wide", "account of the wide key"),
    ("PANOS_LAB_REST_VERSION", "v11.1", "REST version segment"),
    ("PANOS_LAB_VSYS", "vsys1", "virtual system"),
    ("PANOS_LAB_FROM_ZONE", "trust", "zone the test traffic comes from"),
    ("PANOS_LAB_TO_ZONE", "untrust", "zone the test traffic goes to"),
    ("PANOS_LAB_ANCHOR", "lab-allow-outbound", "the lab's allow rule"),
    (
        "PANOS_LAB_SOURCES",
        "192.0.2.10,192.0.2.11,192.0.2.12",
        "three test source addresses, comma separated",
    ),
    ("PANOS_LAB_DESTINATION", "198.51.100.10", "test destination address"),
    ("PANOS_LAB_FQDN", "blocked.acceptance.example", "test FQDN destination"),
    ("PANOS_LAB_DEADLINE_SECONDS", "120", "deadline of the module's adapter"),
    ("PANOS_LAB_JOB_SECONDS", "600", "longest wait for a commit job of the suite"),
    (
        "PANOS_LAB_REFUSING_URL",
        "https://<host of PANOS_LAB_URL>:1",
        "an https URL whose port refuses connections (P12)",
    ),
    (
        "PANOS_LAB_RECORD_DIR",
        "tests/recordings/lab",
        "folder of the recordings; each run writes <run id>/ inside",
    ),
)


def new_run_id(now: Optional[datetime] = None, token: Optional[str] = None) -> str:
    """Return a run id: the UTC time to the second and four random hex digits.

    The run prefix `EP-ACCEPT-<run id>` is then 29 characters, which leaves
    room under the 32 of `managed_prefix` for the narrower prefix of P5.
    """
    moment = now or datetime.now(timezone.utc)
    return f"{moment:%Y%m%d%H%M%S}-{token or secrets.token_hex(2)}"


def settings_from_environment(
    environ: Mapping[str, str], run_id: Optional[str] = None
) -> BenchSettings:
    """Read the lab settings; raise BenchError naming every missing variable.

    Keys are read only from their files, with one trailing line break
    removed; they never appear in an error message.
    """
    missing = [
        f"{name} ({meaning})"
        for name, meaning in REQUIRED_VARIABLES
        if not environ.get(name)
    ]
    if missing:
        raise BenchError(
            "the lab acceptance suite needs these variables: " + "; ".join(missing)
        )

    def value(name: str) -> str:
        """Return an optional setting or its default."""
        for key, default, _ in OPTIONAL_VARIABLES:
            if key == name:
                return environ.get(name) or default
        raise KeyError(name)

    def read(name: str) -> str:
        """Read a file a variable names, as ASCII."""
        path = Path(environ[name])
        try:
            return path.read_text(encoding="ascii")
        except (OSError, UnicodeError) as error:
            raise BenchError(f"{name}: the file cannot be read as ASCII") from error

    url = environ["PANOS_LAB_URL"].rstrip("/")
    host = urlsplit(url).hostname or ""
    refusing = environ.get("PANOS_LAB_REFUSING_URL") or f"https://{host}:1"
    sources = tuple(part.strip() for part in value("PANOS_LAB_SOURCES").split(","))
    if len(sources) != 3:
        raise BenchError("PANOS_LAB_SOURCES must name three addresses")
    try:
        deadline = float(value("PANOS_LAB_DEADLINE_SECONDS"))
        job_seconds = float(value("PANOS_LAB_JOB_SECONDS"))
    except ValueError as error:
        raise BenchError("the PANOS_LAB_*_SECONDS values must be numbers") from error
    return BenchSettings(
        url=url,
        ca_pem=read("PANOS_LAB_CA_FILE"),
        key=strip_one_newline(read("PANOS_LAB_KEY_FILE")),
        wide_key=strip_one_newline(read("PANOS_LAB_WIDE_KEY_FILE")),
        admin=value("PANOS_LAB_ADMIN"),
        wide_admin=value("PANOS_LAB_WIDE_ADMIN"),
        rest_version=value("PANOS_LAB_REST_VERSION"),
        vsys=value("PANOS_LAB_VSYS"),
        from_zone=value("PANOS_LAB_FROM_ZONE"),
        to_zone=value("PANOS_LAB_TO_ZONE"),
        anchor=value("PANOS_LAB_ANCHOR"),
        sources=(sources[0], sources[1], sources[2]),
        destination=value("PANOS_LAB_DESTINATION"),
        fqdn=value("PANOS_LAB_FQDN"),
        deadline_seconds=deadline,
        job_seconds=job_seconds,
        run_id=run_id or new_run_id(),
        refusing_url=refusing,
    )


@dataclass(frozen=True)
class BenchSettings:
    """Every setting of one bench; the keys are kept out of `repr`."""

    url: str
    ca_pem: str = field(repr=False)
    key: str = field(repr=False)
    wide_key: str = field(repr=False)
    admin: str
    wide_admin: str
    rest_version: str
    vsys: str
    from_zone: str
    to_zone: str
    anchor: str
    sources: Tuple[str, str, str]
    destination: str
    fqdn: str
    deadline_seconds: float
    job_seconds: float
    run_id: str
    refusing_url: str = ""

    @property
    def prefix(self) -> str:
        """Return the run prefix, which is also the managed prefix."""
        return RUN_PREFIX_ROOT + self.run_id

    def secrets(self) -> List[str]:
        """Return the secrets that must never reach a file or a line."""
        return [self.key, self.wide_key]


@dataclass
class Seen:
    """One request as the recording wire saw it."""

    method: str
    url: str
    headers: Dict[str, str]
    body: Optional[bytes]

    @property
    def path(self) -> str:
        """Return the URL path."""
        return urlsplit(self.url).path

    @property
    def fields(self) -> Dict[str, str]:
        """Return the query and form fields together."""
        found = dict(parse_qsl(urlsplit(self.url).query, keep_blank_values=True))
        if self.body and "x-www-form" in self.headers.get("Content-Type", ""):
            found.update(parse_qsl(self.body.decode("ascii", "replace")))
        return found

    def is_write(self) -> bool:
        """Tell whether the request changes the firewall's configuration."""
        rest_write = self.path.startswith("/restapi/") and self.method != "GET"
        return rest_write or self.is_commit()

    def is_commit(self) -> bool:
        """Tell whether the request is a commit."""
        return self.path == "/api/" and self.fields.get("type") == "commit"

    def is_op(self, fragment: str) -> bool:
        """Tell whether the request is an operational command holding text."""
        fields = self.fields
        return fields.get("type") == "op" and fragment in fields.get("cmd", "")

    def describe(self) -> str:
        """Return "METHOD path name" without the query values of secrets."""
        fields = self.fields
        detail = fields.get("name") or fields.get("type") or ""
        return f"{self.method} {self.path} {detail}".strip()


Predicate = Callable[[Seen], bool]


@dataclass
class Refusal:
    """A fault given for every request that matches, while it is armed."""

    match: Predicate
    outcome: WireOutcome
    hits: int = 0


class RecordingWire:
    """Send through another wire; keep every exchange; inject faults.

    A refusal answers every attempt of the requests it matches, so the
    transport's retries cannot carry the request through (conformance
    finding 1). Exchanges are redacted with the module's own `redact`
    before they are kept.
    """

    def __init__(self, inner: Wire, secrets: Sequence[str]) -> None:
        """Keep what this object needs; nothing is sent yet."""
        self.inner = inner
        self._secrets = list(secrets)
        self.seen: List[Seen] = []
        self.exchanges: List[Dict[str, Any]] = []
        self.refusals: List[Refusal] = []

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Send one request, or refuse it when a refusal matches."""
        seen = Seen(method, url, dict(headers), body)
        self.seen.append(seen)
        injected: Optional[WireOutcome] = None
        for refusal in self.refusals:
            if refusal.match(seen):
                refusal.hits += 1
                injected = refusal.outcome
                break
        outcome = injected
        if outcome is None:
            outcome = self.inner.send(url, method, headers, body, timeout)
        self.exchanges.append(self._entry(seen, outcome, injected is not None))
        return outcome

    def _entry(self, seen: Seen, outcome: WireOutcome, injected: bool) -> Any:
        """Return one exchange as redacted, JSON-ready data."""
        request = {
            "method": seen.method,
            "url": seen.url,
            "headers": seen.headers,
            "body": (seen.body or b"").decode("utf-8", "replace"),
        }
        response: Dict[str, Any]
        if isinstance(outcome, WireResponse):
            body = outcome.body.decode("utf-8", "replace")
            if seen.is_op(EXPORT_CMD):
                # The whole configuration holds password hashes, private
                # keys and bind passwords (device facts): only its digest
                # is kept (security item S-N3).
                digest = hashlib.sha256(outcome.body).hexdigest()
                body = f"<export omitted; sha256 {digest}>"
            response = {
                "status": outcome.status,
                "headers": outcome.headers,
                "body": body,
            }
        else:
            response = {"failure": outcome.kind, "sent": outcome.sent}
        if injected:
            response["injected_by_the_test"] = True
        return redact({"request": request, "response": response}, self._secrets)

    def refuse(self, match: Predicate, outcome: WireOutcome) -> Refusal:
        """Answer every matching request with `outcome` until cleared."""
        refusal = Refusal(match, outcome)
        self.refusals.append(refusal)
        return refusal

    def clear(self) -> None:
        """Drop every refusal."""
        self.refusals.clear()

    def forget(self) -> None:
        """Drop what was seen so far (the refusals stay)."""
        self.seen.clear()
        self.exchanges.clear()

    def writes(self) -> List[str]:
        """Return the requests that changed the configuration or committed."""
        return [seen.describe() for seen in self.seen if seen.is_write()]

    def commits(self) -> List[str]:
        """Return the commit requests."""
        return [seen.describe() for seen in self.seen if seen.is_commit()]

    def save(self, path: Path, marker: str, label: str) -> None:
        """Write the exchanges to `path` as JSON, after a last secret check."""
        text = json.dumps(
            {"marker": marker, "label": label, "exchanges": self.exchanges},
            indent=1,
            sort_keys=True,
            ensure_ascii=True,
        )
        for secret in self._secrets:
            if secret and secret in text:
                raise BenchError(f"a secret reached the recording {path.name}")
        found = CONFIG_SECRET_TAG.search(text)
        if found is not None:
            raise BenchError(f"<{found.group(1)}> reached the recording {path.name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="ascii")


def strip_one_newline(text: str) -> str:
    """Return a key file's text without one trailing line break."""
    if text.endswith("\r\n"):
        return text[:-2]
    if text.endswith("\n"):
        return text[:-1]
    return text


def _xml_literal(value: str) -> str:
    """Escape a value for an XML command; names hold no quote characters."""
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Client:
    """One account's direct access to the firewall, outside the module."""

    def __init__(
        self,
        wire: Wire,
        settings: BenchSettings,
        key: str,
        sleep: Callable[[float], None],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Keep what this object needs; nothing is sent yet."""
        self._wire = wire
        self._settings = settings
        self._key = key
        self._sleep = sleep
        self._clock = clock

    # ------------------------------------------------------------------
    # The exchange
    # ------------------------------------------------------------------

    def _send(self, request: HttpRequest) -> WireResponse:
        """Send one request with this account's key in the header."""
        body, content_type = request.encoded_body()
        headers = {"X-PAN-KEY": self._key}
        if content_type is not None:
            headers["Content-Type"] = content_type
        url = self._settings.url.rstrip("/") + request.target()
        outcome = self._wire.send(url, request.method, headers, body, 60.0)
        if isinstance(outcome, WireFailure):
            raise BenchError(f"{request.label}: no answer ({outcome.kind})")
        return outcome

    def _xml(self, pairs: Tuple[Tuple[str, str], ...], label: str) -> XmlAnswer:
        """Send one XML API request the way the module sends its own."""
        if assumptions.XML_API_FIELDS_IN_QUERY:
            request = HttpRequest("POST", "/api/", query=pairs, label=label)
        else:
            request = HttpRequest("POST", "/api/", form=pairs, label=label)
        answer = self._send(request)
        try:
            return parse_answer(answer.body)
        except XmlRefusedError as error:
            raise BenchError(f"{label}: HTTP {answer.status}, {error}") from error

    def op(self, cmd: str, label: str = "op") -> XmlAnswer:
        """Send one operational command and return the parsed answer."""
        return self._xml((("type", "op"), ("cmd", cmd)), label)

    def _rest(
        self,
        method: str,
        kind: str,
        name: Optional[str] = None,
        extra: Tuple[Tuple[str, str], ...] = (),
        body: Optional[Dict[str, Any]] = None,
        action: str = "",
    ) -> Tuple[int, Any]:
        """Send one REST request on a kind of entry and return the JSON."""
        query: Tuple[Tuple[str, str], ...] = (
            ("location", "vsys"),
            ("vsys", self._settings.vsys),
        )
        if name is not None:
            query += (("name", name),)
        path = f"/restapi/{self._settings.rest_version}/{KIND_RESOURCES[kind]}"
        request = HttpRequest(
            method, path + action, query=query + extra, json_body=body, label=kind
        )
        answer = self._send(request)
        try:
            data = json.loads(answer.body.decode("utf-8") or "null")
        except ValueError as error:
            raise BenchError(f"{method} {kind}: not JSON") from error
        return answer.status, data

    def _guard(self, name: str) -> None:
        """Refuse any change to a name outside this run."""
        prefix = self._settings.prefix
        if len(prefix) <= len(RUN_PREFIX_ROOT) or not name.startswith(prefix):
            raise BenchError(f"refused to change {name!r}: not of this run")

    # ------------------------------------------------------------------
    # Candidate configuration (REST)
    # ------------------------------------------------------------------

    def candidate(self, kind: str, name: str) -> Optional[Dict[str, Any]]:
        """Return one entry of the candidate configuration, or None."""
        status, data = self._rest("GET", kind, name)
        if status == 200 and isinstance(data, dict):
            entries = (data.get("result") or {}).get("entry") or []
            for entry in entries:
                if entry.get("@name") == name:
                    found: Dict[str, Any] = entry
                    return found
            return None
        if isinstance(data, dict) and str(data.get("code")) == "5":
            return None
        raise BenchError(f"read of {kind} {name}: HTTP {status}")

    def candidate_names(self, kind: str) -> List[str]:
        """Return the names of this run in the candidate, in order."""
        status, data = self._rest("GET", kind)
        if status != 200 or not isinstance(data, dict):
            raise BenchError(f"list of {kind}: HTTP {status}")
        entries = (data.get("result") or {}).get("entry") or []
        names = [str(entry.get("@name")) for entry in entries]
        return [name for name in names if name.startswith(self._settings.prefix)]

    def delete(self, kind: str, name: str) -> None:
        """Delete one entry of this run from the candidate."""
        self._guard(name)
        status, data = self._rest("DELETE", kind, name)
        if status != 200 and not (isinstance(data, dict) and data.get("code") == 5):
            raise BenchError(f"delete of {kind} {name}: HTTP {status}")

    def replace_rule(self, entry: Dict[str, Any]) -> None:
        """Replace one rule of this run in the candidate (as read, edited)."""
        name = str(entry["@name"])
        self._guard(name)
        kept = {
            key: value
            for key, value in entry.items()
            if not key.startswith("@") or key in ("@name", "@location", "@vsys")
        }
        status, _ = self._rest("PUT", "rule", name, body={"entry": [kept]})
        if status != 200:
            raise BenchError(f"replace of rule {name}: HTTP {status}")

    def create_object(self, kind: str, entry: Dict[str, Any]) -> None:
        """Create one address or service object of this run in the candidate."""
        name = str(entry["@name"])
        self._guard(name)
        body = dict(entry, **{"@location": "vsys", "@vsys": self._settings.vsys})
        status, _ = self._rest("POST", kind, name, body={"entry": [body]})
        if status != 200:
            raise BenchError(f"create of {kind} {name}: HTTP {status}")

    def create_rule(self, entry: Dict[str, Any]) -> None:
        """Create one rule of this run in the candidate, at the bottom."""
        name = str(entry["@name"])
        self._guard(name)
        body = dict(entry, **{"@location": "vsys", "@vsys": self._settings.vsys})
        status, _ = self._rest("POST", "rule", name, body={"entry": [body]})
        if status != 200:
            raise BenchError(f"create of rule {name}: HTTP {status}")

    def move_rule(self, name: str, where: str, anchor: str = "") -> None:
        """Move one rule of this run in the candidate."""
        self._guard(name)
        extra: Tuple[Tuple[str, str], ...] = (("where", where),)
        if anchor:
            extra += (("dst", anchor),)
        status, _ = self._rest("POST", "rule", name, extra=extra, action=":move")
        if status != 200:
            raise BenchError(f"move of rule {name}: HTTP {status}")

    # ------------------------------------------------------------------
    # Running configuration (operational read, decision D1)
    # ------------------------------------------------------------------

    def _vsys_node(self) -> str:
        """Return the xpath of the virtual system in the running config."""
        return assumptions.rules_node_xpath(self._settings.vsys)[
            : -len("/rulebase/security/rules")
        ]

    def running_names(self, kind: str) -> List[str]:
        """Return every name of a kind in force, in order."""
        if kind == "rule":
            xpath = assumptions.rules_node_xpath(self._settings.vsys)
        else:
            xpath = f"{self._vsys_node()}/{kind}"
        answer = self.op(assumptions.OP_RUNNING_READ.format(xpath=xpath), "running")
        if answer.status != "success":
            if "no such node" in answer.text.lower():
                return []
            raise BenchError(f"running read of {kind}: {answer.text}")
        return [
            str(entry.get("name"))
            for entry in answer.root.iter("entry")
            if entry.get("name") is not None
        ]

    def running_entry(self, kind: str, name: str) -> Optional[ET.Element]:
        """Return one entry in force, or None."""
        if kind == "rule":
            parent = assumptions.rules_node_xpath(self._settings.vsys)
        else:
            parent = f"{self._vsys_node()}/{kind}"
        xpath = f"{parent}/entry[@name='{name}']"
        answer = self.op(assumptions.OP_RUNNING_READ.format(xpath=xpath), "running")
        for entry in answer.root.iter("entry"):
            if entry.get("name") == name:
                return entry
        return None

    def running_export(self) -> str:
        """Return the whole running configuration as text (P13)."""
        answer = self.op(EXPORT_CMD)
        if answer.status != "success":
            raise BenchError(f"running export: {answer.text}")
        return ET.tostring(answer.root, encoding="unicode")

    # ------------------------------------------------------------------
    # Commits, locks and probes
    # ------------------------------------------------------------------

    def commit(self, admin: str) -> Optional[str]:
        """Commit one administrator's changes; wait for the job; return it."""
        cmd = (
            "<commit><partial><admin><member>"
            f"{_xml_literal(admin)}</member></admin></partial></commit>"
        )
        answer = self._xml(
            (("type", "commit"), ("action", "partial"), ("cmd", cmd)), "commit"
        )
        if answer.status != "success":
            raise BenchError(f"commit of {admin}: {answer.text}")
        job = answer.root.findtext("./result/job")
        if job is None:
            return None
        result = self._wait_job(job).findtext("result")
        if result != "OK":
            raise BenchError(f"commit job {job} of {admin}: {result}")
        return job

    def _wait_job(self, job: str) -> ET.Element:
        """Poll one job until it has finished; return its `job` element."""
        end = self._clock() + self._settings.job_seconds
        while True:
            status = self.op(f"<show><jobs><id>{job}</id></jobs></show>", "job")
            found = status.root.find(".//job")
            if found is not None and found.findtext("status") == "FIN":
                return found
            if self._clock() > end:
                raise BenchError(f"job {job} did not finish")
            self._sleep(2.0)

    def commit_answer(self, admin: str) -> Dict[str, Any]:
        """Send a partial commit naming `admin`; describe what happened.

        Nothing is raised: the V1.21 check records whether PAN-OS runs a
        partial commit that names an administrator other than the one whose
        key sends it.
        """
        cmd = (
            "<commit><partial><admin><member>"
            f"{_xml_literal(admin)}</member></admin></partial></commit>"
        )
        answer = self._xml(
            (("type", "commit"), ("action", "partial"), ("cmd", cmd)), "commit"
        )
        found: Dict[str, Any] = {
            "status": answer.status,
            "message": redact_and_cut(answer.text, self._settings.secrets(), 300),
            "job": answer.root.findtext("./result/job"),
        }
        if found["job"]:
            job = self._wait_job(str(found["job"]))
            found["job_result"] = job.findtext("result")
            found["job_user"] = job.findtext("user")
        return found

    def job_user_of(self, cmd: str) -> Dict[str, Any]:
        """Send an op command that starts a job; record the job's user field."""
        answer = self.op(cmd, "job probe")
        found: Dict[str, Any] = {
            "status": answer.status,
            "message": redact_and_cut(answer.text, self._settings.secrets(), 300),
            "job": answer.root.findtext(".//job"),
        }
        if answer.status == "success" and found["job"]:
            job = self._wait_job(str(found["job"]))
            found["job_user"] = job.findtext("user")
            found["job_type"] = job.findtext("type")
        return found

    def take_lock(self, kind: str) -> None:
        """Take a configuration or commit lock as this account."""
        comment = _xml_literal(self._settings.prefix)
        cmd = (
            f"<request><{kind}-lock><add><comment>{comment}</comment></add>"
            f"</{kind}-lock></request>"
        )
        answer = self.op(cmd, f"take {kind} lock")
        if answer.status != "success":
            raise BenchError(f"{kind} lock not taken: {answer.text}")

    def release_lock(self, kind: str) -> None:
        """Release this account's configuration or commit lock."""
        cmd = f"<request><{kind}-lock><remove></remove></{kind}-lock></request>"
        answer = self.op(cmd, f"release {kind} lock")
        if answer.status != "success":
            # Conformance R2-C9: a lock that stays is never passed over.
            raise BenchError(f"{kind} lock not released: {answer.text[:200]}")

    def lock_holders(self, kind: str) -> str:
        """Return the text of the lock list of a kind."""
        # Measured on PAN-OS 11.1.15: without the vsys the device answers
        # "Failed to list config locks. vsys not provided".
        vsys = _xml_literal(self._settings.vsys)
        cmd = f"<show><{kind}-locks><vsys>{vsys}</vsys></{kind}-locks></show>"
        answer = self.op(cmd, "locks")
        return ET.tostring(answer.root, encoding="unicode")

    def policy_match(self, source: str, destination: str, port: int) -> Optional[str]:
        """Return the first rule in force that matches TCP traffic, or None.

        Sent as `test security-policy-match`; the answer's form is NOT
        VERIFIED: the first `rules/entry` is read by its `name` attribute,
        or by the text before ";" (the form of older releases).
        """
        settings = self._settings
        cmd = (
            "<test><security-policy-match>"
            f"<from>{_xml_literal(settings.from_zone)}</from>"
            f"<to>{_xml_literal(settings.to_zone)}</to>"
            f"<source>{source}</source><destination>{destination}</destination>"
            "<protocol>6</protocol>"
            f"<destination-port>{port}</destination-port>"
            "</security-policy-match></test>"
        )
        answer = self.op(cmd, "policy match")
        if answer.status != "success":
            raise BenchError(f"policy match: {answer.text}")
        for entry in answer.root.iter("entry"):
            name = entry.get("name")
            if name:
                return name
            text = (entry.text or "").split(";")[0].strip()
            if text:
                return text
        return None

    def admin_probe(self, admins: Sequence[str]) -> Dict[str, Any]:
        """Send the V1.21 candidate read and describe the answer, keyless."""
        cmd = dict(assumptions.admin_proof_query())["cmd"]
        answer = self.op(cmd, "V1.21 probe")
        listed = sorted(
            {
                (entry.findtext("admin") or "").strip()
                for entry in answer.root.findall("./result/admins/entry")
            }
        )
        sessions = [
            {
                "admin": (entry.findtext("admin") or "").strip(),
                "type": entry.findtext(assumptions.ADMIN_PROOF_SESSION_TYPE_TAG),
                "fields": sorted({child.tag for child in entry}),
            }
            for entry in answer.root.findall("./result/admins/entry")
        ]
        return {
            "command": cmd,
            "status": answer.status,
            # Redacted whole, then cut (R2-S-F9).
            "message": redact_and_cut(answer.text, self._settings.secrets(), 200),
            "admins_listed": listed,
            "sessions": sessions,
            "proof_holds": {
                admin: assumptions.admin_proof_holds(answer.root, admin)
                for admin in admins
            },
        }


class Bench:
    """One run against one firewall: adapter, recorder, two clients."""

    def __init__(
        self,
        settings: BenchSettings,
        wire_for: Callable[[str, Optional[str]], Wire],
        *,
        resolver: Optional[Callable[[str, int, float], List[str]]] = None,
        sleep: Callable[[float], None] = time.sleep,
        record_dir: Optional[Path] = None,
        marker: str = LAB_MARKER,
    ) -> None:
        """Keep what this object needs; nothing is sent yet."""
        self.settings = settings
        self._wire_for = wire_for
        self._resolver = resolver
        self._sleep = sleep
        self.record_dir = record_dir
        self.marker = marker
        self.notes: Dict[str, Any] = {}
        self.held_locks: Set[str] = set()
        self.recorder = RecordingWire(
            wire_for(settings.ca_pem, None), settings.secrets()
        )
        self.admin_recorder = RecordingWire(
            wire_for(settings.ca_pem, None), settings.secrets()
        )
        self.own = Client(self.admin_recorder, settings, settings.key, sleep)
        self.second = Client(self.admin_recorder, settings, settings.wide_key, sleep)
        self.adapter = self.new_adapter()

    # ------------------------------------------------------------------
    # The module under test
    # ------------------------------------------------------------------

    def new_adapter(self, **options: Any) -> PaloAltoPanosAdapter:
        """Build a fresh adapter whose every wire is the recording wire."""
        settings = self.settings

        def factory(ca_pem: str, address: str) -> Wire:
            """Point the recording wire at a new transport; return it."""
            self.recorder.inner = self._wire_for(ca_pem, address)
            return self.recorder

        options.setdefault("deadline_seconds", settings.deadline_seconds)
        options.setdefault("sleep", self._sleep)
        if self._resolver is not None:
            options.setdefault("resolver", self._resolver)
        adapter = PaloAltoPanosAdapter(factory, **options)
        return adapter

    def context(self, **changes: Any) -> Context:
        """Return the context of this run; keyword arguments replace fields.

        `options` is merged into `vendor_options`; `vendor_options` replaces
        them.
        """
        settings = self.settings
        data: Dict[str, Any] = {
            "vendor": "palo_alto_panos",
            "mgmt_url": settings.url,
            "credentials": {"kind": "api_key", "api_key": settings.key},
            "ca_pem": settings.ca_pem,
            "managed_prefix": settings.prefix,
            "placement": {"mode": "top"},
            "request_id": f"{settings.prefix}-ctx",
            "vendor_options": {
                "rest_version": settings.rest_version,
                "vsys": settings.vsys,
                "commit_admin": settings.admin,
            },
        }
        options = changes.pop("options", None)
        if options is not None:
            data["vendor_options"] = dict(data["vendor_options"], **options)
        data.update(changes)
        return Context.from_mapping(data)

    def name(self, tag: str, part: str = "") -> str:
        """Return a name of this run: `<run prefix>-<tag>[-<part>]`."""
        return f"{self.settings.prefix}-{tag}" + (f"-{part}" if part else "")

    def block(self, tag: str, **changes: Any) -> Dict[str, Any]:
        """Return an `apply_block_rule` payload of this run."""
        settings = self.settings
        payload: Dict[str, Any] = {
            "schema_version": "1.0",
            "request_id": self.name(tag, "request"),
            "rule_name": self.name(tag),
            "action": "block",
            "source": {
                "kind": "ip",
                "value": settings.sources[0],
                "object_name": self.name(tag, "src"),
            },
            "destination": {
                "kind": "ip",
                "value": settings.destination,
                "object_name": self.name(tag, "dst"),
            },
            "service": {
                "protocol": "tcp",
                "port": 443,
                "object_name": self.name(tag, "svc"),
            },
            "ttl_seconds": None,
            "comment": "acceptance suite",
            "tags": [],
            "activate": True,
        }
        payload.update(changes)
        return payload

    def objects_of(self, payload: Dict[str, Any]) -> List[Tuple[str, str]]:
        """Return (kind, name) of every object a payload names."""
        found = [("address", payload["destination"]["object_name"])]
        if "source" in payload:
            found.insert(0, ("address", payload["source"]["object_name"]))
        for exempt in payload.get("exempt_sources", []):
            found.append(("address", exempt["object_name"]))
        found.append(("service", payload["service"]["object_name"]))
        return found

    # ------------------------------------------------------------------
    # Per test
    # ------------------------------------------------------------------

    def begin(self) -> None:
        """Start a test: a fresh adapter (no proof held), nothing recorded."""
        self.recorder = RecordingWire(self.recorder.inner, self.settings.secrets())
        self.adapter = self.new_adapter()
        self.admin_recorder.forget()
        self.admin_recorder.clear()

    def finish(self, label: str) -> None:
        """End a test: release its locks and save its recordings."""
        self.release_locks()
        self.recorder.clear()
        if self.record_dir is not None:
            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", label)
            self.recorder.save(self.record_dir / f"{safe}.json", self.marker, label)
            self.admin_recorder.save(
                self.record_dir / f"{safe}.second-account.json", self.marker, label
            )

    def note(self, item: str, value: Any) -> None:
        """Keep one observation of the run (saved in `notes.json`)."""
        self.notes[item] = redact(value, self.settings.secrets())
        if self.record_dir is not None:
            text = json.dumps(self.notes, indent=1, sort_keys=True, ensure_ascii=True)
            for secret in self.settings.secrets():
                if secret in text:
                    raise BenchError("a secret reached the notes")
            found = CONFIG_SECRET_TAG.search(text)
            if found is not None:
                raise BenchError(f"<{found.group(1)}> reached the notes")
            self.record_dir.mkdir(parents=True, exist_ok=True)
            (self.record_dir / "notes.json").write_text(text + "\n", "ascii")

    # ------------------------------------------------------------------
    # The second administrator
    # ------------------------------------------------------------------

    def second_commit(self) -> None:
        """Commit the second administrator's changes."""
        self.second.commit(self.settings.wide_admin)

    def take_lock(self, kind: str) -> None:
        """Take a lock as the second administrator; remember to release it."""
        self.held_locks.add(kind)
        self.second.take_lock(kind)

    def release_locks(self) -> None:
        """Release every lock this bench took; each in its own `finally`."""
        for kind in sorted(self.held_locks):
            try:
                self.second.release_lock(kind)
            finally:
                self.held_locks.discard(kind)

    def holds_lock(self, kind: str) -> bool:
        """Tell whether the second administrator holds a lock of a kind."""
        return self.settings.wide_admin in self.second.lock_holders(kind)

    # ------------------------------------------------------------------
    # Clean-up
    # ------------------------------------------------------------------

    def leftovers(self) -> Dict[str, List[str]]:
        """Return the names of this run still in candidate or running."""
        found: Dict[str, List[str]] = {}
        for kind in ("rule", "address", "service"):
            candidate = self.own.candidate_names(kind)
            running = [
                name
                for name in self.own.running_names(kind)
                if name.startswith(self.settings.prefix)
            ]
            if candidate:
                found[f"candidate {kind}"] = candidate
            if running:
                found[f"running {kind}"] = running
        return found

    def cleanup(self) -> Dict[str, List[str]]:
        """Remove everything of this run; commit as the module's account.

        Lists by the run prefix in the candidate (REST) and in the running
        configuration, deletes rules first and objects after, and commits
        the module's administrator. Locks this bench took are released
        first, in a `finally`. Returns what is left (empty when clean).
        """
        try:
            self.release_locks()
        finally:
            for kind in ("rule", "address", "service"):
                for name in self.own.candidate_names(kind):
                    self.own.delete(kind, name)
            if self.leftovers():
                self.own.commit(self.settings.admin)
        left = self.leftovers()
        # Conformance R2-C9: a lock of the second account still held after
        # the clean-up fails the session like a leftover name.
        held = [kind for kind in ("config", "commit") if self.holds_lock(kind)]
        if held:
            left["holds lock"] = held
        self.note("cleanup leftovers", left)
        return left


def strip_run(text: str, prefix: str) -> str:
    """Remove every whole entry of a run from an exported config (P13).

    Only an `entry` whose name begins with the run prefix goes; a member
    that names a run object inside another entry stays, and then the prefix
    is still in the text and the comparison fails (conformance C11: a run
    object added to a rule outside the run is a change outside the run).
    What remains is the configuration outside the run, in a canonical form:
    two exports taken before and after the run must give the same text.

    Raises:
        BenchError: the prefix still appears after the run's entries went.
    """
    root = ET.fromstring(text)  # nosec B314 - our own serialisation of xmlapi
    for parent in list(root.iter()):
        for child in list(parent):
            name = child.get("name") or ""
            if child.tag == "entry" and name.startswith(prefix):
                parent.remove(child)
    for element in root.iter():
        element.tail = None
        if element.text is not None and not element.text.strip():
            element.text = None
    kept = ET.tostring(root, encoding="unicode")
    if prefix in kept:
        raise BenchError("a name of the run is used outside the run's own entries")
    return kept


# Element names whose text is a secret in a configuration export: hashes,
# keys, passwords and the like (conformance R2-C6). Matched in lower case,
# anywhere in the tag name.
SECRET_ELEMENT = re.compile(
    r"(phash|private-key|public-key|bind-password|password|passwd|secret|"
    r"passphrase|psk|token|community|key|hash)"
)
REMOVED = "REMOVED"


def sanitize_export(text: str) -> str:
    """Return an exported configuration with every secret element's value gone.

    The text (and any child) of an element whose name marks a secret is
    replaced by "REMOVED". The result is checked again; a value left under
    such a tag raises BenchError, and nothing is written.
    """
    root = ET.fromstring(text)  # nosec B314 - our own serialisation of xmlapi
    for element in root.iter():
        if SECRET_ELEMENT.search(element.tag.lower()):
            for child in list(element):
                element.remove(child)
            element.attrib.clear()
            element.text = REMOVED
    clean = ET.tostring(root, encoding="unicode")
    for element in ET.fromstring(clean).iter():  # nosec B314 - just written
        if SECRET_ELEMENT.search(element.tag.lower()):
            if len(element) or (element.text or REMOVED) != REMOVED:
                raise BenchError(f"a value under <{element.tag}> was not removed")
    return clean


def secret_leaks(texts: Mapping[str, str], secrets: Sequence[str]) -> List[str]:
    """Name each place that holds a secret in any A.8 spelling (no value)."""
    leaks = []
    for index, secret in enumerate(secrets):
        if not secret:
            continue
        forms = _spellings(secret)
        for where, text in texts.items():
            if any(form in text for form in forms):
                leaks.append(f"secret {index + 1} in {where}")
    return leaks


class _SessionLines(logging.Handler):
    """Keep every log line of the module, never shown."""

    def __init__(self) -> None:
        """Collect from DEBUG on."""
        super().__init__(logging.DEBUG)
        self.lines: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        """Keep one formatted line."""
        self.lines.append(self.format(record))


class SessionEvidence:
    """Run-level evidence of the acceptance suite (conformance R2-C6).

    `start` exports the running configuration before the first test and
    attaches a DEBUG handler to the module's logger; `finish`, after the
    clean-up, exports again, writes both exports sanitized and the diff of
    the parts outside the run into the record folder, compares those parts,
    and searches every recorded file and every log line for every secret of
    the run in every A.8 spelling.
    """

    def __init__(self, bench: "Bench") -> None:
        """Bind to one bench; nothing is read yet."""
        self.bench = bench
        self.before = ""
        self.handler = _SessionLines()
        self._logger = logging.getLogger(LOGGER_NAME)
        self._level = self._logger.level

    def start(self) -> None:
        """Export before the first test; start collecting log lines."""
        self.before = self.bench.own.running_export()
        self._logger.addHandler(self.handler)
        self._logger.setLevel(logging.DEBUG)

    def finish(self) -> List[str]:
        """Export after the clean-up; write, compare, search. Return faults."""
        self._logger.removeHandler(self.handler)
        self._logger.setLevel(self._level)
        bench = self.bench
        faults: List[str] = []
        after = bench.own.running_export()
        prefix = bench.settings.prefix
        try:
            outside = [strip_run(self.before, prefix), strip_run(after, prefix)]
        except BenchError as error:
            outside = ["", ""]
            faults.append(str(error))
        if outside[0] != outside[1]:
            faults.append("the running configuration outside the run changed")
        folder = bench.record_dir
        if folder is not None:
            folder.mkdir(parents=True, exist_ok=True)
            files = {
                "export-before.sanitized.xml": sanitize_export(self.before),
                "export-after.sanitized.xml": sanitize_export(after),
                "export-outside-run.diff": "".join(
                    difflib.unified_diff(
                        sanitize_export(outside[0] or "<x/>").splitlines(True),
                        sanitize_export(outside[1] or "<x/>").splitlines(True),
                        "before",
                        "after",
                    )
                ),
            }
            for name, text in files.items():
                (folder / name).write_text(text, encoding="ascii", errors="replace")
            texts = {
                str(path.relative_to(folder)): path.read_text(
                    encoding="ascii", errors="replace"
                )
                for path in sorted(folder.rglob("*"))
                if path.is_file()
            }
        else:
            texts = {}
        texts["log lines"] = "\n".join(self.handler.lines)
        faults += secret_leaks(texts, bench.settings.secrets())
        return faults
