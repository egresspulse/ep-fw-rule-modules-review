"""A stateful stand-in for one PAN-OS firewall, for tests without a network.

`FakeFirewall` is a wire (it has the `send` method of `transport.Wire`). It
keeps a candidate and a running configuration, answers the REST and XML API
requests this module sends, and models what the module's tests need: the
partial commit of one administrator (other administrators' changes stay
uncommitted; a partial commit is refused with code 13 while another
administrator has an uncommitted change in the same rulebase, as measured
on PAN-OS 11.1.15 on 2026-10-11), commit jobs, configuration and commit
locks held by another administrator, the narrow role of section 1.6 (XML
`commit` and `op` only), and faults injected per request.

The answers follow the device facts of 2026-10-09 where they exist (the
"No such node" answer of 72 bytes, the plain-text role refusal of HTTP 403,
the operational read of the running configuration without `/config/`) and
the module's own assumptions (`assumptions.py`) everywhere else. It is a
model, not evidence: nothing here was received from a firewall.
"""

from __future__ import annotations

import html
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qsl, unquote, urlsplit

from palo_alto_panos.transport import WireFailure, WireOutcome, WireResponse

ADMIN = "ep-firewall-svc"
OTHER_ADMIN = "admin2"
RULES_PATH = (
    "devices/entry[@name='localhost.localdomain']/vsys/entry[@name='{vsys}']"
    "/rulebase/security/rules"
)
NO_SUCH_NODE = (
    '<response status="error"><msg><line>No such node</line></msg></response>'
)
ROLE_REFUSAL = "API Error: Type [{kind}] not authorized for user role."
LOCK_MESSAGE = "Other administrators are holding device-wide commit locks."
CONFIG_LOCK_MESSAGE = "configuration is locked by {holder} (config lock)"
# The refusal of a partial commit while another administrator has an
# uncommitted change in the same rulebase (PAN-OS 11.1.15, 2026-10-11).
BLOCKED_HEADER = (
    "This operation is blocked because of following changes by other " "administrators:"
)
BLOCKED_LINE = "{rule} modified by {admin} in vsys {vsys} rulebase security rules"
BLOCKED_ADVICE = (
    "To proceed with the operation, please select all of these administrators."
)

Entry = Dict[str, Any]


@dataclass
class Request:
    """One request as the fake received it."""

    method: str
    url: str
    headers: Dict[str, str]
    body: Optional[bytes]
    path: str = ""
    query: Dict[str, str] = field(default_factory=dict)
    form: Dict[str, str] = field(default_factory=dict)

    def target(self) -> str:
        """Return "METHOD path?query" with the query decoded."""
        query = urlsplit(self.url).query
        return f"{self.method} {self.path}?{unquote(query)}"

    def is_rest(self, method: str, resource: str) -> bool:
        """Tell whether this is a REST request of a method on a resource."""
        return self.method == method and self.path.endswith("/" + resource)

    def is_xml(self, kind: str, fragment: str = "") -> bool:
        """Tell whether this is an XML API request of a type, holding text."""
        if self.path != "/api/" or self.query.get("type") != kind:
            return False
        return fragment in self.query.get("cmd", "") + self.query.get("xpath", "")

    def json(self) -> Any:
        """Return the JSON body."""
        return json.loads(self.body or b"null")


Answer = Union[WireOutcome, Callable[[Request], WireOutcome]]


@dataclass
class Fault:
    """An answer the fake gives instead of its own, while `times` lasts."""

    match: Callable[[Request], bool]
    answer: Answer
    times: Optional[int] = None
    hits: int = 0


@dataclass
class Job:
    """One commit job; it answers "running" `polls_left` more times."""

    job_id: str
    admin: str
    polls_left: int
    result: str
    details: str = ""
    finished: bool = False
    # A full commit (`<commit></commit>`): every administrator's changes.
    full: bool = False


@dataclass
class Config:
    """One configuration: the rules in rulebase order and the objects."""

    rules: List[Entry] = field(default_factory=list)
    addresses: Dict[str, Entry] = field(default_factory=dict)
    services: Dict[str, Entry] = field(default_factory=dict)

    def copy(self) -> "Config":
        """Return a deep copy."""
        return Config(
            rules=json.loads(json.dumps(self.rules)),
            addresses=json.loads(json.dumps(self.addresses)),
            services=json.loads(json.dumps(self.services)),
        )

    def rule(self, name: str) -> Optional[Entry]:
        """Return the rule of that name, or None."""
        for entry in self.rules:
            if entry.get("@name") == name:
                return entry
        return None

    def names(self) -> List[str]:
        """Return the rule names in order."""
        return [str(entry.get("@name")) for entry in self.rules]

    def objects(self, kind: str) -> Dict[str, Entry]:
        """Return the address or service objects."""
        return self.addresses if kind == "address" else self.services


def allow_rule(name: str, **fields: Any) -> Entry:
    """Build an allow rule entry like the lab's `lab-allow-outbound`."""
    entry: Entry = {
        "@name": name,
        "from": {"member": ["trust"]},
        "to": {"member": ["untrust"]},
        "source": {"member": ["any"]},
        "destination": {"member": ["any"]},
        "application": {"member": ["any"]},
        "service": {"member": ["any"]},
        "action": "allow",
        "log-end": "yes",
    }
    entry.update(fields)
    return entry


def json_answer(status: int, body: Any) -> WireResponse:
    """Build a JSON answer."""
    return WireResponse(status, {"content-type": "application/json"}, _dump(body))


def xml_answer(text: str, status: int = 200) -> WireResponse:
    """Build an XML answer."""
    return WireResponse(status, {"content-type": "application/xml"}, text.encode())


def rest_error(
    code: int, message: str, cause: Optional[int] = None, status: int = 400
) -> WireResponse:
    """Build a REST error in the vendor's documented shape."""
    body: Dict[str, Any] = {"code": code, "message": message}
    if cause is not None:
        causes = [{"code": cause, "module": "panui_mgmt", "description": message}]
        body["details"] = [{"@type": "CauseInfo", "causes": causes}]
    return json_answer(status, body)


def _dump(body: Any) -> bytes:
    """Serialise a JSON body."""
    return json.dumps(body).encode("utf-8")


def to_xml(entry: Entry) -> str:
    """Write a REST rule or object entry as the XML of the configuration."""
    name = html.escape(str(entry.get("@name", "")), quote=True)
    inner = "".join(
        _xml_child(key, value)
        for key, value in entry.items()
        if not key.startswith("@")
    )
    return f'<entry name="{name}">{inner}</entry>'


def _xml_child(key: str, value: Any) -> str:
    """Write one field of an entry as XML."""
    if isinstance(value, dict) and set(value) == {"member"}:
        members = value["member"]
        if isinstance(members, str):
            members = [members]
        text = "".join(f"<member>{html.escape(str(m))}</member>" for m in members)
        return f"<{key}>{text}</{key}>"
    if isinstance(value, dict):
        inner = "".join(_xml_child(k, v) for k, v in value.items())
        return f"<{key}>{inner}</{key}>"
    return f"<{key}>{html.escape(str(value))}</{key}>"


class FakeFirewall:
    """A PAN-OS firewall in memory; see the module docstring."""

    def __init__(
        self,
        *,
        vsys: str = "vsys1",
        rest_version: str = "v11.1",
        zones: Sequence[str] = ("trust", "untrust"),
        role: str = "narrow",
        clock: Optional[Any] = None,
        cost: float = 0.0,
    ) -> None:
        """Build an empty firewall with two zones and one module account."""
        self.vsys = vsys
        self.rest_version = rest_version
        self.zones = set(zones)
        self.role = role
        self.clock = clock
        self.cost = cost
        self.passwords: Dict[str, str] = {ADMIN: "FAKE-PASSWORD-not-real"}
        self.keys: Dict[str, str] = {"FAKE-API-KEY-not-a-real-key": ADMIN}
        self.candidate = Config()
        self.running = Config()
        self.dirty: Dict[Tuple[str, str], str] = {}
        self.jobs: Dict[str, Job] = {}
        self.next_job = 1
        self.job_polls = 1
        self.job_result = "OK"
        self.config_lock: Optional[str] = None
        self.commit_lock: Optional[str] = None
        self.faults: List[Fault] = []
        self.received: List[Request] = []
        self.issued = 0
        # Administrators whose role also holds the XML API item `config`
        # (the lab's `ep-fw-api-wide`), whatever `role` says for the rest.
        self.wide_admins: Set[str] = set()
        # True: a partial commit is refused (code 13) while another
        # administrator has an uncommitted rule change, as PAN-OS 11.1.15
        # does. False: the model before that measurement, where the other
        # administrator's change simply stays uncommitted.
        self.block_partial_commits = True

    # ------------------------------------------------------------------
    # Set-up helpers for tests
    # ------------------------------------------------------------------

    def add_running_rule(self, entry: Entry, position: Optional[int] = None) -> None:
        """Put a rule in both configurations, as committed long ago."""
        for config in (self.candidate, self.running):
            copy = json.loads(json.dumps(entry))
            if position is None:
                config.rules.append(copy)
            else:
                config.rules.insert(position, copy)

    def add_object(self, kind: str, entry: Entry, running: bool = True) -> None:
        """Put an address or service object in the candidate (and running)."""
        configs = [self.candidate] + ([self.running] if running else [])
        for config in configs:
            config.objects(kind)[str(entry["@name"])] = json.loads(json.dumps(entry))

    def add_admin(self, key: str, admin: str, wide: bool = False) -> None:
        """Give another administrator an API key, with the wide role or not."""
        self.keys[key] = admin
        if wide:
            self.wide_admins.add(admin)

    def stage_as(self, admin: str, change: Callable[[Config], None]) -> None:
        """Change the candidate as another administrator, uncommitted."""
        before = self.candidate.copy()
        change(self.candidate)
        for name in set(before.names()) ^ set(self.candidate.names()):
            self.dirty[("rule", name)] = admin
        for entry in self.candidate.rules:
            name = str(entry["@name"])
            if before.rule(name) != entry:
                self.dirty[("rule", name)] = admin
        if before.names() != self.candidate.names():
            self.dirty[("order", "")] = admin

    def commit_as(self, admin: str) -> None:
        """Commit the changes of one administrator at once (no job)."""
        self._apply(admin)

    def fail(
        self,
        match: Union[str, Callable[[Request], bool]],
        answer: Answer,
        times: Optional[int] = None,
    ) -> Fault:
        """Answer requests that match with `answer`, `times` times or always.

        A string matches when it is part of `Request.target()`.
        """
        if isinstance(match, str):
            text = match

            def matcher(request: Request) -> bool:
                """Match a request whose target holds the text."""
                return text in request.target()

            match = matcher
        fault = Fault(match, answer, times)
        self.faults.append(fault)
        return fault

    # ------------------------------------------------------------------
    # What tests read back
    # ------------------------------------------------------------------

    def targets(self) -> List[str]:
        """Return the target of every request received, in order."""
        return [request.target() for request in self.received]

    def writes(self) -> List[str]:
        """Return the targets of the requests that change the firewall."""
        found = []
        for request in self.received:
            if request.path.startswith("/restapi/") and request.method != "GET":
                found.append(request.target())
            elif request.is_xml("commit"):
                found.append(request.target())
        return found

    def commits(self) -> List[str]:
        """Return the targets of every commit request received."""
        return [r.target() for r in self.received if r.is_xml("commit")]

    def staged_by(self, admin: str) -> List[Tuple[str, str]]:
        """Return the uncommitted changes of one administrator."""
        return sorted(key for key, owner in self.dirty.items() if owner == admin)

    # ------------------------------------------------------------------
    # The wire
    # ------------------------------------------------------------------

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Answer one request."""
        parts = urlsplit(url)
        request = Request(method, url, dict(headers), body, path=parts.path)
        request.query = dict(parse_qsl(parts.query, keep_blank_values=True))
        if body and headers.get("Content-Type", "").startswith("application/x-www"):
            request.form = dict(parse_qsl(body.decode("ascii")))
        self.received.append(request)
        if self.clock is not None:
            self.clock.now += self.cost
        for fault in self.faults:
            if fault.times is not None and fault.hits >= fault.times:
                continue
            if fault.match(request):
                fault.hits += 1
                answer = fault.answer
                return answer(request) if callable(answer) else answer
        return self._answer(request)

    def _answer(self, request: Request) -> WireOutcome:
        """Dispatch a request to the REST or the XML side."""
        if request.path == "/api/":
            return self._xml(request)
        if request.path.startswith(f"/restapi/{self.rest_version}/"):
            return self._rest(request)
        return json_answer(404, {"message": "not found"})

    def _caller(self, request: Request) -> Optional[str]:
        """Return the administrator who owns the key of a request."""
        return self.keys.get(request.headers.get("X-PAN-KEY", ""))

    # ------------------------------------------------------------------
    # REST API
    # ------------------------------------------------------------------

    def _rest(self, request: Request) -> WireOutcome:
        """Answer a REST request."""
        admin = self._caller(request)
        if admin is None:
            return rest_error(16, "Unauthorized", status=401)
        resource = request.path.split("/", 3)[3]
        base, _, action = resource.partition(":")
        kinds = {
            "Objects/Addresses": "address",
            "Objects/Services": "service",
            "Policies/SecurityRules": "rule",
        }
        if base not in kinds:
            return json_answer(403, {"message": "Forbidden"})
        query = request.query
        if query.get("location") != "vsys" or query.get("vsys") != self.vsys:
            return rest_error(3, "Invalid vsys", 12)
        kind = kinds[base]
        name = query.get("name")
        if request.method == "GET":
            return self._rest_read(kind, name)
        if self.config_lock not in (None, admin):
            message = CONFIG_LOCK_MESSAGE.format(holder=self.config_lock)
            return rest_error(10, message)
        if name is None:
            return rest_error(3, "Missing Query Parameter: name", 7)
        if action == "move":
            return self._rest_move(admin, name, query)
        if request.method == "POST":
            return self._rest_create(admin, kind, name, request.json())
        if request.method == "PUT":
            return self._rest_replace(admin, kind, name, request.json())
        if request.method == "DELETE":
            return self._rest_delete(admin, kind, name)
        return rest_error(3, "Unsupported method")

    def _rest_read(self, kind: str, name: Optional[str]) -> WireOutcome:
        """Read one entry by name, or list every entry."""
        if kind == "rule":
            found = list(self.candidate.rules)
        else:
            found = list(self.candidate.objects(kind).values())
        if name is not None:
            found = [entry for entry in found if entry.get("@name") == name]
            if not found:
                return rest_error(5, "Object Not Present", 7, status=404)
        count = str(len(found))
        result = {"@count": count, "@total-count": count, "entry": found}
        return json_answer(200, {"@status": "success", "@code": "19", "result": result})

    def _body_entry(self, body: Any, name: str) -> Optional[Entry]:
        """Return the one entry of a write body, or None when malformed."""
        if not isinstance(body, dict) or not isinstance(body.get("entry"), list):
            return None
        entries = body["entry"]
        if len(entries) != 1 or entries[0].get("@name") != name:
            return None
        entry: Entry = dict(entries[0])
        return entry

    def _invalid_reference(self, entry: Entry) -> Optional[str]:
        """Return what a rule names that does not exist, or None."""
        for field_name in ("from", "to"):
            for zone in entry.get(field_name, {}).get("member", []):
                if zone != "any" and zone not in self.zones:
                    return f"{field_name} '{zone}' is not an allowed keyword"
        for field_name in ("source", "destination"):
            for member in entry.get(field_name, {}).get("member", []):
                if member == "any" or re.match(r"^[0-9a-fA-F.:/-]+$", member):
                    continue
                if member not in self.candidate.addresses:
                    return f"{field_name} '{member}' is not an allowed keyword"
        for member in entry.get("service", {}).get("member", []):
            if member in ("any", "application-default", "service-https"):
                continue
            if member not in self.candidate.services:
                return f"service '{member}' is not an allowed keyword"
        return None

    def _rest_create(self, admin: str, kind: str, name: str, body: Any) -> WireOutcome:
        """Create a rule (at the bottom) or an object."""
        entry = self._body_entry(body, name)
        if entry is None:
            return rest_error(3, "Malformed Command", 18)
        if kind == "rule":
            if self.candidate.rule(name) is not None:
                return rest_error(6, "Object Already Exists", 8, status=409)
            invalid = self._invalid_reference(entry)
            if invalid is not None:
                return rest_error(3, f"Invalid Object: {name} -> {invalid}", 12)
            self.candidate.rules.append(entry)
        else:
            objects = self.candidate.objects(kind)
            if name in objects:
                return rest_error(6, "Object Already Exists", 8, status=409)
            objects[name] = entry
        self._mark(kind, name, admin)
        return self._done()

    def _rest_replace(self, admin: str, kind: str, name: str, body: Any) -> WireOutcome:
        """Replace a rule or an object in place."""
        entry = self._body_entry(body, name)
        if entry is None:
            return rest_error(3, "Malformed Command", 18)
        if kind == "rule":
            for index, existing in enumerate(self.candidate.rules):
                if existing.get("@name") == name:
                    invalid = self._invalid_reference(entry)
                    if invalid is not None:
                        return rest_error(3, f"Invalid Object: {invalid}", 12)
                    self.candidate.rules[index] = entry
                    self._mark(kind, name, admin)
                    return self._done()
            return rest_error(5, "Object Not Present", 7, status=404)
        objects = self.candidate.objects(kind)
        if name not in objects:
            return rest_error(5, "Object Not Present", 7, status=404)
        objects[name] = entry
        self._mark(kind, name, admin)
        return self._done()

    def _rest_delete(self, admin: str, kind: str, name: str) -> WireOutcome:
        """Delete a rule, or an object nothing refers to."""
        if kind == "rule":
            entry = self.candidate.rule(name)
            if entry is None:
                return rest_error(5, "Object Not Present", 7, status=404)
            self.candidate.rules.remove(entry)
        else:
            objects = self.candidate.objects(kind)
            if name not in objects:
                return rest_error(5, "Object Not Present", 7, status=404)
            fields = ("source", "destination") if kind == "address" else ("service",)
            for rule in self.candidate.rules:
                for field_name in fields:
                    if name in rule.get(field_name, {}).get("member", []):
                        message = "Reference count not zero"
                        return rest_error(3, message, 10)
            del objects[name]
        self._mark(kind, name, admin)
        return self._done()

    def _rest_move(self, admin: str, name: str, query: Dict[str, str]) -> WireOutcome:
        """Move a rule to the top, the bottom, or before or after another."""
        entry = self.candidate.rule(name)
        if entry is None:
            return rest_error(5, "Object Not Present", 7, status=404)
        where = query.get("where")
        rules = [rule for rule in self.candidate.rules if rule is not entry]
        if where == "top":
            rules.insert(0, entry)
        elif where == "bottom":
            rules.append(entry)
        elif where in ("before", "after"):
            names = [str(rule.get("@name")) for rule in rules]
            anchor = query.get("dst", "")
            if anchor not in names:
                return rest_error(5, "Object Not Present", 7, status=404)
            index = names.index(anchor) + (1 if where == "after" else 0)
            rules.insert(index, entry)
        else:
            return rest_error(3, "Invalid where", 17)
        self.candidate.rules = rules
        self._mark("order", "", admin)
        return self._done()

    def _mark(self, kind: str, name: str, admin: str) -> None:
        """Note an uncommitted change, or forget it when it was undone.

        A change is pending while the candidate differs from the running
        configuration for that entity (or for the rule order).
        """
        if kind == "order":
            same = [n for n in self.candidate.names() if n in self.running.names()]
            pending = same != [n for n in self.running.names() if n in same]
        elif kind == "rule":
            pending = self.candidate.rule(name) != self.running.rule(name)
        else:
            pending = self.candidate.objects(kind).get(name) != self.running.objects(
                kind
            ).get(name)
        if pending:
            self.dirty[(kind, name)] = admin
        else:
            self.dirty.pop((kind, name), None)

    def _done(self) -> WireResponse:
        """Build the documented answer of a successful write."""
        body = {"@status": "success", "@code": "20", "msg": "command succeeded"}
        return json_answer(200, body)

    # ------------------------------------------------------------------
    # XML API
    # ------------------------------------------------------------------

    def _xml(self, request: Request) -> WireOutcome:
        """Answer an XML API request."""
        kind = request.query.get("type", "")
        if kind == "keygen":
            return self._keygen(request)
        admin = self._caller(request)
        if admin is None:
            return xml_answer(
                "<response status='error' code='403'><result>"
                "<msg>Invalid Credential</msg></result></response>",
                403,
            )
        wide = self.role == "wide" or admin in self.wide_admins
        allowed = {"commit", "op"} | ({"config"} if wide else set())
        if kind not in allowed:
            text = ROLE_REFUSAL.format(kind=kind)
            return WireResponse(403, {}, text.encode())
        if kind == "commit":
            return self._commit(admin, request.query.get("cmd", ""))
        if kind == "config":
            return self._config(request.query)
        return self._op(admin, request.query.get("cmd", ""))

    def _config(self, query: Dict[str, str]) -> WireOutcome:
        """Read with `type=config` (wide role): show is running, get candidate."""
        xpath = query.get("xpath", "")
        if not xpath.startswith("/config/"):
            return xml_answer(NO_SUCH_NODE)
        config = self.running if query.get("action") == "show" else self.candidate
        return self._read_rules(config, xpath[len("/config/") :])

    def _keygen(self, request: Request) -> WireOutcome:
        """Issue a key for a user and password."""
        user = request.form.get("user", "")
        password = request.form.get("password", "")
        if self.passwords.get(user) != password or not password:
            return xml_answer(
                "<response status='error' code='403'><result>"
                "<msg>Invalid Credential</msg></result></response>",
                403,
            )
        self.issued += 1
        key = f"FAKE-SESSION-KEY-{self.issued}"
        self.keys[key] = user
        return xml_answer(
            f"<response status='success'><result><key>{key}</key></result></response>"
        )

    def _commit(self, admin: str, cmd: str) -> WireOutcome:
        """Start the partial commit of one administrator, or a full commit."""
        if cmd == "<commit></commit>":
            if self.commit_lock not in (None, admin):
                return xml_answer(
                    f"<response status='error'><msg><line>{LOCK_MESSAGE}</line>"
                    "</msg></response>"
                )
            if not self.dirty:
                return xml_answer(
                    "<response status='success' code='19'>"
                    "<msg>There are no changes to commit.</msg></response>"
                )
            return self._enqueue(admin, full=True)
        found = re.fullmatch(
            r"<commit><partial><admin><member>([^<]*)</member></admin>"
            r"</partial></commit>",
            cmd,
        )
        if found is None:
            return xml_answer(
                "<response status='error' code='17'><msg>Invalid command</msg>"
                "</response>"
            )
        member = html.unescape(found.group(1))
        if self.commit_lock not in (None, admin):
            return xml_answer(
                f"<response status='error'><msg><line>{LOCK_MESSAGE}</line>"
                "</msg></response>"
            )
        if not self.staged_by(member):
            return xml_answer(
                "<response status='success' code='19'>"
                "<msg>There are no changes to commit.</msg></response>"
            )
        blocked = self.blocking_changes(member)
        if blocked and self.block_partial_commits:
            lines = [BLOCKED_HEADER]
            lines += [
                BLOCKED_LINE.format(rule=name, admin=owner, vsys=self.vsys)
                for name, owner in blocked
            ]
            lines.append(BLOCKED_ADVICE)
            body = "".join(f"<line>{html.escape(line)}</line>" for line in lines)
            return xml_answer(
                f"<response status='error' code='13'><msg>{body}</msg></response>"
            )
        return self._enqueue(member)

    def blocking_changes(self, member: str) -> List[Tuple[str, str]]:
        """Return (rule, administrator) of other administrators' rule changes."""
        return sorted(
            (name, owner)
            for (kind, name), owner in self.dirty.items()
            if kind == "rule" and owner != member
        )

    def _enqueue(self, member: str, full: bool = False) -> WireOutcome:
        """Start a commit job for one administrator's changes (or everyone's)."""
        job_id = str(self.next_job)
        self.next_job += 1
        self.jobs[job_id] = Job(
            job_id, member, self.job_polls, self.job_result, full=full
        )
        return xml_answer(
            "<response status='success' code='19'><result><msg><line>"
            f"Commit job enqueued with jobid {job_id}</line></msg>"
            f"<job>{job_id}</job></result></response>"
        )

    def _finish(self, job: Job) -> None:
        """End a job once: apply the administrator's changes on success."""
        if job.finished:
            return
        job.finished = True
        if job.result == "OK":
            owners = sorted(set(self.dirty.values())) if job.full else [job.admin]
            for owner in owners:
                self._apply(owner)
        elif not job.details:
            job.details = "Validation Error: commit failed"

    def _apply(self, admin: str) -> None:
        """Copy one administrator's changes from candidate to running."""
        mine = [key for key, owner in self.dirty.items() if owner == admin]
        for kind, name in mine:
            del self.dirty[(kind, name)]
            if kind in ("address", "service"):
                objects = self.candidate.objects(kind)
                if name in objects:
                    self.running.objects(kind)[name] = dict(objects[name])
                else:
                    self.running.objects(kind).pop(name, None)
        rule_names = {name for kind, name in mine if kind == "rule"}
        running_names = set(self.running.names())
        for name in rule_names:
            if self.candidate.rule(name) is not None:
                running_names.add(name)
            else:
                running_names.discard(name)
        order = [n for n in self.candidate.names() if n in running_names]
        order += [
            n for n in self.running.names() if n not in order and n in running_names
        ]
        rules: List[Entry] = []
        for name in order:
            source = self.candidate if name in rule_names else self.running
            entry = source.rule(name) or self.running.rule(name)
            if entry is not None:
                rules.append(json.loads(json.dumps(entry)))
        self.running.rules = rules

    def _op(self, admin: str, cmd: str) -> WireOutcome:
        """Answer an operational command."""
        job = re.fullmatch(r"<show><jobs><id>([0-9]+)</id></jobs></show>", cmd)
        if job is not None:
            return self._job(job.group(1))
        if cmd == "<show><jobs><all></all></jobs></show>":
            jobs = "".join(self._job_xml(j) for j in self.jobs.values())
            return xml_answer(
                f"<response status='success'><result>{jobs}</result></response>"
            )
        if cmd == "<show><system><info></info></system></show>":
            return xml_answer(
                "<response status='success'><result><system>"
                "<hostname>fw-fake</hostname><model>PA-VM</model>"
                "<serial>000000000000001</serial><sw-version>11.1.15</sw-version>"
                "</system></result></response>"
            )
        if cmd == "<show><admins></admins></show>":
            return xml_answer(
                "<response status='success'><result><admins><entry>"
                f"<admin>{html.escape(admin)}</admin><type>XML API</type>"
                "</entry></admins></result></response>"
            )
        if cmd == "<show><config><running></running></config></show>":
            return self._export(self.running)
        read = re.fullmatch(
            r"<show><config><running><xpath>(.*)</xpath></running></config></show>",
            cmd,
        )
        if read is not None:
            return self._read_running(html.unescape(read.group(1)))
        lock = self._lock_command(admin, cmd)
        if lock is not None:
            return lock
        match = re.fullmatch(
            r"<test><security-policy-match>(.*)</security-policy-match></test>", cmd
        )
        if match is not None:
            return self._policy_match(match.group(1))
        return xml_answer(
            "<response status='error' code='17'><msg>Invalid command</msg></response>"
        )

    def _export(self, config: Config) -> WireOutcome:
        """Answer the read of a whole configuration (a model of it)."""
        vsys = html.escape(self.vsys, quote=True)
        rules = "".join(to_xml(entry) for entry in config.rules)
        addresses = "".join(to_xml(e) for e in config.addresses.values())
        services = "".join(to_xml(e) for e in config.services.values())
        return xml_answer(
            "<response status='success'><result><config><devices>"
            "<entry name='localhost.localdomain'><vsys>"
            f"<entry name='{vsys}'><address>{addresses}</address>"
            f"<service>{services}</service><rulebase><security><rules>{rules}"
            "</rules></security></rulebase></entry></vsys></entry></devices>"
            "</config></result></response>"
        )

    def _lock_command(self, admin: str, cmd: str) -> Optional[WireOutcome]:
        """Take, drop or show a configuration or commit lock (assumed forms)."""
        found = re.fullmatch(
            r"<request><(config|commit)-lock><(add|remove)>.*</\2></\1-lock></request>",
            cmd,
        )
        if found is not None:
            kind, verb = found.group(1), found.group(2)
            holder = self.config_lock if kind == "config" else self.commit_lock
            if verb == "add":
                if holder not in (None, admin):
                    return xml_answer(
                        "<response status='error'><msg><line>"
                        f"{kind} is locked by {html.escape(holder or '')}"
                        "</line></msg></response>"
                    )
                holder = admin
            elif holder == admin:
                holder = None
            if kind == "config":
                self.config_lock = holder
            else:
                self.commit_lock = holder
            return xml_answer(
                "<response status='success'><result>done</result></response>"
            )
        # The device needs the vsys named (measured on PAN-OS 11.1.15).
        shown = re.fullmatch(
            r"<show><(config|commit)-locks><vsys>[^<]+</vsys></\1-locks></show>", cmd
        )
        if shown is None:
            return None
        kind = shown.group(1)
        holder = self.config_lock if kind == "config" else self.commit_lock
        entries = ""
        if holder is not None:
            entries = (
                f"<entry name='{html.escape(holder)}'>"
                f"<name>{html.escape(holder)}</name><type>{kind}</type></entry>"
            )
        return xml_answer(
            f"<response status='success'><result><{kind}-locks>{entries}"
            f"</{kind}-locks></result></response>"
        )

    def _policy_match(self, fields_xml: str) -> WireOutcome:
        """Answer `test security-policy-match` from the running rulebase.

        The first rule that matches zones, source, destination and TCP port
        is named; an FQDN object or a named group never matches here.
        """
        fields = dict(re.findall(r"<([a-z-]+)>([^<]*)</\1>", fields_xml))
        for entry in self.running.rules:
            if entry.get("disabled") == "yes":
                continue
            checks = (
                self._zone_ok(entry, "from", fields.get("from", "")),
                self._zone_ok(entry, "to", fields.get("to", "")),
                self._address_ok(entry, "source", fields.get("source", "")),
                self._address_ok(entry, "destination", fields.get("destination", "")),
                self._port_ok(entry, fields.get("destination-port", "")),
            )
            if all(checks):
                name = html.escape(str(entry["@name"]), quote=True)
                return xml_answer(
                    "<response status='success'><result><rules>"
                    f'<entry name="{name}"><index>1</index></entry>'
                    "</rules></result></response>"
                )
        return xml_answer(
            "<response status='success'><result><rules/></result></response>"
        )

    @staticmethod
    def _zone_ok(entry: Entry, field_name: str, zone: str) -> bool:
        """Tell whether a rule's zone list admits a zone."""
        members = entry.get(field_name, {}).get("member", [])
        return "any" in members or zone in members

    def _address_ok(self, entry: Entry, field_name: str, value: str) -> bool:
        """Tell whether a rule's address list admits an address."""
        members = entry.get(field_name, {}).get("member", [])
        if "any" in members:
            return True
        for member in members:
            spec = self.running.addresses.get(member, {}).get("ip-netmask", member)
            try:
                network = ipaddress.ip_network(spec, strict=False)
                if ipaddress.ip_address(value) in network:
                    return True
            except ValueError:
                continue
        return False

    def _port_ok(self, entry: Entry, port: str) -> bool:
        """Tell whether a rule's service list admits a TCP port."""
        members = entry.get("service", {}).get("member", [])
        if "any" in members or "application-default" in members:
            return True
        for member in members:
            service = self.running.services.get(member, {})
            if str(service.get("protocol", {}).get("tcp", {}).get("port")) == port:
                return True
        return False

    def _job(self, job_id: str) -> WireOutcome:
        """Answer the status of one job, moving it on by one poll."""
        job = self.jobs.get(job_id)
        if job is None:
            return xml_answer(
                "<response status='error'><msg><line>job not found</line></msg>"
                "</response>"
            )
        if job.polls_left > 0:
            job.polls_left -= 1
            running = self._job_xml(job, running=True)
            return xml_answer(
                f"<response status='success'><result>{running}</result></response>"
            )
        self._finish(job)
        return xml_answer(
            f"<response status='success'><result>{self._job_xml(job)}</result>"
            "</response>"
        )

    def _job_xml(self, job: Job, running: Optional[bool] = None) -> str:
        """Write one job as the job list shows it."""
        if running is None:
            running = not job.finished
        status = "ACT" if running else "FIN"
        result = "PEND" if running else job.result
        return (
            f"<job><id>{job.job_id}</id><user>{html.escape(job.admin)}</user>"
            f"<type>Commit</type><status>{status}</status><result>{result}</result>"
            f"<details><line>{html.escape(job.details)}</line></details></job>"
        )

    def _read_running(self, xpath: str) -> WireOutcome:
        """Read the rulebase node or one rule of the running configuration."""
        return self._read_rules(self.running, xpath)

    def _read_rules(self, config: Config, xpath: str) -> WireOutcome:
        """Read the rulebase node or one rule of a configuration."""
        parent = RULES_PATH.format(vsys=self.vsys)
        if xpath == parent:
            entries = "".join(to_xml(entry) for entry in config.rules)
            count = len(config.rules)
            return xml_answer(
                f'<response status="success"><result total-count="{count}" '
                f'count="{count}"><rules>{entries}</rules></result></response>'
            )
        vsys_node = parent[: -len("/rulebase/security/rules")]
        for kind in ("address", "service"):
            if xpath == f"{vsys_node}/{kind}":
                entries = "".join(
                    to_xml(entry) for entry in config.objects(kind).values()
                )
                return xml_answer(
                    f'<response status="success"><result><{kind}>{entries}'
                    f"</{kind}></result></response>"
                )
            one = f"{vsys_node}/{kind}/entry[@name='"
            if xpath.startswith(one) and xpath.endswith("']"):
                found = config.objects(kind).get(xpath[len(one) : -2])
                if found is not None:
                    return xml_answer(
                        '<response status="success"><result total-count="1">'
                        f"{to_xml(found)}</result></response>"
                    )
        prefix = parent + "/entry[@name='"
        if xpath.startswith(prefix) and xpath.endswith("']"):
            entry = config.rule(xpath[len(prefix) : -2])
            if entry is not None:
                return xml_answer(
                    '<response status="success"><result total-count="1" count="1">'
                    f"{to_xml(entry)}</result></response>"
                )
        return xml_answer(NO_SUCH_NODE)


def refuse_every(fw: FakeFirewall, match: str, answer: WireOutcome) -> Fault:
    """Refuse every attempt of the requests that match (P9 style)."""
    return fw.fail(match, answer, times=None)


def unreachable() -> WireFailure:
    """A request that provably never left."""
    return WireFailure("unreachable", "fault injected by the test", False)


def no_answer() -> WireFailure:
    """A request whose fate is unknown: sent, no answer."""
    return WireFailure("timeout", "fault injected by the test", True)


def names_in(config: Config) -> Set[str]:
    """Return every rule and object name of a configuration."""
    return set(config.names()) | set(config.addresses) | set(config.services)
