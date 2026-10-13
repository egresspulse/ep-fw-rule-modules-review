"""A stateful stand-in for one Management Center, for tests without a network.

`FakeFmc` is a wire (it has the `send` method of `transport.Wire`). It keeps
access control policies with ordered rules, host, network, FQDN and port
objects, security zones, managed devices and their pending changes, the
deployment tasks and the policy locks, and answers the REST requests of
Part 2, section 2.3 the way the fact sheet describes them:

* tokens in headers (`X-auth-access-token`, `X-auth-refresh-token`,
  `DOMAIN_UUID`), three refreshes, a 401 for an unknown or expired token;
* lists with `items` and `paging` (`count`, `offset`, `limit`, `pages`),
  25 a page by default and at most 1,000;
* the `nameOrValue:` object filter as a substring match of name or value
  (the module must not take it for an exact match, V2.4);
* rules with `metadata.ruleIndex` from 1 and `insertBefore`, `category`;
* every write marks every device as having pending changes of the user who
  made it; a deployment deploys every pending change of its devices, other
  users' included (section 2.5);
* error bodies of the documented shape.

It is a model, not evidence: nothing here was received from a Management
Center. Values the fact sheet does not settle follow `assumptions.py`.
"""

from __future__ import annotations

import base64
import copy
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qsl, urlsplit

from cisco_fmc import assumptions
from cisco_fmc.transport import WireOutcome, WireResponse

DOMAIN = "e276abec-e0f2-11e3-8169-6d9ed49b625f"
ADMIN = "ep-fmc-svc"
OTHER_ADMIN = "admin2"
PASSWORD = "FAKE-PASSWORD-not-real"
OTHER_PASSWORD = "FAKE-OTHER-PASSWORD"
POLICY = "EP-Policy"
DEVICE = "ftd-1"
CONFIG = f"/api/fmc_config/v1/domain/{DOMAIN}/"
OBJECT_KINDS = {
    "hosts": "Host",
    "networks": "Network",
    "fqdns": "FQDN",
    assumptions.PORT_OBJECT_PATH.split("/", 1)[1]: assumptions.PORT_OBJECT_TYPE,
}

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

    def target(self) -> str:
        """Return "METHOD path?query"."""
        query = urlsplit(self.url).query
        return f"{self.method} {self.path}" + (f"?{query}" if query else "")

    def json(self) -> Any:
        """Return the JSON body."""
        return json.loads(self.body or b"null")

    def is_config(self, method: str, tail: str) -> bool:
        """Tell whether this is a configuration request on a path tail."""
        return self.method == method and self.path == CONFIG + tail


Answer = Union[WireOutcome, Callable[[Request], WireOutcome]]


@dataclass
class Fault:
    """An answer the fake gives instead of its own, while `times` lasts."""

    match: Callable[[Request], bool]
    answer: Answer
    times: Optional[int] = None
    hits: int = 0


@dataclass
class Task:
    """One deployment task; it answers "RUNNING" `polls_left` more times."""

    task_id: str
    devices: List[str]
    polls_left: int
    result: str
    finished: bool = False


def error(status: int, description: str) -> WireResponse:
    """Build an error answer of the documented shape."""
    body = {
        "error": {
            "category": "FRAMEWORK",
            "messages": [{"description": description}],
            "severity": "ERROR",
        }
    }
    return WireResponse(status, {}, json.dumps(body).encode("utf-8"))


def answer(
    status: int, body: Any, headers: Optional[Dict[str, str]] = None
) -> WireResponse:
    """Build a JSON answer."""
    return WireResponse(status, dict(headers or {}), json.dumps(body).encode("utf-8"))


class FakeFmc:
    """A Management Center in memory; see the module docstring."""

    def __init__(self) -> None:
        """Build a Management Center with one policy, one device, two zones."""
        self.users: Dict[str, str] = {ADMIN: PASSWORD, OTHER_ADMIN: OTHER_PASSWORD}
        self.tokens: Dict[str, Tuple[str, str, int]] = {}
        self.issued = 0
        self.next_id = 1
        self.policies: List[Entry] = []
        self.rules: Dict[str, List[Entry]] = {}
        self.categories: Dict[str, List[str]] = {}
        self.objects: Dict[str, Dict[str, Entry]] = {kind: {} for kind in OBJECT_KINDS}
        self.zones: List[Entry] = []
        self.devices: List[Entry] = []
        # Pending changes: device id -> users who made them, in order.
        self.pending: Dict[str, List[str]] = {}
        self.versions: Dict[str, str] = {}
        self.deploying: Dict[str, bool] = {}
        self.tasks: Dict[str, Task] = {}
        self.task_polls = 1
        self.task_result = "SUCCESS"
        self.locks: Dict[str, str] = {}
        self.faults: List[Fault] = []
        self.received: List[Request] = []
        self.server_version = "7.4.2 (build 172)"
        # The largest page the fake serves (the vendor's is 1,000).
        self.page_cap = 1000
        self.policy_id = self.add_policy(POLICY)
        for zone in ("inside", "outside"):
            self.zones.append(
                {"id": self._new_id(), "name": zone, "type": "SecurityZone"}
            )
        self.device_id = self.add_device(DEVICE)

    # ------------------------------------------------------------------
    # Set-up helpers for tests
    # ------------------------------------------------------------------

    def _new_id(self) -> str:
        """Return a new UUID-shaped id."""
        value = self.next_id
        self.next_id += 1
        return f"00505691-0000-0000-0000-{value:012d}"

    def add_policy(self, name: str, categories: Sequence[str] = ()) -> str:
        """Add an access control policy; return its id."""
        policy_id = self._new_id()
        self.policies.append({"id": policy_id, "name": name, "type": "AccessPolicy"})
        self.rules[policy_id] = []
        self.categories[policy_id] = list(categories)
        return policy_id

    def add_device(self, name: str) -> str:
        """Add a managed device; return its id."""
        device_id = self._new_id()
        self.devices.append(
            {
                "id": device_id,
                "name": name,
                "type": "Device",
                assumptions.DEVICE_MODEL_KEY: "Threat Defense for VMware",
                assumptions.DEVICE_SERIAL_KEY: "9A1B2C3D4E5",
                assumptions.DEVICE_VERSION_KEY: "7.4.2",
            }
        )
        self.versions[device_id] = "1688031258587"
        return device_id

    def add_rule(
        self, entry: Entry, *, by: Optional[str] = None, index: Optional[int] = None
    ) -> str:
        """Put a rule into the policy, saved and deployed unless `by` is set."""
        rule = copy.deepcopy(entry)
        rule.setdefault("id", self._new_id())
        rule.setdefault("type", "AccessRule")
        rule.setdefault("enabled", True)
        rules = self.rules[self.policy_id]
        rules.insert(len(rules) if index is None else index, rule)
        if by is not None:
            self._mark(by)
        return str(rule["id"])

    def add_object(self, kind: str, entry: Entry) -> str:
        """Put an object in, as created long ago; return its id."""
        obj = copy.deepcopy(entry)
        obj.setdefault("id", self._new_id())
        obj.setdefault("type", OBJECT_KINDS[kind])
        self.objects[kind][str(obj["id"])] = obj
        return str(obj["id"])

    def stage_as(self, user: str) -> None:
        """Record a saved, undeployed change of another user on every device."""
        self._mark(user)

    def deploy_all(self) -> None:
        """Deploy every pending change at once, as a person would."""
        for device in self.devices:
            self.pending.pop(str(device["id"]), None)

    def fail(
        self,
        match: Union[str, Callable[[Request], bool]],
        result: Answer,
        times: Optional[int] = None,
    ) -> Fault:
        """Answer requests that match with `result`, `times` times or always.

        A string matches when it is part of `Request.target()`.
        """
        if isinstance(match, str):
            text = match

            def matcher(request: Request) -> bool:
                """Match a request whose target holds the text."""
                return text in request.target()

            match = matcher
        fault = Fault(match, result, times)
        self.faults.append(fault)
        return fault

    # ------------------------------------------------------------------
    # What tests read back
    # ------------------------------------------------------------------

    def targets(self) -> List[str]:
        """Return the target of every request received, in order."""
        return [request.target() for request in self.received]

    def writes(self) -> List[str]:
        """Return the targets of the requests that change something."""
        return [
            r.target()
            for r in self.received
            if r.method != "GET" and "/auth/" not in r.path
        ]

    def deployments(self) -> List[Request]:
        """Return every deployment request received."""
        return [
            r
            for r in self.received
            if r.is_config("POST", "deployment/deploymentrequests")
        ]

    def rule(self, name: str) -> Optional[Entry]:
        """Return the rule of that name in the policy, or None."""
        for rule in self.rules[self.policy_id]:
            if rule.get("name") == name:
                return rule
        return None

    def rule_names(self) -> List[str]:
        """Return the rule names of the policy, in order."""
        return [str(rule.get("name")) for rule in self.rules[self.policy_id]]

    def object_named(self, name: str) -> Optional[Entry]:
        """Return the object of that name, of any kind, or None."""
        for objects in self.objects.values():
            for obj in objects.values():
                if obj.get("name") == name:
                    return obj
        return None

    def pending_users(self) -> List[str]:
        """Return the users with pending changes on the first device."""
        return list(self.pending.get(self.device_id, []))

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
        """Receive one request; answer from a fault or from the model."""
        parts = urlsplit(url)
        request = Request(
            method=method,
            url=url,
            headers=dict(headers),
            body=body,
            path=parts.path,
            query=dict(parse_qsl(parts.query, keep_blank_values=True)),
        )
        self.received.append(request)
        for fault in self.faults:
            if fault.times is not None and fault.hits >= fault.times:
                continue
            if fault.match(request):
                fault.hits += 1
                result = fault.answer
                return result(request) if callable(result) else result
        return self._answer(request)

    def _answer(self, request: Request) -> WireOutcome:
        """Answer a request from the model."""
        if request.path == "/api/fmc_platform/v1/auth/generatetoken":
            return self._generate(request)
        if request.path == "/api/fmc_platform/v1/auth/refreshtoken":
            return self._refresh(request)
        user = self._user(request)
        if user is None:
            return error(401, "Invalid Session")
        if request.path == assumptions.SERVER_VERSION_PATH:
            return answer(
                200, {"items": [{assumptions.SERVER_VERSION_KEY: self.server_version}]}
            )
        if not request.path.startswith(CONFIG):
            return error(404, "The provided URL does not match an existing resource.")
        tail = request.path[len(CONFIG) :]
        return self._config(request, user, tail)

    def _generate(self, request: Request) -> WireOutcome:
        """Answer the token request (Basic authentication, empty body)."""
        header = request.headers.get("Authorization", "")
        if not header.startswith("Basic ") or request.body:
            return error(401, "Unauthorized")
        try:
            user, password = base64.b64decode(header[6:]).decode("utf-8").split(":", 1)
        except ValueError, UnicodeDecodeError:
            return error(401, "Unauthorized")
        if self.users.get(user) != password:
            return error(401, "Unauthorized")
        return WireResponse(204, self._issue(user, 0), b"")

    def _issue(self, user: str, refreshes: int) -> Dict[str, str]:
        """Issue a token pair; return the answer headers."""
        self.issued += 1
        access = f"FAKE-ACCESS-{self.issued}"
        refresh = f"FAKE-REFRESH-{self.issued}"
        self.tokens[access] = (user, refresh, refreshes)
        return {
            "x-auth-access-token": access,
            "x-auth-refresh-token": refresh,
            "domain_uuid": DOMAIN,
        }

    def _refresh(self, request: Request) -> WireOutcome:
        """Answer the refresh request: at most three refreshes (fact sheet 1)."""
        access = request.headers.get("X-auth-access-token", "")
        refresh = request.headers.get("X-auth-refresh-token", "")
        held = self.tokens.get(access)
        if held is None or held[1] != refresh or held[2] >= 3:
            return error(401, "Invalid Session")
        del self.tokens[access]
        return WireResponse(204, self._issue(held[0], held[2] + 1), b"")

    def expire_tokens(self) -> None:
        """End every token, as 30 minutes would."""
        self.tokens.clear()

    def _user(self, request: Request) -> Optional[str]:
        """Return the user of the request's access token, or None."""
        held = self.tokens.get(request.headers.get("X-auth-access-token", ""))
        return None if held is None else held[0]

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    def _config(self, request: Request, user: str, tail: str) -> WireOutcome:
        """Answer a configuration request."""
        parts = tail.split("/")
        if tail == "policy/accesspolicies" and request.method == "GET":
            return self._page(request, self.policies)
        if tail == assumptions.LOCK_PATH and request.method == "GET":
            return self._page(request, self._lock_items())
        if tail == assumptions.DEVICE_RECORDS_PATH and request.method == "GET":
            return self._page(request, self.devices)
        if tail == assumptions.ZONES_PATH and request.method == "GET":
            return self._page(request, self.zones)
        if parts[0] == "object" and len(parts) >= 2 and parts[1] in OBJECT_KINDS:
            return self._object(request, user, parts[1], parts[2:])
        if parts[:2] == ["policy", "accesspolicies"] and len(parts) >= 4:
            policy_id = parts[2]
            if policy_id not in self.rules:
                return error(
                    404, "The provided URL does not match an existing resource."
                )
            if parts[3] == assumptions.CATEGORIES_RESOURCE and request.method == "GET":
                items = [
                    {"name": name, "type": "Category"}
                    for name in self.categories[policy_id]
                ]
                return self._page(request, items)
            if parts[3] == "accessrules":
                return self._rule(request, user, policy_id, parts[4:])
        if tail == "deployment/deployabledevices" and request.method == "GET":
            return self._page(request, self._deployable())
        if tail == "deployment/deploymentrequests" and request.method == "POST":
            return self._deploy(request)
        if parts[:2] == ["job", "taskstatuses"] and len(parts) == 3:
            return self._task(parts[2])
        return error(404, "The provided URL does not match an existing resource.")

    def _page(self, request: Request, entries: Sequence[Entry]) -> WireOutcome:
        """Answer one page of a list, with the documented paging."""
        try:
            offset = int(request.query.get("offset", "0"))
            limit = min(int(request.query.get("limit", "25")), self.page_cap)
        except ValueError:
            return error(400, "Invalid query parameters.")
        items = [copy.deepcopy(entry) for entry in entries[offset : offset + limit]]
        pages = (len(entries) + limit - 1) // limit if limit else 0
        body: Dict[str, Any] = {
            "paging": {
                "count": len(entries),
                "offset": offset,
                "limit": limit,
                "pages": pages,
            }
        }
        if items:
            body["items"] = items
        return answer(200, body)

    def _lock_items(self) -> List[Entry]:
        """Return the lock entries (assumed shape, V2.5)."""
        return [
            {
                "policy": {"id": policy_id, "type": "AccessPolicy"},
                "status": assumptions.LOCK_STATUS_LOCKED,
                "metadata": {"lockedByUser": {"name": user}},
            }
            for policy_id, user in self.locks.items()
        ]

    def _mark(self, user: str) -> None:
        """Record a pending change of `user` on every device."""
        for device in self.devices:
            users = self.pending.setdefault(str(device["id"]), [])
            if user not in users:
                users.append(user)
            self.versions[str(device["id"])] = str(
                int(self.versions[str(device["id"])]) + 1
            )

    # ------------------------------------------------------------------
    # Objects
    # ------------------------------------------------------------------

    def _object(
        self, request: Request, user: str, kind: str, rest: List[str]
    ) -> WireOutcome:
        """Answer an object request: list, create, read, delete."""
        objects = self.objects[kind]
        if not rest and request.method == "GET":
            entries = list(objects.values())
            wanted = request.query.get("filter", "")
            if wanted.startswith("nameOrValue:"):
                text = wanted[len("nameOrValue:") :]
                entries = [
                    obj
                    for obj in entries
                    if text in str(obj.get("name", ""))
                    or text in str(obj.get("value", ""))
                ]
            return self._page(request, entries)
        if not rest and request.method == "POST":
            body = request.json()
            if not isinstance(body, dict) or not body.get("name"):
                return error(400, "Name is mandatory to be specified.")
            name = body["name"]
            if any(
                obj.get("name") == name
                for kinds in self.objects.values()
                for obj in kinds.values()
            ):
                return error(400, f"Object with name {name} already exists.")
            if body.get("type") != OBJECT_KINDS[kind]:
                return error(400, "Input type mismatch.")
            obj = copy.deepcopy(body)
            obj["id"] = self._new_id()
            objects[obj["id"]] = obj
            self._mark(user)
            return answer(201, obj)
        if len(rest) == 1 and rest[0] in objects:
            if request.method == "GET":
                return answer(200, objects[rest[0]])
            if request.method == "DELETE":
                if self._used(rest[0]):
                    return error(400, "The object is being used and cannot be deleted.")
                deleted = objects.pop(rest[0])
                self._mark(user)
                return answer(200, deleted)
        return error(404, "The provided URL does not match an existing resource.")

    def _used(self, object_id: str) -> bool:
        """Tell whether a rule of any policy references the object."""
        for rules in self.rules.values():
            for rule in rules:
                for key in (
                    "sourceNetworks",
                    "destinationNetworks",
                    "destinationPorts",
                ):
                    for ref in (rule.get(key) or {}).get("objects", []):
                        if ref.get("id") == object_id:
                            return True
        return False

    # ------------------------------------------------------------------
    # Rules
    # ------------------------------------------------------------------

    def _with_metadata(self, policy_id: str) -> List[Entry]:
        """Return the rules with their index and section, as a list reads them."""
        listed: List[Entry] = []
        for index, rule in enumerate(
            self.rules[policy_id], start=assumptions.FIRST_RULE_INDEX
        ):
            entry = copy.deepcopy(rule)
            metadata = {"ruleIndex": index, "section": "Mandatory"}
            if rule.get("_category"):
                metadata["category"] = rule["_category"]
            entry.pop("_category", None)
            entry["metadata"] = metadata
            listed.append(entry)
        return listed

    def _rule(
        self, request: Request, user: str, policy_id: str, rest: List[str]
    ) -> WireOutcome:
        """Answer a rule request: list, create, read, change, delete."""
        rules = self.rules[policy_id]
        if not rest and request.method == "GET":
            return self._page(request, self._with_metadata(policy_id))
        if self.locks.get(policy_id) not in (None, user) and request.method != "GET":
            return error(400, "The policy is locked by another user.")
        if not rest and request.method == "POST":
            return self._create_rule(request, user, policy_id)
        found = [
            i
            for i, rule in enumerate(rules)
            if rule.get("id") == (rest[0] if rest else None)
        ]
        if len(rest) != 1 or not found:
            return error(404, "The provided URL does not match an existing resource.")
        index = found[0]
        if request.method == "GET":
            return answer(200, self._with_metadata(policy_id)[index])
        if request.method == "DELETE":
            deleted = rules.pop(index)
            self._mark(user)
            deleted.pop("_category", None)
            return answer(200, deleted)
        if request.method == "PUT":
            body = request.json()
            if not isinstance(body, dict) or body.get("id") != rest[0]:
                return error(400, "Invalid request body.")
            changed = copy.deepcopy(body)
            changed.pop("metadata", None)
            if rules[index].get("_category"):
                changed["_category"] = rules[index]["_category"]
            rules[index] = changed
            self._mark(user)
            return answer(200, body)
        return error(405, "Method Not Allowed")

    def _create_rule(self, request: Request, user: str, policy_id: str) -> WireOutcome:
        """Create a rule at `insertBefore` or in a `category` (fact sheet 4)."""
        body = request.json()
        rules = self.rules[policy_id]
        if not isinstance(body, dict) or body.get("type") != "AccessRule":
            return error(400, "Invalid request body.")
        if body.get("action") not in (
            "ALLOW",
            "TRUST",
            "BLOCK",
            "MONITOR",
            "BLOCK_RESET",
            "BLOCK_INTERACTIVE",
            "BLOCK_RESET_INTERACTIVE",
        ):
            return error(400, "Action is mandatory to be specified.")
        if any(rule.get("name") == body.get("name") for rule in rules):
            return error(400, f"Rule with name {body.get('name')} already exists.")
        for key in ("sourceNetworks", "destinationNetworks", "destinationPorts"):
            for ref in (body.get(key) or {}).get("objects", []):
                if not any(
                    ref.get("id") in objects for objects in self.objects.values()
                ):
                    return error(400, f"Invalid object reference in {key}.")
        rule = copy.deepcopy(body)
        rule["id"] = self._new_id()
        rule.pop("newComments", None)
        comments = body.get("newComments") or []
        if comments:
            rule["commentHistoryList"] = [{"comment": text} for text in comments]
        if "category" in request.query:
            category = request.query["category"]
            if category not in self.categories[policy_id]:
                return error(400, f"Category {category} does not exist.")
            rule["_category"] = category
            position = len(rules)
        elif "insertBefore" in request.query:
            position = max(
                int(request.query["insertBefore"]) - assumptions.FIRST_RULE_INDEX, 0
            )
            position = min(position, len(rules))
        else:
            position = len(rules)
        rules.insert(position, rule)
        self._mark(user)
        listed = self._with_metadata(policy_id)[position]
        return answer(201, listed)

    # ------------------------------------------------------------------
    # Deployment
    # ------------------------------------------------------------------

    def _deployable(self) -> List[Entry]:
        """Return the devices with pending changes (fact sheet 5)."""
        items: List[Entry] = []
        for device in self.devices:
            device_id = str(device["id"])
            users = self.pending.get(device_id)
            if not users and not self.deploying.get(device_id):
                continue
            items.append(
                {
                    "version": self.versions[device_id],
                    "device": {
                        "id": device_id,
                        "name": device["name"],
                        "type": "Device",
                    },
                    "canBeDeployed": True,
                    "upToDate": False,
                    "isDeploying": bool(self.deploying.get(device_id)),
                    assumptions.PENDING_POLICY_LIST_KEY: [
                        {
                            "policy": {"id": self.policy_id, "type": "AccessPolicy"},
                            "upToDate": False,
                            assumptions.PENDING_USER_LIST_KEY: [
                                {assumptions.PENDING_USER_NAME_KEY: user}
                                for user in (users or [])
                            ],
                        }
                    ],
                    "type": "DeployableDevice",
                }
            )
        return items

    def _deploy(self, request: Request) -> WireOutcome:
        """Accept a deployment request for the listed devices (fact sheet 5)."""
        body = request.json()
        if not isinstance(body, dict) or body.get("type") != "DeploymentRequest":
            return error(400, "Invalid request body.")
        devices = body.get("deviceList")
        if not isinstance(devices, list) or not devices:
            return error(400, "deviceList is mandatory.")
        for device_id in devices:
            if body.get("version") != self.versions.get(device_id):
                return error(400, "The version is not the latest.")
        if (
            body.get("forceDeploy") is not False
            or body.get("ignoreWarning") is not False
        ):
            return error(400, "The module never forces a deployment.")
        task_id = str(133143986188 + len(self.tasks) + 1)
        self.tasks[task_id] = Task(
            task_id, list(devices), self.task_polls, self.task_result
        )
        for device_id in devices:
            self.deploying[device_id] = True
        body_out = {
            "type": "DeploymentRequest",
            "metadata": {"task": {"id": task_id, "taskType": "DEVICE_DEPLOYMENT"}},
        }
        return answer(202, body_out)

    def _task(self, task_id: str) -> WireOutcome:
        """Answer a task status read; finish the task after its polls."""
        task = self.tasks.get(task_id)
        if task is None:
            return error(404, "The provided URL does not match an existing resource.")
        if not task.finished and task.polls_left > 0:
            task.polls_left -= 1
            return answer(
                200,
                {"id": task_id, "status": "RUNNING", "taskType": "DEVICE_DEPLOYMENT"},
            )
        self._finish(task)
        return answer(
            200, {"id": task_id, "status": task.result, "taskType": "DEVICE_DEPLOYMENT"}
        )

    def _finish(self, task: Task) -> None:
        """End a task once: on success every pending change of its devices goes."""
        if task.finished:
            return
        task.finished = True
        for device_id in task.devices:
            self.deploying.pop(device_id, None)
            if task.result.upper() in assumptions.TASK_STATUS_OK:
                self.pending.pop(device_id, None)
