"""The bench of the lab suite: settings, the recording wire, the clean-up.

Nothing here prints or logs the user name or the password. Both are read
only from the files the variables name, one trailing line break removed.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set
from urllib.parse import parse_qsl, urlsplit

from cisco_fmc import CiscoFmcAdapter, Context
from cisco_fmc.redact import MARKER, redact
from cisco_fmc.transport import UrllibWire, WireFailure, WireOutcome, WireResponse

REQUIRED = (
    "FMC_LAB_URL",
    "FMC_LAB_CA_FILE",
    "FMC_LAB_USER_FILE",
    "FMC_LAB_PASSWORD_FILE",
)
DEFAULTS = {
    "FMC_LAB_POLICY": "EP-Lab-Policy",
    "FMC_LAB_DEVICES": "ftd-1",
    "FMC_LAB_CATEGORY": "EP-Lab-Category",
    "FMC_LAB_DEADLINE_SECONDS": "600",
}
RECEIVED = (
    "RECEIVED FROM A MANAGEMENT CENTER by the lab suite (tests/acceptance). "
    "Secrets are replaced by the fixed marker."
)
SECRET_HEADERS = ("authorization", "x-auth-access-token", "x-auth-refresh-token")


class LabError(Exception):
    """A lab setting is missing or cannot be read; names the variables."""


def _strip_one_newline(text: str) -> str:
    """Remove one trailing line break (a file written by an editor)."""
    if text.endswith("\r\n"):
        return text[:-2]
    if text.endswith("\n"):
        return text[:-1]
    return text


@dataclass(frozen=True)
class LabSettings:
    """Every setting of one lab run; the secrets are kept out of `repr`."""

    url: str
    ca_pem: str = field(repr=False)
    user: str = field(repr=False)
    password: str = field(repr=False)
    policy: str
    devices: Sequence[str]
    category: str
    deadline: float
    refusing_url: str
    run_id: str
    record_dir: Optional[Path]

    @property
    def prefix(self) -> str:
        """Return the name prefix of everything this run creates."""
        return f"EP-ACCEPT-{self.run_id}-"


def settings_from_environment(environ: Mapping[str, str]) -> LabSettings:
    """Read the lab settings; LabError lists every missing variable."""
    missing = [name for name in REQUIRED if not environ.get(name)]
    if missing:
        raise LabError("missing lab variables: " + ", ".join(missing))

    def read(name: str) -> str:
        """Read the file a variable names, as ASCII."""
        try:
            return Path(environ[name]).read_text(encoding="ascii")
        except (OSError, UnicodeError) as error:
            raise LabError(f"{name}: the file cannot be read as ASCII") from error

    def value(name: str) -> str:
        """Return a variable or its default."""
        return environ.get(name) or DEFAULTS[name]

    url = environ["FMC_LAB_URL"].rstrip("/")
    host = urlsplit(url).hostname or ""
    record = environ.get("FMC_LAB_RECORD_DIR")
    run_id = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + secrets.token_hex(2)
    try:
        deadline = float(value("FMC_LAB_DEADLINE_SECONDS"))
    except ValueError as error:
        raise LabError("FMC_LAB_DEADLINE_SECONDS must be a number") from error
    return LabSettings(
        url=url,
        ca_pem=read("FMC_LAB_CA_FILE"),
        user=_strip_one_newline(read("FMC_LAB_USER_FILE")),
        password=_strip_one_newline(read("FMC_LAB_PASSWORD_FILE")),
        policy=value("FMC_LAB_POLICY"),
        devices=[part.strip() for part in value("FMC_LAB_DEVICES").split(",")],
        category=value("FMC_LAB_CATEGORY"),
        deadline=deadline,
        refusing_url=environ.get("FMC_LAB_REFUSING_URL") or f"https://{host}:1",
        run_id=run_id,
        record_dir=Path(record) / run_id if record else None,
    )


class RecordingWire:
    """The module's own transport, with every exchange kept, redacted.

    `refuse` holds a predicate on (method, path): a matching request is not
    sent and is answered HTTP 400 (the injected fault of C9).
    """

    def __init__(self, bench: "Bench", ca_pem: str, address: Optional[str]) -> None:
        """Build the real wire for the resolved address."""
        self._bench = bench
        self._wire = UrllibWire(ca_pem, address)

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Send the request (or refuse it) and record the exchange."""
        path = urlsplit(url).path
        refuse = self._bench.refuse
        if refuse is not None and refuse(method, path):
            text = '{"error":{"messages":[{"description":"refused by the lab suite"}]}}'
            outcome: WireOutcome = WireResponse(400, {}, text.encode("ascii"))
        else:
            outcome = self._wire.send(url, method, headers, body, timeout)
        self._bench.keep(url, method, headers, body, outcome)
        return outcome


class Bench:
    """One lab run: the adapter, the contexts, the recordings, the clean-up."""

    def __init__(self, settings: LabSettings) -> None:
        """Build the adapter of the run."""
        self.settings = settings
        self.exchanges: List[Dict[str, Any]] = []
        self.tokens: Set[str] = set()
        self.refuse: Optional[Any] = None
        self.adapter = self.new_adapter(settings.deadline)

    def new_adapter(self, deadline: float) -> CiscoFmcAdapter:
        """Return an adapter whose wire records every exchange."""
        return CiscoFmcAdapter(
            lambda ca_pem, address: RecordingWire(self, ca_pem, address),
            deadline_seconds=deadline,
        )

    def secrets(self) -> List[str]:
        """Return every secret of the run, for the checks and the redaction.

        The tokens are those the Management Center has answered so far; they
        are kept in memory only, to prove that none reaches a log line or a
        recording.
        """
        return [self.settings.password, self.settings.user, *sorted(self.tokens)]

    def context(self, **options: Any) -> Context:
        """Return the context of the run; keyword arguments are options."""
        data: Dict[str, Any] = {
            "vendor": "cisco_fmc",
            "mgmt_url": options.pop("mgmt_url", self.settings.url),
            "credentials": {
                "kind": "user_password",
                "username": self.settings.user,
                "password": options.pop("password", self.settings.password),
            },
            "ca_pem": options.pop("ca_pem", self.settings.ca_pem),
            "managed_prefix": self.settings.prefix,
            "placement": options.pop("placement", {"mode": "top"}),
            "vendor_options": {
                "access_policy": self.settings.policy,
                "target_devices": list(self.settings.devices),
                **options,
            },
        }
        return Context.from_mapping(data)

    def name(self, *parts: str) -> str:
        """Return a name of this run."""
        return self.settings.prefix + "-".join(parts)

    def block(self, tag: str, octet: int = 10, **changes: Any) -> Dict[str, Any]:
        """Return a block payload of this run (TEST-NET addresses only)."""
        payload: Dict[str, Any] = {
            "schema_version": "1.0",
            "request_id": self.name(tag, "request"),
            "rule_name": self.name(tag),
            "action": "block",
            "source": {
                "kind": "ip",
                "value": f"192.0.2.{octet}",
                "object_name": self.name(tag, "src"),
            },
            "destination": {
                "kind": "fqdn",
                "value": "blocked.acceptance.example",
                "object_name": self.name("dst"),
            },
            "service": {
                "protocol": "tcp",
                "port": 443,
                "object_name": self.name("svc"),
            },
            "ttl_seconds": None,
            "comment": f"lab run {self.settings.run_id}",
            "tags": [],
            "activate": True,
        }
        payload.update(changes)
        return payload

    def keep(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        outcome: WireOutcome,
    ) -> None:
        """Record one exchange, redacted whole."""
        parts = urlsplit(url)
        request: Dict[str, Any] = {
            "method": method,
            "path": parts.path,
            "query": parse_qsl(parts.query),
            "headers": {
                k: (MARKER if k.lower() in SECRET_HEADERS else v)
                for k, v in headers.items()
            },
        }
        if body:
            request["json"] = json.loads(body)
        if isinstance(outcome, WireFailure):
            response: Dict[str, Any] = {"failure": outcome.kind}
        else:
            self.tokens.update(
                v for k, v in outcome.headers.items() if k.lower() in SECRET_HEADERS
            )
            response = {
                "status": outcome.status,
                "headers": {
                    k: (MARKER if k.lower() in SECRET_HEADERS else v)
                    for k, v in outcome.headers.items()
                },
                "text": outcome.body.decode("utf-8", errors="replace"),
            }
        self.exchanges.append(
            redact({"request": request, "response": response}, self.secrets())
        )

    def writes(self, since: int = 0) -> List[str]:
        """Return the writes recorded from `since` on (not the token requests)."""
        return [
            f"{e['request']['method']} {e['request']['path']}"
            for e in self.exchanges[since:]
            if e["request"]["method"] != "GET" and "/auth/" not in e["request"]["path"]
        ]

    def save(self, test: str) -> None:
        """Write the exchanges of one test, marked as received, and forget them."""
        folder = self.settings.record_dir
        if folder is not None:
            folder.mkdir(parents=True, exist_ok=True)
            text = json.dumps(
                {"origin": RECEIVED, "test": test, "exchanges": self.exchanges},
                indent=1,
                ensure_ascii=True,
            )
            for secret in self.secrets():
                if secret and secret in text:
                    raise LabError("a secret reached a recording")
            (folder / f"{test}.json").write_text(text, encoding="ascii")
        self.exchanges = []

    def cleanup(self) -> List[str]:
        """Remove every rule of this run through the module; one deployment.

        The removals run under stage_only (no deployment each), then one
        activate() deploys them. Returns the names still listed afterwards.
        """
        ctx = self.context()
        listed = self.adapter.list_managed_rules(ctx)
        staged = self.context(deploy_policy="stage_only")
        for rule in listed.rules:
            self.adapter.remove_block_rule(staged, rule.rule_id)
        if listed.rules:
            self.adapter.activate(ctx)
        left = self.adapter.list_managed_rules(ctx)
        return (
            [rule.name for rule in left.rules] if left.succeeded else ["(list failed)"]
        )


def environment() -> Mapping[str, str]:
    """Return the process environment (a seam for the tests of the bench)."""
    return os.environ
