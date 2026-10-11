"""Lab plumbing for the integration tests. Nothing here runs without a lab.

The tests need things the module must not do itself: send traffic from a
workload, act as a second administrator, read the traffic log, export the
configuration. Each of those is a command of the lab, named by an
environment variable and run by the test:

PANOS_LAB_URL             https URL of the firewall's management interface
PANOS_LAB_CA_FILE         file holding the CA bundle for that interface
PANOS_LAB_OTHER_CA_FILE   file holding a CA bundle that did not sign it
PANOS_LAB_REST_VERSION    version segment listed by the firewall's /restapi-doc
PANOS_LAB_USER            the module's administrator
PANOS_LAB_PASSWORD        its password (the tests sign in with user and password)
PANOS_LAB_VSYS            virtual system, default vsys1
PANOS_LAB_ANCHOR          name of an existing rule to place rules ahead of
PANOS_LAB_SOURCE_A        address of the test workload that gets blocked
PANOS_LAB_SOURCE_B        address of a second workload that stays unblocked
PANOS_LAB_BLOCKED_FQDN    destination to block
PANOS_LAB_OPEN_FQDN       second destination that must stay reachable
PANOS_LAB_PROBE_CMD       command: <source> <fqdn>; exit 0 when a TLS
                          handshake from that source completes
PANOS_LAB_LOG_CMD         command: <rule name>; exit 0 when the traffic log
                          shows a drop under that rule
PANOS_LAB_ADMIN2_CMD      command run as a second administrator: one of
                          stage-change, has-staged-change, discard-change,
                          take-config-lock, drop-config-lock, take-commit-lock,
                          drop-commit-lock, holds-lock <kind>,
                          delete-rule-and-commit <rule name>
PANOS_LAB_EXPORT_CMD      command that prints the running configuration
PANOS_LAB_REVOKED_KEY     an API key that is no longer valid
PANOS_LAB_LOW_USER        administrator with the role minus one privilege
PANOS_LAB_LOW_PASSWORD    its password
PANOS_LAB_RECORD_DIR      folder for recorded exchanges, default
                          tests/recordings/lab
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from palo_alto_panos import Context, PaloAltoPanosAdapter
from palo_alto_panos.redact import redact
from palo_alto_panos.transport import UrllibWire, WireFailure, WireOutcome, WireResponse

PREFIX = "EP-"
LAB_URL = os.environ.get("PANOS_LAB_URL", "")
SKIP_REASON = (
    "no lab firewall: set PANOS_LAB_URL and the other PANOS_LAB_* variables "
    "described in tests/integration/lab.py"
)


def env(name: str, default: Optional[str] = None) -> str:
    """Return a lab setting, failing the test clearly when it is missing."""
    value = os.environ.get(name, default)
    if value is None:
        raise AssertionError(f"the lab variable {name} is not set")
    return value


def run(variable: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run one lab command with arguments; never through a shell."""
    command = shlex.split(env(variable)) + list(args)
    return subprocess.run(command, capture_output=True, text=True, timeout=300)


def reaches(source: str, fqdn: str) -> bool:
    """Tell whether a TLS handshake from a workload to a name completes."""
    return run("PANOS_LAB_PROBE_CMD", source, fqdn).returncode == 0


def admin2(*args: str) -> bool:
    """Act as the second administrator; True when the command succeeded."""
    return run("PANOS_LAB_ADMIN2_CMD", *args).returncode == 0


def export_names() -> Set[str]:
    """Return every `name` attribute of the exported running configuration."""
    exported = run("PANOS_LAB_EXPORT_CMD")
    assert exported.returncode == 0, "the configuration export failed"
    return set(re.findall(r'name="([^"]*)"', exported.stdout))


def secrets() -> List[str]:
    """Return every secret of the lab, for the redaction of recordings."""
    names = ("PANOS_LAB_PASSWORD", "PANOS_LAB_REVOKED_KEY", "PANOS_LAB_LOW_PASSWORD")
    return [os.environ[name] for name in names if os.environ.get(name)]


class RecordingWire:
    """Send through the real wire and keep every exchange, redacted (A.9.3)."""

    def __init__(self, ca_pem: str, address: str) -> None:
        self._wire = UrllibWire(ca_pem, address)
        self.exchanges: List[Dict[str, Any]] = []
        self.fail_next_matching: Optional[str] = None

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Send one request, or fail it when the test asked for a fault."""
        marker = self.fail_next_matching
        outcome: WireOutcome
        if marker is not None and marker in f"{method} {url}":
            self.fail_next_matching = None
            outcome = WireFailure("unreachable", "fault injected by the test", False)
        else:
            outcome = self._wire.send(url, method, headers, body, timeout)
        request = {
            "method": method,
            "url": url,
            "headers": headers,
            "body": body or b"",
        }
        response: Dict[str, Any]
        if isinstance(outcome, WireResponse):
            response = {"status": outcome.status, "body": outcome.body}
        else:
            response = {"failure": outcome.kind}
        entry = {"request": request, "response": response}
        self.exchanges.append(redact(entry, secrets()))
        return outcome

    def writes(self) -> List[str]:
        """Return the recorded requests that change the firewall."""
        found = []
        for exchange in self.exchanges:
            request = exchange["request"]
            rest_write = "/restapi/" in request["url"] and request["method"] != "GET"
            if rest_write or "type=commit" in request["url"]:
                found.append(f'{request["method"]} {request["url"]}')
        return found

    def save(self, criterion: str) -> None:
        """Write the exchanges of one acceptance criterion to a file."""
        default = Path(__file__).resolve().parents[1] / "recordings" / "lab"
        folder = Path(os.environ.get("PANOS_LAB_RECORD_DIR", str(default)))
        folder.mkdir(parents=True, exist_ok=True)
        text = json.dumps(
            {"criterion": criterion, "exchanges": self.exchanges}, indent=2
        )
        for secret in secrets():
            assert secret not in text, "a secret reached a recording"
        (folder / f"{criterion}.json").write_text(text + "\n", encoding="utf-8")


class Session:
    """One adapter with a recording wire and the lab's context."""

    def __init__(self) -> None:
        self.wires: List[RecordingWire] = []
        self.adapter = PaloAltoPanosAdapter(self._wire)

    def _wire(self, ca_pem: str, address: str) -> RecordingWire:
        """Reuse one recording wire for the whole session."""
        if not self.wires:
            self.wires.append(RecordingWire(ca_pem, address))
        return self.wires[0]

    @property
    def wire(self) -> RecordingWire:
        """Return the recording wire, once a call has built it."""
        assert self.wires, "no call was made yet"
        return self.wires[0]

    def forget(self) -> None:
        """Drop the exchanges recorded so far."""
        if self.wires:
            self.wires[0].exchanges.clear()


def context(**changes: Any) -> Context:
    """Build the lab's connection context; keyword arguments replace fields."""
    data: Dict[str, Any] = {
        "vendor": "palo_alto_panos",
        "mgmt_url": env("PANOS_LAB_URL"),
        "credentials": {
            "kind": "user_password",
            "username": env("PANOS_LAB_USER"),
            "password": env("PANOS_LAB_PASSWORD"),
        },
        "ca_pem": Path(env("PANOS_LAB_CA_FILE")).read_text(encoding="ascii"),
        "managed_prefix": PREFIX,
        "deadline_seconds": 180,
        "placement": {"mode": "top"},
        "vendor_options": {
            "rest_version": env("PANOS_LAB_REST_VERSION"),
            "vsys": env("PANOS_LAB_VSYS", "vsys1"),
        },
    }
    data.update(changes)
    return Context.from_mapping(data)


def object_name(kind: str, value: str) -> str:
    """Build an object name from a value, in the documented character set."""
    return f"{PREFIX}{kind}-" + re.sub(r"[^A-Za-z0-9]", "-", value)


def payload(rule_name: str, source: str, fqdn: str, **changes: Any) -> Dict[str, Any]:
    """Build an `apply_block_rule` payload for the lab."""
    data: Dict[str, Any] = {
        "schema_version": "1.0",
        "request_id": f"lab-{rule_name}",
        "rule_name": rule_name,
        "action": "block",
        "source": {
            "kind": "ip",
            "value": source,
            "object_name": object_name("src", source),
        },
        "destination": {
            "kind": "fqdn",
            "value": fqdn,
            "object_name": object_name("dst", fqdn),
        },
        "service": {"protocol": "tcp", "port": 443, "object_name": "EP-svc-tcp-443"},
        "ttl_seconds": None,
        "comment": "integration test",
        "tags": [],
        "activate": True,
    }
    data.update(changes)
    return data
