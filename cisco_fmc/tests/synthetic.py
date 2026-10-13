"""The synthetic recordings of `tests/recordings/synthetic/`, and how they are made.

Every file there is the exchange of one public method with the fake
Management Center (`tests/fakefmc.py`), recorded request by request with
every secret replaced by the fixed marker. They are SYNTHETIC: no Management
Center sent or received any part of them (A.9.3), and their header says so.

The files are written by this module, never by hand:

    python tests/synthetic.py          (from cisco_fmc/)

`tests/unit/test_synthetic_recordings.py` fails when a file differs from
what its scenario produces now, so a change of the module's request
sequence shows up as a reviewed change of the recordings. `ReplayWire` in
`tests/replay.py` replays them in `tests/unit/test_replay.py`.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit

HERE = Path(__file__).resolve().parent
for folder in (HERE, HERE.parent / "src"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from fakefmc import OTHER_ADMIN, FakeFmc  # noqa: E402
from support import (  # noqa: E402
    MARKER,
    RECORDINGS,
    RULE,
    FakeClock,
    adapter_with,
    block_payload,
    make_context,
    options,
    provider_payload,
)

from cisco_fmc import CiscoFmcAdapter  # noqa: E402
from cisco_fmc.transport import WireFailure, WireOutcome  # noqa: E402

ORIGIN = (
    "SYNTHETIC. Recorded from tests/fakefmc.py, a model of a Management Center "
    "built from the vendor fact sheet and the assumptions of the module. No "
    "Management Center sent or received any part of this file; it is not "
    "evidence for an acceptance criterion (A.9.3). Secrets are replaced by the "
    "fixed marker. Written by tests/synthetic.py; do not edit by hand."
)
# Request headers that carry a secret, recorded as the marker only.
SECRET_REQUEST_HEADERS = (
    "Authorization",
    "X-auth-access-token",
    "X-auth-refresh-token",
)
# Answer headers that carry a token, recorded as the marker only.
SECRET_ANSWER_HEADERS = ("x-auth-access-token", "x-auth-refresh-token")


class Recorder:
    """A wire around the fake Management Center that keeps every exchange."""

    def __init__(self, fmc: FakeFmc) -> None:
        """Wrap one fake Management Center."""
        self.fmc = fmc
        self.exchanges: List[Dict[str, Any]] = []

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Pass the request on and record the exchange, redacted."""
        outcome = self.fmc.send(url, method, headers, body, timeout)
        self.exchanges.append(
            {
                "request": _request(url, method, headers, body),
                "response": _response(outcome),
            }
        )
        return outcome


def _request(
    url: str, method: str, headers: Dict[str, str], body: Optional[bytes]
) -> Dict[str, Any]:
    """Return the recorded form of one request."""
    parts = urlsplit(url)
    recorded: Dict[str, Any] = {"method": method, "path": parts.path}
    query = [list(pair) for pair in parse_qsl(parts.query, keep_blank_values=True)]
    if query:
        recorded["query"] = query
    kept: Dict[str, str] = {}
    for name in SECRET_REQUEST_HEADERS:
        if name in headers:
            kept[name] = MARKER
    if "Content-Type" in headers:
        kept["Content-Type"] = headers["Content-Type"]
    recorded["headers"] = kept
    if body is not None:
        recorded["json"] = json.loads(body)
    return recorded


def _response(outcome: WireOutcome) -> Dict[str, Any]:
    """Return the recorded form of one answer, every token redacted."""
    if isinstance(outcome, WireFailure):
        return {"failure": outcome.kind}
    recorded: Dict[str, Any] = {"status": outcome.status}
    headers = {
        name: (MARKER if name in SECRET_ANSWER_HEADERS else value)
        for name, value in outcome.headers.items()
    }
    if headers:
        recorded["headers"] = headers
    text = outcome.body.decode("utf-8")
    if text:
        recorded["json"] = json.loads(text)
    return recorded


Call = Callable[[CiscoFmcAdapter, FakeFmc], Any]


@dataclass
class Scenario:
    """One recording: the Management Center it starts from and the call."""

    name: str
    text: str
    items: List[str]
    call: Call
    setup: Callable[[FakeFmc], None] = lambda fmc: None
    clock: Callable[[], FakeClock] = field(default=FakeClock)


def _applied(fmc: FakeFmc) -> None:
    """Put the test rule in force, through the module, unrecorded."""
    adapter_with(fmc).apply_block_rule(make_context(), block_payload())


def _staged(fmc: FakeFmc) -> None:
    """Stage the test rule through the module, unrecorded."""
    adapter_with(fmc).apply_block_rule(make_context(), block_payload(activate=False))


def _rule_id(fmc: FakeFmc) -> str:
    """Return the UUID of the test rule."""
    rule = fmc.rule(RULE)
    return "" if rule is None else str(rule["id"])


def _with(**changes: Any) -> Any:
    """Return the test context with these vendor options."""
    return make_context(vendor_options=options(**changes))


SCENARIOS: List[Scenario] = [
    Scenario(
        "health_check",
        "health_check: token, server version, policy, device records, and the "
        "two reads the read-back uses",
        ["V2.10"],
        lambda adapter, fmc: adapter.health_check(make_context()),
    ),
    Scenario(
        "authenticate",
        "authenticate: one token request with Basic authentication",
        ["V2.10"],
        lambda adapter, fmc: adapter.authenticate(make_context()),
    ),
    Scenario(
        "apply_block_rule",
        "apply_block_rule with an FQDN destination: reads, lock, objects, rule at "
        "index 1, position check, deployment, task, read-back",
        ["V2.2", "V2.3", "V2.4", "V2.7", "V2.8", "V2.11"],
        lambda adapter, fmc: adapter.apply_block_rule(make_context(), block_payload()),
    ),
    Scenario(
        "apply_block_rule_staged",
        "apply_block_rule with activate false: writes, no deployment",
        ["V2.2", "V2.3", "V2.4"],
        lambda adapter, fmc: adapter.apply_block_rule(
            make_context(), block_payload(activate=False)
        ),
    ),
    Scenario(
        "apply_block_rule_idempotent",
        "the same apply_block_rule again on a rule in force: reads only",
        ["V2.4"],
        lambda adapter, fmc: adapter.apply_block_rule(make_context(), block_payload()),
        _applied,
    ),
    Scenario(
        "apply_block_rule_locked",
        "the policy is locked by another user: LOCKED before any write",
        ["V2.5"],
        lambda adapter, fmc: adapter.apply_block_rule(make_context(), block_payload()),
        lambda fmc: fmc.locks.update({fmc.policy_id: OTHER_ADMIN}),
    ),
    Scenario(
        "apply_block_rule_blocked",
        "another user's pending change: ACTIVATION_BLOCKED, no deployment, the "
        "call's change taken back (undo_and_retry)",
        ["V2.7"],
        lambda adapter, fmc: adapter.apply_block_rule(make_context(), block_payload()),
        lambda fmc: fmc.stage_as(OTHER_ADMIN),
    ),
    Scenario(
        "apply_block_rule_keep_staged",
        "another user's pending change under keep_staged: staged, no deployment",
        ["V2.7"],
        lambda adapter, fmc: adapter.apply_block_rule(
            _with(blocked_commit_policy="keep_staged"), block_payload()
        ),
        lambda fmc: fmc.stage_as(OTHER_ADMIN),
    ),
    Scenario(
        "apply_block_rule_consent",
        "another user's pending change with the consent: one deployment, the "
        "other user named in committed_for_others",
        ["V2.7", "V2.8"],
        lambda adapter, fmc: adapter.apply_block_rule(
            _with(
                blocked_commit_policy="full_commit_with_consent",
                blocked_commit_consent=True,
            ),
            block_payload(),
        ),
        lambda fmc: fmc.stage_as(OTHER_ADMIN),
    ),
    Scenario(
        "apply_block_rule_deploy_failed",
        "the deployment task ends in failure: ACTIVATION_FAILED, the call undone",
        ["V2.8"],
        lambda adapter, fmc: adapter.apply_block_rule(make_context(), block_payload()),
        lambda fmc: setattr(fmc, "task_result", "FAILED"),
    ),
    Scenario(
        "apply_provider_block",
        "apply_provider_block with two exempt sources: BLOCK rule, ALLOW pass "
        "rule directly ahead, one deployment",
        ["V2.2", "V2.11"],
        lambda adapter, fmc: adapter.apply_provider_block(
            make_context(), provider_payload(["10.0.1.20", "10.0.1.21"])
        ),
    ),
    Scenario(
        "remove_block_rule",
        "remove_block_rule: the rule and its objects deleted, one deployment, "
        "absence proved",
        ["V2.5", "V2.8"],
        lambda adapter, fmc: adapter.remove_block_rule(make_context(), _rule_id(fmc)),
        _applied,
    ),
    Scenario(
        "verify_status_enforced",
        "verify_status of a rule in force",
        ["V2.7"],
        lambda adapter, fmc: adapter.verify_status(make_context(), block_payload()),
        _applied,
    ),
    Scenario(
        "verify_status_absent",
        "verify_status of a rule the complete list does not hold",
        [],
        lambda adapter, fmc: adapter.verify_status(make_context(), block_payload()),
    ),
    Scenario(
        "list_managed_rules",
        "list_managed_rules: the complete rule list, managed rules only",
        [],
        lambda adapter, fmc: adapter.list_managed_rules(make_context()),
        _staged,
    ),
    Scenario(
        "activate",
        "activate: one deployment for a staged rule, then the proof of every "
        "managed rule",
        ["V2.8"],
        lambda adapter, fmc: adapter.activate(make_context()),
        _staged,
    ),
]


def summary(result: Any) -> Dict[str, Any]:
    """Return the fields of a result that a recording keeps."""
    return {
        "succeeded": result.succeeded,
        "state": getattr(result, "state", None),
        "error_class": result.error_class,
    }


def record(scenario: Scenario) -> Dict[str, Any]:
    """Run one scenario against a fresh fake Management Center."""
    fmc = FakeFmc()
    scenario.setup(fmc)
    recorder = Recorder(fmc)
    adapter = adapter_with(recorder, scenario.clock())
    result = scenario.call(adapter, fmc)
    header = {
        "origin": ORIGIN,
        "scenario": scenario.name,
        "describes": scenario.text,
        "verification_items": scenario.items,
        "result": summary(result),
    }
    return {"header": header, "exchanges": recorder.exchanges}


def text_of(recording: Dict[str, Any]) -> str:
    """Return the file text of a recording: sorted keys, ASCII only."""
    return json.dumps(recording, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def write_all() -> None:
    """Write every recording of `SCENARIOS`."""
    RECORDINGS.mkdir(parents=True, exist_ok=True)
    for scenario in SCENARIOS:
        path = RECORDINGS / f"{scenario.name}.json"
        path.write_text(text_of(record(scenario)), encoding="ascii")


if __name__ == "__main__":
    write_all()
