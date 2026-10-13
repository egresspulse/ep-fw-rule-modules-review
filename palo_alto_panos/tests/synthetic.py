"""The synthetic recordings of `tests/recordings/synthetic/`, and how they are made.

Every file there is the exchange of one public method with `FakeFirewall`
(`tests/fakefw.py`), recorded request by request with every secret replaced
by the fixed marker. They are SYNTHETIC: no firewall sent or received any
part of them (A.9.3), and their header says so.

The files are written by this module, never by hand:

    python tests/synthetic.py          (from palo_alto_panos/)

and `tests/unit/test_synthetic_recordings.py` fails when a file differs from
what its scenario produces now, so a change of the module's request sequence
shows up as a reviewed change of the recordings. `ReplayWire` in
`support.py` replays them in `tests/replay/`.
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

from fakefw import (  # noqa: E402
    ADMIN,
    OTHER_ADMIN,
    FakeFirewall,
    allow_rule,
    json_answer,
    rest_error,
    xml_answer,
)
from support import (  # noqa: E402
    MARKER,
    RECORDINGS,
    RULE,
    SVC_OBJECT,
    FakeClock,
    adapter_with,
    block_payload,
    make_context,
    password_context,
    provider_payload,
)

from palo_alto_panos import Context, PaloAltoPanosAdapter, translate  # noqa: E402
from palo_alto_panos.transport import WireFailure, WireOutcome  # noqa: E402

ORIGIN = (
    "Recorded from tests/fakefw.py, a model of a PAN-OS firewall built from "
    "the vendor's published examples, the device facts of 2026-10-09 and the "
    "assumptions of the module. No firewall sent or received any part of this "
    "file. Secrets are replaced by the fixed marker. Written by "
    "tests/synthetic.py; do not edit by hand."
)

ANCHOR = "customer-allow-web"
OTHER_RULE = "EP-10-0-1-11-t1-b2c3d4e5"


class Recorder:
    """A wire around the fake firewall that keeps every exchange, redacted."""

    def __init__(self, firewall: FakeFirewall) -> None:
        """Wrap one fake firewall."""
        self.firewall = firewall
        self.exchanges: List[Dict[str, Any]] = []

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Pass the request on and record the exchange."""
        outcome = self.firewall.send(url, method, headers, body, timeout)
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
    if "X-PAN-KEY" in headers:
        kept["X-PAN-KEY"] = MARKER
    if "Content-Type" in headers:
        kept["Content-Type"] = headers["Content-Type"]
    recorded["headers"] = kept
    if body is not None:
        if headers.get("Content-Type") == "application/json":
            recorded["json"] = json.loads(body)
        else:
            form = parse_qsl(body.decode("ascii"))
            recorded["form"] = [
                [name, MARKER if name == "password" else value] for name, value in form
            ]
    return recorded


def _response(outcome: WireOutcome) -> Dict[str, Any]:
    """Return the recorded form of one answer, every issued key redacted."""
    if isinstance(outcome, WireFailure):
        return {"failure": outcome.kind}
    text = outcome.body.decode("utf-8")
    recorded: Dict[str, Any] = {"status": outcome.status}
    try:
        recorded["json"] = json.loads(text)
    except ValueError:
        for number in range(1, 10):
            text = text.replace(f"FAKE-SESSION-KEY-{number}", MARKER)
        recorded["text"] = text
    return recorded


@dataclass
class Scenario:
    """One recording: the firewall it starts from and the call it records."""

    name: str
    text: str
    depends_on: List[str]
    call: Callable[[PaloAltoPanosAdapter], Any]
    setup: Callable[[FakeFirewall], None] = lambda fw: None
    clock: FakeClock = field(default_factory=FakeClock)


def settings_of(ctx: Optional[Context] = None) -> translate.Settings:
    """Return the settings of the default test context."""
    return translate.settings_from_context(ctx or make_context())


def written_rule(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Return the rule entry the module writes for a block payload."""
    settings = settings_of()
    plan = translate.plan_block(payload or block_payload(), settings)
    entry: Dict[str, Any] = {"@name": plan.rule.name}
    entry.update(translate.rule_fields(settings, plan.rule))
    return entry


def written_objects(payload: Optional[Dict[str, Any]] = None) -> List[Any]:
    """Return (kind, entry) of every object the module writes for a payload."""
    settings = settings_of()
    plan = translate.plan_block(payload or block_payload(), settings)
    found = []
    for spec in plan.objects:
        entry: Dict[str, Any] = {"@name": spec.name}
        entry.update(spec.fields)
        found.append((spec.kind, entry))
    return found


def provider_rules(exempt: List[str]) -> List[Dict[str, Any]]:
    """Return the pass rule (when any) and the deny rule of a provider block."""
    settings = settings_of()
    plan = translate.plan_provider_block(provider_payload(exempt), settings)
    rules = []
    for spec in ([plan.allow] if plan.allow is not None else []) + [plan.deny]:
        entry: Dict[str, Any] = {"@name": spec.name}
        entry.update(translate.rule_fields(settings, spec))
        rules.append(entry)
    return rules


def provider_objects(exempt: List[str]) -> List[Any]:
    """Return (kind, entry) of every object of a provider block."""
    settings = settings_of()
    plan = translate.plan_provider_block(provider_payload(exempt), settings)
    found = []
    for spec in plan.shared_objects + plan.exempt_objects:
        entry: Dict[str, Any] = {"@name": spec.name}
        entry.update(spec.fields)
        found.append((spec.kind, entry))
    return found


def block_in_force(fw: FakeFirewall) -> None:
    """The block of `block_payload` is committed and in force."""
    for kind, entry in written_objects():
        fw.add_object(kind, entry)
    fw.add_running_rule(written_rule())


def provider_in_force(fw: FakeFirewall) -> None:
    """The provider block with two exempt sources is in force."""
    exempt = ["10.0.1.20", "10.0.1.21"]
    for kind, entry in provider_objects(exempt):
        fw.add_object(kind, entry)
    for entry in provider_rules(exempt):
        fw.add_running_rule(entry)


def staged_block(fw: FakeFirewall) -> None:
    """The block of `block_payload` is in the candidate only, staged by us."""

    def change(config: Any) -> None:
        """Make the change as the other administrator."""
        for kind, entry in written_objects():
            config.objects(kind)[entry["@name"]] = entry
        config.rules.insert(0, written_rule())

    fw.stage_as(ADMIN, change)
    for kind, entry in written_objects():
        fw.dirty[(kind, entry["@name"])] = ADMIN


def _with_jobs(
    first: int, polls: int = 0, result: str = "OK"
) -> Callable[[FakeFirewall], None]:
    """Return a set-up that numbers jobs from `first`."""

    def setup(fw: FakeFirewall) -> None:
        """Prepare the fake firewall for the scenario."""
        fw.next_job = first
        fw.job_polls = polls
        fw.job_result = result

    return setup


def _chain(*steps: Callable[[FakeFirewall], None]) -> Callable[[FakeFirewall], None]:
    """Return a set-up that runs several set-ups in turn."""

    def setup(fw: FakeFirewall) -> None:
        """Prepare the fake firewall for the scenario."""
        for step in steps:
            step(fw)

    return setup


def _conflict(fw: FakeFirewall) -> None:
    """A rule of the test's name with another destination is in force."""
    other = dict(block_payload()["destination"])
    other.update(
        value="blocked-b.lab.example", object_name="EP-dst-blocked-b-lab-example"
    )
    payload = block_payload(destination=other)
    for kind, entry in written_objects(payload):
        fw.add_object(kind, entry)
    fw.add_running_rule(written_rule(payload))


def _anchor(fw: FakeFirewall) -> None:
    """A rule of the customer's, outside the managed prefix, is in force."""
    fw.add_running_rule(allow_rule(ANCHOR, source={"member": ["10.9.9.0/24"]}))


def _shared_service(fw: FakeFirewall) -> None:
    """A second managed rule uses the same service object."""
    other = block_payload(
        rule_name=OTHER_RULE,
        source={"kind": "ip", "value": "10.0.1.11", "object_name": "EP-src-10-0-1-11"},
        destination={
            "kind": "fqdn",
            "value": "blocked-c.lab.example",
            "object_name": "EP-dst-blocked-c-lab-example",
        },
    )
    for kind, entry in written_objects(other):
        if entry["@name"] != SVC_OBJECT:
            fw.add_object(kind, entry)
    fw.add_running_rule(written_rule(other))


def _list_three(fw: FakeFirewall) -> None:
    """Two managed rules and one of the customer's."""
    block_in_force(fw)
    _anchor(fw)
    _shared_service(fw)


def _partial_list(fw: FakeFirewall) -> None:
    """A list answer that states more entries than it holds."""
    entry = written_rule()
    short = {
        "@count": "2",
        "@total-count": "3",
        "entry": [entry, dict(entry, **{"@name": "x"})],
    }
    fw.fail(
        lambda r: r.is_rest("GET", "Policies/SecurityRules") and "name" not in r.query,
        json_answer(200, {"@status": "success", "@code": "19", "result": short}),
    )


def _refuse_rule_create(fw: FakeFirewall) -> None:
    """Every attempt at the rule create is refused (P9)."""
    fw.fail(
        lambda r: r.is_rest("POST", "Policies/SecurityRules"),
        rest_error(3, "Invalid Object", 12),
    )


def _commit_lock(fw: FakeFirewall) -> None:
    """A second administrator holds a commit lock."""
    fw.commit_lock = OTHER_ADMIN


def _other_admin_staged(fw: FakeFirewall) -> None:
    """A second administrator has an uncommitted rule in the same rulebase."""
    fw.stage_as(
        OTHER_ADMIN,
        lambda config: config.rules.append(
            allow_rule("change-of-admin2", action="deny", disabled="yes")
        ),
    )


def _expired_key(fw: FakeFirewall) -> None:
    """Every REST request is refused as unauthorized."""
    fw.fail(
        lambda r: r.path.startswith("/restapi/"),
        rest_error(16, "Unauthorized", status=401),
    )


def _renewed_key(fw: FakeFirewall) -> None:
    """The first XML read is refused as an invalid key, once."""
    block_in_force(fw)
    refusal = xml_answer(
        '<response status="error" code="403"><result><msg>Invalid Credential'
        "</msg></result></response>",
        403,
    )
    fw.fail(
        lambda r: r.is_xml("config") or r.is_xml("op", "<config>"), refusal, times=1
    )


def _staged_by_us(fw: FakeFirewall) -> None:
    """Something of the module's administrator is staged."""
    staged_block(fw)


PASSWORD = password_context()
API = make_context()
BEFORE = make_context(placement={"mode": "before", "anchor": ANCHOR})


SCENARIOS: List[Scenario] = [
    Scenario(
        "activate",
        "activate: one partial commit, one job",
        ["V1.6"],
        lambda a: a.activate(API),
        _chain(_staged_by_us, _with_jobs(7)),
    ),
    Scenario(
        "activate_nothing",
        "activate with nothing staged: the documented no-changes answer is success",
        [],
        lambda a: a.activate(API),
    ),
    Scenario(
        "apply_block_rule",
        "apply_block_rule with an FQDN destination, activate true: reads, creates, "
        "move, partial commit, job, read-back",
        ["V1.1", "V1.2", "V1.3", "V1.4", "V1.6", "V1.7"],
        lambda a: a.apply_block_rule(API, block_payload()),
        _with_jobs(4, polls=1),
    ),
    Scenario(
        "apply_block_rule_before_anchor",
        "placement before an existing anchor rule, activate false",
        ["V1.1", "V1.2", "V1.3", "V1.7"],
        lambda a: a.apply_block_rule(BEFORE, block_payload(activate=False)),
        _anchor,
    ),
    Scenario(
        "apply_block_rule_blocked",
        "the partial commit is refused (code 13) because a second administrator "
        "has an uncommitted rule in the same rulebase: blocked_commit_policy "
        "undo_and_retry, BLOCKED_BY_OTHER_ADMIN, staged changes deleted",
        ["V1.1", "V1.2", "V1.3", "V1.7"],
        lambda a: a.apply_block_rule(API, block_payload()),
        _other_admin_staged,
    ),
    Scenario(
        "apply_block_rule_clean_failure",
        "the rule create is refused at every attempt after the objects were "
        "created: the objects are deleted again",
        ["V1.1", "V1.2", "V1.3", "V1.7"],
        lambda a: a.apply_block_rule(API, block_payload()),
        _refuse_rule_create,
    ),
    Scenario(
        "apply_block_rule_commit_failed",
        "the commit job finishes with a failure: ACTIVATION_FAILED, staged changes "
        "deleted",
        ["V1.1", "V1.2", "V1.3", "V1.6", "V1.7"],
        lambda a: a.apply_block_rule(API, block_payload()),
        _with_jobs(5, result="FAIL"),
    ),
    Scenario(
        "apply_block_rule_conflict",
        "a rule of the same name with another destination: reads only, CONFLICT",
        ["V1.1", "V1.2", "V1.3", "V1.7"],
        lambda a: a.apply_block_rule(API, block_payload()),
        _conflict,
    ),
    Scenario(
        "apply_block_rule_idempotent",
        "the same apply_block_rule again: reads only",
        ["V1.1", "V1.2", "V1.3", "V1.4"],
        lambda a: a.apply_block_rule(API, block_payload()),
        block_in_force,
    ),
    Scenario(
        "apply_block_rule_locked",
        "the commit is refused because another administrator holds a commit lock: "
        "LOCKED, staged changes deleted",
        ["V1.1", "V1.2", "V1.3", "V1.5", "V1.7"],
        lambda a: a.apply_block_rule(API, block_payload()),
        _commit_lock,
    ),
    Scenario(
        "apply_block_rule_missing_anchor",
        "placement before an anchor rule that does not exist: NOT_FOUND before any "
        "write",
        ["V1.1", "V1.7"],
        lambda a: a.apply_block_rule(BEFORE, block_payload()),
    ),
    Scenario(
        "apply_block_rule_staged",
        "apply_block_rule with activate false: writes, no commit",
        ["V1.1", "V1.2", "V1.3", "V1.7"],
        lambda a: a.apply_block_rule(API, block_payload(activate=False)),
    ),
    Scenario(
        "apply_provider_block",
        "apply_provider_block with two exempt sources: drop rule, pass rule directly "
        "ahead of it, one commit",
        ["V1.1", "V1.2", "V1.3", "V1.4", "V1.6", "V1.7"],
        lambda a: a.apply_provider_block(
            API, provider_payload(["10.0.1.20", "10.0.1.21"])
        ),
        _with_jobs(8),
    ),
    Scenario(
        "apply_provider_block_change",
        "apply_provider_block again with one exempt source removed: one PUT of the "
        "pass rule, the drop rule untouched",
        ["V1.1", "V1.2", "V1.3", "V1.4", "V1.6"],
        lambda a: a.apply_provider_block(API, provider_payload(["10.0.1.20"])),
        _chain(provider_in_force, _with_jobs(9)),
    ),
    Scenario(
        "auth_expired_key",
        "user and password: the key is refused, renewed once, refused again: "
        "AUTH_FAILED",
        ["V1.1", "V1.7"],
        lambda a: a.apply_block_rule(PASSWORD, block_payload()),
        _expired_key,
    ),
    Scenario(
        "auth_renewed_key",
        "user and password: the key is refused, renewed once, then accepted",
        ["V1.1", "V1.4", "V1.7"],
        lambda a: a.verify_status(PASSWORD, block_payload()),
        _renewed_key,
    ),
    Scenario(
        "authenticate",
        "authenticate with user and password: one key request",
        [],
        lambda a: a.authenticate(PASSWORD),
    ),
    Scenario(
        "health_check",
        "health_check: the read-only requests of A.4.3",
        ["V1.1", "V1.11"],
        lambda a: a.health_check(API),
        block_in_force,
    ),
    Scenario(
        "list_managed_rules",
        "list_managed_rules: one complete list answer",
        ["V1.1", "V1.2"],
        lambda a: a.list_managed_rules(API),
        _list_three,
    ),
    Scenario(
        "list_managed_rules_partial",
        "list_managed_rules: the answer does not add up to the stated total: a "
        "failed result, not a short list",
        ["V1.1", "V1.2"],
        lambda a: a.list_managed_rules(API),
        _partial_list,
    ),
    Scenario(
        "no_request",
        "a call that must not send any request",
        [],
        lambda a: a.authenticate(API),
    ),
    Scenario(
        "refresh_session",
        "refresh_session with user and password: one key request",
        [],
        lambda a: a.refresh_session(PASSWORD),
    ),
    Scenario(
        "remove_block_rule",
        "remove_block_rule: the rule and its unshared objects are deleted, a shared "
        "service object stays",
        ["V1.1", "V1.2", "V1.3", "V1.4", "V1.6"],
        lambda a: a.remove_block_rule(API, RULE),
        _chain(block_in_force, _shared_service, _with_jobs(6)),
    ),
    Scenario(
        "remove_block_rule_absent",
        "remove_block_rule for a rule that is already absent: reads only",
        ["V1.1", "V1.4", "V1.7"],
        lambda a: a.remove_block_rule(API, RULE),
    ),
    Scenario(
        "remove_provider_block",
        "remove_provider_block: both rules and their unused objects are deleted, one "
        "commit",
        ["V1.1", "V1.2", "V1.3", "V1.4", "V1.6"],
        lambda a: a.remove_provider_block(
            API, "EP-provider-a-deny", "EP-provider-a-pass"
        ),
        _chain(provider_in_force, _with_jobs(10)),
    ),
    Scenario(
        "verify_status_absent",
        "verify_status: the rule is in neither configuration",
        ["V1.1", "V1.4", "V1.7"],
        lambda a: a.verify_status(API, block_payload()),
    ),
    Scenario(
        "verify_status_enforced",
        "verify_status: the rule is in the running configuration",
        ["V1.4"],
        lambda a: a.verify_status(API, block_payload()),
        block_in_force,
    ),
    Scenario(
        "verify_status_staged",
        "verify_status: the rule is in the candidate configuration only, no commit "
        "job runs",
        ["V1.1", "V1.2", "V1.4", "V1.6"],
        lambda a: a.verify_status(API, block_payload()),
        staged_block,
    ),
]


def record(scenario: Scenario) -> Dict[str, Any]:
    """Run one scenario against a fresh fake firewall; return the file."""
    fw = FakeFirewall()
    scenario.setup(fw)
    recorder = Recorder(fw)
    adapter = adapter_with(recorder, scenario.clock, proven=False)
    scenario.call(adapter)
    header = {
        "marker": "SYNTHETIC",
        "depends_on": scenario.depends_on,
        "scenario": scenario.text,
        "origin": ORIGIN,
    }
    return {"header": header, "exchanges": recorder.exchanges}


def text_of(recording: Dict[str, Any]) -> str:
    """Return the file text of a recording."""
    return json.dumps(recording, indent=2) + "\n"


def write_all() -> None:
    """Write every recording file."""
    for scenario in SCENARIOS:
        path = RECORDINGS / f"{scenario.name}.json"
        path.write_text(text_of(record(scenario)), encoding="ascii")


if __name__ == "__main__":
    write_all()
