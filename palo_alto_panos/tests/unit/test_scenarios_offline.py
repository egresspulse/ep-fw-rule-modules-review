"""The acceptance scenarios, run offline against `FakeFirewall`.

Every scenario of `tests/acceptance/test_lab.py` lives in `tests/scenarios.py`
and runs here too, on the same bench, with the in-memory firewall instead of
a network: the logic of each scenario, of the recording wire, of the second
administrator and of the session clean-up runs in every default test run.
The fake models the lab: the rule `lab-allow-outbound` (allow, trust to
untrust, any), the zones trust and untrust, the narrow account and a second
account with the wide role. It is a model, not evidence (see `fakefw.py`).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

import pytest
import scenarios
from bench import (
    FAKE_MARKER,
    Bench,
    BenchError,
    BenchSettings,
    RecordingWire,
    SessionEvidence,
    new_run_id,
    sanitize_export,
    settings_from_environment,
    strip_one_newline,
    strip_run,
)
from fakefw import ADMIN, OTHER_ADMIN, FakeFirewall, allow_rule
from support import BASE_URL, FAKE_API_KEY, FAKE_CA_PEM, fake_resolver

from palo_alto_panos.transport import WireResponse

WIDE_KEY = "FAKE-WIDE-KEY-not-a-real-key"
RUN_ID = "20261011120000-0a1b"
PREFIX = "EP-ACCEPT-" + RUN_ID


def fake_settings() -> BenchSettings:
    """Return bench settings that match the fake's model of the lab."""
    return BenchSettings(
        url=BASE_URL,
        ca_pem=FAKE_CA_PEM,
        key=FAKE_API_KEY,
        wide_key=WIDE_KEY,
        admin=ADMIN,
        wide_admin=OTHER_ADMIN,
        rest_version="v11.1",
        vsys="vsys1",
        from_zone="trust",
        to_zone="untrust",
        anchor="lab-allow-outbound",
        sources=("192.0.2.10", "192.0.2.11", "192.0.2.12"),
        destination="198.51.100.10",
        fqdn="blocked.acceptance.example",
        deadline_seconds=25.0,
        job_seconds=60.0,
        run_id=RUN_ID,
    )


def fake_bench(record_dir: Optional[Path] = None) -> Tuple[Bench, FakeFirewall]:
    """Return a bench on a fresh fake firewall that looks like the lab."""
    fw = FakeFirewall()
    fw.add_running_rule(allow_rule("lab-allow-outbound"))
    fw.add_admin(WIDE_KEY, OTHER_ADMIN, wide=True)
    bench = Bench(
        fake_settings(),
        lambda ca_pem, address: fw,
        resolver=fake_resolver,
        sleep=lambda seconds: None,
        record_dir=record_dir,
        marker=FAKE_MARKER,
    )
    return bench, fw


def run_names(fw: FakeFirewall) -> List[str]:
    """Return every name of the run left anywhere on the fake."""
    found = []
    for config in (fw.candidate, fw.running):
        names = config.names() + list(config.addresses) + list(config.services)
        found += [name for name in names if name.startswith(PREFIX)]
    return found


@pytest.fixture()
def lab() -> Iterator[Bench]:
    """One scenario on its own fake; the bench's clean-up must leave nothing."""
    bench, fw = fake_bench()
    bench.begin()
    yield bench
    bench.finish("offline")
    assert bench.cleanup() == {}
    assert run_names(fw) == []
    assert fw.config_lock is None and fw.commit_lock is None
    assert fw.running.names()[-1] == "lab-allow-outbound"


def test_health_check(lab: Bench) -> None:
    """Health check."""
    scenarios.health_check_reads(lab)
    assert lab.notes["V1.11 system information"]["model"] == "PA-VM"


def test_scenario_1_add_block(lab: Bench) -> None:
    """Scenario 1."""
    scenarios.scenario_1_add_block(lab)


def test_scenario_2_same_request_again(lab: Bench) -> None:
    """Scenario 2."""
    scenarios.scenario_2_same_request_again(lab)


def test_scenario_3_moved_copy(lab: Bench) -> None:
    """Scenario 3, the moved copy."""
    scenarios.scenario_3_moved_copy(lab)


def test_scenario_3_narrowed_copy(lab: Bench) -> None:
    """Scenario 3, the narrowed copy."""
    scenarios.scenario_3_narrowed_copy(lab)


def test_scenario_4_remove(lab: Bench) -> None:
    """Scenario 4."""
    scenarios.scenario_4_remove(lab)


def test_scenario_5_staged_then_activate(lab: Bench) -> None:
    """Scenario 5."""
    scenarios.scenario_5_staged_then_activate(lab)


def test_scenario_6_list_managed_rules(lab: Bench) -> None:
    """Scenario 6."""
    scenarios.scenario_6_list_managed_rules(lab)


@pytest.mark.parametrize("kind", ["config", "commit"])
def test_scenario_7_lock(lab: Bench, kind: str) -> None:
    """Scenario 7, each lock on its own."""
    scenarios.scenario_7_lock(lab, kind)


def test_scenario_8_fqdn_destination(lab: Bench) -> None:
    """Scenario 8."""
    scenarios.scenario_8_fqdn_destination(lab)


def test_scenario_9_missing_zone(lab: Bench) -> None:
    """Scenario 9; the fake answers as the vendor's example (VALIDATION)."""
    scenarios.scenario_9_missing_zone(lab)
    note = lab.notes["V1.13 missing zone"]
    assert note["error_class"] == "VALIDATION"
    # R2-C8: a zone name PAN-OS could hold, recorded with its length.
    assert note["zone"] == "nozone-" + RUN_ID.rsplit("-", 1)[-1]
    assert note["zone_length"] <= 31


def test_p4_placement(lab: Bench) -> None:
    """P4."""
    scenarios.p4_placement(lab)


def test_p5_shared_object_stays(lab: Bench) -> None:
    """P5."""
    scenarios.p5_shared_object_stays(lab)


@pytest.mark.parametrize("edit", ["destination", "application", "disabled"])
def test_scenario_3_edited_copy(lab: Bench, edit: str) -> None:
    """Scenario 3, edited copies (C10)."""
    scenarios.scenario_3_edited_copy(lab, edit)


def test_p5_object_of_an_unmanaged_rule_stays(lab: Bench) -> None:
    """P5, A.4.5 (C10)."""
    scenarios.p5_object_of_an_unmanaged_rule_stays(lab)


def test_p5_missing_vsys_is_never_absent(lab: Bench) -> None:
    """P5 (C10)."""
    scenarios.p5_missing_vsys_is_never_absent(lab)


def test_p8_blocked_by_another_administrator(lab: Bench) -> None:
    """P8: blocked by the second administrator; undo_and_retry (default)."""
    scenarios.p8_blocked_by_another_administrator(lab)


def test_p8_blocked_keep_staged(lab: Bench) -> None:
    """P8: blocked by the second administrator; keep_staged, then enforced."""
    scenarios.p8_blocked_keep_staged(lab)


def test_p6_deleted_by_hand(lab: Bench) -> None:
    """P6."""
    scenarios.p6_deleted_by_hand(lab)


def test_p7_staged_batch(lab: Bench) -> None:
    """P7."""
    scenarios.p7_staged_batch(lab)


def test_p9_clean_failure(lab: Bench) -> None:
    """P9."""
    scenarios.p9_clean_failure(lab)


def test_p10_provider_block(lab: Bench) -> None:
    """P10."""
    scenarios.p10_provider_block(lab)


def test_p11_authentication(lab: Bench) -> None:
    """P11."""
    scenarios.p11_authentication(lab)


def test_p12_no_key_in_debug_lines(lab: Bench) -> None:
    """P12, the log part (TLS and the refusing port need the lab)."""
    scenarios.p12_no_key_in_debug_lines(lab)


def test_p13_scope(lab: Bench) -> None:
    """P13."""
    scenarios.p13_scope(lab)


def test_p13_scope_sees_a_change_outside_the_run(lab: Bench) -> None:
    """P13 must fail when an entry outside the run changes meanwhile."""
    fw = lab.recorder.inner
    assert isinstance(fw, FakeFirewall)
    original = lab.adapter.apply_block_rule

    def apply_and_disturb(ctx, payload):  # type: ignore[no-untyped-def]
        """Apply, then change a rule outside the run."""
        result = original(ctx, payload)
        rule = fw.running.rule("lab-allow-outbound")
        assert rule is not None
        rule["source"] = {"member": ["10.9.9.9"]}
        return result

    lab.adapter.apply_block_rule = apply_and_disturb  # type: ignore[method-assign]
    with pytest.raises(AssertionError, match="outside the run prefix"):
        scenarios.p13_scope(lab)
    rule = fw.running.rule("lab-allow-outbound")
    assert rule is not None
    rule["source"] = {"member": ["any"]}


def test_p14_read_back_refused(lab: Bench) -> None:
    """P14."""
    scenarios.p14_read_back_refused(lab)


def test_v121_probe_fails_clearly_when_the_proof_does_not_hold(lab: Bench) -> None:
    """R2-S-F2: a narrow key whose owner is not proved fails the probe."""
    fw = lab.recorder.inner
    assert isinstance(fw, FakeFirewall)
    fw.fail(
        lambda r: r.is_xml("op", "<show><admins>"),
        WireResponse(
            200,
            {},
            b"<response status='success'><result><admins><entry>"
            b"<admin>someone</admin><type>Web</type></entry></admins></result>"
            b"</response>",
        ),
    )
    with pytest.raises(BenchError, match="does not prove ep-firewall-svc owns"):
        scenarios.v121_probe(lab)
    fw.faults.clear()


def test_v121_commit_for_another(lab: Bench) -> None:
    """V1.21: the fake runs the commit; the result is recorded."""
    answer = scenarios.v121_commit_for_another(lab)
    assert answer["job_user"] == OTHER_ADMIN
    assert answer["object_in_force_after"] is True


def test_v121_job_user(lab: Bench) -> None:
    """V1.21: the fake does not know the command; the answer is recorded."""
    found = scenarios.v121_job_user(lab)
    assert found["status"] == "error"


def test_v121_probe(lab: Bench) -> None:
    """The V1.21 probe; the fake lists the caller only."""
    probes = scenarios.v121_probe(lab)
    assert probes["module key"]["proof_holds"] == {ADMIN: True, OTHER_ADMIN: False}
    assert probes["wide key"]["proof_holds"] == {ADMIN: False, OTHER_ADMIN: True}


# ----------------------------------------------------------------------
# The bench itself
# ----------------------------------------------------------------------


def test_p9_fails_when_the_fault_does_not_hold() -> None:
    """Finding 1: a fault the transport retries away must fail the test."""
    bench, _ = fake_bench()
    bench.begin()
    original = bench.recorder.refuse

    def once(match, outcome):  # type: ignore[no-untyped-def]
        """Register a refusal that holds for one attempt only."""
        refusal = original(match, outcome)
        seen = {"hits": 0}

        def first_only(request):  # type: ignore[no-untyped-def]
            """Match the first attempt only."""
            if match(request) and seen["hits"] == 0:
                seen["hits"] += 1
                return True
            return False

        refusal.match = first_only
        return refusal

    bench.recorder.refuse = once  # type: ignore[method-assign]
    with pytest.raises(BenchError, match="did not hold"):
        scenarios.p9_clean_failure(bench)
    bench.cleanup()


def test_cleanup_removes_only_the_run_and_commits_as_the_module() -> None:
    """Teardown: run names in candidate and running go; nothing else moves."""
    bench, fw = fake_bench()
    bench.begin()
    ctx = bench.context()
    for tag, activate in (("left-a", True), ("left-b", False)):
        result = bench.adapter.apply_block_rule(
            ctx, bench.block(tag, activate=activate)
        )
        assert result.succeeded
    fw.add_running_rule(
        allow_rule("EP-other-team-rule", **{"from": {"member": ["dmz"]}})
    )
    before = fw.running.rule("lab-allow-outbound")
    left = bench.cleanup()
    assert left == {}
    assert run_names(fw) == []
    assert fw.running.names() == ["EP-other-team-rule", "lab-allow-outbound"] or (
        fw.running.names() == ["lab-allow-outbound", "EP-other-team-rule"]
    )
    assert fw.running.rule("lab-allow-outbound") == before
    committers = {job.admin for job in fw.jobs.values()}
    assert committers == {ADMIN}


def test_cleanup_releases_a_lock_it_took() -> None:
    """Teardown: a lock the bench took is released before anything else."""
    bench, fw = fake_bench()
    bench.begin()
    bench.take_lock("commit")
    assert fw.commit_lock == OTHER_ADMIN
    bench.cleanup()
    assert fw.commit_lock is None


def test_client_refuses_to_change_a_name_outside_the_run() -> None:
    """The bench never touches an object without the run prefix."""
    bench, fw = fake_bench()
    for call in (
        lambda: bench.own.delete("rule", "lab-allow-outbound"),
        lambda: bench.second.move_rule("lab-allow-outbound", "top"),
        lambda: bench.own.delete("address", "EP-ACCEPT-"),
    ):
        with pytest.raises(BenchError, match="not of this run"):
            call()
    assert not [r for r in fw.received if r.method != "GET"]


def test_recordings_are_marked_redacted_and_ascii(tmp_path: Path) -> None:
    """The recorder writes each exchange, redacted, with its marker."""
    bench, _ = fake_bench(tmp_path)
    bench.begin()
    result = bench.adapter.apply_block_rule(bench.context(), bench.block("rec"))
    assert result.succeeded
    bench.finish("test_recorded")
    bench.cleanup()
    written = tmp_path / "test_recorded.json"
    text = written.read_text(encoding="ascii")
    data = json.loads(text)
    assert data["marker"] == FAKE_MARKER
    assert data["exchanges"]
    assert FAKE_API_KEY not in text and WIDE_KEY not in text
    assert "***REDACTED***" in text
    notes = json.loads((tmp_path / "notes.json").read_text(encoding="ascii"))
    assert notes["cleanup leftovers"] == {}


def test_recorder_refuses_to_save_a_secret(tmp_path: Path) -> None:
    """A secret that escaped redaction stops the save."""
    wire = RecordingWire(FakeFirewall(), ["s3cr3t"])
    wire.exchanges.append({"note": "s3cr3t"})
    with pytest.raises(BenchError, match="secret"):
        wire.save(tmp_path / "x.json", FAKE_MARKER, "x")
    assert not (tmp_path / "x.json").exists()


def test_settings_fail_clearly_without_the_five_variables() -> None:
    """A missing variable fails the suite with every missing name listed."""
    with pytest.raises(BenchError) as raised:
        settings_from_environment({"PANOS_LAB_URL": "https://fw.lab.example"})
    message = str(raised.value)
    for name in (
        "PANOS_LAB_CA_FILE",
        "PANOS_LAB_KEY_FILE",
        "PANOS_LAB_WIDE_KEY_FILE",
        "PANOS_LAB_REFUSING_URL",
    ):
        assert name in message
    assert "PANOS_LAB_URL " not in message


def test_settings_require_the_refusing_url(tmp_path: Path) -> None:
    """Round-3 C1: no default port for P12; the session fails, naming it."""
    (tmp_path / "ca.pem").write_text(FAKE_CA_PEM, encoding="ascii")
    (tmp_path / "key").write_text("KEY", encoding="ascii")
    environ = {
        "PANOS_LAB_URL": "https://fw.lab.example",
        "PANOS_LAB_CA_FILE": str(tmp_path / "ca.pem"),
        "PANOS_LAB_KEY_FILE": str(tmp_path / "key"),
        "PANOS_LAB_WIDE_KEY_FILE": str(tmp_path / "key"),
    }
    with pytest.raises(BenchError) as raised:
        settings_from_environment(environ)
    assert str(raised.value) == (
        "the lab acceptance suite needs these variables: PANOS_LAB_REFUSING_URL"
        " (https URL of a port the firewall refuses, such as"
        " https://<management address>:8443 (P12))"
    )


def test_settings_read_keys_from_files_only(tmp_path: Path) -> None:
    """Keys come from their files with one line break removed; defaults hold."""
    (tmp_path / "ca.pem").write_text(FAKE_CA_PEM, encoding="ascii")
    (tmp_path / "narrow").write_text("NARROW-KEY\n", encoding="ascii")
    (tmp_path / "wide").write_text("WIDE-KEY\n\n", encoding="ascii")
    environ = {
        "PANOS_LAB_URL": "https://fw.lab.example/",
        "PANOS_LAB_CA_FILE": str(tmp_path / "ca.pem"),
        "PANOS_LAB_KEY_FILE": str(tmp_path / "narrow"),
        "PANOS_LAB_WIDE_KEY_FILE": str(tmp_path / "wide"),
        "PANOS_LAB_REFUSING_URL": "https://fw.lab.example:8443",
    }
    settings = settings_from_environment(environ, run_id=RUN_ID)
    assert (settings.key, settings.wide_key) == ("NARROW-KEY", "WIDE-KEY\n")
    assert settings.prefix == PREFIX
    assert (settings.admin, settings.wide_admin) == (
        "ep-firewall-svc",
        "ep-firewall-svc-wide",
    )
    assert (settings.rest_version, settings.vsys, settings.anchor) == (
        "v11.1",
        "vsys1",
        "lab-allow-outbound",
    )
    assert settings.refusing_url == "https://fw.lab.example:8443"
    assert "NARROW-KEY" not in repr(settings) and "WIDE-KEY" not in repr(settings)
    assert strip_one_newline("k\r\n") == "k"


def test_run_id_is_utc_time_and_random_hex() -> None:
    """The run id: UTC timestamp plus random hex; the prefix fits A.5."""
    run_id = new_run_id()
    stamp, token = run_id.split("-")
    assert len(stamp) == 14 and stamp.isdigit()
    assert len(token) == 4 and int(token, 16) >= 0
    assert len("EP-ACCEPT-" + run_id + "-m") <= 32
    assert new_run_id() != new_run_id()


def test_strip_run_leaves_only_what_is_outside_the_run() -> None:
    """P13 (finding 8): the comparison sees a change inside other entries."""
    before = (
        "<config><rules><entry name='lab-allow-outbound'><action>allow</action>"
        "</entry></rules></config>"
    )
    during = (
        f"<config><rules><entry name='{PREFIX}-r'><action>drop</action></entry>"
        "<entry name='lab-allow-outbound'><action>allow</action>"
        f"<source><member>{PREFIX}-src</member></source></entry></rules></config>"
    )
    changed = before.replace("allow</action>", "deny</action>")
    assert strip_run(before, PREFIX) != strip_run(changed, PREFIX)
    alone = during.replace(f"<source><member>{PREFIX}-src</member></source>", "")
    assert strip_run(alone, PREFIX) == strip_run(before, PREFIX)
    # C11: a run object added to a rule outside the run is such a change.
    with pytest.raises(BenchError, match="outside the run"):
        strip_run(during, PREFIX)


def test_p13_fails_when_a_run_object_joins_a_rule_outside_the_run(
    lab: Bench,
) -> None:
    """C11: the run's source object added to lab-allow-outbound fails P13."""
    fw = lab.recorder.inner
    assert isinstance(fw, FakeFirewall)
    original = lab.adapter.apply_block_rule

    def apply_and_join(ctx, payload):  # type: ignore[no-untyped-def]
        """Apply, then add the run's object to a rule outside the run."""
        result = original(ctx, payload)
        rule = fw.running.rule("lab-allow-outbound")
        assert rule is not None
        rule["source"] = {"member": [payload["source"]["object_name"]]}
        return result

    lab.adapter.apply_block_rule = apply_and_join  # type: ignore[method-assign]
    try:
        with pytest.raises(BenchError, match="outside the run"):
            scenarios.p13_scope(lab)
    finally:
        rule = fw.running.rule("lab-allow-outbound")
        assert rule is not None
        rule["source"] = {"member": ["any"]}


def test_recording_wire_passes_answers_through() -> None:
    """The wrapper changes nothing it does not refuse."""
    fw = FakeFirewall()
    wire = RecordingWire(fw, [])
    outcome = wire.send(BASE_URL + "/api/?type=op&cmd=x", "POST", {}, None, 1.0)
    assert isinstance(outcome, WireResponse)
    assert wire.exchanges[0]["response"]["status"] == outcome.status


SECRET_EXPORT = (
    "<mgt-config><users><entry name='admin'><phash>$5$DUMMYHASH</phash>"
    "</entry></users></mgt-config><shared><certificate><entry name='c'>"
    "<private-key>DUMMYPRIVKEY</private-key></entry></certificate>"
    "<server-profile><ldap><entry name='l'><bind-password>DUMMYBINDPW"
    "</bind-password></entry></ldap></server-profile></shared><devices>"
)


def test_p13_records_no_export_body(tmp_path: Path) -> None:
    """S-N3: the whole running configuration never reaches a recording."""
    bench, fw = fake_bench(tmp_path)
    plain = fw._export

    def with_secrets(config):  # type: ignore[no-untyped-def]
        """Answer the export with the secret elements a device holds."""
        answer = plain(config)
        body = answer.body.decode().replace("<devices>", SECRET_EXPORT, 1)
        return WireResponse(answer.status, answer.headers, body.encode())

    fw._export = with_secrets  # type: ignore[method-assign]
    bench.begin()
    scenarios.p13_scope(bench)
    bench.finish("test_p13_scope")
    bench.cleanup()
    texts = [path.read_text(encoding="ascii") for path in tmp_path.iterdir()]
    for marker in ("DUMMYHASH", "DUMMYPRIVKEY", "DUMMYBINDPW", "<phash>"):
        assert not [text for text in texts if marker in text], marker
    assert any("<export omitted; sha256 " in text for text in texts)


@pytest.mark.parametrize("tag", ["<phash>", "<private-key>", "<bind-password>"])
def test_recorder_refuses_a_body_with_a_configuration_secret(
    tmp_path: Path, tag: str
) -> None:
    """S-N3: a secret element of a configuration stops the save."""
    wire = RecordingWire(FakeFirewall(), [])
    wire.exchanges.append({"response": {"body": f"<x>{tag}v</x>"}})
    with pytest.raises(BenchError, match="reached the recording"):
        wire.save(tmp_path / "x.json", FAKE_MARKER, "x")
    assert not (tmp_path / "x.json").exists()


def test_lab_recordings_are_ignored_by_git_in_the_module_folder() -> None:
    """S-N3: .gitignore covers tests/recordings/lab of this module too."""
    module = Path(__file__).resolve().parents[2]
    probe = "tests/recordings/lab/run/test.json"
    found = subprocess.run(
        ["git", "check-ignore", "-q", probe], cwd=module, check=False
    )
    assert found.returncode == 0


@pytest.mark.parametrize(
    "text",
    ["<PHASH id='1'>x</PHASH>", "<private-key/>", "<bind-password >v</bind-password>"],
)
def test_recorder_and_notes_refuse_any_shape_of_a_secret_tag(
    tmp_path: Path, text: str
) -> None:
    """R2-S-F9: attributes, case, a space or a self-closed tag."""
    wire = RecordingWire(FakeFirewall(), [])
    wire.exchanges.append({"response": {"body": text}})
    with pytest.raises(BenchError, match="reached the recording"):
        wire.save(tmp_path / "x.json", FAKE_MARKER, "x")
    bench, _ = fake_bench(tmp_path)
    with pytest.raises(BenchError, match="reached the notes"):
        bench.note("probe", {"answer": text})


def test_admin_probe_redacts_before_it_cuts() -> None:
    """R2-S-F9: a key that straddles the cut leaves no part behind."""
    bench, fw = fake_bench()
    text = "x" * 190 + FAKE_API_KEY
    fw.fail(
        lambda r: r.is_xml("op", "<show><admins>"),
        WireResponse(
            200, {}, f"<response status='error'><msg>{text}</msg></response>".encode()
        ),
    )
    probe = bench.own.admin_probe([ADMIN])
    assert FAKE_API_KEY[:8] not in probe["message"]


def test_a_lock_the_bench_cannot_release_fails_the_session() -> None:
    """R2-C9: release_lock raises; cleanup reports a lock still held."""
    bench, fw = fake_bench()
    bench.begin()
    bench.take_lock("config")
    fw.fail(
        lambda r: r.is_xml("op", "<config-lock><remove>"),
        WireResponse(
            200, {}, b"<response status='error'><msg>not yours</msg></response>"
        ),
    )
    with pytest.raises(BenchError, match="config lock not released"):
        bench.cleanup()
    assert bench.holds_lock("config")
    fw.faults.clear()
    bench.second.release_lock("config")
    assert bench.cleanup() == {}


def test_cleanup_reports_a_lock_still_held() -> None:
    """R2-C9: a lock held at the end of the clean-up is a leftover."""
    bench, fw = fake_bench()
    bench.begin()
    fw.config_lock = OTHER_ADMIN
    left = bench.cleanup()
    assert left == {"holds lock": ["config"]}
    fw.config_lock = None


def test_p7_proves_only_its_own_batch(lab: Bench) -> None:
    """R2-C9: a rule another scenario left staged is not part of P7's batch."""
    left = lab.block("left-over", activate=False)
    assert lab.adapter.apply_block_rule(lab.context(), left).state == "staged"
    fw = lab.recorder.inner
    assert isinstance(fw, FakeFirewall)
    for config in (fw.candidate,):
        rule = config.rule(left["rule_name"])
        assert rule is not None
        rule["disabled"] = "yes"
    scenarios.p7_staged_batch(lab)


def test_session_evidence_writes_sanitized_exports_and_finds_no_secret(
    tmp_path: Path,
) -> None:
    """R2-C6: before and after exports, the diff, the run-wide secret search."""
    bench, fw = fake_bench(tmp_path)
    plain = fw._export

    def with_secrets(config):  # type: ignore[no-untyped-def]
        """Answer the export with the secret elements a device holds."""
        answer = plain(config)
        body = answer.body.decode().replace("<devices>", SECRET_EXPORT, 1)
        return WireResponse(answer.status, answer.headers, body.encode())

    fw._export = with_secrets  # type: ignore[method-assign]
    evidence = SessionEvidence(bench)
    evidence.start()
    bench.begin()
    scenarios.scenario_1_add_block(bench)
    bench.finish("test_scenario_1_add_block")
    assert bench.cleanup() == {}
    assert evidence.finish() == []
    for name in ("export-before.sanitized.xml", "export-after.sanitized.xml"):
        text = (tmp_path / name).read_text(encoding="ascii")
        assert "DUMMY" not in text and "REMOVED" in text
    assert (tmp_path / "export-outside-run.diff").read_text(encoding="ascii") == ""


def test_session_evidence_finds_a_change_outside_the_run_and_a_leak(
    tmp_path: Path,
) -> None:
    """R2-C6: a changed rule outside the run and a key in a file both fail."""
    bench, fw = fake_bench(tmp_path)
    evidence = SessionEvidence(bench)
    evidence.start()
    rule = fw.running.rule("lab-allow-outbound")
    assert rule is not None
    rule["action"] = "deny"
    (tmp_path / "stray.txt").write_text(FAKE_API_KEY, encoding="ascii")
    faults = evidence.finish()
    assert "the running configuration outside the run changed" in faults
    assert "secret 1 in stray.txt" in faults
    rule["action"] = "allow"


def test_sanitize_export_removes_every_secret_value() -> None:
    """R2-C6: phash, keys, bind passwords and other secret elements."""
    text = (
        "<config><users><entry name='a'><phash>H</phash></entry></users>"
        "<certificate><entry name='c'><private-key>P</private-key>"
        "<public-key>Q</public-key></entry></certificate>"
        "<ldap><bind-password>B</bind-password><api-key><k>v</k></api-key>"
        "</ldap><rules><entry name='r'><action>allow</action></entry></rules>"
        "</config>"
    )
    clean = sanitize_export(text)
    for value in (">H<", ">P<", ">Q<", ">B<", "<k>"):
        assert value not in clean
    assert "<action>allow</action>" in clean
