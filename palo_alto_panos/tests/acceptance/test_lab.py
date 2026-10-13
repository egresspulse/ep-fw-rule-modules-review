"""Acceptance suite: the module against a real PAN-OS 11.1 firewall.

Marked `lab`; the default run deselects it (pyproject.toml), and it never
skips: when the lab marker is selected and a required variable is missing,
every test FAILS with the list of missing variables. Run it from
`palo_alto_panos/` with:

    PANOS_LAB_URL=https://<address> \\
    PANOS_LAB_CA_FILE=<lab CA PEM> \\
    PANOS_LAB_KEY_FILE=<file with the narrow key> \\
    PANOS_LAB_WIDE_KEY_FILE=<file with the wide key> \\
    pytest -m lab -W error -p no:cacheprovider tests/acceptance

Required variables (no default):

    PANOS_LAB_URL            https URL of the management interface
    PANOS_LAB_CA_FILE        PEM file of the CA that signed its certificate
    PANOS_LAB_KEY_FILE       file holding the API key of the narrow role
                             (`ep-fw-api`: XML commit and op, three REST items)
    PANOS_LAB_WIDE_KEY_FILE  file holding the API key of the wide role
                             (`ep-fw-api-wide`), used as "a second
                             administrator": locks, moves, edits, commits

Optional variables (default):

    PANOS_LAB_ADMIN             ep-firewall-svc       account of the narrow key
    PANOS_LAB_WIDE_ADMIN        ep-firewall-svc-wide  account of the wide key
    PANOS_LAB_REST_VERSION      v11.1
    PANOS_LAB_VSYS              vsys1
    PANOS_LAB_FROM_ZONE         trust                 zone of the test traffic
    PANOS_LAB_TO_ZONE           untrust
    PANOS_LAB_ANCHOR            lab-allow-outbound    the lab's allow rule
    PANOS_LAB_SOURCES           192.0.2.10,192.0.2.11,192.0.2.12
    PANOS_LAB_DESTINATION       198.51.100.10
    PANOS_LAB_FQDN              blocked.acceptance.example
    PANOS_LAB_DEADLINE_SECONDS  120                   the adapter's deadline
    PANOS_LAB_JOB_SECONDS       600                   the suite's job wait
    PANOS_LAB_REFUSING_URL      https://<host of PANOS_LAB_URL>:1 (P12)
    PANOS_LAB_RECORD_DIR        tests/recordings/lab

The keys are read only from their files (one trailing line break removed),
sent only in the `X-PAN-KEY` header, never printed, logged or put in a URL.
Every rule and object the suite makes is named `EP-ACCEPT-<run id>-...`
(run id: UTC time and random hex), and the context's `managed_prefix` is
that run prefix. The session clean-up (conftest.py) removes all of it and
commits as the module's account, even after a failure. Each test writes its
exchanges, redacted and marked "RECEIVED FROM A FIREWALL", to
`tests/recordings/lab/<run id>/`, with `notes.json` holding what the device
showed for V1.13 and V1.21. No traffic is sent: P10 asks the firewall's own
`test security-policy-match`. The same scenarios run offline against
`FakeFirewall` in tests/unit/test_scenarios_offline.py.
"""

from __future__ import annotations

import os
import time

import pytest
import scenarios
from bench import Bench, BenchError, settings_from_environment
from support import LOADABLE_CA_PEM

pytestmark = pytest.mark.lab


def test_lab_variables_are_set() -> None:
    """The four required variables; a missing one fails here by name."""
    try:
        settings_from_environment(os.environ, run_id="check")
    except BenchError as error:
        pytest.fail(str(error), pytrace=False)


def test_v121_probe(bench: Bench) -> None:
    """V1.21: the candidate read's answer for both keys, recorded.

    The first test on the bench: it fails with a clear message when the
    candidate proof does not hold for the narrow key, since every commit of
    the module would then be VALIDATION.
    """
    scenarios.v121_probe(bench)


def test_v121_commit_for_another(bench: Bench) -> None:
    """V1.21: does PAN-OS run a partial commit naming another administrator?"""
    scenarios.v121_commit_for_another(bench)


def test_v121_job_user(bench: Bench) -> None:
    """V1.21 candidate: the user field of a job the narrow key starts."""
    scenarios.v121_job_user(bench)


def test_health_check(bench: Bench) -> None:
    """A.4.3: read-only; model, serial and software version (V1.11)."""
    scenarios.health_check_reads(bench)


def test_scenario_1_add_block(bench: Bench) -> None:
    """1: placement top, enforced; verify_status with the payload agrees."""
    scenarios.scenario_1_add_block(bench)


def test_scenario_2_same_request_again(bench: Bench) -> None:
    """2 (P2): already_present, same rule_id, no write, no commit."""
    scenarios.scenario_2_same_request_again(bench)


def test_scenario_3_moved_copy(bench: Bench) -> None:
    """3 (P3): moved below lab-allow-outbound by another administrator."""
    scenarios.scenario_3_moved_copy(bench)


def test_scenario_3_narrowed_copy(bench: Bench) -> None:
    """3 (P3): narrowed to one from-zone by another administrator."""
    scenarios.scenario_3_narrowed_copy(bench)


def test_scenario_4_remove(bench: Bench) -> None:
    """4 (P5): absent, objects gone from candidate and running; twice."""
    scenarios.scenario_4_remove(bench)


def test_scenario_5_staged_then_activate(bench: Bench) -> None:
    """5 (D4): staged, then the same payload with activate true."""
    scenarios.scenario_5_staged_then_activate(bench)


def test_scenario_6_list_managed_rules(bench: Bench) -> None:
    """6 (P6): exactly this run's rules."""
    scenarios.scenario_6_list_managed_rules(bench)


@pytest.mark.parametrize("kind", ["config", "commit"])
def test_scenario_7_lock(bench: Bench, kind: str) -> None:
    """7 (P8): a lock held by the second administrator."""
    scenarios.scenario_7_lock(bench, kind)


def test_scenario_8_fqdn_destination(bench: Bench) -> None:
    """8: an FQDN destination."""
    scenarios.scenario_8_fqdn_destination(bench)


def test_scenario_9_missing_zone(bench: Bench) -> None:
    """9 (V1.13): a zone that does not exist."""
    scenarios.scenario_9_missing_zone(bench)


def test_p4_placement(bench: Bench) -> None:
    """P4: before an anchor; a missing anchor."""
    scenarios.p4_placement(bench)


def test_p5_shared_object_stays(bench: Bench) -> None:
    """P5, A.4.5: a shared object stays."""
    scenarios.p5_shared_object_stays(bench)


@pytest.mark.parametrize("edit", ["destination", "application", "disabled"])
def test_scenario_3_edited_copy(bench: Bench, edit: str) -> None:
    """3 (P3, C10): another destination, one application, switched off."""
    scenarios.scenario_3_edited_copy(bench, edit)


def test_p5_object_of_an_unmanaged_rule_stays(bench: Bench) -> None:
    """P5, A.4.5 (C10): an object a rule outside the prefix uses stays."""
    scenarios.p5_object_of_an_unmanaged_rule_stays(bench)


def test_p5_missing_vsys_is_never_absent(bench: Bench) -> None:
    """P5 (C10): a vsys that does not exist."""
    scenarios.p5_missing_vsys_is_never_absent(bench)


def test_p8_blocked_by_another_administrator(bench: Bench) -> None:
    """P8: blocked by the second administrator; undo_and_retry (default)."""
    scenarios.p8_blocked_by_another_administrator(bench)


def test_p8_blocked_keep_staged(bench: Bench) -> None:
    """P8: blocked by the second administrator; keep_staged, then enforced."""
    scenarios.p8_blocked_keep_staged(bench)


def test_p6_deleted_by_hand(bench: Bench) -> None:
    """P6: deleted by another administrator, then absent."""
    scenarios.p6_deleted_by_hand(bench)


def test_p7_staged_batch(bench: Bench) -> None:
    """P7: three staged rules, one activate."""
    scenarios.p7_staged_batch(bench)


def test_p9_clean_failure(bench: Bench) -> None:
    """P9 (finding 1): every attempt of the rule create is refused."""
    scenarios.p9_clean_failure(bench)


def test_p10_provider_block(bench: Bench) -> None:
    """P10 (finding 10): two exempt sources and a third that is dropped."""
    scenarios.p10_provider_block(bench)


def test_p11_authentication(bench: Bench) -> None:
    """P11 (finding 10): a key that is not valid; an unknown account."""
    scenarios.p11_authentication(bench)


def test_p12_transport(bench: Bench) -> None:
    """P12 (finding 10): TLS with another CA; a closed port within the deadline.

    The wrong bundle is a public test CA that did not sign the lab's
    certificate. When PANOS_LAB_REFUSING_URL is set, it names an address
    that refuses, and the answer must be UNREACHABLE. When it is not set,
    the leg uses the lab's host on port 1; a security group in front of the
    lab may drop the packets instead of refusing them, so TIMEOUT is
    accepted as well as UNREACHABLE, and the class observed is recorded in
    `notes.json` (`p12_closed_port`). Both are retryable and must come
    within the deadline. Then every debug line of a full apply and remove
    is checked for both keys.
    """
    settings = bench.settings
    wrong = bench.adapter.health_check(bench.context(ca_pem=LOADABLE_CA_PEM))
    scenarios.expect(wrong, succeeded=False, error_class="TLS", retryable=False)
    budget = 10.0
    quick = bench.new_adapter(deadline_seconds=budget)
    started = time.monotonic()
    nowhere = quick.health_check(bench.context(mgmt_url=settings.refusing_url))
    elapsed = time.monotonic() - started
    named = bool(os.environ.get("PANOS_LAB_REFUSING_URL"))
    accepted = ("UNREACHABLE",) if named else ("UNREACHABLE", "TIMEOUT")
    bench.note(
        "p12_closed_port",
        {
            "url_named": named,
            "error_class": nowhere.error_class,
            "elapsed_seconds": round(elapsed, 2),
        },
    )
    assert (
        nowhere.error_class in accepted
    ), f"closed port: {nowhere.error_class} is not one of {accepted}"
    scenarios.expect(nowhere, succeeded=False, retryable=True)
    assert elapsed <= budget, f"{nowhere.error_class} after {elapsed:.2f} s"
    scenarios.p12_no_key_in_debug_lines(bench)


def test_p13_scope(bench: Bench) -> None:
    """P13 (finding 8): outside the run prefix, nothing changed at all."""
    scenarios.p13_scope(bench)


def test_p14_read_back_refused(bench: Bench) -> None:
    """P14 (D2): the read-back refused after a commit that succeeded."""
    scenarios.p14_read_back_refused(bench)
