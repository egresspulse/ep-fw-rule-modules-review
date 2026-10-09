"""Tests that keep unverified vendor facts in one place.

A lab confirmation must be a change to `assumptions.py` and to recordings
only. These tests fail when an assumed wire value is written into another
module, and when a recording loses the marks that say it is synthetic.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from support import FAKE_API_KEY, FAKE_PASSWORD, FAKE_TOKEN, RECORDINGS

from palo_alto_panos import assumptions

SOURCE = Path(assumptions.__file__).parent

# Assumed values that are distinctive enough to search for as literals.
ASSUMED_LITERALS = [
    assumptions.RULE_ACTION_DROP,
    assumptions.RULE_LOG_END_KEY,
    assumptions.RULE_LOG_SETTING_KEY,
    assumptions.SERVICE_RESOURCE,
    assumptions.SERVICE_SOURCE_PORT_KEY,
    assumptions.RUNNING_DEVICE_NAME,
    assumptions.ADDRESS_IP_NETMASK_KEY,
    assumptions.SYSTEM_INFO_VERSION,
    assumptions.JOBS_ALL_CMD,
    assumptions.SYSTEM_INFO_CMD,
    assumptions.LIST_OFFSET_PARAM,
    "negate-source",
    "rulebase",
    "FIN",
    "FAIL",
]


def test_no_other_module_hard_codes_an_assumed_value() -> None:
    """Section 7 of the build rules: assumed values live in one module."""
    for path in sorted(SOURCE.glob("*.py")):
        if path.name == "assumptions.py":
            continue
        code = path.read_text(encoding="ascii")
        for literal in ASSUMED_LITERALS:
            quoted = re.compile(r"[\"']" + re.escape(literal) + r"[\"']")
            assert not quoted.search(code), f"{path.name} hard-codes {literal!r}"


def test_every_assumption_names_its_verification_item() -> None:
    """Each block of assumptions.py is headed by a V number or UNNUMBERED."""
    text = (SOURCE / "assumptions.py").read_text(encoding="ascii")
    for number in range(1, 12):
        assert f"# V1.{number} " in text, f"V1.{number} has no block"
    assert "# UNNUMBERED" in text


def test_every_recording_is_marked_synthetic_and_holds_no_secret() -> None:
    """Section 7: SYNTHETIC and the V numbers in a header field of every file."""
    files = sorted(RECORDINGS.glob("*.json"))
    assert len(files) >= 20
    for path in files:
        text = path.read_text(encoding="ascii")
        header = json.loads(text)["header"]
        assert header["marker"] == "SYNTHETIC", path.name
        assert isinstance(header["depends_on"], list), path.name
        for item in header["depends_on"]:
            assert re.fullmatch(r"V1\.([1-9]|1[01])", item), f"{path.name}: {item}"
        for secret in (FAKE_API_KEY, FAKE_PASSWORD, FAKE_TOKEN, "FAKE-SESSION-KEY"):
            assert secret not in text, f"{path.name} holds a secret"
