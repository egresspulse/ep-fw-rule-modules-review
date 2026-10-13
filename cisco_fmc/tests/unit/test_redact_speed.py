"""Security item S-N1: redaction takes linear time on any answer.

The pilot's header and XML patterns backtracked over the rest of the text
for every line start of a run of blank lines and for every `<key>` start tag
without an end tag: 12,000 newlines held a call of 2 seconds for 8 to 10
seconds, and an answer at the 4 MiB ceiling for hours. Each case runs in a
child process with a time limit, so that a regression fails instead of
hanging the test run.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

from cisco_fmc.redact import MARKER, redact

SRC = Path(__file__).resolve().parents[2] / "src"
FOUR_MIB = 4 * 1024 * 1024
# Conformance R2-C5: generous enough for a loaded machine; the quadratic
# patterns took minutes on these inputs.
LIMIT_SECONDS = 5.0

CHILD = """
import json, sys, time
sys.path.insert(0, sys.argv[1])
from cisco_fmc.redact import redact
size = 4 * 1024 * 1024
bodies = {
    "newlines": "\\n" * size,
    "start tags": "<key>" * (size // 5),
    "start tag then text": "<key>" + "a" * size,
    "header names": "key:\\n" * (size // 5),
}
times = {}
for label, body in bodies.items():
    started = time.monotonic()
    redact(body, ["s3cr3t-value"])
    times[label] = time.monotonic() - started
print(json.dumps(times))
"""


def _timings() -> Dict[str, float]:
    """Run the four 4 MiB cases in a child process; fail if it hangs."""
    try:
        done = subprocess.run(
            [sys.executable, "-c", CHILD, str(SRC)],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("redaction of 4 MiB bodies did not end within 60 seconds")
    timings: Dict[str, float] = json.loads(done.stdout)
    return timings


def test_four_mib_bodies_are_redacted_in_under_five_seconds_each() -> None:
    """S-N1: newlines, unclosed start tags, a start tag then plain text."""
    slow = {k: round(v, 2) for k, v in _timings().items() if v >= LIMIT_SECONDS}
    assert slow == {}


@pytest.mark.parametrize(
    "text, expected",
    [
        ("<key>abc</key>", f"<key>{MARKER}</key>"),
        ("<key a='1'>abc</key >", f"<key a='1'>{MARKER}</key >"),
        ("<password><![CDATA[a<b]]></password>", f"<password>{MARKER}</password>"),
        ("<key>x<y</key>", f"<key>{MARKER}</key>"),
        (
            "X-auth-access-token: abc\nnext: 1",
            f"X-auth-access-token: {MARKER}\nnext: 1",
        ),
        ("  Authorization:\tBearer abc", f"  Authorization:\t{MARKER}"),
        ("<key>open\n<other>keep</other>", "<key>open\n<other>keep</other>"),
    ],
)
def test_redaction_by_name_is_unchanged(text: str, expected: str) -> None:
    """The linear patterns redact what the old ones did."""
    assert redact(text) == expected
