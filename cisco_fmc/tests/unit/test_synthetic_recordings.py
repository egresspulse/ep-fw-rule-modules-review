"""The synthetic recordings are what their scenarios produce now (A.9.3).

A change of the module's request sequence must show up as a reviewed change
of tests/recordings/synthetic/; this test fails until `python
tests/synthetic.py` has written the new files.
"""

from __future__ import annotations

import pytest
from support import MARKER, RECORDINGS
from synthetic import ORIGIN, SCENARIOS, record, text_of

from fakefmc import PASSWORD


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
def test_the_recording_is_current(scenario: object) -> None:
    """The file on disk equals what the scenario records now."""
    name = getattr(scenario, "name")
    path = RECORDINGS / f"{name}.json"
    assert path.exists(), f"{name}: run python tests/synthetic.py"
    current = text_of(record(scenario))  # type: ignore[arg-type]
    assert path.read_text(encoding="ascii") == current


def test_every_recording_is_marked_synthetic_and_holds_no_secret() -> None:
    """A.9.3: marked as not received from a device; no token, no password."""
    files = sorted(RECORDINGS.glob("*.json"))
    assert {path.stem for path in files} == {scenario.name for scenario in SCENARIOS}
    for path in files:
        text = path.read_text(encoding="ascii")
        assert ORIGIN in text and "SYNTHETIC" in text
        assert PASSWORD not in text
        assert "FAKE-ACCESS-" not in text and "FAKE-REFRESH-" not in text
        assert MARKER in text
