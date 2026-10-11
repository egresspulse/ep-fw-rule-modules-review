"""The synthetic recordings are exactly what their scenarios produce now.

`tests/synthetic.py` writes every file of `tests/recordings/synthetic/` by
running the module against the fake firewall. This test runs each scenario
again and fails when a file differs, so that a change of a request sequence
is always a reviewed change of the recordings (regenerate with
`python tests/synthetic.py`).
"""

from __future__ import annotations

import pytest
from synthetic import SCENARIOS, Scenario, record, text_of
from support import RECORDINGS


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
def test_recording_is_current(scenario: Scenario) -> None:
    """The file equals a fresh run of its scenario."""
    stored = (RECORDINGS / f"{scenario.name}.json").read_text(encoding="ascii")
    assert stored == text_of(record(scenario))


def test_every_recording_has_a_scenario() -> None:
    """No file is left that no scenario writes."""
    files = {path.stem for path in RECORDINGS.glob("*.json")}
    assert files == {scenario.name for scenario in SCENARIOS}
