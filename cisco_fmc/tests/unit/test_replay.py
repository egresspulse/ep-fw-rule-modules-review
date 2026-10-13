"""Every method replayed against its synthetic recording.

The module must send exactly the recorded requests, in order, with the
recorded bodies and the secrets where the markers are, and must reach the
recorded result. The Client replays the same files against its own
implementation (A.9.3); these are synthetic, not lab evidence.
"""

from __future__ import annotations

import pytest
from fakefmc import FakeFmc
from replay import ReplayWire
from support import adapter_with
from synthetic import SCENARIOS, Scenario, summary


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
def test_replay(scenario: Scenario) -> None:
    """The recorded requests and the recorded result, nothing more."""
    wire = ReplayWire(scenario.name)
    shadow = FakeFmc()
    scenario.setup(shadow)
    result = scenario.call(adapter_with(wire, scenario.clock()), shadow)
    assert wire.finished(), "recorded exchanges were not all sent"
    assert summary(result) == wire.recording["header"]["result"]
