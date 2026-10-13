"""Fixtures of the lab suite (see `test_lab.py` for the variables).

`lab` is one bench for the whole session. Its finalizer runs even after a
failure: it removes every rule of the run through the module, deploys once,
and fails the session when a name of the run is still listed.
"""

from __future__ import annotations

from typing import Iterator

import pytest

from lab_bench import (
    Bench,
    LabError,
    environment,
    settings_from_environment,
)


@pytest.fixture(scope="session")
def lab() -> Iterator[Bench]:
    """The session's bench on the lab Management Center, cleaned up at the end."""
    try:
        settings = settings_from_environment(environment())
    except LabError as error:
        pytest.fail(str(error), pytrace=False)
    bench = Bench(settings)
    try:
        yield bench
    finally:
        left = bench.cleanup()
        assert left == [], f"the clean-up left names of this run: {left}"


@pytest.fixture()
def bench(lab: Bench, request: pytest.FixtureRequest) -> Iterator[Bench]:
    """The session's bench; each test's exchanges are saved under its name."""
    lab.refuse = None
    try:
        yield lab
    finally:
        lab.refuse = None
        lab.save(request.node.name)
