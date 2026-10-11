"""Fixtures of the lab acceptance suite (see `test_lab.py` for the variables).

`lab` is one bench for the whole session. Its finalizer runs even after a
failure: it releases any lock the suite took (in a `finally`), lists every
name with this run's prefix in the candidate (REST) and in the running
configuration, deletes them and commits as the module's administrator. It
never touches a name without the run prefix (`Client._guard`).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator, Optional

import pytest
from bench import LAB_MARKER, Bench, BenchError, settings_from_environment

from palo_alto_panos.transport import UrllibWire, Wire

RECORDINGS = Path(__file__).resolve().parents[1] / "recordings" / "lab"


def _wire(ca_pem: str, address: Optional[str]) -> Wire:
    """Return the module's own transport, pinned to the lab's CA."""
    return UrllibWire(ca_pem, address)


@pytest.fixture(scope="session")
def lab() -> Iterator[Bench]:
    """The session's bench on the lab firewall, cleaned up at the end."""
    try:
        settings = settings_from_environment(os.environ)
    except BenchError as error:
        pytest.fail(str(error), pytrace=False)
    root = Path(os.environ.get("PANOS_LAB_RECORD_DIR") or RECORDINGS)
    bench = Bench(settings, _wire, record_dir=root / settings.run_id, marker=LAB_MARKER)
    bench.note("run", {"run_id": settings.run_id, "prefix": settings.prefix})
    try:
        yield bench
    finally:
        left = bench.cleanup()
        assert left == {}, f"the clean-up left names of this run: {left}"


@pytest.fixture()
def bench(lab: Bench, request: pytest.FixtureRequest) -> Iterator[Bench]:
    """The session's bench, with a fresh adapter and recorder per test."""
    lab.begin()
    try:
        yield lab
    finally:
        lab.finish(request.node.name)
