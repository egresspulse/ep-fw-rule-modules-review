"""The module's own count of requests in the last minute (section 2.5)."""

from __future__ import annotations

from fakefmc import FakeFmc
from support import FakeClock, adapter_with, make_context

from cisco_fmc import assumptions


def test_the_module_waits_when_the_minute_is_full() -> None:
    """Past the documented rate the module waits inside the deadline."""
    fmc = FakeFmc()
    clock = FakeClock()
    adapter = adapter_with(fmc, clock, deadline_seconds=200.0)
    while len(fmc.received) < assumptions.REQUESTS_PER_MINUTE:
        assert adapter.health_check(make_context()).succeeded
    assert clock.sleeps == []
    assert adapter.health_check(make_context()).succeeded
    assert clock.sleeps and max(clock.sleeps) <= 60.0


def test_without_time_to_wait_the_call_is_rate_limited() -> None:
    """When the deadline cannot cover the wait: RATE_LIMITED, retryable."""
    fmc = FakeFmc()
    clock = FakeClock()
    adapter = adapter_with(fmc, clock, deadline_seconds=5.0)
    while len(fmc.received) < assumptions.REQUESTS_PER_MINUTE:
        adapter.health_check(make_context())
    result = adapter.health_check(make_context())
    assert (result.error_class, result.retryable) == ("RATE_LIMITED", True)
