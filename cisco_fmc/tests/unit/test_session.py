"""Tokens: sign-in, refresh, the third refresh, renewal mid-call (A.4.2, 2.3)."""

from __future__ import annotations

import base64
import json
import logging

import pytest
from fakefmc import FakeFmc
from support import (
    FAKE_PASSWORD,
    FAKE_USER,
    FakeClock,
    adapter_with,
    make_context,
)

from cisco_fmc import assumptions
from cisco_fmc.transport import LOGGER_NAME


def token_requests(fmc: FakeFmc) -> int:
    """Return how many token requests the fake received."""
    return sum(1 for r in fmc.received if r.path.endswith("/auth/generatetoken"))


def refresh_requests(fmc: FakeFmc) -> int:
    """Return how many refresh requests the fake received."""
    return sum(1 for r in fmc.received if r.path.endswith("/auth/refreshtoken"))


def test_authenticate_obtains_a_token_with_basic_authentication() -> None:
    """One token request, Basic header, empty body; verified true."""
    fmc = FakeFmc()
    result = adapter_with(fmc).authenticate(make_context())
    assert (result.succeeded, result.verified) == (True, True)
    request = fmc.received[0]
    assert request.method == "POST" and request.body is None
    raw = base64.b64decode(request.headers["Authorization"][6:]).decode()
    assert raw == f"{FAKE_USER}:{FAKE_PASSWORD}"


def test_a_wrong_password_is_auth_failed_and_not_verified() -> None:
    """A refused token request is AUTH_FAILED, not retryable."""
    fmc = FakeFmc()
    fmc.users[FAKE_USER] = "another"
    result = adapter_with(fmc).authenticate(make_context())
    assert (result.succeeded, result.verified) == (False, False)
    assert (result.error_class, result.retryable) == ("AUTH_FAILED", False)
    assert token_requests(fmc) == 1


def test_refresh_three_times_then_a_new_token() -> None:
    """Three refreshes, then a new token with the user and password."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    assert adapter.authenticate(make_context()).verified
    for _ in range(assumptions.TOKEN_MAX_REFRESHES):
        assert adapter.refresh_session(make_context()).succeeded
    assert (token_requests(fmc), refresh_requests(fmc)) == (1, 3)
    assert adapter.refresh_session(make_context()).succeeded
    assert (token_requests(fmc), refresh_requests(fmc)) == (2, 3)


def test_a_token_is_refreshed_before_its_age() -> None:
    """A call after 25 minutes refreshes first (section 2.5)."""
    fmc = FakeFmc()
    clock = FakeClock()
    adapter = adapter_with(fmc, clock)
    assert adapter.health_check(make_context()).succeeded
    clock.now += assumptions.TOKEN_REFRESH_AFTER_SECONDS
    assert adapter.health_check(make_context()).succeeded
    assert (token_requests(fmc), refresh_requests(fmc)) == (1, 1)


def test_an_expired_token_mid_call_is_renewed_once() -> None:
    """A 401 gets one new token and one repeat (A.4.2)."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    assert adapter.health_check(make_context()).succeeded
    fmc.expire_tokens()
    assert adapter.health_check(make_context()).succeeded
    assert token_requests(fmc) == 2


def test_a_second_refusal_is_auth_failed() -> None:
    """The repeat after one renewal is refused again: AUTH_FAILED."""
    fmc = FakeFmc()
    fmc.fail("accesspolicies", fmc_error(401))
    result = adapter_with(fmc).health_check(make_context())
    assert (result.error_class, result.retryable) == ("AUTH_FAILED", False)
    assert token_requests(fmc) == 2


def fmc_error(status: int) -> object:
    """Build an error answer of the documented shape."""
    from fakefmc import error

    return error(status, "Invalid Session")


def test_close_forgets_the_token() -> None:
    """close sends nothing; the next call signs in again."""
    fmc = FakeFmc()
    adapter = adapter_with(fmc)
    adapter.authenticate(make_context())
    sent = len(fmc.received)
    adapter.close(make_context())
    adapter.close(make_context())
    assert len(fmc.received) == sent
    adapter.health_check(make_context())
    assert token_requests(fmc) == 2


def test_no_token_or_password_in_a_result_or_a_log_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A.8: the tokens and the password reach no result and no log line."""
    fmc = FakeFmc()
    caplog.set_level(logging.DEBUG, logger=LOGGER_NAME)
    adapter = adapter_with(fmc)
    results = [
        adapter.authenticate(make_context()),
        adapter.health_check(make_context()),
        adapter.refresh_session(make_context()),
    ]
    text = caplog.text + json.dumps([r.to_dict() for r in results])
    secrets = (
        [FAKE_PASSWORD] + [t for t in fmc.tokens] + [v[1] for v in fmc.tokens.values()]
    )
    secrets += ["FAKE-ACCESS-1", "FAKE-REFRESH-1"]
    basic = base64.b64encode(f"{FAKE_USER}:{FAKE_PASSWORD}".encode()).decode()
    for secret in secrets + [basic]:
        assert secret not in text
