"""Fixtures for every test of the module.

Security item R2-S-F10: the adapter turns an AssertionError raised inside a
call into VENDOR_ERROR, as it does every other exception. A test double that
refuses a request records the refusal in `support.REFUSALS`; this fixture
fails the test when one is left at its end, so a refused request can never
pass unseen.
"""

from __future__ import annotations

from typing import Iterator

import pytest
import support


@pytest.fixture(autouse=True)
def no_refusal_left() -> Iterator[None]:
    """Fail the test when a test double refused a request during it."""
    support.REFUSALS.clear()
    yield
    left = support.take_refusals()
    if left:
        pytest.fail("a test double refused a request: " + "; ".join(left))
