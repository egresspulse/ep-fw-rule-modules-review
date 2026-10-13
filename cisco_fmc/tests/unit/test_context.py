"""Context validation: every refusal is VALIDATION before any request (A.5, A.7).

Each case changes one field of a valid context; the fake Management Center
must receive nothing, and the result must name the field, never its value.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from fakefmc import FakeFmc
from support import (
    FAKE_PASSWORD,
    FAKE_USER,
    adapter_with,
    make_context,
    options,
)

from cisco_fmc import Context, ContextError


def credentials(**changes: Any) -> Dict[str, Any]:
    """Return the test credentials with changes applied."""
    values: Dict[str, Any] = {
        "kind": "user_password",
        "username": FAKE_USER,
        "password": FAKE_PASSWORD,
    }
    values.update(changes)
    return values


REFUSED = {
    "vendor": {"vendor": "palo_alto_panos"},
    "http": {"mgmt_url": "http://fmc.lab.example"},
    "path": {"mgmt_url": "https://fmc.lab.example/api"},
    "userinfo": {"mgmt_url": "https://u:p@fmc.lab.example"},
    "api key kind": {"credentials": {"kind": "api_key", "api_key": "x"}},
    "token kind": {"credentials": {"kind": "token", "token": "x"}},
    "colon in user": {"credentials": credentials(username="a:b")},
    "empty password": {"credentials": credentials(password="")},
    "no certificate": {"ca_pem": "not a certificate"},
    "prefix": {"managed_prefix": "EP /"},
    "deadline in context": {"deadline_seconds": 300},
    "unknown option": {"vendor_options": options(vsys="vsys1")},
    "no policy": {"vendor_options": {"target_devices": ["ftd-1"]}},
    "no devices": {"vendor_options": options(target_devices=[])},
    "device twice": {"vendor_options": options(target_devices=["a", "a"])},
    "zone type": {"vendor_options": options(source_zones="inside")},
    "domain": {"vendor_options": options(domain_uuid="not-a-uuid")},
    "dns": {"vendor_options": options(dns_resolution="ANY")},
    "deploy policy": {"vendor_options": options(deploy_policy="sometimes")},
    "deploy_all alone": {"vendor_options": options(deploy_policy="deploy_all")},
    "deploy_all no consent": {
        "vendor_options": options(
            deploy_policy="deploy_all", blocked_commit_policy="full_commit_with_consent"
        )
    },
    "blocked policy": {"vendor_options": options(blocked_commit_policy="later")},
    "consent type": {"vendor_options": options(blocked_commit_consent="true")},
    "placement": {"placement": {"mode": "bottom"}},
    "before without anchor": {"placement": {"mode": "before"}},
    "container without name": {"placement": {"mode": "container"}},
    "placement key": {"placement": {"mode": "top", "index": 1}},
}


@pytest.mark.parametrize("change", list(REFUSED.values()), ids=list(REFUSED))
def test_a_refused_context_sends_nothing(change: Dict[str, Any]) -> None:
    """VALIDATION, not retryable, and no request at all."""
    fmc = FakeFmc()
    result = adapter_with(fmc).health_check(make_context(**change))
    assert (result.succeeded, result.error_class) == (False, "VALIDATION")
    assert result.retryable is False
    assert fmc.received == []
    assert FAKE_PASSWORD not in (result.error_detail or "")


def test_deploy_all_with_the_consent_is_accepted() -> None:
    """deploy_all is the consent of OD-COMMIT-BLOCKED, given explicitly."""
    fmc = FakeFmc()
    ctx = make_context(
        vendor_options=options(
            deploy_policy="deploy_all",
            blocked_commit_policy="full_commit_with_consent",
            blocked_commit_consent=True,
        )
    )
    assert adapter_with(fmc).health_check(ctx).succeeded


def test_a_missing_required_field_is_the_one_exception() -> None:
    """A.7: only a missing required field of the context raises."""
    with pytest.raises(ContextError):
        Context.from_mapping({"vendor": "cisco_fmc"})


def test_a_field_of_the_wrong_type_is_validation() -> None:
    """A wrong JSON type is VALIDATION, not an exception (C13 of Part 1)."""
    fmc = FakeFmc()
    data = {
        "vendor": "cisco_fmc",
        "mgmt_url": "https://fmc.lab.example",
        "credentials": "user:password",
        "ca_pem": "x",
    }
    result = adapter_with(fmc).health_check(Context.from_mapping(data))
    assert result.error_class == "VALIDATION"
    assert fmc.received == []
