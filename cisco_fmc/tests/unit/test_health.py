"""health_check and capabilities (A.4.1, A.4.3, Part 2 section 2.2)."""

from __future__ import annotations

from typing import List

import pytest
from fakefmc import DEVICE, FakeFmc, error
from support import ScriptedWire, adapter_with, json_answer, make_context, options

from cisco_fmc import CiscoFmcAdapter, assumptions


def paths(fmc: FakeFmc) -> List[str]:
    """Return the method and path of every request received."""
    return [f"{r.method} {r.path}" for r in fmc.received]


def test_health_check_reads_and_reports_the_device() -> None:
    """Read-only; the read-back reads included; model, serial, version."""
    fmc = FakeFmc()
    result = adapter_with(fmc).health_check(make_context())
    assert result.succeeded is True
    assert result.software_version == fmc.server_version
    assert result.model == "Threat Defense for VMware"
    assert result.serial == "9A1B2C3D4E5"
    assert fmc.writes() == []
    sent = " ".join(paths(fmc))
    assert f"/accesspolicies/{fmc.policy_id}/accessrules" in sent
    assert "deployment/deployabledevices" in sent
    assert assumptions.DEVICE_RECORDS_PATH in sent


def test_a_missing_policy_is_not_found() -> None:
    """The policy name is compared exactly in the complete list."""
    fmc = FakeFmc()
    ctx = make_context(vendor_options=options(access_policy="EP-Polic"))
    result = adapter_with(fmc).health_check(ctx)
    assert (result.succeeded, result.error_class) == (False, "NOT_FOUND")
    assert result.model is None


def test_a_missing_device_is_not_found() -> None:
    """Every target device must be on the device list."""
    fmc = FakeFmc()
    ctx = make_context(vendor_options=options(target_devices=[DEVICE, "ftd-9"]))
    assert adapter_with(fmc).health_check(ctx).error_class == "NOT_FOUND"


def test_a_refused_read_is_permission_denied() -> None:
    """HTTP 403 on the read the read-back uses: PERMISSION_DENIED here."""
    fmc = FakeFmc()
    fmc.fail("deployabledevices", error(403, "Forbidden"))
    result = adapter_with(fmc).health_check(make_context())
    assert (result.error_class, result.retryable) == ("PERMISSION_DENIED", False)


def test_a_bare_404_is_vendor_error_not_absence() -> None:
    """A wrong path must not look like a missing policy (F6, F30, F35)."""
    fmc = FakeFmc()
    fmc.fail("accesspolicies", error(404, "Not Found"))
    assert adapter_with(fmc).health_check(make_context()).error_class == "VENDOR_ERROR"


def test_a_list_that_does_not_add_up_is_a_fault() -> None:
    """A page that states more entries than it holds is never a short list."""
    fmc = FakeFmc()
    short = json_answer(200, {"items": [], "paging": {"count": 3}})
    fmc.fail("accesspolicies", short)
    result = adapter_with(fmc).health_check(make_context())
    assert result.error_class == "VENDOR_ERROR"
    assert "partial list" in (result.error_detail or "")


def test_a_rate_refusal_is_rate_limited_and_retryable() -> None:
    """HTTP 429 on every attempt: RATE_LIMITED, retryable."""
    fmc = FakeFmc()
    fmc.fail("devicerecords", error(429, "Too Many Requests"))
    result = adapter_with(fmc).health_check(make_context())
    assert (result.error_class, result.retryable) == ("RATE_LIMITED", True)


def test_an_answer_that_is_not_utf8_is_vendor_error() -> None:
    """UTF-8 only: a body in another encoding is not read."""
    from cisco_fmc.transport import WireResponse

    fmc = FakeFmc()
    fmc.fail("accesspolicies", WireResponse(200, {}, "{}".encode("utf-16")))
    assert adapter_with(fmc).health_check(make_context()).error_class == "VENDOR_ERROR"


def test_a_loopback_address_is_refused_before_any_connection() -> None:
    """OD-ADDR: the fixed rule refuses loopback; VALIDATION, nothing sent."""
    wire = ScriptedWire([])
    adapter = CiscoFmcAdapter(
        lambda ca, address: wire, resolver=lambda host, port, left: ["127.0.0.1"]
    )
    result = adapter.health_check(make_context())
    assert result.error_class == "VALIDATION"
    assert wire.sent == []


def test_an_address_outside_the_allow_list_is_refused() -> None:
    """OD-ADDR: the allow-list of the adapter."""
    wire = ScriptedWire([])
    adapter = CiscoFmcAdapter(
        lambda ca, address: wire,
        resolver=lambda host, port, left: ["192.0.2.10"],
        address_allow_list=["198.51.100.0/24"],
    )
    assert adapter.health_check(make_context()).error_class == "VALIDATION"
    assert wire.sent == []


def test_capabilities_describe_the_module_without_a_request() -> None:
    """A.4.1: the static descriptor; deploy, not scoped to own changes."""
    caps = CiscoFmcAdapter().capabilities()
    assert caps.vendor == "cisco_fmc"
    assert caps.activation_model == "deploy"
    assert caps.activation_scoped_to_own_changes is False
    assert caps.destination_kinds == ["fqdn", "ip", "cidr"]
    assert caps.max_object_name_length == assumptions.OBJECT_NAME_MAX_LENGTH
    assert caps.supported_versions == list(assumptions.SUPPORTED_VERSIONS)


@pytest.mark.parametrize("value", [0, -1, float("nan"), True, "30"])
def test_a_wrong_deadline_is_a_programming_error(value: object) -> None:
    """A wrong constructor argument raises at once (OD-DEADLINE)."""
    with pytest.raises((TypeError, ValueError)):
        CiscoFmcAdapter(deadline_seconds=value)  # type: ignore[arg-type]
