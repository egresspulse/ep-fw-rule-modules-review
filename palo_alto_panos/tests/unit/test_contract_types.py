"""A.4.11 and A.7: the result types, field by field.

The pilot's types carried fields the common contract does not have
(`credential_kinds`, `placement_modes`, `drop_ends_established_sessions`,
`credential_kind`, `software_supported`) and lacked `retry_after_seconds` and
the state `in_force_unproven`. A.4.11 names every field; a vendor part may
add fields and names each one (section 1.5 adds
`fqdn_max_resolved_addresses` to `Capabilities`).
"""

from __future__ import annotations

import dataclasses
import json
from typing import List

from support import (
    REQUEST_ID,
    ScriptedWire,
    adapter_with,
    make_context,
)

from palo_alto_panos import contract
from palo_alto_panos.contract import (
    AuthResult,
    Capabilities,
    HealthResult,
    ManagedRule,
    ObservedRule,
    RuleResult,
)


def _fields(kind: type) -> List[str]:
    """Return the field names of a result type, in order."""
    return [item.name for item in dataclasses.fields(kind)]


def test_rule_result_has_the_fields_of_a7_in_order() -> None:
    """A.7: the sample's keys, `observed` and `retry_after_seconds` included.

    `committed_for_others` is the field blocked_commit_policy adds
    (decided by the Client on 2026-10-12); `may_include_unlisted` goes with
    it (decided by the owner on round-3 findings S7 and C2 part B).
    """
    assert _fields(RuleResult) == [
        "request_id",
        "succeeded",
        "state",
        "rule_id",
        "rule_name",
        "already_present",
        "retryable",
        "error_class",
        "error_detail",
        "activation_id",
        "created_objects",
        "observed",
        "retry_after_seconds",
        "vendor_response",
        "committed_for_others",
        "may_include_unlisted",
    ]
    assert contract.STATE_IN_FORCE_UNPROVEN == "in_force_unproven"


def test_observed_has_the_shape_of_a7() -> None:
    """A.7: source, destination, service, action, enabled."""
    assert _fields(ObservedRule) == [
        "source",
        "destination",
        "service",
        "action",
        "enabled",
    ]


def test_other_result_types_have_the_fields_of_a4_11() -> None:
    """A.4.11: AuthResult, HealthResult, ManagedRule and Capabilities."""
    common = ["request_id", "succeeded", "retryable", "error_class", "error_detail"]
    assert _fields(AuthResult) == common + ["verified"]
    assert _fields(HealthResult) == common + ["model", "serial", "software_version"]
    assert _fields(ManagedRule) == [
        "rule_id",
        "name",
        "source",
        "destination",
        "action",
        "enabled",
    ]
    assert _fields(Capabilities) == [
        "vendor",
        "supported_versions",
        "destination_kinds",
        "max_rule_name_length",
        "max_object_name_length",
        "max_comment_length",
        "allowed_name_characters",
        "activation_model",
        "activation_scoped_to_own_changes",
        "fqdn_max_resolved_addresses",
    ]


def test_api_key_authenticate_sends_nothing_and_says_unverified() -> None:
    """A.4.2, section 1.2: no request with an API key; `verified: false`."""
    wire = ScriptedWire([])
    result = adapter_with(wire).authenticate(make_context(request_id=REQUEST_ID))
    assert wire.sent == []
    assert (result.succeeded, result.verified) == (True, False)
    assert result.request_id == REQUEST_ID
    assert set(json.loads(json.dumps(result.to_dict()))) == set(_fields(AuthResult))
