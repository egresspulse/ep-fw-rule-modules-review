"""Unit tests for the pure translation and validation functions.

The expected request bodies below are written out by hand in the shape of
the sample translation of Part 1, section 1.4, with neutral values; they do
not call the functions they check.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from support import (
    DST_OBJECT,
    REQUEST_ID,
    RULE,
    SRC_OBJECT,
    SVC_OBJECT,
    block_payload,
    make_context,
    password_context,
    provider_payload,
)

from palo_alto_panos import translate
from palo_alto_panos.translate import (
    KIND_ADDRESS,
    KIND_SERVICE,
    RuleSpec,
    Settings,
    ValidationFailure,
)

RULES_PATH = "/restapi/v11.1/Policies/SecurityRules"


def settings(**changes: Any) -> Settings:
    """Return validated settings for a context with the given changes."""
    return translate.settings_from_context(make_context(**changes))


def options(**changes: Any) -> Dict[str, Any]:
    """Return valid vendor options with the given changes."""
    base: Dict[str, Any] = {"rest_version": "v11.1", "commit_admin": "ep-firewall-svc"}
    base.update(changes)
    return base


# --- context ----------------------------------------------------------------


def test_defaults_of_the_context() -> None:
    """Section 1.2: vsys1, zones any, no log profile, placement top."""
    found = settings()
    assert found.base_url == "https://fw.lab.example"
    assert found.vsys == "vsys1"
    assert found.from_zones == ("any",)
    assert found.to_zones == ("any",)
    assert found.log_setting is None
    assert found.placement_mode == "top"
    assert found.prefix == "EP-"


def test_commit_admin_defaults_to_the_user_of_the_credentials() -> None:
    """Section 1.2, OD-COMMIT-ADMIN: the user's own name; required with a key."""
    assert translate.settings_from_context(password_context()).commit_admin == (
        "ep-firewall-svc"
    )
    with pytest.raises(ValidationFailure, match="required with an API key"):
        settings(vendor_options={"rest_version": "v11.1"})


@pytest.mark.parametrize(
    "url",
    [
        "http://fw.lab.example",
        "https://user:secret@fw.lab.example",
        "https://fw.lab.example/path",
        "https://fw.lab.example?x=1",
        "https://fw.lab.example#frag",
        "https://",
        "https://fw.lab.example:notaport",
        "https://fw lab.example",
        "ftp://fw.lab.example",
        "",
        42,
    ],
)
def test_mgmt_url_must_be_https_scheme_host_and_port_only(url: Any) -> None:
    """A.2.13: the module connects only to the host of `mgmt_url`."""
    with pytest.raises(ValidationFailure):
        settings(mgmt_url=url)


def test_mgmt_url_keeps_port_and_brackets() -> None:
    """A port and an IPv6 literal survive validation unchanged."""
    assert settings(mgmt_url="https://fw.lab.example:8443/").base_url == (
        "https://fw.lab.example:8443"
    )
    assert (
        settings(mgmt_url="https://[2001:db8::1]").base_url == "https://[2001:db8::1]"
    )
    assert settings(mgmt_url="https://192.0.2.10:443").base_url == (
        "https://192.0.2.10:443"
    )


@pytest.mark.parametrize(
    "bad",
    [
        {"unknown_key": 1},
        {"vsys": "vsys1'] | //*"},
        {"vsys": ""},
        {"rest_version": "11.1"},
        {"rest_version": "v11.1/../.."},
        {"rest_version": None},
        {"from_zones": []},
        {"from_zones": "trust"},
        {"to_zones": [""]},
        {"to_zones": [7]},
        {"log_setting": ""},
        {"log_setting": "x\ny"},
        {"commit_admin": "admin</member>"},
        {"commit_admin": 5},
        {"tls_min_version": "1.3"},
        {"tls_min_version": "1.2"},
    ],
)
def test_vendor_options_that_are_refused(bad: Dict[str, Any]) -> None:
    """A.5: an unknown key or an unusable value of `vendor_options`."""
    with pytest.raises(ValidationFailure):
        settings(vendor_options=options(**bad))


def test_tls_floor_option_is_refused_as_an_unknown_key() -> None:
    """OD-TLS: TLS 1.3 only; `tls_min_version` is no longer a key of A.5.

    Security finding F2: the pilot accepted "1.2" from the context.
    """
    for value in ("1.2", "1.3"):
        with pytest.raises(ValidationFailure, match="tls_min_version"):
            settings(vendor_options=options(tls_min_version=value))


@pytest.mark.parametrize(
    "bad",
    [
        {"vsys": "vsys1\n"},
        {"rest_version": "v11.1\n"},
        {"commit_admin": "ep-firewall-svc\n"},
    ],
)
def test_values_ending_in_a_line_break_are_refused(bad: Dict[str, Any]) -> None:
    """Security item N3: no pattern lets a final line break through."""
    with pytest.raises(ValidationFailure):
        settings(vendor_options=options(**bad))


def test_name_and_host_ending_in_a_line_break_are_refused() -> None:
    """Security item N3: the same for a name, a host and a header value."""
    with pytest.raises(ValidationFailure):
        translate.check_name("EP-rule\n", "rule_name", "EP-")
    with pytest.raises(ValidationFailure):
        settings(mgmt_url="https://fw.lab.example\n")
    assert translate.header_safe("KEY\n") is False


def test_rest_version_is_required() -> None:
    """Section 1.2: `rest_version` has no default."""
    with pytest.raises(ValidationFailure, match="rest_version"):
        settings(vendor_options={})


def test_vendor_options_that_are_accepted() -> None:
    """Section 1.2: every documented key."""
    found = settings(
        vendor_options=options(
            vsys="vsys2",
            from_zones=["trust"],
            to_zones=["untrust", "dmz"],
            log_setting="lf-profile-1",
        )
    )
    assert (found.vsys, found.from_zones, found.to_zones) == (
        "vsys2",
        ("trust",),
        ("untrust", "dmz"),
    )
    assert found.log_setting == "lf-profile-1"


@pytest.mark.parametrize(
    "placement",
    [
        {"mode": "container", "container": "x"},
        {"mode": "before"},
        {"mode": "before", "anchor": ""},
        {"mode": "bottom"},
    ],
)
def test_placement_that_is_refused(placement: Dict[str, Any]) -> None:
    """Section 1.2: `container` does not exist here; `before` needs an anchor."""
    with pytest.raises(ValidationFailure):
        settings(placement=placement)


def test_placement_before_keeps_the_anchor() -> None:
    """The anchor may be any rule name, also one without the prefix."""
    found = settings(placement={"mode": "before", "anchor": "customer allow web"})
    assert (found.placement_mode, found.anchor) == ("before", "customer allow web")


@pytest.mark.parametrize(
    "credentials",
    [
        {"kind": "token", "token": "FAKE-TOKEN-not-real"},
        {"kind": "api_key"},
        {"kind": "api_key", "api_key": ""},
        {"kind": "api_key", "api_key": "line\r\nX-Injected: 1"},
        {"kind": "api_key", "api_key": "has space"},
        {"kind": "user_password", "username": "u"},
        {"kind": "user_password", "password": "FAKE-PASSWORD-not-real"},
        {"kind": "user_password", "username": "", "password": "FAKE-x"},
        {"kind": "something"},
    ],
)
def test_credentials_that_are_refused(credentials: Dict[str, Any]) -> None:
    """Section 1.3: `api_key` or `user_password`, each complete.

    A key that could not travel in one header line is refused, so that it
    cannot add a header of its own.
    """
    with pytest.raises(ValidationFailure):
        settings(credentials=credentials)


@pytest.mark.parametrize(
    "changes",
    [
        {"vendor": "another_vendor"},
        {"ca_pem": ""},
        {"ca_pem": "not a certificate"},
        {"ca_pem": None},
        {"managed_prefix": ""},
        {"managed_prefix": "EP."},
        {"deadline_seconds": 25},
        {"deadline_seconds": 0},
    ],
)
def test_context_values_that_are_refused(changes: Dict[str, Any]) -> None:
    """A.5: each unusable value of the context is VALIDATION."""
    with pytest.raises(ValidationFailure):
        settings(**changes)


def test_secrets_of_the_settings() -> None:
    """The values the redaction must know, per credential kind."""
    assert settings().secrets() == {"FAKE-API-KEY-not-a-real-key"}
    by_password = translate.settings_from_context(password_context())
    assert by_password.secrets() == {"FAKE-PASSWORD-not-real"}


# --- names and limits ---------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "EP-" + "a" * 61,
        "EP-10.0.1.10-t1",
        "EP-name/with/slash",
        "EP-name'quote",
        "EP-name\ttab",
        "EP-nam" + chr(233),
        "other-prefix-rule",
        "ep-lowercase-prefix",
        "",
        None,
        17,
    ],
)
def test_names_that_are_refused(name: Any) -> None:
    """Section 1.4, A.2.3, A.2.4: length, characters and prefix.

    The dot is refused until a lab shows PAN-OS takes it (V1.10).
    """
    with pytest.raises(ValidationFailure):
        translate.check_name(name, "rule_name", "EP-")


def test_names_at_the_limit_are_accepted_unchanged() -> None:
    """A name of exactly 63 documented characters is returned as given."""
    name = "EP-" + "a" * 56 + " _-9"
    assert len(name) == 63
    assert translate.check_name(name, "rule_name", "EP-") == name


def test_comment_at_the_limit_and_one_over() -> None:
    """Section 1.4: 1,024 characters fit; one more is refused, never cut."""
    plan = translate.plan_block(block_payload(comment="c" * 1024), settings())
    assert len(plan.rule.description) == 1024
    with pytest.raises(ValidationFailure, match="1024"):
        translate.plan_block(block_payload(comment="c" * 1025), settings())


def test_ttl_is_carried_into_the_comment_and_counts_toward_the_limit() -> None:
    """A.2.9: the lifetime is a note for the reader, nothing more."""
    plan = translate.plan_block(block_payload(ttl_seconds=3600), settings())
    assert plan.rule.description == "ticket=1234 ttl=3600s"
    with pytest.raises(ValidationFailure):
        translate.plan_block(
            block_payload(comment="c" * 1020, ttl_seconds=3600), settings()
        )


# --- the block payload --------------------------------------------------------


def test_plan_of_a_valid_block_payload() -> None:
    """A.6: one rule, three objects, the drop action."""
    plan = translate.plan_block(block_payload(), settings())
    assert plan.request_id == REQUEST_ID
    assert plan.activate is True
    assert plan.rule == RuleSpec(
        name=RULE,
        sources=(SRC_OBJECT,),
        destinations=(DST_OBJECT,),
        services=(SVC_OBJECT,),
        action="drop",
        description="ticket=1234",
    )
    kinds = [(spec.kind, spec.name, spec.fields) for spec in plan.objects]
    assert kinds == [
        (KIND_ADDRESS, SRC_OBJECT, {"ip-netmask": "10.0.1.10/32"}),
        (KIND_ADDRESS, DST_OBJECT, {"fqdn": "blocked-a.lab.example"}),
        (KIND_SERVICE, SVC_OBJECT, {"protocol": {"tcp": {"port": "443"}}}),
    ]


def test_destination_kinds_are_written_as_given() -> None:
    """A.6: `ip` becomes a host mask, `cidr` and `fqdn` stay as given."""

    def destination_fields(kind: str, value: str) -> Dict[str, Any]:
        """Return the object fields of one destination."""
        destination = {"kind": kind, "value": value, "object_name": DST_OBJECT}
        plan = translate.plan_block(block_payload(destination=destination), settings())
        return plan.objects[1].fields

    assert destination_fields("ip", "203.0.113.7") == {"ip-netmask": "203.0.113.7/32"}
    assert destination_fields("ip", "2001:db8::7") == {"ip-netmask": "2001:db8::7/128"}
    assert destination_fields("cidr", "198.51.100.0/24") == {
        "ip-netmask": "198.51.100.0/24"
    }
    assert destination_fields("fqdn", "Blocked-A.lab.example") == {
        "fqdn": "Blocked-A.lab.example"
    }


def test_ipv6_source_gets_the_128_mask() -> None:
    """Section 1.4: `/128` for an IPv6 host."""
    source = {"kind": "ip", "value": "2001:db8::10", "object_name": SRC_OBJECT}
    plan = translate.plan_block(block_payload(source=source), settings())
    assert plan.objects[0].fields == {"ip-netmask": "2001:db8::10/128"}


def test_udp_service() -> None:
    """A.6: `udp` with its port."""
    service = {"protocol": "udp", "port": 53, "object_name": "EP-svc-udp-53"}
    plan = translate.plan_block(block_payload(service=service), settings())
    assert plan.objects[2].fields == {"protocol": {"udp": {"port": "53"}}}


@pytest.mark.parametrize(
    "changes",
    [
        {"schema_version": "1.1"},
        {"schema_version": 1.0},
        {"request_id": ""},
        {"request_id": None},
        {"request_id": "x" * 129},
        {"request_id": "line\nbreak"},
        {"action": "allow"},
        {"action": "reset"},
        {"rule_name": "EP-" + "x" * 61},
        {"source": {"kind": "cidr", "value": "10.0.1.0/24", "object_name": SRC_OBJECT}},
        {"source": {"kind": "ip", "value": "10.0.1.0/24", "object_name": SRC_OBJECT}},
        {"source": {"kind": "ip", "value": "not-an-ip", "object_name": SRC_OBJECT}},
        {"source": {"kind": "ip", "value": 7, "object_name": SRC_OBJECT}},
        {"source": {"kind": "ip", "value": "10.0.1.10", "object_name": "src"}},
        {"source": "10.0.1.10"},
        {"source": {"kind": "ip", "value": "10.0.1.10", "object_name": DST_OBJECT}},
        {"destination": {"kind": "url", "value": "x", "object_name": DST_OBJECT}},
        {"destination": {"kind": "fqdn", "value": "", "object_name": DST_OBJECT}},
        {"destination": {"kind": "fqdn", "value": "a..b", "object_name": DST_OBJECT}},
        {
            "destination": {
                "kind": "fqdn",
                "value": "-a.example",
                "object_name": DST_OBJECT,
            }
        },
        {
            "destination": {
                "kind": "fqdn",
                "value": "a b.example",
                "object_name": DST_OBJECT,
            }
        },
        {
            "destination": {
                "kind": "fqdn",
                "value": "*.lab.example",
                "object_name": DST_OBJECT,
            }
        },
        {
            "destination": {
                "kind": "fqdn",
                "value": "203.0.113.7",
                "object_name": DST_OBJECT,
            }
        },
        {
            "destination": {
                "kind": "fqdn",
                "value": "a" * 254,
                "object_name": DST_OBJECT,
            }
        },
        {
            "destination": {
                "kind": "ip",
                "value": "203.0.113.0/24",
                "object_name": DST_OBJECT,
            }
        },
        {
            "destination": {
                "kind": "cidr",
                "value": "203.0.113.7",
                "object_name": DST_OBJECT,
            }
        },
        {
            "destination": {
                "kind": "cidr",
                "value": "203.0.113.0/40",
                "object_name": DST_OBJECT,
            }
        },
        {"destination": {"kind": "cidr", "value": 7, "object_name": DST_OBJECT}},
        {"service": {"protocol": "icmp", "port": 1, "object_name": SVC_OBJECT}},
        {"service": {"protocol": "tcp", "port": 0, "object_name": SVC_OBJECT}},
        {"service": {"protocol": "tcp", "port": 65536, "object_name": SVC_OBJECT}},
        {"service": {"protocol": "tcp", "port": "443", "object_name": SVC_OBJECT}},
        {"service": {"protocol": "tcp", "port": True, "object_name": SVC_OBJECT}},
        {"service": {"protocol": "tcp", "port": 443, "object_name": "svc"}},
        {"service": None},
        {"ttl_seconds": -1},
        {"ttl_seconds": "60"},
        {"ttl_seconds": True},
        {"comment": None},
        {"tags": "t1"},
        {"tags": [1]},
        {"activate": "yes"},
        {"activate": None},
        {"surprise": 1},
    ],
)
def test_block_payloads_that_are_refused(changes: Dict[str, Any]) -> None:
    """A.6: every field rule of the payload table."""
    with pytest.raises(ValidationFailure):
        translate.plan_block(block_payload(**changes), settings())


def test_payload_that_is_not_an_object_is_refused() -> None:
    """Defensive: a list or a string in place of the payload."""
    for payload in ([], "text", None):
        with pytest.raises(ValidationFailure):
            translate.plan_block(payload, settings())


def test_peek_request_id() -> None:
    """A refused payload still yields its id when the id itself is usable."""
    assert translate.peek_request_id({"request_id": "abc"}) == "abc"
    for payload in ({"request_id": ""}, {"request_id": 5}, {}, None, "x"):
        assert translate.peek_request_id(payload) is None


# --- the provider block payload -------------------------------------------------


def test_plan_of_a_provider_block() -> None:
    """A.4.7: a drop rule for all sources and a pass rule for the exempt."""
    payload = provider_payload(["10.0.1.20", "10.0.1.21"])
    plan = translate.plan_provider_block(payload, settings())
    assert plan.deny.sources == ("any",)
    assert plan.deny.action == "drop"
    assert plan.allow is not None
    assert plan.allow.name == "EP-provider-a-pass"
    assert plan.allow.sources == ("EP-src-10-0-1-20", "EP-src-10-0-1-21")
    assert plan.allow.action == "allow"
    assert plan.allow.destinations == plan.deny.destinations == (DST_OBJECT,)
    assert [spec.name for spec in plan.shared_objects] == [DST_OBJECT, SVC_OBJECT]
    assert [spec.fields for spec in plan.exempt_objects] == [
        {"ip-netmask": "10.0.1.20/32"},
        {"ip-netmask": "10.0.1.21/32"},
    ]


def test_empty_exempt_list_means_the_deny_rule_alone() -> None:
    """A.4.7: no exempt sources, no pass rule."""
    plan = translate.plan_provider_block(provider_payload([]), settings())
    assert plan.allow is None
    assert plan.pass_rule_name == "EP-provider-a-pass"


@pytest.mark.parametrize(
    "changes",
    [
        {"pass_rule_name": None},
        {"pass_rule_name": "EP-provider-a-deny"},
        {"pass_rule_name": "pass-without-prefix"},
        {"exempt_sources": None},
        {
            "exempt_sources": [
                {"kind": "cidr", "value": "10.0.1.0/24", "object_name": "EP-x"}
            ]
        },
        {"exempt_sources": ["10.0.1.20"]},
        {"source": {"kind": "ip", "value": "10.0.1.10", "object_name": SRC_OBJECT}},
    ],
)
def test_provider_payloads_that_are_refused(changes: Dict[str, Any]) -> None:
    """A.4.7: the pass rule name, the exempt list, and no `source`."""
    with pytest.raises(ValidationFailure):
        payload = provider_payload(["10.0.1.20"], **changes)
        translate.plan_provider_block(payload, settings())


def test_two_exempt_sources_must_not_share_an_object_name() -> None:
    """One name for two addresses would silently drop one of them."""
    payload = provider_payload(["10.0.1.20", "10.0.1.21"])
    payload["exempt_sources"][1]["object_name"] = "EP-src-10-0-1-20"
    with pytest.raises(ValidationFailure):
        translate.plan_provider_block(payload, settings())


# --- requests ----------------------------------------------------------------


def test_address_object_requests_match_the_sample_translation() -> None:
    """Section 1.4: method, path, query and body of an address create."""
    plan = translate.plan_block(block_payload(), settings())
    request = translate.create_object(settings(), plan.objects[0])
    assert request.method == "POST"
    assert request.target() == (
        "/restapi/v11.1/Objects/Addresses?location=vsys&vsys=vsys1"
        "&name=EP-src-10-0-1-10"
    )
    assert request.json_body == {
        "entry": [
            {
                "@location": "vsys",
                "@vsys": "vsys1",
                "@name": "EP-src-10-0-1-10",
                "ip-netmask": "10.0.1.10/32",
                "description": "EP managed",
            }
        ]
    }
    fqdn = translate.create_object(settings(), plan.objects[1])
    assert fqdn.json_body is not None
    assert fqdn.json_body["entry"][0]["fqdn"] == "blocked-a.lab.example"
    read = translate.read_object(settings(), KIND_ADDRESS, "EP-src-10-0-1-10")
    assert (read.method, read.json_body) == ("GET", None)
    assert read.target() == request.target()
    delete = translate.delete_object(settings(), KIND_ADDRESS, "EP-src-10-0-1-10")
    assert (delete.method, delete.target()) == ("DELETE", request.target())


def test_service_object_request_uses_the_assumed_resource() -> None:
    """V1.3 (assumed): the service resource and its body."""
    plan = translate.plan_block(block_payload(), settings())
    request = translate.create_object(settings(), plan.objects[2])
    assert request.target() == (
        "/restapi/v11.1/Objects/Services?location=vsys&vsys=vsys1&name=EP-svc-tcp-443"
    )
    assert request.json_body == {
        "entry": [
            {
                "@location": "vsys",
                "@vsys": "vsys1",
                "@name": "EP-svc-tcp-443",
                "protocol": {"tcp": {"port": "443"}},
                "description": "EP managed",
            }
        ]
    }


def test_rule_request_matches_the_sample_translation() -> None:
    """Section 1.4: every key of the sample rule body, with the drop action."""
    plan = translate.plan_block(block_payload(), settings())
    request = translate.create_rule(settings(), plan.rule)
    assert request.method == "POST"
    assert request.target() == f"{RULES_PATH}?location=vsys&vsys=vsys1&name={RULE}"
    assert request.json_body == {
        "entry": [
            {
                "@location": "vsys",
                "@vsys": "vsys1",
                "@name": RULE,
                "from": {"member": ["any"]},
                "to": {"member": ["any"]},
                "source": {"member": [SRC_OBJECT]},
                "destination": {"member": [DST_OBJECT]},
                "source-user": {"member": ["any"]},
                "category": {"member": ["any"]},
                "application": {"member": ["any"]},
                "service": {"member": [SVC_OBJECT]},
                "source-hip": {"member": ["any"]},
                "destination-hip": {"member": ["any"]},
                "action": "drop",
                "log-end": "yes",
                "description": "ticket=1234",
            }
        ]
    }


def test_rule_request_carries_zones_vsys_and_log_profile_of_the_context() -> None:
    """Section 1.4: zones and `log-setting` come from `vendor_options`."""
    custom = settings(
        vendor_options=options(
            vsys="vsys3", from_zones=["trust"], to_zones=["untrust"], log_setting="lf-1"
        )
    )
    plan = translate.plan_block(block_payload(), custom)
    request = translate.create_rule(custom, plan.rule)
    assert request.json_body is not None
    entry = request.json_body["entry"][0]
    assert entry["@vsys"] == "vsys3"
    assert entry["from"] == {"member": ["trust"]}
    assert entry["to"] == {"member": ["untrust"]}
    assert entry["log-setting"] == "lf-1"
    assert "vsys=vsys3" in request.target()


def test_rule_never_carries_a_reset_or_deny_action() -> None:
    """A.6: a block is the silent drop, an exemption is allow, nothing else."""
    provider = translate.plan_provider_block(
        provider_payload(["10.0.1.20"]), settings()
    )
    assert provider.allow is not None
    actions = set()
    for spec in (provider.deny, provider.allow):
        body = translate.create_rule(settings(), spec).json_body
        assert body is not None
        actions.add(body["entry"][0]["action"])
    assert actions == {"drop", "allow"}


def test_move_list_replace_and_delete_requests() -> None:
    """Section 1.3: the remaining rule endpoints."""
    top = translate.move_rule(settings(), RULE, "top")
    assert top.method == "POST"
    assert (
        top.target()
        == f"{RULES_PATH}:move?location=vsys&vsys=vsys1&name={RULE}&where=top"
    )
    before = translate.move_rule(settings(), RULE, "before", "customer allow web")
    assert before.target().endswith("&where=before&dst=customer%20allow%20web")
    assert translate.list_rules(settings()).target() == (
        f"{RULES_PATH}?location=vsys&vsys=vsys1"
    )
    plan = translate.plan_block(block_payload(), settings())
    replace = translate.replace_rule(settings(), plan.rule)
    assert replace.method == "PUT"
    assert replace.json_body == translate.create_rule(settings(), plan.rule).json_body
    delete = translate.delete_rule(settings(), RULE)
    assert (delete.method, delete.json_body) == ("DELETE", None)
    read = translate.read_rule(settings(), RULE)
    assert (read.method, read.target()) == ("GET", delete.target())


def test_restore_entry_writes_back_exactly_what_was_read() -> None:
    """A.2.8: the undo of a change is the entry as it was read."""
    entry = {"@name": "EP-p", "@location": "vsys", "@vsys": "vsys1", "action": "allow"}
    request = translate.restore_entry(
        settings(), "Policies/SecurityRules", "PUT", entry
    )
    assert request.method == "PUT"
    assert request.json_body == {"entry": [entry]}
    assert request.target().endswith("name=EP-p")


def test_names_with_spaces_are_percent_encoded_not_altered() -> None:
    """A.2.3: the name travels encoded and arrives as given."""
    request = translate.read_rule(settings(), "EP-rule with space")
    assert request.target().endswith("name=EP-rule%20with%20space")


# --- answers -----------------------------------------------------------------


def body_with(*entries: Dict[str, Any]) -> Dict[str, Any]:
    """Build a successful read answer."""
    count = str(len(entries))
    result = {"@count": count, "@total-count": count, "entry": list(entries)}
    return {"@status": "success", "result": result}


def test_entries_and_counts() -> None:
    """A read answer with a list, a single object, or nothing usable."""
    assert translate.entries(body_with({"@name": "a"})) == [{"@name": "a"}]
    single = {"result": {"entry": {"@name": "a"}}}
    assert translate.entries(single) == [{"@name": "a"}]
    for body in (None, {}, {"result": None}, {"result": {"entry": "x"}}):
        assert translate.entries(body) == []
    assert translate.entries({"result": {"entry": ["x", {"@name": "b"}]}}) == [
        {"@name": "b"}
    ]
    assert translate.list_counts(body_with({"@name": "a"})) == (1, 1)
    assert translate.list_counts({"result": {"@count": 2, "@total-count": "5"}}) == (
        2,
        5,
    )
    assert translate.list_counts({"result": {"@count": True, "@total-count": "x"}}) == (
        None,
        None,
    )
    assert translate.list_counts(None) == (None, None)
    assert translate.find_entry(body_with({"@name": "a"}, {"@name": "b"}), "b") == {
        "@name": "b"
    }
    assert translate.find_entry(body_with({"@name": "a"}), "b") is None


def test_members_accepts_a_list_or_a_lone_string() -> None:
    """A member list may arrive as a list, as one string, or be missing."""
    assert translate.members({"member": ["a", "b"]}) == ("a", "b")
    assert translate.members({"member": "a"}) == ("a",)
    assert translate.members(["a", 3]) == ("a",)
    assert translate.members(None) == ()


def rule_entry(**changes: Any) -> Dict[str, Any]:
    """Build a rule entry as the firewall would return the test rule."""
    plan = translate.plan_block(block_payload(), settings())
    entry: Dict[str, Any] = {"@name": RULE}
    entry.update(translate.rule_fields(settings(), plan.rule))
    entry.update(changes)
    return entry


@pytest.mark.parametrize(
    "changes, field",
    [
        ({"from": {"member": ["trust"]}}, "from"),
        ({"to": {"member": ["untrust"]}}, "to"),
        ({"source": {"member": ["EP-src-other"]}}, "source"),
        ({"source": {"member": [SRC_OBJECT, "EP-src-other"]}}, "source"),
        ({"source": {"member": ["any"]}}, "source"),
        ({"destination": {"member": ["EP-dst-other"]}}, "destination"),
        ({"negate-source": "yes"}, "negate-source"),
        ({"negate-destination": "yes"}, "negate-destination"),
        ({"source-user": {"member": ["corp\\alice"]}}, "source-user"),
        ({"application": {"member": ["ssl"]}}, "application"),
        ({"service": {"member": ["any"]}}, "service"),
        ({"category": {"member": ["social-networking"]}}, "category"),
        ({"source-hip": {"member": ["managed"]}}, "source-hip"),
        ({"destination-hip": {"member": ["managed"]}}, "destination-hip"),
        ({"schedule": "office-hours"}, "schedule"),
        ({"action": "allow"}, "action"),
        ({"action": "deny"}, "action"),
        ({"action": "reset-both"}, "action"),
        ({"disabled": "yes"}, "disabled"),
    ],
)
def test_every_match_field_that_differs_is_named(
    changes: Dict[str, Any], field: str
) -> None:
    """Section 1.2 "Match on PAN-OS", decision D3, M2: each field compared.

    A rule narrowed to one zone, one application or one user, or limited in
    time, or switched off, is not the rule the payload asks for, and the
    field that differs is named.
    """
    plan = translate.plan_block(block_payload(), settings())
    expected = translate.expected_view(settings(), plan.rule)
    view = translate.rule_view(rule_entry(**changes))
    assert translate.rule_differences(expected, view) == [field]


def test_rule_with_the_same_content_matches() -> None:
    """Section 1.2: the same match fields; description and logging aside."""
    plan = translate.plan_block(block_payload(), settings())
    expected = translate.expected_view(settings(), plan.rule)
    view = translate.rule_view(rule_entry(disabled="no", description="other text"))
    assert translate.rule_differences(expected, view) == []
    assert view.enabled is True


def test_fields_that_mean_any_when_absent() -> None:
    """V1.15 (assumed): a rule without source-user, category or HIP is "any"."""
    plan = translate.plan_block(block_payload(), settings())
    expected = translate.expected_view(settings(), plan.rule)
    entry = rule_entry()
    for key in ("source-user", "category", "source-hip", "destination-hip"):
        del entry[key]
    assert translate.rule_differences(expected, translate.rule_view(entry)) == []
    del entry["application"]
    differences = translate.rule_differences(expected, translate.rule_view(entry))
    assert differences == ["application"]


def test_object_matches_by_meaning() -> None:
    """A.6: the same value under the same name is reuse, another is CONFLICT."""
    source, destination, service = translate.plan_block(
        block_payload(), settings()
    ).objects
    assert translate.object_matches(source, {"ip-netmask": "10.0.1.10/32"})
    assert translate.object_matches(source, {"ip-netmask": "10.0.1.10"})
    assert not translate.object_matches(source, {"ip-netmask": "10.0.1.11/32"})
    assert not translate.object_matches(source, {"ip-netmask": "10.0.1.10/24"})
    assert not translate.object_matches(source, {"ip-netmask": "garbage"})
    assert not translate.object_matches(source, {"fqdn": "10.0.1.10"})
    assert not translate.object_matches(source, {"ip-netmask": 5})
    assert translate.object_matches(destination, {"fqdn": "BLOCKED-A.lab.example"})
    assert not translate.object_matches(destination, {"fqdn": "blocked-b.lab.example"})
    assert not translate.object_matches(destination, {"ip-netmask": "203.0.113.7"})
    assert translate.object_matches(service, {"protocol": {"tcp": {"port": "443"}}})
    assert translate.object_matches(service, {"protocol": {"tcp": {"port": 443}}})
    assert not translate.object_matches(service, {"protocol": {"tcp": {"port": "80"}}})
    assert not translate.object_matches(service, {"protocol": {"udp": {"port": "443"}}})
    assert not translate.object_matches(service, {"protocol": {"tcp": "443"}})
    assert not translate.object_matches(service, {"protocol": "tcp"})
    assert not translate.object_matches(
        service, {"protocol": {"tcp": {"port": "443", "source-port": "1024"}}}
    )


def test_observed_and_managed_rule_shapes() -> None:
    """A.4.6, A.4.8: what a result and a list entry carry."""
    view = translate.rule_view(rule_entry(disabled="yes"))
    observed = translate.observed_rule(view)
    assert (observed.source, observed.destination) == ([SRC_OBJECT], [DST_OBJECT])
    assert (observed.service, observed.action, observed.enabled) == (
        [SVC_OBJECT],
        "drop",
        False,
    )
    managed = translate.managed_rule(view)
    assert (managed.rule_id, managed.name, managed.enabled) == (RULE, RULE, False)


def test_placement_holds() -> None:
    """P4: first in the rulebase, or directly ahead of the anchor."""
    assert translate.placement_holds([RULE, "a", "b"], RULE, "top", None)
    assert not translate.placement_holds(["a", RULE], RULE, "top", None)
    assert translate.placement_holds(["a", RULE, "anchor"], RULE, "before", "anchor")
    assert not translate.placement_holds(
        [RULE, "a", "anchor"], RULE, "before", "anchor"
    )
    assert not translate.placement_holds(["anchor", RULE], RULE, "before", "anchor")
    assert not translate.placement_holds([RULE], RULE, "before", "anchor")
    assert not translate.placement_holds(["a"], RULE, "top", None)


def test_unreferenced_keeps_shared_and_foreign_names() -> None:
    """A.2.4, A.2.8: only managed names that no other rule uses are returned."""
    other = translate.rule_view(
        {
            "@name": "EP-other",
            "source": {"member": ["EP-src-shared"]},
            "destination": {"member": ["EP-dst-x"]},
            "service": {"member": ["EP-svc-shared"]},
            "action": "drop",
        }
    )
    customer = translate.rule_view(
        {
            "@name": "customer",
            "source": {"member": ["any"]},
            "destination": {"member": ["EP-dst-used-by-customer"]},
            "service": {"member": ["service-https"]},
            "action": "allow",
        }
    )
    names = [
        "EP-src-only-mine",
        "EP-src-shared",
        "EP-dst-used-by-customer",
        "any",
        "customer-object",
        "EP-src-only-mine",
    ]
    found = translate.unreferenced(names, [other, customer], "EP-", KIND_ADDRESS)
    assert found == ["EP-src-only-mine"]
    services = translate.unreferenced(
        ["EP-svc-shared", "EP-svc-mine", "service-https"],
        [other, customer],
        "EP-",
        KIND_SERVICE,
    )
    assert services == ["EP-svc-mine"]


def test_quoting_characters_are_refused_whatever_the_assumed_pattern_allows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A widened name pattern (V1.10) can never let a quote into an xpath."""
    import re

    monkeypatch.setattr(translate, "_NAME", re.compile(r"^.+$"))
    assert translate.check_name("EP-a.b", "rule_name", "EP-") == "EP-a.b"
    for bad in ("EP-a'b", 'EP-a"b', "EP-a]b", "EP-a[b", "EP-a/b", "EP-a<b", "EP-a&b"):
        with pytest.raises(ValidationFailure):
            translate.check_name(bad, "rule_name", "EP-")


@pytest.mark.parametrize(
    "changes, named",
    [
        (
            {
                "source": {
                    "kind": "ip",
                    "value": "10.0.1.10",
                    "object_name": SRC_OBJECT,
                    "zone": "trust",
                }
            },
            "source.zone",
        ),
        (
            {
                "destination": {
                    "kind": "fqdn",
                    "value": "blocked-a.lab.example",
                    "object_name": DST_OBJECT,
                    "ttl": 5,
                }
            },
            "destination.ttl",
        ),
        (
            {
                "service": {
                    "protocol": "tcp",
                    "port": 443,
                    "object_name": SVC_OBJECT,
                    "source_port": 1024,
                }
            },
            "service.source_port",
        ),
    ],
)
def test_unknown_field_inside_a_payload_object_is_validation(
    changes: Dict[str, Any], named: str
) -> None:
    """A.6, A.7: an unknown field at any depth of the payload is refused."""
    with pytest.raises(ValidationFailure, match=f"unknown payload field: {named}"):
        translate.plan_block(block_payload(**changes), settings())


def test_unknown_field_of_an_exempt_source_is_validation() -> None:
    """A.6: the exempt sources of a provider block are checked the same way."""
    payload = provider_payload(["10.0.1.20"])
    payload["exempt_sources"][0]["comment"] = "x"
    with pytest.raises(ValidationFailure, match="exempt_sources entry.comment"):
        translate.plan_provider_block(payload, settings())
