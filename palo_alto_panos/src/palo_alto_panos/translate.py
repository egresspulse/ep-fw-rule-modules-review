"""Pure translation between the Rules Engine contract and PAN-OS.

Everything here is a function of its arguments: validation of the context
and the payloads, the request each step sends, and the reading of each
answer. Nothing here performs input or output (A.3), so every rule of the
data mapping in Part 1, section 1.4 can be tested without a transport.

Names are never invented, shortened or altered (A.2.3): a name the vendor
cannot take is refused with `ValidationFailure`, which the adapter returns
as `VALIDATION` before any request is sent.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from . import assumptions
from .contract import (
    VENDOR_TAG,
    Context,
    ManagedRule,
    ObservedRule,
)
from .transport import HttpRequest, Pairs

# Documented by the vendor's REST examples.
ADDRESS_RESOURCE = "Objects/Addresses"
RULE_RESOURCE = "Policies/SecurityRules"
ADDRESS_FQDN_KEY = "fqdn"
ANY = "any"

KIND_ADDRESS = "address"
KIND_SERVICE = "service"

# The description the module gives every object it creates, as the sample
# translation of section 1.4 shows it.
OBJECT_DESCRIPTION = "EP managed"

DEFAULT_VSYS = "vsys1"

# The largest `ttl_seconds` the module accepts: far beyond any lifetime the
# Rules Engine sets (about 31 million years), and small enough to format.
MAX_TTL_SECONDS = 10**15
VENDOR_OPTION_KEYS = frozenset(
    {
        "vsys",
        "rest_version",
        "from_zones",
        "to_zones",
        "log_setting",
        "commit_admin",
    }
)
BLOCK_PAYLOAD_KEYS = frozenset(
    {
        "schema_version",
        "request_id",
        "rule_name",
        "action",
        "source",
        "destination",
        "service",
        "ttl_seconds",
        "comment",
        "tags",
        "activate",
    }
)
PROVIDER_PAYLOAD_KEYS = (BLOCK_PAYLOAD_KEYS - {"source"}) | {
    "exempt_sources",
    "pass_rule_name",
}

_NAME = re.compile(assumptions.NAME_PATTERN)
# Characters no name may hold whatever a lab finds PAN-OS to accept: names are
# placed inside an xpath literal and inside URLs, and the module does not rely
# on an assumed pattern to keep quoting characters out of them.
_NAME_NEVER = re.compile(r"[\x00-\x1f\x7f'\"<>&\[\]\\/]")
_COUNT = re.compile(r"^[0-9]{1,9}$")
_REST_VERSION = re.compile(assumptions.REST_VERSION_PATTERN)
# Rules of the module itself, not claims about the vendor: these values are
# placed inside an xpath literal or an XML command, so the module accepts
# only characters that need no quoting there.
_VSYS = re.compile(r"^[A-Za-z0-9_.-]{1,31}$")
_ADMIN = re.compile(r"^[A-Za-z0-9._@-]{1,63}$")
_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_FQDN_LABEL = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
# A value that travels in an HTTP header must hold no control character and
# no space, or it could end the header and begin another. Every pattern of
# this module is applied with `fullmatch`: with `match`, a "$" also matches
# before a final line break, which let an API key ending in a line break
# through to the HTTP library (security item N3).
_HEADER_SAFE = re.compile(r"^[\x21-\x7e]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class ValidationFailure(Exception):
    """The context or a payload is not acceptable; carries the reason."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class Settings:
    """The connection context after validation, in the module's own terms."""

    base_url: str
    ca_pem: str = field(repr=False)
    prefix: str
    deadline_seconds: float
    credential_kind: str
    api_key: Optional[str] = field(repr=False)
    username: Optional[str]
    password: Optional[str] = field(repr=False)
    vsys: str
    rest_version: str
    from_zones: Tuple[str, ...]
    to_zones: Tuple[str, ...]
    log_setting: Optional[str]
    commit_admin: Optional[str]
    placement_mode: str
    anchor: Optional[str]

    def secrets(self) -> Set[str]:
        """Return the secret values this context holds, for redaction."""
        return {value for value in (self.api_key, self.password) if value}


@dataclass(frozen=True)
class ObjectSpec:
    """One address or service object a payload asks for."""

    kind: str
    name: str
    fields: Dict[str, Any]


@dataclass(frozen=True)
class RuleSpec:
    """One security rule a payload asks for."""

    name: str
    sources: Tuple[str, ...]
    destinations: Tuple[str, ...]
    services: Tuple[str, ...]
    action: str
    description: str


@dataclass(frozen=True)
class BlockPlan:
    """A validated `apply_block_rule` payload."""

    request_id: str
    rule: RuleSpec
    objects: Tuple[ObjectSpec, ...]
    activate: bool


@dataclass(frozen=True)
class ProviderPlan:
    """A validated `apply_provider_block` payload.

    `allow` is None when the exempt list is empty, which means the deny rule
    alone (A.4.7). `pass_rule_name` is kept even then, because a pass rule
    left by an earlier call has to be found and removed.
    """

    request_id: str
    deny: RuleSpec
    allow: Optional[RuleSpec]
    pass_rule_name: str
    shared_objects: Tuple[ObjectSpec, ...]
    exempt_objects: Tuple[ObjectSpec, ...]
    activate: bool


@dataclass(frozen=True)
class RuleView:
    """A rule as the firewall returned it, reduced to what is compared."""

    name: str
    sources: Tuple[str, ...]
    destinations: Tuple[str, ...]
    services: Tuple[str, ...]
    action: str
    enabled: bool
    negated: bool = False


# ---------------------------------------------------------------------------
# Validation of the connection context
# ---------------------------------------------------------------------------


def _text(value: Any, what: str, *, limit: int = 255) -> str:
    """Require a non-empty string without control characters."""
    if not isinstance(value, str) or not value:
        raise ValidationFailure(f"{what} must be a non-empty string")
    if len(value) > limit or _CONTROL.search(value):
        raise ValidationFailure(f"{what} is too long or holds a control character")
    return value


def check_name(value: Any, what: str, prefix: str) -> str:
    """Require a rule or object name the vendor takes and the module owns.

    The name must begin with the managed prefix (A.2.4), hold only the
    characters of `assumptions.NAME_PATTERN` and be at most
    `assumptions.NAME_MAX_LENGTH` long (V1.10). It is returned unchanged.
    """
    if not isinstance(value, str) or not value:
        raise ValidationFailure(f"{what} must be a non-empty string")
    if not value.startswith(prefix):
        raise ValidationFailure(f"{what} does not begin with the managed prefix")
    if len(value) > assumptions.NAME_MAX_LENGTH:
        raise ValidationFailure(
            f"{what} is longer than {assumptions.NAME_MAX_LENGTH} characters"
        )
    if not _NAME.fullmatch(value) or _NAME_NEVER.search(value):
        raise ValidationFailure(
            f"{what} holds a character outside: {assumptions.NAME_ALLOWED_CHARACTERS}"
        )
    return value


def _base_url(mgmt_url: Any) -> str:
    """Return scheme, host and port of `mgmt_url`, refusing anything more.

    The module connects only to this host (A.2.13); a URL with a path, a
    query, a fragment or embedded credentials is refused instead of being
    trimmed, because trimming would hide a configuration mistake.
    """
    text = _text(mgmt_url, "mgmt_url", limit=2048)
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as error:
        raise ValidationFailure("mgmt_url is not a valid URL") from error
    if parts.scheme != "https":
        raise ValidationFailure("mgmt_url must use https")
    if parts.username is not None or parts.password is not None:
        raise ValidationFailure("mgmt_url must not hold credentials")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValidationFailure("mgmt_url must be scheme, host and port only")
    host = parts.hostname or ""
    if not _HOST.fullmatch(host) and not _is_ip(host):
        raise ValidationFailure("mgmt_url has no valid host")
    literal = f"[{host}]" if ":" in host else host
    return f"https://{literal}" + (f":{port}" if port is not None else "")


def header_safe(value: str) -> bool:
    """Tell whether a value can travel in an HTTP header as it is."""
    return bool(_HEADER_SAFE.fullmatch(value))


def _is_ip(value: str) -> bool:
    """Tell whether a string is an IPv4 or IPv6 address literal."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _zones(value: Any, what: str) -> Tuple[str, ...]:
    """Require a non-empty list of zone names."""
    if not isinstance(value, list) or not value:
        raise ValidationFailure(f"{what} must be a non-empty list")
    return tuple(_text(item, f"{what} entry", limit=63) for item in value)


def _deadline(value: Any) -> float:
    """Require a positive, finite number of seconds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationFailure("deadline_seconds must be a number")
    try:
        seconds = float(value)
    except OverflowError as error:
        # Security finding F3: an integer too large for a float.
        raise ValidationFailure("deadline_seconds is out of range") from error
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValidationFailure("deadline_seconds must be positive and finite")
    return seconds


def _credentials(
    ctx: Context,
) -> Tuple[str, Optional[str], Optional[str], Optional[str]]:
    """Return kind, API key, user and password after checking them.

    This vendor accepts `api_key` and `user_password` (section 1.3); `token`
    is a kind of the common contract that PAN-OS has no use for.
    """
    credentials = ctx.credentials
    if credentials.kind == "api_key":
        key = credentials.api_key
        if not isinstance(key, str) or not header_safe(key):
            raise ValidationFailure("credentials.api_key is missing or malformed")
        return "api_key", key, None, None
    if credentials.kind == "user_password":
        user = _text(credentials.username, "credentials.username", limit=255)
        password = credentials.password
        if not isinstance(password, str) or not password:
            raise ValidationFailure("credentials.password is missing")
        return "user_password", None, user, password
    raise ValidationFailure("credentials.kind must be api_key or user_password")


def settings_from_context(ctx: Context) -> Settings:
    """Validate the connection context and return it in the module's terms.

    Raises:
        ValidationFailure: any value is not acceptable. An unknown key of
            `vendor_options` is refused (A.5), as is `placement.mode =
            container`, which this vendor does not have (section 1.2).
    """
    if ctx.vendor != VENDOR_TAG:
        raise ValidationFailure(f"vendor must be {VENDOR_TAG}")
    base_url = _base_url(ctx.mgmt_url)
    ca_pem = ctx.ca_pem
    if not isinstance(ca_pem, str) or not ca_pem.isascii():
        raise ValidationFailure("ca_pem must be PEM text")
    if "-----BEGIN CERTIFICATE-----" not in ca_pem:
        raise ValidationFailure("ca_pem must hold at least one PEM certificate")
    kind, api_key, username, password = _credentials(ctx)
    prefix = _text(ctx.managed_prefix, "managed_prefix", limit=32)
    if not _NAME.fullmatch(prefix):
        raise ValidationFailure("managed_prefix holds a character names cannot hold")
    options = ctx.vendor_options
    if not isinstance(options, Mapping):
        raise ValidationFailure("vendor_options must be an object")
    unknown = sorted(str(key) for key in options if key not in VENDOR_OPTION_KEYS)
    if unknown:
        raise ValidationFailure(f"unknown vendor_options key: {', '.join(unknown)}")
    vsys = options.get("vsys", DEFAULT_VSYS)
    if not isinstance(vsys, str) or not _VSYS.fullmatch(vsys):
        raise ValidationFailure("vendor_options.vsys is not a valid name")
    rest_version = options.get("rest_version")
    if not isinstance(rest_version, str) or not _REST_VERSION.fullmatch(rest_version):
        raise ValidationFailure(
            "vendor_options.rest_version is required, in the form v<major>.<minor>"
        )
    log_setting = options.get("log_setting")
    if log_setting is not None:
        log_setting = _text(log_setting, "vendor_options.log_setting", limit=63)
    commit_admin = options.get("commit_admin", username)
    if commit_admin is not None and (
        not isinstance(commit_admin, str) or not _ADMIN.fullmatch(commit_admin)
    ):
        raise ValidationFailure("vendor_options.commit_admin is not a valid name")
    mode = ctx.placement.mode
    anchor: Optional[str] = None
    if mode == "before":
        anchor = _text(ctx.placement.anchor, "placement.anchor", limit=63)
    elif mode != "top":
        raise ValidationFailure("placement.mode must be top or before on this vendor")
    return Settings(
        base_url=base_url,
        ca_pem=ctx.ca_pem,
        prefix=prefix,
        deadline_seconds=_deadline(ctx.deadline_seconds),
        credential_kind=kind,
        api_key=api_key,
        username=username,
        password=password,
        vsys=vsys,
        rest_version=rest_version,
        from_zones=_zones(
            options.get("from_zones", [ANY]), "vendor_options.from_zones"
        ),
        to_zones=_zones(options.get("to_zones", [ANY]), "vendor_options.to_zones"),
        log_setting=log_setting,
        commit_admin=commit_admin,
        placement_mode=mode,
        anchor=anchor,
    )


# ---------------------------------------------------------------------------
# Validation of the payloads
# ---------------------------------------------------------------------------


def peek_request_id(payload: Any) -> Optional[str]:
    """Return the request id of a payload that may not be valid otherwise.

    A refused payload still deserves a result that echoes its id (A.6).
    """
    if isinstance(payload, Mapping):
        value = payload.get("request_id")
        if isinstance(value, str) and value and len(value) <= 128:
            if not _CONTROL.search(value):
                return value
    return None


def _host_value(value: Any, what: str) -> str:
    """Require one host address and return it with its host mask appended."""
    if not isinstance(value, str):
        raise ValidationFailure(f"{what} must be a string")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise ValidationFailure(f"{what} is not one IPv4 or IPv6 address") from error
    return f"{value}/{address.max_prefixlen}"


def _fqdn_value(value: Any) -> str:
    """Require a host name and return it as given.

    The module never resolves the name (A.6); it only refuses what cannot
    be a name, including an address literal sent under the kind `fqdn`.
    """
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ValidationFailure("destination.value is not a host name")
    if _is_ip(value) or not all(
        _FQDN_LABEL.fullmatch(part) for part in value.split(".")
    ):
        raise ValidationFailure("destination.value is not a host name")
    return value


def _cidr_value(value: Any) -> str:
    """Require a network in prefix notation and return it as given."""
    if not isinstance(value, str) or "/" not in value:
        raise ValidationFailure("destination.value is not a network with a prefix")
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise ValidationFailure("destination.value is not a valid network") from error
    return value


def _address_spec(raw: Any, what: str, prefix: str, kinds: Sequence[str]) -> ObjectSpec:
    """Turn a source or destination of the payload into an address object."""
    if not isinstance(raw, Mapping):
        raise ValidationFailure(f"{what} must be an object")
    kind = raw.get("kind")
    if kind not in kinds:
        raise ValidationFailure(f"{what}.kind must be one of: {', '.join(kinds)}")
    name = check_name(raw.get("object_name"), f"{what}.object_name", prefix)
    if kind == "fqdn":
        fields: Dict[str, Any] = {ADDRESS_FQDN_KEY: _fqdn_value(raw.get("value"))}
    elif kind == "cidr":
        fields = {assumptions.ADDRESS_IP_NETMASK_KEY: _cidr_value(raw.get("value"))}
    else:
        value = _host_value(raw.get("value"), f"{what}.value")
        fields = {assumptions.ADDRESS_IP_NETMASK_KEY: value}
    return ObjectSpec(KIND_ADDRESS, name, fields)


def _service_spec(raw: Any, prefix: str) -> ObjectSpec:
    """Turn the service of the payload into a service object."""
    if not isinstance(raw, Mapping):
        raise ValidationFailure("service must be an object")
    protocol = raw.get("protocol")
    if protocol not in ("tcp", "udp"):
        raise ValidationFailure("service.protocol must be tcp or udp")
    port = raw.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValidationFailure("service.port must be an integer from 1 to 65535")
    name = check_name(raw.get("object_name"), "service.object_name", prefix)
    return ObjectSpec(KIND_SERVICE, name, assumptions.service_fields(protocol, port))


def _description(payload: Mapping[str, Any]) -> str:
    """Build the rule description from the comment and the lifetime note.

    `ttl_seconds` is carried into the comment for the reader and is not
    acted on (A.2.9). A description over the vendor's limit is refused,
    never cut (A.6).
    """
    comment = payload.get("comment")
    if not isinstance(comment, str):
        raise ValidationFailure("comment must be a string")
    ttl = payload.get("ttl_seconds")
    if ttl is not None:
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 0:
            raise ValidationFailure("ttl_seconds must be null or a whole number")
        if ttl > MAX_TTL_SECONDS:
            # Security finding F3: refused before it is formatted, because
            # Python refuses to format an integer of more than 4300 digits.
            raise ValidationFailure("ttl_seconds is out of range")
        comment = f"{comment} ttl={ttl}s".strip()
    if len(comment) > assumptions.RULE_DESCRIPTION_MAX_LENGTH:
        limit = assumptions.RULE_DESCRIPTION_MAX_LENGTH
        raise ValidationFailure(f"comment is longer than {limit} characters")
    return comment


def _common(
    payload: Any, settings: Settings, allowed: frozenset[str]
) -> Tuple[str, str, ObjectSpec, ObjectSpec, str, bool]:
    """Validate the fields the two payloads share.

    Returns the request id, the rule name, the destination object, the
    service object, the rule description and the activate flag.
    """
    if not isinstance(payload, Mapping):
        raise ValidationFailure("the payload must be an object")
    unknown = sorted(str(key) for key in payload if key not in allowed)
    if unknown:
        raise ValidationFailure(f"unknown payload field: {', '.join(unknown)}")
    if payload.get("schema_version") != "1.0":
        raise ValidationFailure("schema_version must be 1.0")
    request_id = peek_request_id(payload)
    if request_id is None:
        raise ValidationFailure("request_id must be a non-empty string")
    if payload.get("action") != "block":
        raise ValidationFailure("action must be block")
    rule_name = check_name(payload.get("rule_name"), "rule_name", settings.prefix)
    destination = _address_spec(
        payload.get("destination"),
        "destination",
        settings.prefix,
        ("fqdn", "ip", "cidr"),
    )
    service = _service_spec(payload.get("service"), settings.prefix)
    tags = payload.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise ValidationFailure("tags must be a list of strings")
    activate = payload.get("activate")
    if not isinstance(activate, bool):
        raise ValidationFailure("activate must be true or false")
    return request_id, rule_name, destination, service, _description(payload), activate


def _distinct(names: Sequence[str]) -> None:
    """Refuse a payload that gives one name to two different things."""
    if len(set(names)) != len(names):
        raise ValidationFailure("the payload uses one name for two things")


def plan_block(payload: Any, settings: Settings) -> BlockPlan:
    """Validate an `apply_block_rule` payload (A.6) and plan its objects.

    Raises:
        ValidationFailure: with the reason; nothing has been sent.
    """
    request_id, rule_name, destination, service, description, activate = _common(
        payload, settings, BLOCK_PAYLOAD_KEYS
    )
    source = _address_spec(payload.get("source"), "source", settings.prefix, ("ip",))
    _distinct([source.name, destination.name])
    rule = RuleSpec(
        name=rule_name,
        sources=(source.name,),
        destinations=(destination.name,),
        services=(service.name,),
        action=assumptions.RULE_ACTION_DROP,
        description=description,
    )
    return BlockPlan(request_id, rule, (source, destination, service), activate)


def plan_provider_block(payload: Any, settings: Settings) -> ProviderPlan:
    """Validate an `apply_provider_block` payload (A.4.7) and plan it.

    The deny rule matches every source; the pass rule, when there are exempt
    sources, matches exactly those and is placed directly ahead of it.
    """
    request_id, rule_name, destination, service, description, activate = _common(
        payload, settings, PROVIDER_PAYLOAD_KEYS
    )
    pass_name = check_name(
        payload.get("pass_rule_name"), "pass_rule_name", settings.prefix
    )
    _distinct([rule_name, pass_name])
    raw_exempt = payload.get("exempt_sources")
    if not isinstance(raw_exempt, list):
        raise ValidationFailure("exempt_sources must be a list")
    exempt = tuple(
        _address_spec(raw, "exempt_sources entry", settings.prefix, ("ip",))
        for raw in raw_exempt
    )
    _distinct([spec.name for spec in exempt] + [destination.name])
    deny = RuleSpec(
        name=rule_name,
        sources=(ANY,),
        destinations=(destination.name,),
        services=(service.name,),
        action=assumptions.RULE_ACTION_DROP,
        description=description,
    )
    allow: Optional[RuleSpec] = None
    if exempt:
        allow = RuleSpec(
            name=pass_name,
            sources=tuple(spec.name for spec in exempt),
            destinations=(destination.name,),
            services=(service.name,),
            action=assumptions.RULE_ACTION_ALLOW,
            description=description,
        )
    return ProviderPlan(
        request_id, deny, allow, pass_name, (destination, service), exempt, activate
    )


def provider_rule_id(deny_rule: str, pass_rule: str) -> str:
    """Build the rule id of a provider block.

    The module keeps no state between calls (A.2.10), so the id itself has
    to name both rules for `remove_provider_block` to find them.
    """
    handle = {"deny_rule": deny_rule, "pass_rule": pass_rule}
    return json.dumps(handle, sort_keys=True, separators=(",", ":"))


def parse_provider_rule_id(rule_id: Any, prefix: str) -> Tuple[str, str]:
    """Read a provider block rule id back into its two rule names.

    Raises:
        ValidationFailure: the id is not one `provider_rule_id` built, or a
            name in it does not carry the managed prefix.
    """
    if not isinstance(rule_id, str) or len(rule_id) > 256:
        raise ValidationFailure("rule_id must be a string of at most 256 characters")
    try:
        handle = json.loads(rule_id)
    except (ValueError, RecursionError) as error:
        raise ValidationFailure("rule_id is not a provider block id") from error
    if not isinstance(handle, dict) or set(handle) != {"deny_rule", "pass_rule"}:
        raise ValidationFailure("rule_id is not a provider block id")
    deny = check_name(handle["deny_rule"], "rule_id.deny_rule", prefix)
    allow = check_name(handle["pass_rule"], "rule_id.pass_rule", prefix)
    return deny, allow


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------


def _resource(kind: str) -> str:
    """Return the REST resource of an object kind."""
    return ADDRESS_RESOURCE if kind == KIND_ADDRESS else assumptions.SERVICE_RESOURCE


def _path(settings: Settings, resource: str) -> str:
    """Return the REST path of a resource on the configured version."""
    return f"/restapi/{settings.rest_version}/{resource}"


def _location(settings: Settings, name: Optional[str] = None) -> Pairs:
    """Return the query that selects the virtual system, and one name."""
    pairs: Pairs = (("location", "vsys"), ("vsys", settings.vsys))
    return pairs if name is None else pairs + (("name", name),)


def _envelope(
    settings: Settings, name: str, fields: Mapping[str, Any]
) -> Dict[str, Any]:
    """Wrap the fields of one entry in the vendor's request envelope."""
    entry: Dict[str, Any] = {
        "@location": "vsys",
        "@vsys": settings.vsys,
        "@name": name,
    }
    entry.update(fields)
    return {"entry": [entry]}


def read_object(settings: Settings, kind: str, name: str) -> HttpRequest:
    """Build the read of one object by name."""
    path = _path(settings, _resource(kind))
    return HttpRequest("GET", path, _location(settings, name), label=f"read {kind}")


def create_object(settings: Settings, spec: ObjectSpec) -> HttpRequest:
    """Build the creation of one object."""
    fields = dict(spec.fields)
    fields["description"] = OBJECT_DESCRIPTION
    return HttpRequest(
        "POST",
        _path(settings, _resource(spec.kind)),
        _location(settings, spec.name),
        json_body=_envelope(settings, spec.name, fields),
        label=f"create {spec.kind}",
    )


def delete_object(settings: Settings, kind: str, name: str) -> HttpRequest:
    """Build the deletion of one object by name."""
    path = _path(settings, _resource(kind))
    return HttpRequest(
        "DELETE", path, _location(settings, name), label=f"delete {kind}"
    )


def read_rule(settings: Settings, name: str) -> HttpRequest:
    """Build the read of one rule by name (candidate configuration)."""
    path = _path(settings, RULE_RESOURCE)
    return HttpRequest("GET", path, _location(settings, name), label="read rule")


def list_rules(
    settings: Settings, limit: Optional[int] = None, offset: Optional[int] = None
) -> HttpRequest:
    """Build the list of all rules of the virtual system.

    Without `limit` and `offset` this is the documented list call. The two
    paging parameters are assumptions (see assumptions.py).
    """
    query = _location(settings)
    if limit is not None:
        query += ((assumptions.LIST_LIMIT_PARAM, str(limit)),)
    if offset is not None:
        query += ((assumptions.LIST_OFFSET_PARAM, str(offset)),)
    return HttpRequest("GET", _path(settings, RULE_RESOURCE), query, label="list rules")


def rule_fields(settings: Settings, spec: RuleSpec) -> Dict[str, Any]:
    """Return the vendor fields of one rule (section 1.4).

    Application `any` with a service object limits the match to the port of
    the payload; logging at session end is always on.
    """
    fields: Dict[str, Any] = {
        "from": {"member": list(settings.from_zones)},
        "to": {"member": list(settings.to_zones)},
        "source": {"member": list(spec.sources)},
        "destination": {"member": list(spec.destinations)},
        "source-user": {"member": [ANY]},
        "category": {"member": [ANY]},
        "application": {"member": [ANY]},
        "service": {"member": list(spec.services)},
        "source-hip": {"member": [ANY]},
        "destination-hip": {"member": [ANY]},
        assumptions.RULE_ACTION_KEY: spec.action,
        assumptions.RULE_LOG_END_KEY: assumptions.RULE_LOG_END_ON,
        assumptions.RULE_DESCRIPTION_KEY: spec.description,
    }
    if settings.log_setting is not None:
        fields[assumptions.RULE_LOG_SETTING_KEY] = settings.log_setting
    return fields


def _write_rule(
    settings: Settings, spec: RuleSpec, method: str, label: str
) -> HttpRequest:
    """Build a request that sends the whole rule."""
    return HttpRequest(
        method,
        _path(settings, RULE_RESOURCE),
        _location(settings, spec.name),
        json_body=_envelope(settings, spec.name, rule_fields(settings, spec)),
        label=label,
    )


def create_rule(settings: Settings, spec: RuleSpec) -> HttpRequest:
    """Build the creation of one rule."""
    return _write_rule(settings, spec, "POST", "create rule")


def replace_rule(settings: Settings, spec: RuleSpec) -> HttpRequest:
    """Build the in-place change of one rule (the provider pass rule)."""
    return _write_rule(settings, spec, "PUT", "change rule")


def restore_entry(
    settings: Settings, resource: str, method: str, entry: Mapping[str, Any]
) -> HttpRequest:
    """Build the request that writes an entry back exactly as it was read.

    Used only to undo a change of the same call (A.2.8): `PUT` puts a
    changed rule back, `POST` re-creates something the call deleted.
    """
    name = str(entry.get("@name", ""))
    return HttpRequest(
        method,
        _path(settings, resource),
        _location(settings, name),
        json_body={"entry": [dict(entry)]},
        label="undo",
    )


def move_rule(
    settings: Settings, name: str, where: str, anchor: Optional[str] = None
) -> HttpRequest:
    """Build the move of one rule to the top or directly ahead of another."""
    query = _location(settings, name) + (("where", where),)
    if anchor is not None:
        query += (("dst", anchor),)
    path = _path(settings, RULE_RESOURCE) + ":move"
    return HttpRequest("POST", path, query, label="move rule")


def delete_rule(settings: Settings, name: str) -> HttpRequest:
    """Build the deletion of one rule by name."""
    path = _path(settings, RULE_RESOURCE)
    return HttpRequest("DELETE", path, _location(settings, name), label="delete rule")


# ---------------------------------------------------------------------------
# Answers
# ---------------------------------------------------------------------------


def entries(body: Any) -> List[Dict[str, Any]]:
    """Return the entries of a successful REST read, however many."""
    result = body.get("result") if isinstance(body, dict) else None
    raw = result.get("entry") if isinstance(result, dict) else None
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    return [entry for entry in raw if isinstance(entry, dict)]


def find_entry(body: Any, name: str) -> Optional[Dict[str, Any]]:
    """Return the entry with the given name, or None."""
    for entry in entries(body):
        if entry.get("@name") == name:
            return entry
    return None


def list_counts(body: Any) -> Tuple[Optional[int], Optional[int]]:
    """Return `@count` and `@total-count` of a list answer, when readable."""
    result = body.get("result") if isinstance(body, dict) else None
    if not isinstance(result, dict):
        return None, None
    return _count(result.get("@count")), _count(result.get("@total-count"))


def _count(value: Any) -> Optional[int]:
    """Read a count the vendor sends as a string."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _COUNT.fullmatch(value):
        return int(value)
    return None


def members(value: Any) -> Tuple[str, ...]:
    """Return the names of a member list; a lone string counts as one."""
    raw = value.get("member") if isinstance(value, dict) else value
    if isinstance(raw, str):
        return (raw,)
    if isinstance(raw, list):
        return tuple(item for item in raw if isinstance(item, str))
    return ()


def rule_view(entry: Mapping[str, Any]) -> RuleView:
    """Reduce a rule entry of a REST answer to what the module compares."""
    negated = any(
        entry.get(key) == assumptions.RULE_NEGATE_ON
        for key in assumptions.RULE_NEGATE_KEYS
    )
    disabled = entry.get(assumptions.RULE_DISABLED_KEY) == assumptions.RULE_DISABLED_ON
    return RuleView(
        name=str(entry.get("@name", "")),
        sources=members(entry.get("source")),
        destinations=members(entry.get("destination")),
        services=members(entry.get("service")),
        action=str(entry.get(assumptions.RULE_ACTION_KEY, "")),
        enabled=not disabled,
        negated=negated,
    )


def rule_matches(spec: RuleSpec, view: RuleView) -> bool:
    """Tell whether a rule on the firewall is the rule the payload asks for.

    A.2.5 names source, destination and action. The module compares the
    service as well, and treats a disabled or a negated rule as different:
    each of them would make "already present" claim a block that the rule
    on the firewall does not perform.
    """
    return (
        set(view.sources) == set(spec.sources)
        and set(view.destinations) == set(spec.destinations)
        and set(view.services) == set(spec.services)
        and view.action == spec.action
        and view.enabled
        and not view.negated
    )


def _same_address(wanted: str, found: Any) -> bool:
    """Compare two `ip-netmask` values by meaning, not by spelling.

    A firewall may return a host address without its mask; both spellings
    name the same host.
    """
    if not isinstance(found, str):
        return False
    try:
        return ipaddress.ip_interface(wanted) == ipaddress.ip_interface(found)
    except ValueError:
        return False


def object_matches(spec: ObjectSpec, entry: Mapping[str, Any]) -> bool:
    """Tell whether an object on the firewall has the value of the payload.

    An object of the same name with another value is `CONFLICT` (A.6).
    """
    if spec.kind == KIND_SERVICE:
        wanted = spec.fields[assumptions.SERVICE_PROTOCOL_KEY]
        found = entry.get(assumptions.SERVICE_PROTOCOL_KEY)
        if not isinstance(found, dict) or set(found) != set(wanted):
            return False
        for protocol, detail in wanted.items():
            other = found[protocol]
            if not isinstance(other, dict):
                return False
            if assumptions.SERVICE_SOURCE_PORT_KEY in other:
                return False
            port = detail[assumptions.SERVICE_PORT_KEY]
            if str(other.get(assumptions.SERVICE_PORT_KEY)) != port:
                return False
        return True
    if ADDRESS_FQDN_KEY in spec.fields:
        found = entry.get(ADDRESS_FQDN_KEY)
        wanted_name = str(spec.fields[ADDRESS_FQDN_KEY])
        return isinstance(found, str) and found.lower() == wanted_name.lower()
    key = assumptions.ADDRESS_IP_NETMASK_KEY
    return _same_address(str(spec.fields[key]), entry.get(key))


def observed_rule(view: RuleView) -> ObservedRule:
    """Return a rule as read, in the shape results carry."""
    return ObservedRule(
        name=view.name,
        source=list(view.sources),
        destination=list(view.destinations),
        service=list(view.services),
        action=view.action,
        enabled=view.enabled,
    )


def managed_rule(view: RuleView) -> ManagedRule:
    """Return a listed rule in the shape of A.4.8.

    The name is the native identifier of a rule within its virtual system.
    """
    return ManagedRule(
        rule_id=view.name,
        name=view.name,
        source=list(view.sources),
        destination=list(view.destinations),
        action=view.action,
        enabled=view.enabled,
    )


def placement_holds(
    order: Sequence[str], rule_name: str, mode: str, anchor: Optional[str]
) -> bool:
    """Tell whether a rule sits where the placement asks, given the order."""
    if rule_name not in order:
        return False
    position = order.index(rule_name)
    if mode == "top":
        return position == 0
    return anchor in order and position + 1 == order.index(anchor)


def unreferenced(
    names: Sequence[str], others: Sequence[RuleView], prefix: str, field: str
) -> List[str]:
    """Return the managed names no other rule still uses.

    Parameters:
        names: the member names of the rule being removed.
        others: every other rule of the virtual system, managed or not.
        prefix: the managed prefix; a name without it is never returned,
            because the module deletes nothing it does not own (A.2.4).
        field: `address` to look at sources and destinations, `service` to
            look at services.
    """
    used: Set[str] = set()
    for rule in others:
        if field == KIND_SERVICE:
            used.update(rule.services)
        else:
            used.update(rule.sources)
            used.update(rule.destinations)
    kept: List[str] = []
    for name in names:
        if name.startswith(prefix) and name not in used and name not in kept:
            kept.append(name)
    return kept
