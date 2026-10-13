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

import functools
import ipaddress
import re
from dataclasses import dataclass, field
from typing import (
    AbstractSet,
    Callable,
    FrozenSet,
    Any,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)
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
        "blocked_commit_policy",
        "blocked_commit_consent",
    }
)
# blocked_commit_policy (decided by the Client on 2026-10-12): what to do
# when the partial commit is refused because other administrators have
# uncommitted changes in the same rulebase. The first is the default.
BLOCKED_UNDO_AND_RETRY = "undo_and_retry"
BLOCKED_KEEP_STAGED = "keep_staged"
BLOCKED_FULL_COMMIT = "full_commit_with_consent"
BLOCKED_COMMIT_POLICIES = (
    BLOCKED_UNDO_AND_RETRY,
    BLOCKED_KEEP_STAGED,
    BLOCKED_FULL_COMMIT,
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
        """Keep the reason for the result's detail."""
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class Settings:
    """The connection context after validation, in the module's own terms."""

    base_url: str
    ca_pem: str = field(repr=False)
    prefix: str
    credential_kind: str
    api_key: Optional[str] = field(repr=False)
    username: Optional[str]
    password: Optional[str] = field(repr=False)
    vsys: str
    rest_version: str
    from_zones: Tuple[str, ...]
    to_zones: Tuple[str, ...]
    log_setting: Optional[str]
    commit_admin: str
    placement_mode: str
    anchor: Optional[str]
    blocked_commit_policy: str = BLOCKED_UNDO_AND_RETRY
    blocked_commit_consent: bool = False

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


# The member lists "Match on PAN-OS" compares (section 1.2, A.2.14), in the
# order of that list. Their keys are the same in a REST body and in the XML
# of the running configuration.
MATCH_LISTS = (
    "from",
    "to",
    "source",
    "destination",
    "source-user",
    "application",
    "service",
    "category",
    "source-hip",
    "destination-hip",
)
# Conformance R2-C2: match fields that 1.2 does not list and the module
# never writes. A rule that carries one of them with a value other than
# empty or "any" matches less traffic than the module's rule, so it is
# CONFLICT naming the field. NOT VERIFIED (assumed, V1.15): the key names,
# taken from the vendor's configuration schema as the web interface labels
# it (device, IMSI, IMEI, network slice, target).
NARROWING_KEYS = (
    "source-device",
    "destination-device",
    "source-imsi",
    "source-imei",
    "source-nw-slice",
    "target",
)
# The order in which a CONFLICT names the fields that differ (section 1.2).
MATCH_ORDER = (
    "from",
    "to",
    "source",
    "destination",
    assumptions.RULE_NEGATE_SOURCE_KEY,
    assumptions.RULE_NEGATE_DESTINATION_KEY,
    "source-user",
    "application",
    "service",
    "category",
    "source-hip",
    "destination-hip",
    assumptions.RULE_SCHEDULE_KEY,
    assumptions.RULE_ACTION_KEY,
    assumptions.RULE_DISABLED_KEY,
    assumptions.RULE_TYPE_KEY,
    assumptions.RULE_ICMP_UNREACHABLE_KEY,
) + NARROWING_KEYS


@dataclass(frozen=True)
class RuleView:
    """A rule as the firewall returned it, reduced to its match fields.

    `lists` holds every member list of `MATCH_LISTS`; a list the rule does
    not carry is empty, or ("any",) for the fields that mean "any" when
    absent (V1.15). The comparison of section 1.2 reads only these fields.
    """

    name: str
    lists: Dict[str, Tuple[str, ...]]
    action: str
    enabled: bool
    negate_source: bool = False
    negate_destination: bool = False
    schedule: Optional[str] = None
    rule_type: str = assumptions.RULE_TYPE_UNIVERSAL
    icmp_unreachable: bool = False
    # The keys of NARROWING_KEYS the rule carries with a narrowing value.
    narrowing: Tuple[str, ...] = ()

    @property
    def sources(self) -> Tuple[str, ...]:
        """Return the source members."""
        return self.lists.get("source", ())

    @property
    def destinations(self) -> Tuple[str, ...]:
        """Return the destination members."""
        return self.lists.get("destination", ())

    @property
    def services(self) -> Tuple[str, ...]:
        """Return the service members."""
        return self.lists.get("service", ())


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
    if not _is_ip(host):
        # Change log N4: a name with an empty label or a label over 63
        # characters passes the pattern above, but the resolver cannot
        # encode it and raises UnicodeError out of every network method.
        try:
            host.encode("idna")
        except UnicodeError as error:
            raise ValidationFailure("mgmt_url host cannot be encoded") from error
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
    if ctx.type_faults:
        # A.7, conformance C13: a field of the wrong JSON type is a value the
        # module cannot accept, not a missing field.
        names = ", ".join(ctx.type_faults)
        raise ValidationFailure(f"context field of the wrong type: {names}")
    if ctx.unknown_fields:
        # A.5, A.6: a field the contract does not name is VALIDATION. The
        # names are reported; their values are not, as one may be a secret.
        names = ", ".join(ctx.unknown_fields)
        raise ValidationFailure(f"unknown context field: {names}")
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
    if commit_admin is None:
        # OD-COMMIT-ADMIN: the module cannot learn the owner of an API key
        # from the key, so the administrator is named in the context.
        raise ValidationFailure(
            "vendor_options.commit_admin is required with an API key"
        )
    if not isinstance(commit_admin, str) or not _ADMIN.fullmatch(commit_admin):
        raise ValidationFailure("vendor_options.commit_admin is not a valid name")
    if username is not None and commit_admin != username:
        # OD-COMMIT-ADMIN: with a user and password the partial commit names
        # that user; another name could commit someone else's changes.
        raise ValidationFailure(
            "vendor_options.commit_admin must equal credentials.username"
        )
    policy = options.get("blocked_commit_policy", BLOCKED_UNDO_AND_RETRY)
    if policy not in BLOCKED_COMMIT_POLICIES:
        raise ValidationFailure(
            "vendor_options.blocked_commit_policy must be one of "
            + ", ".join(BLOCKED_COMMIT_POLICIES)
        )
    consent = options.get("blocked_commit_consent", False)
    if not isinstance(consent, bool):
        raise ValidationFailure("vendor_options.blocked_commit_consent must be a bool")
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
        blocked_commit_policy=str(policy),
        blocked_commit_consent=consent,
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


ADDRESS_SPEC_KEYS = frozenset({"kind", "value", "object_name"})
SERVICE_SPEC_KEYS = frozenset({"protocol", "port", "object_name"})


def _no_unknown(raw: Mapping[str, Any], allowed: AbstractSet[str], what: str) -> None:
    """Refuse a field of a payload object that A.6 does not define (A.7)."""
    unknown = sorted(f"{what}.{key}" for key in raw if key not in allowed)
    if unknown:
        raise ValidationFailure(f"unknown payload field: {', '.join(unknown)}")


def _address_spec(raw: Any, what: str, prefix: str, kinds: Sequence[str]) -> ObjectSpec:
    """Turn a source or destination of the payload into an address object."""
    if not isinstance(raw, Mapping):
        raise ValidationFailure(f"{what} must be an object")
    _no_unknown(raw, ADDRESS_SPEC_KEYS, what)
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
    _no_unknown(raw, SERVICE_SPEC_KEYS, "service")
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
    payload: Any, settings: Settings, allowed: FrozenSet[str]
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


def list_rules(settings: Settings) -> HttpRequest:
    """Build the documented list of all rules of the virtual system."""
    path = _path(settings, RULE_RESOURCE)
    return HttpRequest("GET", path, _location(settings), label="list rules")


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
    """Build the request that writes an entry back as it was read.

    Used only to undo a change of the same call (A.2.8): `PUT` puts a
    changed rule back, `POST` re-creates something the call deleted. The
    entry is written as read, without the attributes the firewall adds on
    its own (an `@` attribute other than name, location and vsys, such as
    `@uuid`; assumed to be refused or ignored on a write).
    """
    name = str(entry.get("@name", ""))
    kept = {
        key: value
        for key, value in entry.items()
        if not key.startswith("@") or key in ("@name", "@location", "@vsys")
    }
    return HttpRequest(
        method,
        _path(settings, resource),
        _location(settings, name),
        json_body={"entry": [kept]},
        label="undo",
    )


def rule_after(order: Sequence[RuleView], name: str) -> Optional[str]:
    """Return the name of the rule that follows `name` in an order, or None."""
    names = [rule.name for rule in order]
    if name not in names:
        return None
    index = names.index(name)
    return names[index + 1] if index + 1 < len(names) else None


def restore_rule(
    settings: Settings, entry: Mapping[str, Any], successor: Optional[str]
) -> Tuple[HttpRequest, ...]:
    """Build the undo of a rule delete: re-create it, then put it back.

    OD-REMOVE-UNDO: the rule returns to its former position, directly ahead
    of the rule that followed it, or at the bottom when it was the last.
    """
    name = str(entry.get("@name", ""))
    create = restore_entry(settings, RULE_RESOURCE, "POST", entry)
    if successor is None:
        return (create, move_rule(settings, name, "bottom"))
    return (create, move_rule(settings, name, "before", successor))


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


def narrows(value: Any) -> bool:
    """Tell whether a field's value restricts a rule (R2-C2).

    Empty, "any", "no" and a lone `negate: no` restrict nothing; any other
    member, text or nested value does.
    """
    if value is None:
        return False
    if isinstance(value, str):
        return value.strip().lower() not in ("", ANY, "no")
    if isinstance(value, Mapping):
        if "member" in value:
            return any(member != ANY for member in members(value))
        return any(narrows(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(narrows(item) for item in value)
    return True


def view_of(
    name: str,
    lists: Mapping[str, Tuple[str, ...]],
    scalars: Mapping[str, Optional[str]],
    narrowing: Tuple[str, ...] = (),
) -> RuleView:
    """Build a rule view from its member lists and its scalar fields.

    `scalars` holds the action, the disabled flag, the two negations and
    the schedule as the firewall wrote them (V1.15 for the key names).
    """
    full: Dict[str, Tuple[str, ...]] = {}
    for key in MATCH_LISTS:
        found = tuple(lists.get(key, ()))
        if not found and key in assumptions.RULE_FIELDS_ANY_WHEN_ABSENT:
            found = (ANY,)
        full[key] = found
    on = assumptions.RULE_NEGATE_ON
    schedule = scalars.get(assumptions.RULE_SCHEDULE_KEY)
    rule_type = (
        scalars.get(assumptions.RULE_TYPE_KEY) or assumptions.RULE_TYPE_UNIVERSAL
    )
    icmp = scalars.get(assumptions.RULE_ICMP_UNREACHABLE_KEY)
    return RuleView(
        name=name,
        lists=full,
        action=scalars.get(assumptions.RULE_ACTION_KEY) or "",
        enabled=scalars.get(assumptions.RULE_DISABLED_KEY)
        != assumptions.RULE_DISABLED_ON,
        negate_source=scalars.get(assumptions.RULE_NEGATE_SOURCE_KEY) == on,
        negate_destination=scalars.get(assumptions.RULE_NEGATE_DESTINATION_KEY) == on,
        schedule=schedule or None,
        rule_type=rule_type,
        icmp_unreachable=icmp == assumptions.RULE_ICMP_UNREACHABLE_ON,
        narrowing=narrowing,
    )


SCALAR_KEYS = (
    assumptions.RULE_ACTION_KEY,
    assumptions.RULE_DISABLED_KEY,
    assumptions.RULE_NEGATE_SOURCE_KEY,
    assumptions.RULE_NEGATE_DESTINATION_KEY,
    assumptions.RULE_SCHEDULE_KEY,
    assumptions.RULE_TYPE_KEY,
    assumptions.RULE_ICMP_UNREACHABLE_KEY,
)


def rule_view(entry: Mapping[str, Any]) -> RuleView:
    """Reduce a rule entry of a REST answer to its match fields."""
    lists = {key: members(entry.get(key)) for key in MATCH_LISTS}
    scalars: Dict[str, Optional[str]] = {}
    for key in SCALAR_KEYS:
        value = entry.get(key)
        scalars[key] = value if isinstance(value, str) else None
    narrowing = tuple(key for key in NARROWING_KEYS if narrows(entry.get(key)))
    return view_of(str(entry.get("@name", "")), lists, scalars, narrowing)


def expected_view(settings: Settings, spec: RuleSpec) -> RuleView:
    """Return the match fields of the rule the module writes for a plan."""
    fields = rule_fields(settings, spec)
    return rule_view(dict(fields, **{"@name": spec.name}))


def rule_differences(expected: RuleView, found: RuleView) -> List[str]:
    """Return the match fields in which a rule on the firewall differs.

    Section 1.2 "Match on PAN-OS" and A.2.14: every member list compared as
    a set, the negation of source and destination, the schedule, the action
    and the disabled state. An empty list means the rule matches the plan.
    """
    differing = set()
    for key in MATCH_LISTS:
        if set(expected.lists.get(key, ())) != set(found.lists.get(key, ())):
            differing.add(key)
    if expected.negate_source != found.negate_source:
        differing.add(assumptions.RULE_NEGATE_SOURCE_KEY)
    if expected.negate_destination != found.negate_destination:
        differing.add(assumptions.RULE_NEGATE_DESTINATION_KEY)
    if expected.schedule != found.schedule:
        differing.add(assumptions.RULE_SCHEDULE_KEY)
    if expected.action != found.action:
        differing.add(assumptions.RULE_ACTION_KEY)
    if expected.enabled != found.enabled:
        differing.add(assumptions.RULE_DISABLED_KEY)
    # Conformance C5: a rule of another type, or one that answers with ICMP
    # unreachable, does not block what the plan asks.
    if expected.rule_type != found.rule_type:
        differing.add(assumptions.RULE_TYPE_KEY)
    if expected.icmp_unreachable != found.icmp_unreachable:
        differing.add(assumptions.RULE_ICMP_UNREACHABLE_KEY)
    differing.update(set(expected.narrowing) ^ set(found.narrowing))
    return [key for key in MATCH_ORDER if key in differing]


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
    """Return a rule as read, in the shape of `observed` (A.7)."""
    return ObservedRule(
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


# ---------------------------------------------------------------------------
# Position (A.2.14, section 1.2 "Match on PAN-OS")
# ---------------------------------------------------------------------------

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True)
class Traffic:
    """The traffic a block rule drops, as far as the position check needs it.

    Names are the object names the block rule holds. A network tuple of None
    means the addresses are unknown to the module (`any`, or an FQDN, which
    the module never resolves); unknown addresses overlap with everything.
    """

    from_zones: Tuple[str, ...]
    to_zones: Tuple[str, ...]
    source_names: Tuple[str, ...]
    source_networks: Optional[Tuple[Network, ...]]
    destination_names: Tuple[str, ...]
    destination_networks: Optional[Tuple[Network, ...]]
    service_names: Tuple[str, ...]
    protocol: Optional[str]
    port: Optional[int]


def _networks(spec: ObjectSpec) -> Optional[Tuple[Network, ...]]:
    """Return the addresses of an address object of a plan, or None (FQDN)."""
    value = spec.fields.get(assumptions.ADDRESS_IP_NETMASK_KEY)
    if not isinstance(value, str):
        return None
    return (ipaddress.ip_network(value, strict=False),)


def _service_of(spec: ObjectSpec) -> Tuple[str, int]:
    """Return protocol and port of the service object of a plan."""
    protocols = spec.fields[assumptions.SERVICE_PROTOCOL_KEY]
    protocol = next(iter(protocols))
    return protocol, int(protocols[protocol][assumptions.SERVICE_PORT_KEY])


def block_traffic(settings: Settings, plan: BlockPlan) -> Traffic:
    """Return the traffic of an `apply_block_rule` plan."""
    source, destination, service = plan.objects
    protocol, port = _service_of(service)
    return Traffic(
        from_zones=settings.from_zones,
        to_zones=settings.to_zones,
        source_names=(source.name,),
        source_networks=_networks(source),
        destination_names=(destination.name,),
        destination_networks=_networks(destination),
        service_names=(service.name,),
        protocol=protocol,
        port=port,
    )


def provider_traffic(settings: Settings, plan: ProviderPlan) -> Traffic:
    """Return the traffic of the deny rule of a provider block (any source)."""
    destination, service = plan.shared_objects
    protocol, port = _service_of(service)
    return Traffic(
        from_zones=settings.from_zones,
        to_zones=settings.to_zones,
        source_names=(ANY,),
        source_networks=None,
        destination_names=(destination.name,),
        destination_networks=_networks(destination),
        service_names=(service.name,),
        protocol=protocol,
        port=port,
    )


def rule_traffic(view: RuleView) -> Traffic:
    """Return the traffic of a deny rule as far as its own fields tell.

    Used by `activate()`, which has no payload: the members are names whose
    addresses and ports the module does not resolve, so every rule above
    that allows a named member counts as a possible match.
    """
    return Traffic(
        from_zones=view.lists.get("from", ()),
        to_zones=view.lists.get("to", ()),
        source_names=view.sources,
        source_networks=None,
        destination_names=view.destinations,
        destination_networks=None,
        service_names=view.services,
        protocol=None,
        port=None,
    )


class OutOfTime(Exception):
    """The deadline of the call ran out during a check of the rule order.

    Raised by the `check` callable a caller passes to the position checks
    (security item R2-S-F1): the work on a large rulebase is bounded by the
    deadline like every network step.
    """


Check = Callable[[], None]


def _no_check() -> None:
    """A check that never stops the work."""


@functools.lru_cache(maxsize=4096)
def _literal_networks(member: str) -> Optional[Tuple[Network, ...]]:
    """Return the addresses a literal member names, or None for a name.

    A rule member may be an address written out: a network in prefix
    notation, an IPv6 address, or a range "first-last". Conformance C6: a
    member counts as written out only when it holds "/" or ":", because a
    bare IPv4 address ("10.9.9.9") or an IPv4 range is also a valid object
    name, and an object of that name may hold anything; such a member counts
    as a possible match.
    """
    if "/" not in member and ":" not in member:
        return None
    try:
        return (ipaddress.ip_network(member, strict=False),)
    except ValueError:
        pass
    first, dash, last = member.partition("-")
    if not dash:
        return None
    try:
        low, high = ipaddress.ip_address(first), ipaddress.ip_address(last)
        return tuple(ipaddress.summarize_address_range(low, high))
    except ValueError, TypeError:
        return None


def _zones_overlap(rule: Tuple[str, ...], block: Tuple[str, ...]) -> bool:
    """Tell whether two zone lists can meet: `any` meets every zone."""
    return ANY in rule or ANY in block or bool(set(rule) & set(block))


def _addresses_may_overlap(
    members_of_rule: Tuple[str, ...],
    names: Tuple[str, ...],
    networks: Optional[Tuple[Network, ...]],
    check: Check = _no_check,
) -> bool:
    """Tell whether a rule's address members may meet the block's addresses.

    A member the module cannot resolve to addresses from the rule's own
    fields (an object name, a group, a region, an external list) counts as a
    possible match (section 1.2). `check` runs once per member and may stop
    the work by raising `OutOfTime`.
    """
    for member in members_of_rule:
        check()
        if member == ANY or member in names or ANY in names:
            return True
        literal = _literal_networks(member)
        if literal is None or networks is None:
            return True
        for mine in networks:
            for theirs in literal:
                if mine.version == theirs.version and mine.overlaps(theirs):
                    return True
    return False


def _services_may_overlap(members_of_rule: Tuple[str, ...], traffic: Traffic) -> bool:
    """Tell whether a rule's services may meet the block's service."""
    for member in members_of_rule:
        if member == ANY or member in traffic.service_names:
            return True
        known = assumptions.PREDEFINED_SERVICES.get(member)
        if known is None or traffic.protocol is None:
            return True
        protocol, ports = known
        if protocol == traffic.protocol and traffic.port in ports:
            return True
    return False


def may_allow_same_traffic(
    rule: RuleView, traffic: Traffic, check: Check = _no_check
) -> bool:
    """Tell whether a rule may allow the traffic a block rule drops.

    Section 1.2: its action is allow, it is enabled, and the module cannot
    show from the rule's own fields that it cannot match the block's zones,
    source, destination and service. A negated source or destination is
    taken as a possible match.
    """
    if rule.action != assumptions.RULE_ACTION_ALLOW or not rule.enabled:
        return False
    if not _zones_overlap(rule.lists.get("from", ()), traffic.from_zones):
        return False
    if not _zones_overlap(rule.lists.get("to", ()), traffic.to_zones):
        return False
    source = rule.negate_source or _addresses_may_overlap(
        rule.sources, traffic.source_names, traffic.source_networks, check
    )
    destination = rule.negate_destination or _addresses_may_overlap(
        rule.destinations,
        traffic.destination_names,
        traffic.destination_networks,
        check,
    )
    return source and destination and _services_may_overlap(rule.services, traffic)


def allow_rule_above(
    order: Sequence[RuleView],
    name: str,
    traffic: Traffic,
    exempt_directly_above: Optional[str] = None,
    check: Check = _no_check,
) -> Optional[str]:
    """Return the first rule above `name` that may allow its traffic, or None.

    `exempt_directly_above` names the pass rule of a provider block, which
    belongs directly ahead of its deny rule (A.4.7) and is not counted there.
    `check` runs once per rule and per member and may raise `OutOfTime`.
    """
    names = [rule.name for rule in order]
    position = names.index(name)
    for index, rule in enumerate(order[:position]):
        check()
        if rule.name == exempt_directly_above and index == position - 1:
            continue
        if may_allow_same_traffic(rule, traffic, check):
            return rule.name
    return None


def pairs_as_pass_rule(allow: RuleView, deny: RuleView) -> bool:
    """Tell whether `allow` is the pass rule of the provider block `deny`.

    A.4.7, conformance C4: the pass rule allows, is enabled, and has the
    destinations and services of its deny rule; the deny rule drops traffic
    from any source. Only such a rule, directly ahead of its deny rule, is
    exempt from the position check of that deny rule.
    """
    return (
        allow.action == assumptions.RULE_ACTION_ALLOW
        and allow.enabled
        and deny.action == assumptions.RULE_ACTION_DROP
        and deny.sources == (ANY,)
        and set(allow.destinations) == set(deny.destinations)
        and set(allow.services) == set(deny.services)
    )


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
