"""Pure translation between the Rules Engine contract and the Management Center.

Everything here is a function of its arguments: validation of the context
and the payloads, the request each step sends, and the reading of each
answer. Nothing here performs input or output (A.3), so every rule of the
data mapping in Part 2, section 2.4 can be tested without a transport.

Names are never invented, shortened or altered (A.2.3): a name the vendor
cannot take is refused with `ValidationFailure`, which the adapter returns
as `VALIDATION` before any request is sent.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import AbstractSet, Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from . import assumptions
from .contract import VENDOR_TAG, Context
from .transport import TOKEN_LABEL, HttpRequest, Pairs

# Paths of section 2.3. The platform paths stand alone; the configuration
# paths sit under the domain.
TOKEN_PATH = "/api/fmc_platform/v1/auth/generatetoken"
REFRESH_PATH = "/api/fmc_platform/v1/auth/refreshtoken"
CONFIG_ROOT = "/api/fmc_config/v1/domain/{domain}"
POLICIES_PATH = "policy/accesspolicies"
DEPLOYABLE_PATH = "deployment/deployabledevices"
DEPLOY_PATH = "deployment/deploymentrequests"
TASK_PATH = "job/taskstatuses"

# The token headers of the token answer and of every later request.
ACCESS_HEADER = "X-auth-access-token"
REFRESH_HEADER = "X-auth-refresh-token"
DOMAIN_HEADER = "DOMAIN_UUID"

# Values of `vendor_options` (section 2.2 and Part A, OD-COMMIT-BLOCKED).
DEPLOY_OWN_ONLY = "own_only"
DEPLOY_ALL = "deploy_all"
DEPLOY_STAGE_ONLY = "stage_only"
DEPLOY_POLICIES = (DEPLOY_OWN_ONLY, DEPLOY_ALL, DEPLOY_STAGE_ONLY)
BLOCKED_UNDO_AND_RETRY = "undo_and_retry"
BLOCKED_KEEP_STAGED = "keep_staged"
BLOCKED_FULL_COMMIT = "full_commit_with_consent"
BLOCKED_COMMIT_POLICIES = (
    BLOCKED_UNDO_AND_RETRY,
    BLOCKED_KEEP_STAGED,
    BLOCKED_FULL_COMMIT,
)
DNS_RESOLUTIONS = ("IPV4_ONLY", "IPV6_ONLY", "IPV4_AND_IPV6")
DEFAULT_DNS_RESOLUTION = "IPV4_AND_IPV6"

VENDOR_OPTION_KEYS = frozenset(
    {
        "domain_uuid",
        "access_policy",
        "target_devices",
        "source_zones",
        "destination_zones",
        "dns_resolution",
        "deploy_policy",
        "blocked_commit_policy",
        "blocked_commit_consent",
    }
)

_NAME = re.compile(assumptions.NAME_PATTERN)
# Characters no name may hold whatever a lab finds the Management Center to
# accept: names travel in query parameters and in JSON, and the module does
# not rely on an assumed pattern to keep quoting characters out of them.
_NAME_NEVER = re.compile(r"[\x00-\x1f\x7f'\"<>&\[\]\\/;:,]")
_UUID = re.compile(r"^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$")
_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
# A value that travels in an HTTP header must hold no control character and
# no space, or it could end the header and begin another. Every pattern is
# applied with `fullmatch` (security item N3 of the Palo Alto module).
_HEADER_SAFE = re.compile(r"^[\x21-\x7e]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# The longest name of a policy, a device, a zone or a category the module
# accepts in the context; these are compared with names read back, never
# written.
_CONTEXT_NAME_LIMIT = 255
_PREFIX_LIMIT = 32


class ValidationFailure(Exception):
    """The context or a payload is not acceptable; carries the reason."""

    def __init__(self, detail: str) -> None:
        """Keep the reason, which names fields and never their values."""
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class Settings:
    """The connection context after validation, in the module's terms.

    The password is kept out of `repr`, so a settings object that reaches a
    traceback carries no secret.
    """

    base_url: str
    ca_pem: str
    prefix: str
    username: str
    password: str
    domain_uuid: Optional[str]
    access_policy: str
    target_devices: Tuple[str, ...]
    source_zones: Tuple[str, ...]
    destination_zones: Tuple[str, ...]
    dns_resolution: str
    deploy_policy: str
    blocked_commit_policy: str
    blocked_commit_consent: bool
    placement_mode: str
    anchor: Optional[str]
    container: Optional[str]

    def __repr__(self) -> str:
        """Name the firewall and the account, never the password."""
        return f"Settings(base_url={self.base_url!r}, username={self.username!r})"

    def secrets(self) -> Set[str]:
        """Return the secret values this context holds, for redaction."""
        return {self.password} if self.password else set()


# ---------------------------------------------------------------------------
# Validation of the connection context
# ---------------------------------------------------------------------------


def _text(value: Any, what: str, *, limit: int = _CONTEXT_NAME_LIMIT) -> str:
    """Require a non-empty string without control characters."""
    if not isinstance(value, str) or not value:
        raise ValidationFailure(f"{what} must be a non-empty string")
    if len(value) > limit or _CONTROL.search(value):
        raise ValidationFailure(f"{what} is too long or holds a control character")
    return value


def check_name(value: Any, what: str, prefix: str, limit: int) -> str:
    """Require a rule or object name the vendor takes and the module owns.

    The name must begin with the managed prefix (A.2.4), hold only the
    characters of `assumptions.NAME_PATTERN` and be at most `limit` long
    (V2.1). It is returned unchanged.
    """
    if not isinstance(value, str) or not value:
        raise ValidationFailure(f"{what} must be a non-empty string")
    if not value.startswith(prefix):
        raise ValidationFailure(f"{what} does not begin with the managed prefix")
    if len(value) > limit:
        raise ValidationFailure(f"{what} is longer than {limit} characters")
    if not _NAME.fullmatch(value) or _NAME_NEVER.search(value):
        raise ValidationFailure(
            f"{what} holds a character outside: {assumptions.NAME_ALLOWED_CHARACTERS}"
        )
    return value


def _is_ip(value: str) -> bool:
    """Tell whether a string is an IPv4 or IPv6 address literal."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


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
        # A name with an empty label or a label over 63 characters passes
        # the pattern above, but the resolver cannot encode it.
        try:
            host.encode("idna")
        except UnicodeError as error:
            raise ValidationFailure("mgmt_url host cannot be encoded") from error
    literal = f"[{host}]" if ":" in host else host
    return f"https://{literal}" + (f":{port}" if port is not None else "")


def header_safe(value: str) -> bool:
    """Tell whether a value can travel in an HTTP header as it is."""
    return bool(_HEADER_SAFE.fullmatch(value))


def _names(value: Any, what: str, *, required: bool) -> Tuple[str, ...]:
    """Require a list of distinct names (devices, zones)."""
    if value is None and not required:
        return ()
    if not isinstance(value, list) or (required and not value):
        raise ValidationFailure(f"{what} must be a non-empty list of names")
    names = tuple(_text(item, f"{what} entry") for item in value)
    if len(set(names)) != len(names):
        raise ValidationFailure(f"{what} names one entry twice")
    return names


def _credentials(ctx: Context) -> Tuple[str, str]:
    """Return the user and password after checking them.

    This vendor accepts `user_password` only (section 2.3). The user name
    travels in a Basic authentication header, which cannot carry a colon in
    the user name (RFC 7617).
    """
    credentials = ctx.credentials
    if credentials.kind != "user_password":
        raise ValidationFailure("credentials.kind must be user_password")
    user = _text(credentials.username, "credentials.username")
    if ":" in user:
        raise ValidationFailure("credentials.username must not hold a colon")
    password = credentials.password
    if not isinstance(password, str) or not password:
        raise ValidationFailure("credentials.password is missing")
    if _CONTROL.search(password):
        raise ValidationFailure("credentials.password holds a control character")
    return user, password


def _placement(ctx: Context) -> Tuple[str, Optional[str], Optional[str]]:
    """Return the placement mode, anchor and container (section 2.2)."""
    mode = ctx.placement.mode
    if mode == "top":
        return mode, None, None
    if mode == "before":
        anchor = _text(ctx.placement.anchor, "placement.anchor")
        return mode, anchor, None
    if mode == "container":
        container = _text(ctx.placement.container, "placement.container")
        return mode, None, container
    raise ValidationFailure("placement.mode must be top, before or container")


def settings_from_context(ctx: Context) -> Settings:
    """Validate the connection context and return it in the module's terms.

    Raises:
        ValidationFailure: any value is not acceptable. An unknown key of
            the context or of `vendor_options` is refused (A.5), as is
            `deploy_all` without the consent of OD-COMMIT-BLOCKED.
    """
    if ctx.unknown_fields:
        raise ValidationFailure(
            "unknown context field: " + ", ".join(ctx.unknown_fields[:20])
        )
    if ctx.type_faults:
        raise ValidationFailure(
            "context field of the wrong type: " + ", ".join(ctx.type_faults)
        )
    if ctx.vendor != VENDOR_TAG:
        raise ValidationFailure(f"vendor must be {VENDOR_TAG}")
    base_url = _base_url(ctx.mgmt_url)
    if not isinstance(ctx.ca_pem, str) or "-----BEGIN CERTIFICATE-----" not in (
        ctx.ca_pem
    ):
        raise ValidationFailure("ca_pem must hold at least one PEM certificate")
    user, password = _credentials(ctx)
    prefix = _text(ctx.managed_prefix, "managed_prefix", limit=_PREFIX_LIMIT)
    if not _NAME.fullmatch(prefix) or _NAME_NEVER.search(prefix):
        raise ValidationFailure("managed_prefix holds a character names cannot hold")
    options = ctx.vendor_options
    unknown = sorted(str(key) for key in options if key not in VENDOR_OPTION_KEYS)
    if unknown:
        raise ValidationFailure(f"unknown vendor_options key: {', '.join(unknown)}")
    domain = options.get("domain_uuid")
    if domain is not None and (
        not isinstance(domain, str) or not _UUID.fullmatch(domain)
    ):
        raise ValidationFailure("vendor_options.domain_uuid is not a UUID")
    dns = options.get("dns_resolution", DEFAULT_DNS_RESOLUTION)
    if dns not in DNS_RESOLUTIONS:
        raise ValidationFailure(
            "vendor_options.dns_resolution must be one of " + ", ".join(DNS_RESOLUTIONS)
        )
    deploy = options.get("deploy_policy", DEPLOY_OWN_ONLY)
    if deploy not in DEPLOY_POLICIES:
        raise ValidationFailure(
            "vendor_options.deploy_policy must be one of " + ", ".join(DEPLOY_POLICIES)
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
    if deploy == DEPLOY_ALL and not (policy == BLOCKED_FULL_COMMIT and consent):
        # Part A, OD-COMMIT-BLOCKED: no activation that includes another
        # user's changes without the consent field (sow-findings F2).
        raise ValidationFailure(
            "vendor_options.deploy_policy deploy_all needs blocked_commit_policy "
            "full_commit_with_consent and blocked_commit_consent true"
        )
    mode, anchor, container = _placement(ctx)
    return Settings(
        base_url=base_url,
        ca_pem=ctx.ca_pem,
        prefix=prefix,
        username=user,
        password=password,
        domain_uuid=domain,
        access_policy=_text(
            options.get("access_policy"), "vendor_options.access_policy"
        ),
        target_devices=_names(
            options.get("target_devices"),
            "vendor_options.target_devices",
            required=True,
        ),
        source_zones=_names(
            options.get("source_zones"), "vendor_options.source_zones", required=False
        ),
        destination_zones=_names(
            options.get("destination_zones"),
            "vendor_options.destination_zones",
            required=False,
        ),
        dns_resolution=str(dns),
        deploy_policy=str(deploy),
        blocked_commit_policy=str(policy),
        blocked_commit_consent=consent,
        placement_mode=mode,
        anchor=anchor,
        container=container,
    )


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


# ---------------------------------------------------------------------------
# Requests of the token, the health check and the lists
# ---------------------------------------------------------------------------


def config_path(domain: str, resource: str, *parts: str) -> str:
    """Return a configuration path under the domain (section 2.3)."""
    tail = "/".join((resource,) + tuple(parts))
    return f"{CONFIG_ROOT.format(domain=domain)}/{tail}"


def token_request() -> HttpRequest:
    """Build the token request; the adapter adds the Basic header.

    The body is empty (section 2.3). It is never repeated when its first
    copy may have arrived: a second token for the account is not wanted
    (V2.10).
    """
    return HttpRequest("POST", TOKEN_PATH, retry_ambiguous=False, label=TOKEN_LABEL)


def refresh_request() -> HttpRequest:
    """Build the refresh request; the adapter adds both token headers."""
    return HttpRequest("POST", REFRESH_PATH, retry_ambiguous=False, label=TOKEN_LABEL)


def list_page(
    domain: str,
    resource: str,
    offset: int,
    *,
    expanded: bool = True,
    extra: Pairs = (),
) -> HttpRequest:
    """Build one page of a list read (section 2.3, paging of section 2.5)."""
    query: List[Tuple[str, str]] = [
        ("offset", str(offset)),
        ("limit", str(assumptions.PAGE_LIMIT)),
    ]
    if expanded:
        query.append(("expanded", "true"))
    query.extend(extra)
    return HttpRequest(
        "GET",
        config_path(domain, resource),
        query=tuple(query),
        label=f"list {resource}",
    )


def server_version_request() -> HttpRequest:
    """Build the read of the Management Center's version (assumed path)."""
    return HttpRequest("GET", assumptions.SERVER_VERSION_PATH, label="server version")


def page_items(body: Any) -> Optional[Tuple[List[Any], Optional[int]]]:
    """Return the items of one list page and the total the answer states.

    Returns None when the answer is not a list page. A page with no
    `items` key is an empty page (the vendor leaves the key out).
    """
    if not isinstance(body, dict):
        return None
    items = body.get("items", [])
    if not isinstance(items, list):
        return None
    paging = body.get(assumptions.PAGING_KEY)
    total: Optional[int] = None
    if isinstance(paging, dict):
        count = paging.get(assumptions.PAGING_COUNT_KEY)
        if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
            total = count
    return items, total


def entry_name(entry: Any) -> Optional[str]:
    """Return the `name` of a list entry, or None when it has none."""
    if isinstance(entry, dict):
        name = entry.get("name")
        if isinstance(name, str):
            return name
    return None


def entry_id(entry: Any) -> Optional[str]:
    """Return the `id` of a list entry, or None when it has none."""
    if isinstance(entry, dict):
        value = entry.get("id")
        if isinstance(value, str) and value and header_safe(value):
            return value
    return None


def find_by_name(entries: Sequence[Any], name: str) -> List[Any]:
    """Return every entry whose name equals `name` exactly (V2.4)."""
    return [entry for entry in entries if entry_name(entry) == name]


def text_field(entry: Any, key: str) -> Optional[str]:
    """Return a string field of an entry, or None."""
    if isinstance(entry, dict):
        value = entry.get(key)
        if isinstance(value, str):
            return value
    return None


# ---------------------------------------------------------------------------
# Validation of the payloads (A.6) and the plan of objects and rules
# ---------------------------------------------------------------------------

# The largest ttl_seconds accepted; far beyond any lifetime the Rules Engine
# sets, and small enough to format.
MAX_TTL_SECONDS = 10**15
OBJECT_DESCRIPTION = "EP managed"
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
ADDRESS_SPEC_KEYS = frozenset({"kind", "value", "object_name"})
SERVICE_SPEC_KEYS = frozenset({"protocol", "port", "object_name"})
_FQDN_LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

# Object kinds: the path tail under `object/` and the type a reference names.
KIND_HOST = "hosts"
KIND_NETWORK = "networks"
KIND_FQDN = "fqdns"
KIND_PORT = assumptions.PORT_OBJECT_PATH.split("/", 1)[1]
OBJECT_TYPES = {
    KIND_HOST: assumptions.OBJECT_TYPE_HOST,
    KIND_NETWORK: assumptions.OBJECT_TYPE_NETWORK,
    KIND_FQDN: assumptions.OBJECT_TYPE_FQDN,
    KIND_PORT: assumptions.PORT_OBJECT_TYPE,
}

# Match fields of an access rule beyond networks, ports and zones that
# narrow it (A.2.14): a rule that holds any of them matches less than the
# module's rule. The module never writes them.
NARROWING_KEYS = (
    "applications",
    "urls",
    "users",
    "vlanTags",
    "sourcePorts",
    "sourceSecurityGroupTags",
    "destinationSecurityGroupTags",
    "sourceDynamicObjects",
    "destinationDynamicObjects",
    "timeRangeObjects",
)


@dataclass(frozen=True)
class ObjectSpec:
    """One object a payload asks for: its kind, name and value fields."""

    kind: str
    name: str
    value: str
    dns_resolution: Optional[str] = None
    protocol: Optional[str] = None

    def body(self) -> Dict[str, Any]:
        """Return the body of the create request (fact sheet 3, V2.3)."""
        body: Dict[str, Any] = {
            "name": self.name,
            "type": OBJECT_TYPES[self.kind],
            "description": OBJECT_DESCRIPTION,
        }
        if self.kind == KIND_PORT:
            body[assumptions.PORT_PROTOCOL_KEY] = self.protocol
            body[assumptions.PORT_PORT_KEY] = self.value
        else:
            body["value"] = self.value
        if self.kind == KIND_NETWORK:
            body["overridable"] = False
        if self.kind == KIND_FQDN:
            body["dnsResolution"] = self.dns_resolution
        return body


@dataclass(frozen=True)
class RulePlan:
    """One access rule a payload asks for, before its objects have ids."""

    name: str
    action: str
    sources: Tuple[ObjectSpec, ...]
    destination: ObjectSpec
    service: ObjectSpec
    comment: str


@dataclass(frozen=True)
class BlockPlan:
    """What an `apply_block_rule` payload asks for (A.6)."""

    request_id: str
    rule: RulePlan
    objects: Tuple[ObjectSpec, ...]
    activate: bool


@dataclass(frozen=True)
class ProviderPlan:
    """What an `apply_provider_block` payload asks for (A.4.7)."""

    request_id: str
    deny: RulePlan
    allow: Optional[RulePlan]
    pass_rule_name: str
    objects: Tuple[ObjectSpec, ...]
    activate: bool


def _no_unknown(raw: Mapping[str, Any], allowed: AbstractSet[str], what: str) -> None:
    """Refuse a field of a payload object that A.6 does not define (A.7)."""
    unknown = sorted(f"{what}.{key}" for key in raw if key not in allowed)
    if unknown:
        raise ValidationFailure(f"unknown payload field: {', '.join(unknown)}")


def _object_name(value: Any, what: str, prefix: str) -> str:
    """Require an object name: V2.1 and fact sheet 3 (no space, no ';')."""
    return check_name(value, what, prefix, assumptions.OBJECT_NAME_MAX_LENGTH)


def _host_value(value: Any, what: str) -> str:
    """Require one IPv4 or IPv6 host address and return it as given."""
    if not isinstance(value, str):
        raise ValidationFailure(f"{what} must be a string")
    try:
        ipaddress.ip_address(value)
    except ValueError as error:
        raise ValidationFailure(f"{what} is not one IPv4 or IPv6 address") from error
    return value


def _fqdn_value(value: Any) -> str:
    """Require a host name the Management Center takes (fact sheet 3).

    Letters, digits and hyphens between the dots, each label beginning and
    ending with a letter or digit. The module never resolves the name.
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


def _address_spec(
    raw: Any, what: str, settings: Settings, kinds: Sequence[str]
) -> ObjectSpec:
    """Turn a source or destination of the payload into an object (2.2)."""
    if not isinstance(raw, Mapping):
        raise ValidationFailure(f"{what} must be an object")
    _no_unknown(raw, ADDRESS_SPEC_KEYS, what)
    kind = raw.get("kind")
    if kind not in kinds:
        raise ValidationFailure(f"{what}.kind must be one of: {', '.join(kinds)}")
    name = _object_name(raw.get("object_name"), f"{what}.object_name", settings.prefix)
    if kind == "fqdn":
        return ObjectSpec(
            KIND_FQDN,
            name,
            _fqdn_value(raw.get("value")),
            dns_resolution=settings.dns_resolution,
        )
    if kind == "cidr":
        return ObjectSpec(KIND_NETWORK, name, _cidr_value(raw.get("value")))
    return ObjectSpec(KIND_HOST, name, _host_value(raw.get("value"), f"{what}.value"))


def _service_spec(raw: Any, prefix: str) -> ObjectSpec:
    """Turn the service of the payload into a port object (V2.3)."""
    if not isinstance(raw, Mapping):
        raise ValidationFailure("service must be an object")
    _no_unknown(raw, SERVICE_SPEC_KEYS, "service")
    protocol = raw.get("protocol")
    if protocol not in assumptions.PORT_PROTOCOL_VALUES:
        raise ValidationFailure("service.protocol must be tcp or udp")
    port = raw.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValidationFailure("service.port must be an integer from 1 to 65535")
    name = _object_name(raw.get("object_name"), "service.object_name", prefix)
    return ObjectSpec(
        KIND_PORT,
        name,
        str(port),
        protocol=assumptions.PORT_PROTOCOL_VALUES[str(protocol)],
    )


def _comment(payload: Mapping[str, Any]) -> str:
    """Build the rule comment from the comment and the lifetime note.

    `ttl_seconds` is carried into the comment for the reader and is not
    acted on (A.2.9). A comment over the limit is refused, never cut (A.6).
    """
    comment = payload.get("comment")
    if not isinstance(comment, str) or _CONTROL.search(comment):
        raise ValidationFailure("comment must be a string without control characters")
    ttl = payload.get("ttl_seconds")
    if ttl is not None:
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 0:
            raise ValidationFailure("ttl_seconds must be null or a whole number")
        if ttl > MAX_TTL_SECONDS:
            raise ValidationFailure("ttl_seconds is out of range")
        comment = f"{comment} ttl={ttl}s".strip()
    if len(comment) > assumptions.COMMENT_MAX_LENGTH:
        limit = assumptions.COMMENT_MAX_LENGTH
        raise ValidationFailure(f"comment is longer than {limit} characters")
    return comment


def _common(
    payload: Any, settings: Settings, allowed: AbstractSet[str]
) -> Tuple[str, str, ObjectSpec, ObjectSpec, str, bool]:
    """Validate the fields the two payloads share.

    Returns the request id, the rule name, the destination object, the
    port object, the comment and the activate flag.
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
    rule_name = check_name(
        payload.get("rule_name"),
        "rule_name",
        settings.prefix,
        assumptions.RULE_NAME_MAX_LENGTH,
    )
    destination = _address_spec(
        payload.get("destination"), "destination", settings, ("fqdn", "ip", "cidr")
    )
    service = _service_spec(payload.get("service"), settings.prefix)
    tags = payload.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise ValidationFailure("tags must be a list of strings")
    activate = payload.get("activate")
    if not isinstance(activate, bool):
        raise ValidationFailure("activate must be true or false")
    if activate and settings.deploy_policy == DEPLOY_STAGE_ONLY:
        # A.2.5 forbids success with `staged` when activate is true, and
        # stage_only never deploys (sow-findings F3).
        raise ValidationFailure(
            "activate true cannot be met under vendor_options.deploy_policy stage_only"
        )
    return request_id, rule_name, destination, service, _comment(payload), activate


def _distinct(names: Sequence[str]) -> None:
    """Refuse a payload that gives one name to two different things."""
    if len(set(names)) != len(names):
        raise ValidationFailure("the payload uses one name for two things")


def plan_block(payload: Any, settings: Settings) -> BlockPlan:
    """Validate an `apply_block_rule` payload (A.6) and plan its objects.

    Raises:
        ValidationFailure: with the reason; nothing has been sent.
    """
    request_id, rule_name, destination, service, comment, activate = _common(
        payload, settings, BLOCK_PAYLOAD_KEYS
    )
    source = _address_spec(payload.get("source"), "source", settings, ("ip",))
    _distinct([source.name, destination.name, service.name, rule_name])
    rule = RulePlan(
        rule_name, assumptions.ACTION_BLOCK, (source,), destination, service, comment
    )
    return BlockPlan(request_id, rule, (source, destination, service), activate)


def plan_provider_block(payload: Any, settings: Settings) -> ProviderPlan:
    """Validate an `apply_provider_block` payload (A.4.7) and plan it.

    The deny rule has no source restriction; the pass rule (action ALLOW)
    holds the exempt sources. An empty exempt list means the deny rule
    alone.
    """
    request_id, rule_name, destination, service, comment, activate = _common(
        payload, settings, PROVIDER_PAYLOAD_KEYS
    )
    pass_name = check_name(
        payload.get("pass_rule_name"),
        "pass_rule_name",
        settings.prefix,
        assumptions.RULE_NAME_MAX_LENGTH,
    )
    raw = payload.get("exempt_sources")
    if not isinstance(raw, list):
        raise ValidationFailure("exempt_sources must be a list")
    if len(raw) > 100:
        raise ValidationFailure("exempt_sources holds more than 100 entries")
    exempt = tuple(
        _address_spec(item, f"exempt_sources[{n}]", settings, ("ip",))
        for n, item in enumerate(raw)
    )
    _distinct(
        [rule_name, pass_name, destination.name, service.name]
        + [spec.name for spec in exempt]
    )
    deny = RulePlan(
        rule_name, assumptions.ACTION_BLOCK, (), destination, service, comment
    )
    allow = (
        RulePlan(
            pass_name, assumptions.ACTION_ALLOW, exempt, destination, service, comment
        )
        if exempt
        else None
    )
    objects = exempt + (destination, service)
    return ProviderPlan(request_id, deny, allow, pass_name, objects, activate)


# ---------------------------------------------------------------------------
# Requests of objects and rules (section 2.3)
# ---------------------------------------------------------------------------


def object_lookup(domain: str, kind: str, name: str) -> HttpRequest:
    """Build the filtered list read of objects of one kind (V2.4).

    The filter narrows the answer; the module compares the names itself and
    never takes an empty answer for proof of absence.
    """
    return list_page(
        domain,
        f"object/{kind}",
        0,
        expanded=False,
        extra=(("filter", assumptions.OBJECT_NAME_FILTER.format(name=name)),),
    )


def create_object(domain: str, spec: ObjectSpec) -> HttpRequest:
    """Build the create request of one object; never repeated blindly.

    A create whose first copy may have arrived is not repeated: a second
    copy would meet "already exists" and read as a conflict.
    """
    return HttpRequest(
        "POST",
        config_path(domain, f"object/{spec.kind}"),
        json_body=spec.body(),
        retry_ambiguous=False,
        label=f"create {spec.kind}",
    )


def delete_object(domain: str, kind: str, object_id: str) -> HttpRequest:
    """Build the delete request of one object by id."""
    return HttpRequest(
        "DELETE",
        config_path(domain, f"object/{kind}", object_id),
        label=f"delete {kind}",
    )


def rules_resource(policy_id: str) -> str:
    """Return the rule list resource of a policy."""
    return f"{POLICIES_PATH}/{policy_id}/accessrules"


def reference(spec: ObjectSpec, object_id: str) -> Dict[str, str]:
    """Return the reference of an object inside a rule (fact sheet 4)."""
    return {"id": object_id, "name": spec.name, "type": OBJECT_TYPES[spec.kind]}


def rule_body(
    plan: RulePlan,
    ids: Mapping[str, str],
    zones: Tuple[Sequence[Dict[str, str]], Sequence[Dict[str, str]]],
    *,
    with_comment: bool = True,
) -> Dict[str, Any]:
    """Return the body of an access rule (section 2.4, V2.2).

    `ids` maps each object name to its id. A deny rule of a provider block
    has no source restriction: `sourceNetworks` is left out. The comment
    goes into `newComments` on a create only; a change would add it again.
    """
    body: Dict[str, Any] = {
        "type": assumptions.RULE_TYPE,
        "name": plan.name,
        "action": plan.action,
        "enabled": True,
        "destinationNetworks": {
            "objects": [reference(plan.destination, ids[plan.destination.name])]
        },
        "destinationPorts": {
            "objects": [reference(plan.service, ids[plan.service.name])]
        },
        "logBegin": assumptions.LOG_BEGIN,
        "logEnd": assumptions.LOG_END,
        "sendEventsToFMC": assumptions.SEND_EVENTS_TO_FMC,
    }
    if plan.sources:
        body["sourceNetworks"] = {
            "objects": [reference(spec, ids[spec.name]) for spec in plan.sources]
        }
    if zones[0]:
        body["sourceZones"] = {"objects": list(zones[0])}
    if zones[1]:
        body["destinationZones"] = {"objects": list(zones[1])}
    if with_comment and plan.comment:
        body["newComments"] = [plan.comment]
    return body


def create_rule(
    domain: str, policy_id: str, body: Dict[str, Any], placement: Pairs
) -> HttpRequest:
    """Build the create request of a rule with its placement (2.2)."""
    return HttpRequest(
        "POST",
        config_path(domain, rules_resource(policy_id)),
        query=placement,
        json_body=body,
        retry_ambiguous=False,
        label="create rule",
    )


def change_rule(
    domain: str, policy_id: str, rule_id: str, body: Dict[str, Any]
) -> HttpRequest:
    """Build the change request of a rule (the pass rule of 2.2)."""
    changed = dict(body)
    changed["id"] = rule_id
    return HttpRequest(
        "PUT",
        config_path(domain, rules_resource(policy_id), rule_id),
        json_body=changed,
        label="change rule",
    )


def delete_rule(domain: str, policy_id: str, rule_id: str) -> HttpRequest:
    """Build the delete request of a rule by id."""
    return HttpRequest(
        "DELETE",
        config_path(domain, rules_resource(policy_id), rule_id),
        label="delete rule",
    )


# ---------------------------------------------------------------------------
# Reading objects and rules
# ---------------------------------------------------------------------------


def object_differences(spec: ObjectSpec, entry: Any) -> List[str]:
    """Return the fields in which an object read differs from the plan.

    Two values that mean the same address are the same value (A.6): a host
    address with and without its host mask, and two spellings of one
    network.
    """
    if not isinstance(entry, dict):
        return ["entry"]
    differing: List[str] = []
    if entry.get("type") != OBJECT_TYPES[spec.kind]:
        differing.append("type")
    if spec.kind == KIND_PORT:
        protocol = str(entry.get(assumptions.PORT_PROTOCOL_KEY, "")).upper()
        if protocol != spec.protocol:
            differing.append("protocol")
        if str(entry.get(assumptions.PORT_PORT_KEY, "")) != spec.value:
            differing.append("port")
        return differing
    value = entry.get("value")
    if not isinstance(value, str) or not _same_value(spec, value):
        differing.append("value")
    if spec.kind == KIND_FQDN and entry.get("dnsResolution") != spec.dns_resolution:
        differing.append("dnsResolution")
    return differing


def _same_value(spec: ObjectSpec, value: str) -> bool:
    """Tell whether an object value read means the planned value."""
    if spec.kind == KIND_FQDN:
        return value.lower().rstrip(".") == spec.value.lower()
    try:
        return ipaddress.ip_network(value, strict=False) == ipaddress.ip_network(
            spec.value, strict=False
        )
    except ValueError:
        return False


@dataclass(frozen=True)
class RuleView:
    """An access rule as read, in the terms the module compares.

    The network and port lists hold object names, and `literal:<value>`
    for a literal. `narrowing` names the match fields the rule holds beyond
    networks, ports and zones (A.2.14).
    """

    rule_id: str
    name: str
    action: str
    enabled: bool
    sources: Tuple[str, ...]
    destinations: Tuple[str, ...]
    ports: Tuple[str, ...]
    source_zones: Tuple[str, ...]
    destination_zones: Tuple[str, ...]
    narrowing: Tuple[str, ...]
    index: Optional[int]
    category: Optional[str]


def _members(entry: Mapping[str, Any], key: str) -> Tuple[str, ...]:
    """Return the object names and literals of a match field, sorted."""
    raw = entry.get(key)
    if not isinstance(raw, dict):
        return ()
    found: List[str] = []
    for ref in raw.get("objects") or []:
        name = entry_name(ref)
        found.append(name if name is not None else "object:unnamed")
    for literal in raw.get("literals") or []:
        value = literal.get("value") if isinstance(literal, dict) else None
        found.append(f"literal:{value}")
    return tuple(sorted(found))


def rule_view(entry: Any) -> Optional[RuleView]:
    """Read a rule entry of a list; None when it lacks a name or an id."""
    name = entry_name(entry)
    rule_id = entry_id(entry)
    if name is None or rule_id is None or not isinstance(entry, dict):
        return None
    metadata = entry.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    index = metadata.get("ruleIndex")
    category = metadata.get("category")
    narrowing = tuple(
        key for key in NARROWING_KEYS if entry.get(key) not in (None, {}, [], "")
    )
    return RuleView(
        rule_id=rule_id,
        name=name,
        action=str(entry.get("action", "")),
        enabled=entry.get("enabled", True) is True,
        sources=_members(entry, "sourceNetworks"),
        destinations=_members(entry, "destinationNetworks"),
        ports=_members(entry, "destinationPorts"),
        source_zones=_members(entry, "sourceZones"),
        destination_zones=_members(entry, "destinationZones"),
        narrowing=narrowing,
        index=index if isinstance(index, int) and not isinstance(index, bool) else None,
        category=category if isinstance(category, str) else None,
    )


def expected_view(plan: RulePlan, settings: Settings) -> RuleView:
    """Return the view of the rule the module writes for a plan."""
    return RuleView(
        rule_id="",
        name=plan.name,
        action=plan.action,
        enabled=True,
        sources=tuple(sorted(spec.name for spec in plan.sources)),
        destinations=(plan.destination.name,),
        ports=(plan.service.name,),
        source_zones=tuple(sorted(settings.source_zones)),
        destination_zones=tuple(sorted(settings.destination_zones)),
        narrowing=(),
        index=None,
        category=None,
    )


_COMPARED = (
    "action",
    "enabled",
    "sources",
    "destinations",
    "ports",
    "source_zones",
    "destination_zones",
    "narrowing",
)


def rule_differences(expected: RuleView, found: RuleView) -> List[str]:
    """Return the match fields in which a rule differs (A.2.14)."""
    return [key for key in _COMPARED if getattr(expected, key) != getattr(found, key)]


def rule_views(entries: Sequence[Any]) -> List[RuleView]:
    """Read every rule of a list, in its order; an unreadable one is a fault."""
    views: List[RuleView] = []
    for entry in entries:
        view = rule_view(entry)
        if view is None:
            raise ValueError("a rule of the list has no name or no id")
        views.append(view)
    return views


@dataclass(frozen=True)
class Traffic:
    """The traffic a block rule drops, for the position check (A.2.14)."""

    source: Optional[str]
    destination: ObjectSpec
    source_object: Optional[str]
    source_zones: Tuple[str, ...]
    destination_zones: Tuple[str, ...]


def traffic_of(plan: RulePlan, settings: Settings) -> Traffic:
    """Return the traffic of a deny rule (no source for a provider block)."""
    source = plan.sources[0] if plan.sources else None
    return Traffic(
        source=source.value if source is not None else None,
        destination=plan.destination,
        source_object=source.name if source is not None else None,
        source_zones=tuple(settings.source_zones),
        destination_zones=tuple(settings.destination_zones),
    )


def _literal_networks(members: Tuple[str, ...]) -> Optional[List[Any]]:
    """Return the networks of a field made only of IP literals, else None."""
    networks: List[Any] = []
    for member in members:
        if not member.startswith("literal:"):
            return None
        try:
            networks.append(ipaddress.ip_network(member[8:], strict=False))
        except ValueError:
            return None
    return networks


def _excludes(members: Tuple[str, ...], value: Optional[str]) -> bool:
    """Tell whether a network field provably does not match an address.

    Only a field made entirely of IP literals can be shown not to match;
    an object the module cannot resolve counts as a possible match.
    """
    if not members or value is None:
        return False
    networks = _literal_networks(members)
    if networks is None:
        return False
    try:
        target = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return not any(
        net.version == target.version and net.overlaps(target) for net in networks
    )


def _zones_exclude(theirs: Tuple[str, ...], ours: Tuple[str, ...]) -> bool:
    """Tell whether a rule's zones exclude the block's zones.

    A rule restricted to zones excludes the block only when the block is
    restricted too and shares none of them.
    """
    return bool(theirs) and bool(ours) and not set(theirs) & set(ours)


def may_pass_same_traffic(rule: RuleView, traffic: Traffic) -> bool:
    """Tell whether a rule above may let the block's traffic pass (A.2.14).

    It may, when it is enabled, its action passes traffic (ALLOW, TRUST),
    and none of its fields can be shown not to match: zones that exclude
    the block's, or source or destination fields made only of IP literals
    that miss the block's addresses. The destination of an FQDN block
    cannot be excluded by address.
    """
    if not rule.enabled or rule.action not in assumptions.ACTIONS_THAT_PASS:
        return False
    if _zones_exclude(rule.source_zones, traffic.source_zones):
        return False
    if _zones_exclude(rule.destination_zones, traffic.destination_zones):
        return False
    if _excludes(rule.sources, traffic.source):
        return False
    if traffic.destination.kind != KIND_FQDN and _excludes(
        rule.destinations, traffic.destination.value
    ):
        return False
    return True


def blocker_above(
    order: Sequence[RuleView], name: str, traffic: Traffic, exempt: Optional[str]
) -> Optional[str]:
    """Return the first rule above `name` that may pass its traffic, or None.

    `exempt` is the pass rule of a provider block, accepted only directly
    above its deny rule. A rule not in the order is reported as missing.
    """
    names = [rule.name for rule in order]
    if name not in names:
        return f"(rule {name} is not in the rule order)"
    index = names.index(name)
    for position, rule in enumerate(order[:index]):
        if rule.name == exempt and position == index - 1:
            continue
        if may_pass_same_traffic(rule, traffic):
            return rule.name
    return None


def managed(views: Sequence[RuleView], prefix: str) -> List[RuleView]:
    """Return the rules whose name begins with the managed prefix."""
    return [view for view in views if view.name.startswith(prefix)]


# ---------------------------------------------------------------------------
# Deployment (section 2.3, fact sheet 5)
# ---------------------------------------------------------------------------

# The longest deployment note the vendor accepts (fact sheet 5).
_NOTE_LIMIT = 512
_TASK_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def deploy_request(
    domain: str, version: str, devices: Sequence[str], note: str
) -> HttpRequest:
    """Build the deployment request; never forced, never repeated blindly.

    `forceDeploy` and `ignoreWarning` are always false (2.5); the request is
    not repeated when its first copy may have arrived, since a second copy
    could start a second deployment.
    """
    body: Dict[str, Any] = {
        "type": "DeploymentRequest",
        "version": version,
        "forceDeploy": False,
        "ignoreWarning": False,
        "deviceList": list(devices),
        "deploymentNote": f"EP {note}"[:_NOTE_LIMIT],
    }
    return HttpRequest(
        "POST",
        config_path(domain, DEPLOY_PATH),
        json_body=body,
        retry_ambiguous=False,
        label="deploy",
    )


def task_id(body: Any) -> Optional[str]:
    """Return the task id of a deployment answer (`metadata.task.id`)."""
    metadata = body.get("metadata") if isinstance(body, dict) else None
    task = metadata.get("task") if isinstance(metadata, dict) else None
    value = task.get("id") if isinstance(task, dict) else None
    if isinstance(value, str) and _TASK_ID.fullmatch(value):
        return value
    return None


def task_request(domain: str, task: str) -> HttpRequest:
    """Build the read of one deployment task."""
    return HttpRequest("GET", config_path(domain, TASK_PATH, task), label="read task")
