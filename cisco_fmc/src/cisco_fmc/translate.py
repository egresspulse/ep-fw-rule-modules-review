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
from typing import Any, List, Mapping, Optional, Sequence, Set, Tuple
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
