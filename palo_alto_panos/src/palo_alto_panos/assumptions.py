"""Every value of this module that rests on a fact nobody has verified.

No firewall was available while this module was written, and the vendor's
published examples do not show everything the module needs. Each value below
is a best guess. Its comment gives the verification item of the statement of
work it belongs to (V1.1 to V1.11, or UNNUMBERED when the statement of work
lists no item for it), what is assumed, and where the guess comes from.

No other file of the module may hard-code one of these values. A lab
confirmation is therefore a change to this file and to the recorded
exchanges, and to nothing else. `docs/verification-report.md` lists the same
items with the way a lab closes each one.

Values that the vendor's documentation does show (the request envelope, the
`fqdn` key, the member lists of a rule, the partial commit command) are not
assumptions and live next to the code that uses them.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

# ---------------------------------------------------------------------------
# V1.1  The REST version segment each supported PAN-OS release accepts.
# ---------------------------------------------------------------------------
# Assumed: the segment has the form "v<major>.<minor>". The module never
# guesses the segment itself: `vendor_options.rest_version` is required, and
# this pattern only refuses a value that could not be a version segment.
# Source: the vendor's examples print "v11.0" and one knowledge base article
# prints "v10.2"; no vendor page maps releases to segments.
REST_VERSION_PATTERN = r"^v[0-9]{1,2}\.[0-9]{1,2}$"

# ---------------------------------------------------------------------------
# V1.2  The JSON keys and values of a drop rule.
# ---------------------------------------------------------------------------
# Assumed: a security rule takes the keys below, with the action value "drop"
# for a silent discard. Source: the vendor's only rule example shows
# "action": "allow"; "log-setting" appears in the vendor's Panorama pre-rule
# example; "drop", "log-end" and "description" appear in no vendor example
# and are taken from the statement of work, section 1.4.
RULE_ACTION_KEY = "action"
RULE_ACTION_DROP = "drop"
RULE_ACTION_ALLOW = "allow"
RULE_LOG_END_KEY = "log-end"
RULE_LOG_END_ON = "yes"
RULE_DESCRIPTION_KEY = "description"
RULE_LOG_SETTING_KEY = "log-setting"

# ---------------------------------------------------------------------------
# V1.3  The REST resource and body of a service object.
# ---------------------------------------------------------------------------
# Assumed: the resource is "Objects/Services" and the body nests the port
# under the protocol name, with the port as a string. Source: no vendor page
# read for this module shows a service object; the shape follows the address
# object example and the statement of work, section 1.2.
SERVICE_RESOURCE = "Objects/Services"
SERVICE_PROTOCOL_KEY = "protocol"
SERVICE_PORT_KEY = "port"
# Assumed: a service entry that also restricts the source port carries this
# key. An existing object that holds it does not equal the object of a payload.
SERVICE_SOURCE_PORT_KEY = "source-port"


def service_fields(protocol: str, port: int) -> Dict[str, object]:
    """Return the vendor fields of a service object (V1.3, assumed shape)."""
    return {SERVICE_PROTOCOL_KEY: {protocol: {SERVICE_PORT_KEY: str(port)}}}


# ---------------------------------------------------------------------------
# V1.4  The call that reads a rule from the running configuration.
# ---------------------------------------------------------------------------
# VERIFIED on PAN-OS 11.1.15, 2026-10-09 (fact sheet v2, item 11; device
# facts, result-narrow.txt): the operational command "show config running"
# with an xpath returns one rule of the running configuration under the
# narrow role (XML API `commit` and `op` only). The xpath has no leading
# "/config/" and names the device "localhost.localdomain".
# CONTRADICTED on the same device: the pilot's request "type=config,
# action=show" with "/config/..." is refused under the narrow role with HTTP
# 403 "API Error: Type [config] not authorized for user role." The module
# never sends a request of type "config" (decision D1).
RUNNING_DEVICE_NAME = "localhost.localdomain"
OP_RUNNING_READ = (
    "<show><config><running><xpath>{xpath}</xpath></running></config></show>"
)


def rules_node_xpath(vsys: str) -> str:
    """Return RULES of section 1.3: the security rulebase node of a vsys.

    The caller has already confirmed that `vsys` holds only characters that
    need no quoting inside an xpath literal or an XML command.
    """
    return (
        f"devices/entry[@name='{RUNNING_DEVICE_NAME}']/vsys/entry[@name='{vsys}']"
        "/rulebase/security/rules"
    )


def running_rule_query(vsys: str, rule_name: str) -> Tuple[Tuple[str, str], ...]:
    """Return the query that reads one rule as it is in force (V1.4).

    The caller has already confirmed that both names hold only characters
    that need no quoting inside an xpath literal or an XML command.
    """
    xpath = f"{rules_node_xpath(vsys)}/entry[@name='{rule_name}']"
    return (("type", "op"), ("cmd", OP_RUNNING_READ.format(xpath=xpath)))


def rules_node_query(vsys: str) -> Tuple[Tuple[str, str], ...]:
    """Return the query that reads the rulebase node in force (V1.4, V1.16)."""
    return (
        ("type", "op"),
        ("cmd", OP_RUNNING_READ.format(xpath=rules_node_xpath(vsys))),
    )


# NOT VERIFIED: where the fields of an XML API request travel. The module
# sends `type`, `action` and `cmd` in the query string of a POST to /api/,
# with the key in the header X-PAN-KEY. The fact sheet v2 states that in the
# lab the fields were sent in the form body; the lab files do not record the
# request form (section 1.3). Setting this to False sends them in the form
# body instead; the acceptance suite records which form the device takes.
XML_API_FIELDS_IN_QUERY = True

# Assumed: a rule as the running configuration holds it is an `entry` element
# whose children carry the same names as the keys of the REST rule body, each
# list with `member` elements (the lab configuration export shows this shape,
# device-facts/palo-alto-lab-2026-10-09/lab-config.sanitized.xml; the answer
# of the operational read itself was not recorded beyond its size).
RUNNING_ENTRY_TAG = "entry"
RUNNING_MEMBER_TAG = "member"

# VERIFIED on PAN-OS 11.1.15, 2026-10-09: a rule that does not exist and a
# path that is wrong both answer HTTP 200, status "error", the text "No such
# node" and no code (72 bytes). The text therefore never proves absence; it
# only sends the module to the read of the rulebase node.
NO_SUCH_NODE_TEXT = "no such node"

# ---------------------------------------------------------------------------
# V1.16  The read of the rulebase node, and an empty rulebase.
# ---------------------------------------------------------------------------
# Stated in the lab notes, not among the measured requests: the read of the
# rulebase node succeeds and lists the rule names. Assumed: its answer holds
# a `rules` element under `result` whose `entry` children are the rules in
# force, in rulebase order (the order of evaluation; see docs/sow-findings.md
# for why the module takes the order from here). An answer of success without
# a `rules` element proves nothing and is VENDOR_ERROR. What the node answers
# when the rulebase holds no rule, and whether "No such node" on it means a
# missing virtual system or an empty rulebase, is open: the module reads
# "No such node" on the node as a fault (never as absence).
RULES_NODE_PATH = "./result/rules"

# ---------------------------------------------------------------------------
# V1.5  The answers when another administrator holds a lock.
# ---------------------------------------------------------------------------
# Assumed: a write or a commit refused because of a config lock or a commit
# lock carries one of these fragments in its message. Source: one vendor
# knowledge base article quotes the web interface error "Other administrators
# are holding device-wide commit locks."; it does not say the API returns
# that text. The other fragments are guesses. Matching is case-insensitive.
LOCK_TEXT_MARKERS = (
    "commit lock",
    "commit-lock",
    "config lock",
    "config-lock",
    "configuration is locked",
    "is locked by",
)

# ---------------------------------------------------------------------------
# V1.6  The job status fields and values of a finished commit.
# ---------------------------------------------------------------------------
# Assumed: a finished job has status "FIN" and result "OK" or "FAIL".
# Source: the vendor's only job example is a running job (status "ACT",
# result "PEND"); the finished values come from no vendor page.
JOB_STATUS_FINISHED = ("FIN",)
JOB_RESULT_OK = ("OK",)
JOB_RESULT_FAILED = ("FAIL",)
# Assumed: the job list of the operational command "show jobs all" holds one
# `job` element per job with the same fields as a single job, and the type of
# a commit job is one of these. Source: the vendor's single-job example shows
# the type "Commit"; the list request appears in no vendor page read.
JOBS_ALL_CMD = "<show><jobs><all></all></jobs></show>"
JOB_TYPES_COMMIT = ("Commit",)

# ---------------------------------------------------------------------------
# V1.7  The HTTP status that accompanies each REST error code.
# ---------------------------------------------------------------------------
# The module classifies on the error code in the body and needs no table of
# statuses. Two status values are used only when an answer carries no code:
# assumed, a request refused for rate uses 429; the vendor documents no rate
# limit and no such answer.
HTTP_STATUS_RATE_LIMITED = 429
# Assumed: an answer of HTTP 401 without a body code is a key the firewall
# no longer accepts, worth one renewal (A.4.2). Source: none for PAN-OS.
HTTP_STATUS_STALE_KEY = 401
# VERIFIED in part on PAN-OS 11.1.15, 2026-10-09: a REST request for a
# resource the role disables was answered with HTTP 403 (fact sheet v2,
# item 5); its body was not recorded. Without a body code, 403 is taken as a
# missing privilege.
HTTP_STATUS_FORBIDDEN = 403
# Assumed: a read by name of something that does not exist is answered with
# the REST error code 5 (classified NOT_FOUND) or with a success that holds
# no entry. Source: the vendor's error table ("Not found. The requested
# entity was not found."); no vendor example shows the answer.

# ---------------------------------------------------------------------------
# V1.8  The item names of the Admin Role profile's REST API tab.
# ---------------------------------------------------------------------------
# Not used by the code. Held here so that docs/admin-role.md and the lab
# confirmation change one place. Assumed names; the vendor's pages list only
# the four categories Objects, Policies, Network and Device.
ADMIN_ROLE_REST_ITEMS = (
    "Objects > Addresses",
    "Objects > Services",
    "Policies > Security Rules",
)
ADMIN_ROLE_XML_FEATURES = ("Commit", "Operational Requests", "Configuration")

# ---------------------------------------------------------------------------
# V1.9  Whether a drop rule ends a connection that is already established.
# ---------------------------------------------------------------------------
# Not known, and not used by the code: A.4.11 gives `capabilities()` no field
# for it. None means "not confirmed"; the lab records the answer.
DROP_ENDS_ESTABLISHED_SESSIONS: Optional[bool] = None

# ---------------------------------------------------------------------------
# V1.10  The characters PAN-OS accepts in a rule name and an object name.
# ---------------------------------------------------------------------------
# Assumed: exactly the documented set (letters, digits, spaces, hyphens and
# underscores), at most 63 characters; a dot is refused until a lab shows it
# is accepted. Source: the vendor's web interface help for address objects
# and security rules. The same help gives the limit of a rule description.
NAME_MAX_LENGTH = 63
NAME_PATTERN = r"^[A-Za-z0-9 _-]+$"
NAME_ALLOWED_CHARACTERS = "letters, digits, spaces, hyphens, underscores"
RULE_DESCRIPTION_MAX_LENGTH = 1024

# ---------------------------------------------------------------------------
# V1.11  The request that returns model, serial number and software version.
# ---------------------------------------------------------------------------
# Assumed: the operational command below answers with a `system` element
# that holds these three child elements. Source: no vendor page read for
# this module shows the request or its answer.
SYSTEM_INFO_CMD = "<show><system><info></info></system></show>"
SYSTEM_INFO_PATH = "./result/system"
SYSTEM_INFO_MODEL = "model"
SYSTEM_INFO_SERIAL = "serial"
SYSTEM_INFO_VERSION = "sw-version"

# ---------------------------------------------------------------------------
# V1.21  Which administrator owns the API key in use.
# ---------------------------------------------------------------------------
# OD-COMMIT-ADMIN: before its first commit in a process the module proves by
# a read that the API key belongs to `commit_admin`, and fails closed (no
# commit, VALIDATION naming V1.21) when the read does not prove it. No vendor
# page names a read that tells who owns a key, and the lab has not answered
# V1.21. The candidate below is the operational command that lists the
# administrators with a session on the firewall. The reasoning: a request
# made with an API key runs as that key's administrator, so the answer should
# list that administrator; the proof holds when the answer lists
# `commit_admin`. Known weakness: if the same administrator is also signed in
# elsewhere, or the command lists every account, the answer proves less than
# ownership; the acceptance suite records what it answers for both lab keys
# (tests/acceptance, V1.21 probe). Replace ADMIN_PROOF_CMD and
# `admin_proof_holds` together once the lab has answered; nothing else in
# the module depends on their form. A user and password needs no such read:
# the key the module obtained with them is that user's key.
ADMIN_PROOF_CMD = "<show><admins></admins></show>"


def admin_proof_query() -> Tuple[Tuple[str, str], ...]:
    """Return the query of the V1.21 candidate read (assumed)."""
    return (("type", "op"), ("cmd", ADMIN_PROOF_CMD))


def admin_proof_holds(root: Any, admin: str) -> bool:
    """Tell whether an answer of the candidate read proves the key's owner.

    `root` is the parsed `response` element. Assumed shape: entries under
    `result/admins`, each with an `admin` child holding the account name.
    """
    names = []
    for entry in root.findall("./result/admins/entry"):
        name = entry.findtext("admin")
        if name is not None:
            names.append(name.strip())
    return admin in names


# ---------------------------------------------------------------------------
# UNNUMBERED  Facts the statement of work lists no verification item for.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# V1.14  The paging of a REST list, and the largest list one answer returns.
# ---------------------------------------------------------------------------
# Assumed: one answer of the documented list call holds the whole list, and
# its `@total-count` states how many entries exist. The module sends no
# paging parameter (none is documented); a list whose entries do not number
# exactly `@total-count` is a partial list and an error (section 1.2). If the
# lab shows that a long list is paged, the paging is added here and in
# `adapter._list_rules`. The ceiling of 10,000 entries (OD-SIZE) applies.
LIST_IS_ONE_ANSWER = True

# The "ip-netmask" key in a create request. Assumed to be accepted on create
# as it is returned on read. Source: the vendor shows the key in a read
# answer only.
ADDRESS_IP_NETMASK_KEY = "ip-netmask"

# ---------------------------------------------------------------------------
# V1.15  The keys of a disabled rule, a negated source and destination, and a
#        schedule.
# ---------------------------------------------------------------------------
# Assumed, in the REST body and in the XML of the running configuration
# alike: a rule that is switched off carries "disabled": "yes"; a rule that
# matches everything except its listed sources (destinations) carries
# "negate-source" ("negate-destination"): "yes"; a rule limited in time
# names a schedule object under "schedule". Absent, or "no", means not
# disabled, not negated, no schedule. Source: none of the vendor's examples
# shows these keys; the names follow the vendor's configuration schema as
# the web interface labels it.
RULE_DISABLED_KEY = "disabled"
RULE_DISABLED_ON = "yes"
RULE_NEGATE_SOURCE_KEY = "negate-source"
RULE_NEGATE_DESTINATION_KEY = "negate-destination"
RULE_NEGATE_ON = "yes"
RULE_SCHEDULE_KEY = "schedule"
# Assumed: these member lists, when a rule does not carry them, mean "any".
# Source: the lab's rule `lab-allow-outbound` in the exported configuration
# has no `source-user`, `category`, `source-hip` or `destination-hip`, and the
# web interface shows "any" for each (device-facts, lab-config.sanitized.xml).
RULE_FIELDS_ANY_WHEN_ABSENT = (
    "source-user",
    "category",
    "source-hip",
    "destination-hip",
)

# A move that changes nothing. Assumed: moving a rule to the place it already
# occupies may be refused with this module-level code. Source: the vendor's
# error table gives code 14 "Operation not possible" with the example of
# moving a rule up when it is already at the top. The module then reads the
# rule order and accepts the refusal only when the rule is where it belongs.
MOVE_NOOP_CAUSE_CODES = (14,)

# ---------------------------------------------------------------------------
# V1.12  The XML API answer to an invalid, an expired and a revoked key.
# ---------------------------------------------------------------------------
# Not recorded on any device. The role refusal ("not authorized for user
# role", HTTP 403) is VERIFIED and lives in classify.py. Assumed, as the
# candidate for the second text of section 1.5: an XML answer of HTTP 403
# whose text holds this fragment is a key the firewall does not accept
# (AUTH_FAILED, renewed once with a user and password). Source: the vendor's
# error table describes 403 as "including invalid key or insufficient admin
# access rights" and gives no text; the fragment is a guess to be replaced
# by the text the lab records. Any other XML 403 is VENDOR_ERROR.
INVALID_KEY_MARKERS = ("invalid credential",)

# The predefined service objects of PAN-OS that the position check resolves
# (protocol and destination ports). Source: the vendor's web interface help
# lists "service-http" (TCP 80 and 8080) and "service-https" (TCP 443) as
# predefined; not re-confirmed on a device. Any other service name counts as
# a possible match (section 1.2).
PREDEFINED_SERVICES: Dict[str, Tuple[str, Tuple[int, ...]]] = {
    "service-http": ("tcp", (80, 8080)),
    "service-https": ("tcp", (443,)),
}

# The number of addresses one FQDN object resolves to. Source: a vendor
# knowledge base article written for PAN-OS 7.1 and higher; not re-confirmed
# for the supported releases.
FQDN_MAX_RESOLVED_ADDRESSES = 32
