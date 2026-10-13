"""Every vendor fact this module rests on that is not settled by the vendor.

Each block below carries a verification item of Part 2 of the statement of
work (section 2.6, V2.1 to V2.11), or UNNUMBERED when Part 2 names none, and
one of two marks:

* DOCUMENTED: the vendor's documentation states it, with the source named in
  `sow/vendor-facts-cisco-management-center.md` (the fact sheet). Not seen on
  a Management Center by this module yet.
* NOT VERIFIED (assumed): the fact sheet marks it NOT VERIFIED, or names no
  source; a best guess with its reason. The acceptance suite
  (`tests/acceptance/`) records what the lab Management Center answers.

No lab run has taken place: nothing here is VERIFIED. No other file of the
module may hard-code one of these values. A lab answer is therefore a change
to this file and to the recorded exchanges, and to nothing else.
`docs/verification-report.md` lists the same items.

Values the vendor's documentation shows plainly (the token headers, the
paths of section 2.3, the rule body keys, the error body shape) are not
assumptions and live next to the code that uses them.
"""

from __future__ import annotations

from typing import Tuple

# ---------------------------------------------------------------------------
# V2.1  The length and characters of an access rule name and an object name.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 3, TZ-215972): an object name is at most 64
# characters, with no space at its start and no semicolon at its end.
# NOT VERIFIED (assumed): the full character set of an object name, and every
# limit of an access rule name (the vendor's schema shows no maxLength; the
# 30-character figure often cited was found in no Cisco source). The module
# accepts the same conservative set for both: letters, digits, dot, hyphen,
# underscore, at most 64 characters. A dot is accepted because the vendor's
# own object example holds one ("Obj_API_100.1.1.1"); a space is refused.
OBJECT_NAME_MAX_LENGTH = 64
RULE_NAME_MAX_LENGTH = 64
NAME_PATTERN = r"^[A-Za-z0-9._-]+$"
NAME_ALLOWED_CHARACTERS = "letters, digits, dots, hyphens, underscores"
# NOT VERIFIED (assumed): the longest comment an access rule accepts. No
# source states one; the module refuses a longer comment (A.6: never cut).
COMMENT_MAX_LENGTH = 1024

# ---------------------------------------------------------------------------
# V2.2  The body of a BLOCK rule with Host, FQDN and port objects.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 4): the keys name, type "AccessRule", action (enum
# with BLOCK), enabled, sourceNetworks / destinationNetworks /
# destinationPorts as {"objects": [{id, name, type}], "literals": [...]},
# logBegin, logEnd, sendEventsToFMC, newComments.
# NOT VERIFIED (assumed): an entry of type "Host" or "FQDN" in a networks
# list (no vendor example shows one; the type strings come from the object
# bodies), and that logBegin with sendEventsToFMC gives a connection event
# for a blocked connection.
RULE_TYPE = "AccessRule"
ACTION_BLOCK = "BLOCK"
ACTION_ALLOW = "ALLOW"
# The actions that let traffic pass a rule (A.2.14 position check). MONITOR
# logs and goes on to the next rule; it decides nothing.
ACTIONS_THAT_PASS = ("ALLOW", "TRUST")
OBJECT_TYPE_HOST = "Host"
OBJECT_TYPE_NETWORK = "Network"
OBJECT_TYPE_FQDN = "FQDN"
LOG_BEGIN = True
LOG_END = False
SEND_EVENTS_TO_FMC = True

# ---------------------------------------------------------------------------
# V2.3  The endpoint and body of a TCP or UDP port object.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): the fact sheet shows only the reference shape
# {"id", "name", "type": "ProtocolPortObject"} inside a rule. The endpoint
# and the body below follow the naming of the other object endpoints.
PORT_OBJECT_PATH = "object/protocolportobjects"
PORT_OBJECT_TYPE = "ProtocolPortObject"
PORT_PROTOCOL_KEY = "protocol"
PORT_PORT_KEY = "port"
PORT_PROTOCOL_VALUES = {"tcp": "TCP", "udp": "UDP"}

# ---------------------------------------------------------------------------
# V2.4  Whether the name filters match exactly, and from which release.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 3): GET object/hosts takes filter=nameOrValue:<v>.
# NOT VERIFIED (assumed): that object/networks, object/fqdns and the port
# objects take the same filter; whether it matches exactly or by substring.
# The module therefore compares every name itself and never takes an empty
# filtered list for proof of absence (M4): a create refused because the name
# exists is CONFLICT. Rules are never found by the name filter: the module
# reads the complete rule list.
OBJECT_NAME_FILTER = "nameOrValue:{name}"

# ---------------------------------------------------------------------------
# V2.5  The answers to a write into a locked policy and to a duplicate name.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): the HTTP status and body of a rule write into a
# policy another user has locked; the module never writes into one: it reads
# the lock state first (policylocks, below) and returns LOCKED.
# NOT VERIFIED (assumed): a duplicate name is HTTP 400 with a description
# holding "already exists"; such an answer to a create is CONFLICT.
DUPLICATE_TEXT_MARKERS = ("already exists", "duplicate")
# NOT VERIFIED (assumed): a delete refused because the object is still used
# is HTTP 400 (or 409) with a description holding one of these; the object
# then stays and the call goes on (A.4.5).
IN_USE_TEXT_MARKERS = ("in use", "being used", "is used", "referenced")
IN_USE_STATUSES = (400, 409)
# NOT VERIFIED (assumed): the policy lock answer (GET policy/operational/
# policylocks) lists entries shaped like the documented POST answer:
# {"policy": {"id": ...}, "status": "LOCKED", "metadata": {"lockedByUser":
# {"name": ...}}}. An entry for the policy with status LOCKED and a user
# other than the module's is LOCKED; an entry whose user cannot be read
# counts as another user's (fail closed).
LOCK_PATH = "policy/operational/policylocks"
LOCK_STATUS_LOCKED = "LOCKED"

# ---------------------------------------------------------------------------
# V2.6  The addresses a device keeps for one FQDN object.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 3, CDFMC-DOCS guidelines): no more than 100 IP
# addresses per FQDN. NOT VERIFIED on an on-premises device, nor the
# re-resolution interval (the poll timer or the entry TTL, a zero TTL raised
# to 60 seconds, per TZ-214698).
FQDN_MAX_RESOLVED_ADDRESSES = 100

# ---------------------------------------------------------------------------
# V2.7  The fields of the pending changes that name the user of each change.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 5): deployabledevices with expanded=true carries
# device {id, name}, version, canBeDeployed, upToDate, isDeploying and
# policyStatusList[] with modifiedUserInfoList[].
# NOT VERIFIED (assumed): each modifiedUserInfoList entry names the user in
# "name". A pending entry with no readable user counts as another user's.
PENDING_POLICY_LIST_KEY = "policyStatusList"
PENDING_USER_LIST_KEY = "modifiedUserInfoList"
PENDING_USER_NAME_KEY = "name"

# ---------------------------------------------------------------------------
# V2.8  The status values of a deployment task.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): the fact sheet names COMPLETED, RUNNING, FAILED,
# PENDING and SUCCESS as summarised by a tool, not as an exact enum. A status
# in neither list is read as still running, so it ends as `activating` at the
# deadline and never as `enforced`.
TASK_STATUS_OK: Tuple[str, ...] = ("SUCCESS", "COMPLETED", "DEPLOYED")
TASK_STATUS_FAILED: Tuple[str, ...] = ("FAILED", "FAILURE", "ERROR")

# ---------------------------------------------------------------------------
# V2.9  Whether selectedPoliciesforDevices is honoured on premises.
# ---------------------------------------------------------------------------
# NOT VERIFIED: the product guide says a REST deployment deploys all changes;
# a cdFMC schema shows the field. The module never sends it: even where it
# works it selects policy types, not users (fact sheet 5).
SELECTIVE_DEPLOYMENT_USED = False

# ---------------------------------------------------------------------------
# V2.10  Whether a second token request ends the first token.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 1): a token lives 30 minutes and can be refreshed
# three times. NOT VERIFIED: whether a second generatetoken for the same
# account ends the first token, and the status of a fourth refresh. The
# module holds one token per account and Management Center, refreshes it
# before this age, and requests a new one after the third refresh.
TOKEN_LIFETIME_SECONDS = 30 * 60
TOKEN_REFRESH_AFTER_SECONDS = 25 * 60
TOKEN_MAX_REFRESHES = 3

# ---------------------------------------------------------------------------
# V2.11  The index of the first rule and insertBefore across sections.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed): the first rule of a policy has metadata.ruleIndex
# 1, and insertBefore=1 puts the rule first in the mandatory section.
FIRST_RULE_INDEX = 1

# ---------------------------------------------------------------------------
# UNNUMBERED  Rate limits.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 2): 300 GET requests a minute from one address on
# 7.6 and later, 120 before; one write at a time on a device; HTTP 429 beyond.
# NOT VERIFIED: a Retry-After header on 429; whether the count covers writes.
# The module counts every request it sends against the lower figure, since
# it does not know the release before its first answer.
REQUESTS_PER_MINUTE = 120
HTTP_STATUS_RATE_LIMITED = 429

# ---------------------------------------------------------------------------
# UNNUMBERED  The status of an expired token, and of a refused permission.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 6): 401 "Invalid Session"; 403 Forbidden on the
# cdFMC reference for an insufficient permission. NOT VERIFIED: the 401
# body text, and that the on-premises Management Center answers 403 the same.
HTTP_STATUS_STALE_TOKEN = 401
HTTP_STATUS_FORBIDDEN = 403

# ---------------------------------------------------------------------------
# UNNUMBERED  Validation answers: 400 versus 422.
# ---------------------------------------------------------------------------
# DOCUMENTED: 422 for a payload over 2,048,000 bytes. NOT VERIFIED whether a
# validation failure is 400 or 422; both are VALIDATION (Part 2, 2.5).
HTTP_STATUSES_VALIDATION = (400, 422)
MAX_REQUEST_BODY_BYTES = 2_048_000

# ---------------------------------------------------------------------------
# UNNUMBERED  Paging.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 2): 25 items a page by default, up to 1,000 with
# limit. NOT VERIFIED: the paging fields; the module reads "paging" with
# "count", "offset", "limit" and "pages", and a list whose items do not add
# up to "count" is a fault (A.4.8), never a short answer.
PAGE_LIMIT = 1000
PAGING_KEY = "paging"
PAGING_COUNT_KEY = "count"

# ---------------------------------------------------------------------------
# UNNUMBERED  The reads of health_check.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed; no endpoint in the fact sheet): the server version
# read and the device record list, with these fields.
SERVER_VERSION_PATH = "/api/fmc_platform/v1/info/serverversion"
SERVER_VERSION_KEY = "serverVersion"
DEVICE_RECORDS_PATH = "devices/devicerecords"
DEVICE_MODEL_KEY = "model"
DEVICE_SERIAL_KEY = "deviceSerialNumber"
DEVICE_VERSION_KEY = "sw_version"

# ---------------------------------------------------------------------------
# UNNUMBERED  The reads of zones and categories.
# ---------------------------------------------------------------------------
# NOT VERIFIED (assumed; no endpoint in the fact sheet): security zones are
# listed at object/securityzones and referenced in a rule as {"id", "name",
# "type": "SecurityZone"}; the categories of a policy are listed under the
# policy at "categories". A zone or category the complete list does not hold
# is NOT_FOUND (Part 2, 2.5), never sent to be refused.
ZONES_PATH = "object/securityzones"
ZONE_TYPE = "SecurityZone"
CATEGORIES_RESOURCE = "categories"

# ---------------------------------------------------------------------------
# UNNUMBERED  Supported releases.
# ---------------------------------------------------------------------------
# NOT VERIFIED from Cisco: the support status of each release (fact sheet
# 8). Part 2 says "7.4 and later", an open-ended set (carry-over F10); the
# module names the releases it is built for and tested against.
SUPPORTED_VERSIONS: Tuple[str, ...] = ("7.4", "7.6", "7.7")

# ---------------------------------------------------------------------------
# UNNUMBERED  Least privilege.
# ---------------------------------------------------------------------------
# DOCUMENTED (fact sheet 7, QSG-70-OBJ): the permission paths below.
# NOT VERIFIED: that this set is the smallest that works on 7.4 and later,
# and what GET policylocks needs. docs/admin-role.md is the candidate role.
ROLE_PERMISSIONS: Tuple[str, ...] = (
    "Object Manager > Modify Object Manager",
    "Policies > Access Control > Access Control Policy > "
    "Modify Access Control Policy",
    "Deploy Configuration to Devices",
    "Modify Devices/Deployment",
)
