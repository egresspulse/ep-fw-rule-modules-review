# Verification report

**Every item below is OPEN.** No lab firewall was available, so nothing here has been confirmed on a device. For each verification item of the statement of work (section 1.6) this report gives the best guess the module was built on, where that guess lives in `src/palo_alto_panos/assumptions.py`, where the guess comes from, and how a lab closes the item. No recorded exchange from a firewall exists yet; the files under `tests/recordings/synthetic/` are hand-written.

"Documented" means a page of the vendor's documentation says it. "Guess" means no vendor page read for this module says it.

| # | Item | Status | Held in `assumptions.py` | Best guess and its source | How a lab closes it |
|---|---|---|---|---|---|
| V1.1 | REST version segment per release | OPEN | `REST_VERSION_PATTERN` | The module never chooses the segment (`vendor_options.rest_version` is required); it only checks the form `v<major>.<minor>`. Documented examples print `v11.0`; one knowledge base article prints `v10.2`. | Read `/restapi-doc` on 11.1, 11.2 and 12.1; record the accepted segment of each; run P1 with it. |
| V1.2 | Keys and values of a drop rule | OPEN | `RULE_ACTION_KEY`, `RULE_ACTION_DROP`, `RULE_ACTION_ALLOW`, `RULE_LOG_END_KEY`, `RULE_LOG_END_ON`, `RULE_DESCRIPTION_KEY`, `RULE_LOG_SETTING_KEY` | `"action": "drop"`, `"log-end": "yes"`, `"description"`, `"log-setting"`. Documented: `"action": "allow"` and `"log-setting"` (Panorama example). Guess: the rest, from section 1.4. | Compare with the security rule schema of `/restapi-doc`; run P1 and check the rule in the web interface and that the traffic is dropped without a reset. |
| V1.3 | REST resource and body of a service object | OPEN | `SERVICE_RESOURCE`, `SERVICE_PROTOCOL_KEY`, `SERVICE_PORT_KEY`, `SERVICE_SOURCE_PORT_KEY`, `service_fields` | `Objects/Services`, body `{"protocol": {"tcp": {"port": "443"}}}`. Guess. | Read the resource list and the service schema of `/restapi-doc`; run P1 (the first `POST` of a service object). |
| V1.4 | Read of a rule from the running configuration | OPEN | `running_rule_query`, `RUNNING_DEVICE_NAME`, `RUNNING_ABSENT_CODES`, `RUNNING_ABSENT_TEXT_MARKERS` | XML API `type=config&action=show&xpath=<rule xpath>`. Documented: "action=show" reads the active configuration. Guess: the xpath of a rule, the answer when the rule is absent, and that the role may send it (see `admin-role.md`). | Stage a rule without committing and send the request: it must not return the rule. Commit and repeat: it must. Record both answers and the answer for a name that never existed. Decide the role question. |
| V1.5 | Answers when another administrator holds a lock | OPEN | `LOCK_TEXT_MARKERS` | A message that contains "commit lock", "config lock" or similar. One knowledge base article quotes the web interface text "Other administrators are holding device-wide commit locks."; the API answers are a guess. REST error code 10 is `LOCKED` by the statement of work. | Run P8: with a config lock and with a commit lock held by a second administrator, record the REST answer to a write and the XML answer to the partial commit; replace the markers by the recorded texts and codes. |
| V1.6 | Job status of a finished commit | OPEN | `JOB_STATUS_FINISHED`, `JOB_RESULT_OK`, `JOB_RESULT_FAILED`, `JOBS_ALL_CMD`, `JOB_TYPES_COMMIT` | Status `FIN`, result `OK` or `FAIL`. Documented: a running job (`ACT`, `PEND`). Guess: the finished values and the job list request. | Record the job answers of a successful commit (P1) and of a failed one (commit a rule that references a deleted object); record `show jobs all` while a commit runs. |
| V1.7 | HTTP status per REST error code | OPEN | `HTTP_STATUS_RATE_LIMITED` | The module classifies on the code in the body and needs no status table. A status is used only for answers without a code (401, 403, 429, 3xx, 5xx). The synthetic recordings use 404 with code 5 and 400 with code 3; guesses. | Record one answer for each REST error code that can be provoked (3, 5, 6, 7, 16) and note its status. |
| V1.8 | Item names of the role's REST API tab | OPEN | `ADMIN_ROLE_REST_ITEMS`, `ADMIN_ROLE_XML_FEATURES` (documentation only) | "Objects > Addresses", "Objects > Services", "Policies > Security Rules". Guess. | Read the names in Device > Admin Roles on the lab firewall; correct `admin-role.md`. |
| V1.9 | Does a drop rule end an established connection | OPEN | `DROP_ENDS_ESTABLISHED_SESSIONS` (None, reported by `capabilities()`) | Not known. | Hold a long connection open from the test workload, apply the block, note whether and when the connection dies. |
| V1.10 | Characters accepted in names | OPEN | `NAME_PATTERN`, `NAME_MAX_LENGTH`, `NAME_ALLOWED_CHARACTERS`, `RULE_DESCRIPTION_MAX_LENGTH` | Documented set (letters, digits, spaces, hyphens, underscores), 63 characters; a rule description of at most 1,024 characters. A dot is refused. (The module writes only the fixed text "EP managed" as an object description, far below the documented 1,023.) | Create an object and a rule with a dot, and with 63 and 64 characters; widen the pattern only for what PAN-OS takes. |
| V1.11 | Request for model, serial, software version | OPEN | `SYSTEM_INFO_CMD`, `SYSTEM_INFO_MODEL`, `SYSTEM_INFO_SERIAL`, `SYSTEM_INFO_VERSION` | `type=op&cmd=<show><system><info></info></system></show>` with child elements `model`, `serial`, `sw-version`. Guess. | Run `health_check` in the lab and record the answer. |

## Assumptions the statement of work lists no item for

Each of these is as unverified as the items above and should get a number.

| Held in `assumptions.py` | Guess | Where it matters | How a lab closes it |
|---|---|---|---|
| `LIST_LIMIT_PARAM`, `LIST_OFFSET_PARAM`, `HEALTH_LIST_PAGE_SIZE` | `limit` and `offset` page a REST list. The vendor's method table documents no paging parameter. | `health_check` (page of one), `list_managed_rules` when an answer is shorter than its stated total | Send the list call with `limit=1`; if it is refused, set `HEALTH_LIST_PAGE_SIZE` to `None` (the health check then sends the documented list call), or put the real parameter names from `/restapi-doc` into the two constants. |
| `ADDRESS_IP_NETMASK_KEY` | `ip-netmask` is accepted on create as it is returned on read | every source object | P1 |
| `RULE_DISABLED_KEY`, `RULE_DISABLED_ON` | a disabled rule carries `"disabled": "yes"` | A.2.5 comparison, `verify_status`, `list_managed_rules` | Disable a rule by hand, read it through REST and from the running configuration |
| `RULE_NEGATE_KEYS`, `RULE_NEGATE_ON` | negated source or destination carry `"negate-source"` / `"negate-destination"`: `"yes"` | A.2.5 comparison | Negate by hand and read |
| `MOVE_NOOP_CAUSE_CODES` | a move that changes nothing may be refused with module code 14 | first rule in an empty rulebase, repeated placement | Move the only rule of a rulebase to the top and record the answer |
| `INVALID_CREDENTIAL_MARKERS` | the XML API names a refused key with "Invalid Credential" | telling `AUTH_FAILED` from `PERMISSION_DENIED` on a 403 | P11: record the XML answer for a revoked key and for a missing privilege |
| read by name of an absent entry (comment under V1.7) | REST error code 5, or a success without an entry | every read before a write | Read a name that does not exist; record |
| list of an empty rulebase (no constant) | a success with `@count` and `@total-count` of 0 | `health_check`, `list_managed_rules` on a fresh firewall | List the rules of an empty virtual system; record |
| answer to a rule that names a missing zone or log profile (no constant) | by section 1.5 it is `VALIDATION` when PAN-OS answers "invalid object", `NOT_FOUND` when it answers "not found" | the class the Rules Engine sees | P4-like test with a missing zone; record |
| `FQDN_MAX_RESOLVED_ADDRESSES` | 32, from a knowledge base article for PAN-OS 7.1 and higher | `capabilities()` | Vendor confirmation for 11.1 and 12.1 |

## What the tests prove today

- The module sends exactly the requests of the synthetic recordings and reads their answers as intended (replay tests).
- Classification, validation, redaction, retry and deadline behave as the statement of work says for the answers the tests construct (unit tests).
- The real transport verifies a certificate against the supplied bundle only, checks the host name, follows no redirect and ignores proxy variables (loopback tests against a local TLS server, not a firewall).

None of that shows that PAN-OS accepts a single request of the module.
