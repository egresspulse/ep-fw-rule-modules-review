# Verification report

Status of each verification item of the statement of work version 2 (section 1.6, V1.1 to V1.21), as the device facts of 2026-10-09 (`device-facts/palo-alto-lab-2026-10-09/`, PAN-OS 11.1.15 on VM-Series) and the fact sheet version 2 leave it. The values live in `src/palo_alto_panos/assumptions.py`, one block per item, with the same marks:

- **VERIFIED**: seen on the lab firewall on 2026-10-09 (11.1.15 only; 11.2 and 12.1 stay open).
- **CONTRADICTED**: the pilot assumed it and the device showed otherwise; the module was changed.
- **NOT VERIFIED**: a best guess with its source; the acceptance suite records what the device answers.

No recorded exchange from a firewall exists in this repository yet. The files under `tests/recordings/synthetic/` are generated from the fake firewall (`tests/synthetic.py`) and marked `SYNTHETIC`. The acceptance suite writes `tests/recordings/lab/<run id>/`, marked "RECEIVED FROM A FIREWALL", when it runs.

| # | Item | Status | In `assumptions.py` | What is known | How the acceptance suite closes it |
|---|---|---|---|---|---|
| V1.1 | REST version segment | VERIFIED for 11.1 (`/restapi/v11.1/` answers); open for 11.2, 12.1 | `REST_VERSION_PATTERN` | The module never guesses: `vendor_options.rest_version` is required | Every scenario uses `PANOS_LAB_REST_VERSION` (default `v11.1`) |
| V1.2 | JSON keys and values of a drop rule | NOT VERIFIED | `RULE_ACTION_*`, `RULE_LOG_END_*`, `RULE_DESCRIPTION_KEY`, `RULE_LOG_SETTING_KEY` | `action` and `log-end` appear in the XML of the lab's allow rule; `drop` and `description` in no vendor example | Scenario 1 writes the rule and reads it back (`observed.action == "drop"`) |
| V1.3 | REST resource and body of a service object | NOT VERIFIED (the role item `objects/services` is VERIFIED) | `SERVICE_RESOURCE`, `service_fields` | Guess: `Objects/Services`, `{"protocol": {"tcp": {"port": "443"}}}` | Scenario 1 creates one; scenario 4 deletes it |
| V1.4 | Read of a rule from the running configuration | VERIFIED: `type=op`, `show config running` with an xpath without `/config/`, device `localhost.localdomain`. CONTRADICTED: the pilot's `type=config&action=show` (HTTP 403 under the role) | `OP_RUNNING_READ`, `rules_node_xpath`, `running_rule_query`, `NO_SUCH_NODE_TEXT`; `XML_API_FIELDS_IN_QUERY` (where the fields travel: NOT VERIFIED) | A missing rule and a wrong path both answer "No such node" with no code (VERIFIED); the pilot's absent codes 7 and 13 were CONTRADICTED; absence is proved by the rulebase node read | Every read-back; scenario 4 (absent after removal); P6. NOT VERIFIED: the same read for one address or service object (`object_node_xpath`, conformance C1), used by every read-back and `verify_status`; scenario 1 exercises it |
| V1.5 | Answers when another administrator holds a lock | NOT VERIFIED | `LOCK_TEXT_MARKERS` | One knowledge base text for the web interface | Scenario 7 takes a config lock and a commit lock with the wide key and records the answers |
| V1.6 | Job fields of a finished commit | NOT VERIFIED (no commit was sent in the lab) | `JOB_STATUS_FINISHED`, `JOB_RESULT_OK`, `JOB_RESULT_FAILED` | Vendor example of a running job only | Every commit of the suite |
| V1.7 | HTTP status of each REST error code | NOT VERIFIED; in part: a REST request for a disabled item is HTTP 403 (body not recorded) | `HTTP_STATUS_RATE_LIMITED`, `HTTP_STATUS_STALE_KEY`, `HTTP_STATUS_FORBIDDEN` | The module classifies on the body code; statuses only for answers without one | P11 (a key that is not valid), scenario 9, scenario 3 |
| V1.8 | Item names of the role | VERIFIED: REST `objects/addresses`, `objects/services`, `policies/security-rules`; XML `commit`, `op` (config not needed) | `ADMIN_ROLE_REST_ITEMS`, `ADMIN_ROLE_XML_ITEMS` | See `docs/admin-role.md` | (documentation) |
| V1.9 | Does a drop rule end an established connection | NOT VERIFIED | `DROP_ENDS_ESTABLISHED_SESSIONS` (None) | Not used by the code | Not in the suite: it needs a workload with a long connection |
| V1.10 | Characters accepted in names | NOT VERIFIED | `NAME_PATTERN`, `NAME_MAX_LENGTH`, `RULE_DESCRIPTION_MAX_LENGTH` | Documented set; a dot is refused | The suite's names use letters, digits and hyphens only |
| V1.11 | Model, serial, software version | VERIFIED in part: the system information command answers `success` under the role (2274 bytes); field names NOT VERIFIED | `SYSTEM_INFO_*` | Guess: `model`, `serial`, `sw-version` under `result/system` | `test_health_check` records the three values in `notes.json` |
| V1.12 | Answer to an invalid, expired, revoked key | NOT VERIFIED (the role refusal "not authorized for user role" is VERIFIED) | `INVALID_KEY_MARKERS` | Guess: "invalid credential" | P11 records the answer to a key that is not valid |
| V1.13 | Answer for a rule naming a missing zone or log profile | NOT VERIFIED | (none: the table of 1.5 is followed) | Vendor example: REST code 3, cause 12 (`VALIDATION`) | Scenario 9 records the class in `notes.json` |
| V1.14 | Paging of a REST list | NOT VERIFIED | `LIST_IS_ONE_ANSWER` | One answer, complete when its entries number `@total-count`; no paging parameter is sent | Scenario 6 |
| V1.15 | Keys of a disabled rule, negations, schedule | NOT VERIFIED | `RULE_DISABLED_*`, `RULE_NEGATE_*`, `RULE_SCHEDULE_KEY`, `RULE_FIELDS_ANY_WHEN_ABSENT`, `RULE_TYPE_*`, `RULE_ICMP_UNREACHABLE_*` (C5); `translate.NARROWING_KEYS` (device, IMSI, IMEI, network slice, target; R2-C2) | Names follow the configuration schema | Scenario 3 (the narrowed copy is read through the same view) |
| V1.16 | Read by name that finds nothing; empty rulebase; rulebase node | NOT VERIFIED (the lab notes state the node read lists the rule names; not among the measured requests) | `RULES_NODE_PATH`; the REST read by name answered code 5 (comment under V1.7) | "No such node" on the node is a fault, never absence | Scenarios 4 and 6, P6 |
| V1.17 | Move that changes nothing | NOT VERIFIED | `MOVE_NOOP_CAUSE_CODES` | Vendor table: code 14 | Scenario 1 moves a rule to the top of a rulebase whose top it may already hold |
| V1.18 | Job list command and its fields | NOT VERIFIED | `JOBS_ALL_CMD`, `JOB_TYPES_COMMIT` | Used only to tell `activating` from `staged` | Scenario 5 (`verify_status` of a staged rule is not in the suite; the unit tests cover it) |
| V1.19 | Order of the rules | VERIFIED in part: `show running security-policy` answers `success` under the role; its form was not observed. NOT VERIFIED: the REST list is in rulebase order | `REST_LIST_IN_RULEBASE_ORDER` | The module takes the order in force from the rulebase node read (`docs/sow-findings.md`, B1) | Scenarios 1, 3 and P4 read the order in force |
| V1.20 | TLS 1.3 on the management interface | VERIFIED for 11.1.15 with TLS 1.3 as minimum and maximum; open for 11.2, 12.1 and for a firewall without a profile | (transport: `TLS_VERSION`) | The module speaks TLS 1.3 only (OD-TLS) | Every request; P12 checks a wrong CA is `TLS` |
| V1.21 | Which administrator owns the key; partial commit naming another administrator | NOT VERIFIED | `ADMIN_PROOF_CMD`, `ADMIN_PROOF_SESSION_TYPE_TAG`, `ADMIN_PROOF_API_SESSION`, `admin_proof_query`, `admin_proof_holds` | Candidate: `<show><admins></admins></show>`; the proof holds only when it lists `commit_admin` and every session listed for that name has the type API (a missing type fails it, S-N2) | The V1.21 probe records the answer for both keys in `notes.json`: names, session types and the fields of each entry, no key; it is the first bench test and FAILS when the candidate proof does not hold for the narrow key (every commit would be VALIDATION). Second half: `test_v121_commit_for_another` has the wide key stage one EP-ACCEPT object and the narrow key send a partial commit naming the wide account, and records whether PAN-OS refuses it, the job result and the job's user. A further candidate: `test_v121_job_user` records the `user` field of the job of `<validate><full></full></validate>` sent with the narrow key |

## Unnumbered assumptions

| In `assumptions.py` | Status | Guess |
|---|---|---|
| `ADDRESS_IP_NETMASK_KEY` | NOT VERIFIED | `ip-netmask` is accepted on create as returned on read (scenario 1 closes it) |
| `PREDEFINED_SERVICES` | NOT VERIFIED | `service-http` is TCP 80 and 8080, `service-https` TCP 443 (for the position check only) |
| `FQDN_MAX_RESOLVED_ADDRESSES` | NOT VERIFIED | 32, from a knowledge base article for 7.1 and later |

## What the tests prove today, and what they do not

- The unit and replay tests (and `tests/unit/test_scenarios_offline.py`, which runs every acceptance scenario against the fake firewall) prove that the module sends what it means to send and reads the answers it was built for, on a model of PAN-OS.
- The loopback tests prove the transport's TLS 1.3 floor, CA pinning, host-name check, deadline on slow handshakes and reads, and address policy against a local TLS server.
- None of that shows that PAN-OS accepts a single write of the module. That is what the acceptance suite is for; until it has run, every NOT VERIFIED item above stays open.
