# Statement of work, version 2: change log

Version 2 is `sow/statement-of-work-v2-DRAFT-common-contract-and-palo-alto.md` (2026-10-10). Version 1 is `sow/statement-of-work-common-contract-and-palo-alto.md` (2026-10-09). Only Part A and Part 1 changed. Parts 2, 3 and 4 are in neither file of this repository and are not changed by version 2.

Row counts per source series (counted from the table below):

| Series | Ids | Rows |
|---|---|---|
| Builder findings on the statement of work | F1 to F42 | 42 |
| Builder findings on the build instructions | B1, B2 | 2 |
| Conformance findings | 1 to 21 | 21 |
| Security items | F1 to F5, NV1 to NV3, N1 to N7 (source not in this repository), R4 | 16 |
| Items the verification added (from the owner's verification, not recorded in this repository; reproducible on the pilot code) | M1 to M5 | 5 |
| Client decisions | D1 to D4 | 4 |
| Total | | 90 |

Dispositions: CHANGED (the text of version 2 differs), OPEN DECISION (a block the Client decided on 2026-10-11; see "Decisions on the open questions" below), NO CHANGE (with the reason), BUILD INSTRUCTION (belongs to the instructions for a build, not to the contract).

Totals by disposition: CHANGED 56 (one of them, conformance 2, also carries an open decision), OPEN DECISION 25, NO CHANGE 6, BUILD INSTRUCTION 3 (builder B1 and B2 and conformance 17). Sum 90. The 25 rows marked OPEN DECISION point to 14 of the 16 blocks; OD-LAB is carried by the row of conformance 2 and OD-VERIFY-INPUT by the row of D3.

## One row per source item

| Source id | Statement | Disposition | Where in version 2 |
|---|---|---|---|
| Builder F1 | `list_managed_rules` must never return a short list and has no result object to carry a fault | OPEN DECISION OD-LIST-FAULT | A.4, below the method table |
| Builder F2 | The role of 1.6 may be unable to do the read-back that A.2.6 requires | CHANGED: the read is an operational command, the role is unchanged (decision D1 and its lab result) | 1.2, 1.3, 1.6 (V1.4, V1.8), 1.7 |
| Builder F3 | Clean failure needs requests after the budget that bounded calls forbids | OPEN DECISION OD-UNDO-BUDGET | A.2.8 |
| Builder F4 | The error table reads cause code 7 of another module as "not found" | OPEN DECISION OD-ERRTABLE | 1.5, below the error table |
| Builder F5 | The number 10 means two things at two levels of an error body | OPEN DECISION OD-ERRTABLE | 1.5, below the error table |
| Builder F6 | The XML API answers 403 for an invalid key and for a missing privilege alike | CHANGED: the measured role refusal (HTTP 403, "not authorized for user role") is classed `PERMISSION_DENIED`; the key answer is a new verification item; an unknown 403 is `VENDOR_ERROR` | 1.5 (first point below the table), 1.6 (V1.12) |
| Builder F7 | The sample payload of A.6 uses names with dots that 1.4 refuses | CHANGED: a note under the sample; a dot is `VALIDATION` until V1.10 is answered | A.6, 1.4 |
| Builder F8 | "A page of one" and "paginates" rest on a paging parameter the vendor does not document | CHANGED: "a page of one" removed; a list is complete when the count equals the stated total; paging is a verification item | 1.2 (`health_check`, `list_managed_rules`), 1.6 (V1.14) |
| Builder F9 | The sample counts three reads and omits the create of the service object | CHANGED: four reads; the place of the service create is stated | 1.4 |
| Builder F10 | "All in standard support" omits 12.2 while the tests ask for "the newest 12.x" | CHANGED: the three supported releases stay; 12.2 is named as not supported; the tests run on the newest 12.1 | 1.1, 1.6 |
| Builder F11 | The fact sheet's derived role omits service objects, which the statement of work has | CHANGED: the three REST item names are stated as verified | 1.6; fact sheet version 2, item 8 |
| Builder F12 | The default commit administrator cannot be learned from an API key | OPEN DECISION OD-COMMIT-ADMIN | 1.2 |
| Builder F13 | `AuthResult`, `HealthResult`, `Capabilities` and `ManagedRule` are never defined | CHANGED: defined field by field; the pilot's `credential_kinds`, `placement_modes`, `drop_ends_established_sessions`, `credential_kind` and `software_supported` are not part of the common contract, and `fqdn_max_resolved_addresses` is a PAN-OS addition (1.5) | A.4.11 |
| Builder F14 | `verify_status` must return source, destination and action and the result has no field for them | CHANGED: the result gains `observed` | A.7, A.4.6 |
| Builder F15 | Methods without a payload have no `request_id` | CHANGED: the context gains an optional `request_id` | A.5 |
| Builder F16 | `remove_provider_block` needs two rule names and gets one identifier | OPEN DECISION OD-PROVIDER-ID | A.4, below the method table |
| Builder F17 | `activating` needs the job list, which is no endpoint and no verification item | CHANGED: the job list is an endpoint and a verification item | 1.2 (`verify_status`), 1.3, 1.6 (V1.18) |
| Builder F18 | A commit request with no answer is not specified | OPEN DECISION OD-COMMIT-UNKNOWN | 1.3 |
| Builder F19 | "Budget spent first: state activating" does not say whether the call succeeded | CHANGED: `succeeded: false`, `TIMEOUT`, `retryable: true`, state `activating` | 1.3 |
| Builder F20 | "Deletes what it staged" is written for a create; a failed removal leaves deletions staged | OPEN DECISION OD-REMOVE-UNDO | 1.5 (Locks) |
| Builder F21 | Nothing says what happens to exempt-source objects a changed list drops, or to the pass rule of an empty list | CHANGED: both are deleted | A.4.7 |
| Builder F22 | The format of the lifetime note in the comment is not given | NO CHANGE: classed as a matter of wording (no source document for that class is in this repository) | - |
| Builder F23 | The field names of `user_password` and `token` credentials are not given | CHANGED: named; `token` is `VALIDATION` on PAN-OS | A.5, 1.3 |
| Builder F24 | Unknown fields of a payload: accepted or refused | CHANGED: refused with `VALIDATION` | A.6 |
| Builder F25 | Nobody had confirmed that the device speaks TLS 1.3; the pilot build added an option for 1.2 | OPEN DECISION OD-TLS; the device fact is recorded | A.2.12; 1.6 (V1.20) |
| Builder F26 | Nothing says which addresses the host of `mgmt_url` may have | OPEN DECISION OD-ADDR | A.2.13 |
| Builder F27 | `health_check` cannot prove write and commit privileges without writing | CHANGED: it proves what a read can prove; the vendor part names the rest | A.4.3, 1.2 (`health_check`) |
| Builder F28 | An object may also be used by a rule or group outside the managed prefix | CHANGED: such an object stays; a refused delete of an object in use is not a failure | A.4.5, 1.2 (`remove_block_rule`), 1.6 (P5) |
| Builder F29 | "Every rule on the firewall": the REST API serves the candidate configuration | CHANGED: the vendor part states which configuration the list reads | A.4.8, 1.2 (`list_managed_rules`) |
| Builder F30 | A missing zone is `NOT_FOUND` in A.7 and `VALIDATION` by the vendor's published answer | CHANGED: a verification item and a rule not to guess; the table itself is unchanged | 1.5 (second point below the table), 1.6 (V1.13) |
| Builder F31 | No verification item covers paging, a disabled rule, an empty read, an empty list, an idle move, the job list | CHANGED: new items | 1.6 (V1.14 to V1.18); V1.19 has no source finding and is derived from decision D3 |
| Builder F32 | A rule that is only staged returns success when the call repeats with `activate: true` | CHANGED (decision D4) | A.2.5, A.6 (`activate`), 1.2 (step 5), 1.6 (P2) |
| Builder F33 | "Already present" compares source, destination and action only | CHANGED (decision D3) | A.2.14, 1.2 (Match on PAN-OS) |
| Builder F34 | A disabled rule in the running configuration fits no state | CHANGED (decision D3): `CONFLICT` with `observed` | A.4.6 |
| Builder F35 | "And" or "or" in the rows of the error table; rows overlap | OPEN DECISION OD-ERRTABLE | 1.5, below the error table |
| Builder F36 | The host mask is stated for the source only | CHANGED: also for an `ip` destination; a `cidr` as given; values compared by meaning | A.6, 1.2 (object model), 1.4 |
| Builder F37 | The fixed description text of the sample objects is not in the mapping table | NO CHANGE: classed as a matter of wording (no source document for that class is in this repository) | - |
| Builder F38 | A log line that closes a call has no HTTP request to report | NO CHANGE: classed as a matter of wording (no source document for that class is in this repository) | - |
| Builder F39 | With an API key `authenticate` has nothing to obtain | CHANGED: no request, `verified: false` | A.4.2, A.4.11, 1.2 (`authenticate`) |
| Builder F40 | `PYTHON.md` is said to hold a non-ASCII character (the file in this repository is ASCII only), holds a typing error and names `isort` | NO CHANGE: `PYTHON.md` is an attachment that this revision does not touch; the Client corrects it; the tools of the A.3 gates are unchanged and `isort` is not one of them | - |
| Builder F41 | Test-only dependencies were not declared or pinned | CHANGED: declared, with pinned versions, in a requirements file | A.3 |
| Builder F42 | The vendor's curl examples in the fact sheet have unbalanced quotes | NO CHANGE to the quoted examples, which stay as extracted; request forms that worked on the device are added | Fact sheet version 2, "Measured on the lab device" |
| Builder B1 | The scanner gate scanned no file because the folder was untracked | BUILD INSTRUCTION, not contract | - |
| Builder B2 | The required XML parser trips the security linter | BUILD INSTRUCTION, not contract | - |
| Conformance 1 | The P9 test cannot pass: its injected fault is retried away and the call succeeds | CHANGED: the fault must hold for every attempt; a successful call fails the test | 1.6 (P9), A.9 (opening rule) |
| Conformance 2 | No integration test has run; only synthetic recordings exist | CHANGED: a skipped test is a failed test; a synthetic exchange is not evidence. Also OPEN DECISION OD-LAB | A.9.2, A.9.3, A.10 |
| Conformance 3 | A staged rule is not committed by a later call with `activate: true` | CHANGED (decision D4) | A.2.5, 1.6 (P2) |
| Conformance 4 | A call outlasts its deadline | OPEN DECISION OD-DEADLINE | A.2.11 |
| Conformance 5 | A failed removal leaves its deletions staged | OPEN DECISION OD-REMOVE-UNDO | 1.5 (Locks) |
| Conformance 6 | The read-back needs an XML API privilege the role lacks | CHANGED (decision D1 and its lab result) | 1.3, 1.6 (V1.4) |
| Conformance 7 | The flake8 gate fails on 18 lines of the test code (16 E501, 2 E203); the source code passes | CHANGED: the gates cover the test code; the delivery carries the tool configuration | A.3 |
| Conformance 8 | The P13 test compares name sets only | CHANGED: the comparison covers the whole content | A.9.4, 1.6 (P13) |
| Conformance 9 | The P8 test looks for staged objects in the running configuration | CHANGED: proved in the candidate configuration | 1.6 (P8, P4) |
| Conformance 10 | The P10, P11 and P12 tests check less than their criteria | CHANGED: third source probed before the change; one key request shown; time measured; one class only | 1.6 (P10, P11, P12) |
| Conformance 11 | REST code 7 "Unauthorized" becomes `PERMISSION_DENIED` with no renewal | CHANGED: a verification item; the table itself is unchanged | 1.5 (third point below the table), 1.6 (V1.12) |
| Conformance 12 | `commit_admin` is required with an API key and never checked against the key's owner | OPEN DECISION OD-COMMIT-ADMIN | 1.2 |
| Conformance 13 | `activate()` reports `enforced` without any read | OPEN DECISION OD-ACTIVATE | A.4, below the method table |
| Conformance 14 | `list_managed_rules` raises for a transient fault | OPEN DECISION OD-LIST-FAULT | A.4, below the method table |
| Conformance 15 | `verify_status` returns a failed `CONFLICT` for a disabled rule; no state fits | CHANGED (decision D3): that answer is now the rule | A.4.6 |
| Conformance 16 | A missing zone or log profile is probably `VALIDATION`, not `NOT_FOUND` | CHANGED: a verification item and a rule not to guess | 1.5, 1.6 (V1.13) |
| Conformance 17 | Unverified status mappings sit outside the module's one file of assumptions | BUILD INSTRUCTION, not contract | - |
| Conformance 18 | The test of `close()` passes when `close()` does nothing | CHANGED: a test must fail when its behavior is absent; a criterion for `close()` | A.9 (opening rule), 1.6 (P11) |
| Conformance 19 | The position of an existing pass rule is never checked | CHANGED (decision D3) | A.4.7, A.2.14, 1.2 (`apply_provider_block`) |
| Conformance 20 | The teardown of the integration tests removes every managed rule on the lab firewall | CHANGED: the tests remove only what the same run created | A.9.2 |
| Conformance 21 | Small deviations from the forms of `PYTHON.md`; two keys beyond the tables | NO CHANGE: the forms are already ruled by A.3; the key `request_id` is handled under builder F15 and the key for the TLS floor under OD-TLS | - |
| Security F1 | A slow answer holds a call far past its deadline (rated medium) | OPEN DECISION OD-DEADLINE | A.2.11 |
| Security F2 | An option of the context lowers the TLS floor to 1.2 | OPEN DECISION OD-TLS | A.2.12 |
| Security F3 | Numeric edge values of the input raise out of public methods | CHANGED: the one allowed exception is named; every other bad value is `VALIDATION` | A.7 |
| Security F4 | A key echoed in an answer survives redaction in part | CHANGED: the redaction test must cover a cut text and the escaped forms | A.8 |
| Security F5 | An answer costs many times its size in memory | OPEN DECISION OD-SIZE | A.2.13 |
| Security NV1 | `mgmt_url` may name any address, loopback included | OPEN DECISION OD-ADDR | A.2.13 |
| Security NV2 | `commit_admin` may name another administrator | OPEN DECISION OD-COMMIT-ADMIN; the device side is a verification item | 1.2, 1.6 (V1.21) |
| Security NV3 | The read-back may need a broad privilege | CHANGED (decision D1 and its lab result): it does not need the `config` privilege; the narrow role still reads the whole running configuration, password hashes included, as 1.7 states | 1.3, 1.6 (V1.4), 1.7 |
| Security R4 | A rejected candidate: the review found that a document type declaration cannot reach the parser (the guard held for the cases it tried); the next row is a case outside them | OPEN DECISION OD-XML | 1.5 (XML answers) |
| Security N1 (source not in this repository) | An answer in UTF-16 without a byte-order mark passes the check and its entities are expanded | OPEN DECISION OD-XML | 1.5 (XML answers) |
| Security N2 (source not in this repository) | An answer with a very long integer raises out of every method and skips the undo | CHANGED: an unreadable answer is `VENDOR_ERROR`, returned after the undo steps | A.7 |
| Security N3 (source not in this repository) | An API key with a line break at its end ends in an exception that prints the key | CHANGED: `VALIDATION` by A.7; the redaction test covers that form and exception texts | A.7, A.8 |
| Security N4 (source not in this repository) | A host name that cannot be encoded raises out of every network method | CHANGED: `VALIDATION` by A.7 | A.7 |
| Security N5 (source not in this repository) | Text from the answer is returned with no length limit | OPEN DECISION OD-SIZE | A.2.13 |
| Security N6 (source not in this repository) | A key inside an XML element with an attribute is not redacted in a debug line | CHANGED: the redaction test covers that form | A.8 |
| Security N7 (source not in this repository) | "Already present" compares less than the rule blocks with | CHANGED (decision D3) | A.2.14, 1.2 (Match on PAN-OS) |
| M1 (from the owner's verification, not recorded in this repository; reproducible on the pilot code) | The commit succeeds, the read-back is refused, and the call reports failure with the block in force | CHANGED (decision D2): state `in_force_unproven`; `health_check` sends the same read | A.2.6, A.7, A.4.3, 1.5 (Read-back failure), 1.6 (P14) |
| M2 (from the owner's verification, not recorded in this repository; reproducible on the pilot code) | A rule narrowed to one zone and one application reads as enforced | CHANGED (decision D3) | A.2.14, 1.2 (Match on PAN-OS), 1.6 (P3) |
| M3 (from the owner's verification, not recorded in this repository; reproducible on the pilot code) | A rule moved below an allow rule reads as enforced | CHANGED (decision D3) | A.2.14, 1.2 (Match on PAN-OS), 1.6 (P3) |
| M4 (from the owner's verification, not recorded in this repository; reproducible on the pilot code) | Any answer with no entry reads as "not in force", so a wrong path would confirm every removal | CHANGED: absence is proved by the read of the parent node | A.4.6, 1.3 (Proof of absence), 1.6 (P5) |
| M5 (from the owner's verification, not recorded in this repository; reproducible on the pilot code) | A failed batch commit leaves the batch staged | OPEN DECISION OD-BATCH | A.4, below the method table; 1.5 (Commit failure) |
| D1 | Lab first, then decide: the read-back privilege of the PAN-OS role | CHANGED with the lab result: operational command with an xpath; role stays at Commit and Operational Requests; what the role can read is stated | 1.2, 1.3, 1.6 (role, V1.4, V1.8), 1.7 |
| D2 | Report "in force, unproven" | CHANGED: state `in_force_unproven`; its use after a removal (A.7, 1.5) is a drafting proposal beyond D2 | A.2.6, A.7, A.4.3, activation table of A.4, 1.5, 1.6 (P14) |
| D3 | Content and position | CHANGED. The decision also raised one question that is not decided: OD-VERIFY-INPUT | A.2.5, A.2.14, A.4.4, A.4.6, A.4.7, A.7 (`CONFLICT`), 1.2, 1.6 (P3) |
| D4 | Commit it in that call | CHANGED | A.2.5, A.6 (`activate`), 1.2 (step 5), 1.6 (P2) |

## Carry-over for Parts 2 to 4

The same class of defect as something fixed in Part 1. Named here and not fixed; Parts 2 to 4 are rebuilt later.

Cisco (Part 2):

- 2.2 `apply_block_rule` and `verify_status`: no comparison of content and position (decision D3); `verify_status` reports `enforced` from the name and the deployment state alone.
- 2.2 steps 6 and 7, 2.5 "Deployment request": no state for a deployment that succeeded with the read-back not completed (decision D2); `health_check` does not send the read that the read-back uses.
- 2.2 and 2.6 (C2): a staged rule met again with `activate: true` is not covered (decision D4); C2 demands "no deployment" without that case.
- 2.2 `remove_block_rule`: "objects no other managed rule uses" (builder F28); a failed deployment leaves the deletion staged (builder F20).
- 2.2 and 2.5: no rule for a budget that runs out while the deployment task runs (builder F19), nor for a deployment request that gets no answer (builder F18).
- 2.2 `apply_provider_block`: the position of an existing pass rule is not checked (conformance 19).
- 2.4 sample: names with dots (builder F7, against V2.1); the port object `EP-svc-tcp-443` is referenced and its create is not shown (builder F9).
- 2.5 Idempotency: an empty result of a filter that is not documented as exact is taken for "absent" (M4).
- 2.5 error table: classes by HTTP status alone (403, 404), with no rule for a missing zone against a refused request (builder F6, F30, F35).
- 2.6 role document: "candidates", untested, against the reads the module needs (builder F2).
- 2.6 acceptance: C8 "no write" and C4 "nothing left behind" without a stated proof (conformance 9); C9 injected fault (conformance 1); C10 "as P10" (conformance 10); C11 without the evidence of the renewals (conformance 10); C12 "within the deadline" not measured (conformance 10); C13 names only (conformance 8); C7 failed batch (M5).
- 2.1 "7.4 and later" with tests on "the newest release": an open-ended supported set (builder F10).
- 2.7 "The Builder provides the lab" (OD-LAB).

Fortinet (Part 3):

- 3.2 `verify_status`: `enforced` when a policy of that name exists and is enabled, with no comparison of content or position; a disabled policy is reported as `absent`, which decision D3 makes `CONFLICT` (also F6 of 3.6).
- 3.2 step 5: "compare every field" has no position; `apply_provider_block` does not check the position of an existing accept policy (conformance 19).
- 3.2 `remove_block_rule`: "no other managed policy uses" (builder F28); 3.5 error table sends error -23 (entry is used) on a delete to `VENDOR_ERROR`, where Part 1 now leaves the object without a failure.
- 3.2 `health_check`: does not send the read that the read-back uses (decision D2); 3.2 has no state for a write that succeeded with the read-back not completed.
- 3.3 "List policies": no paging and no test of completeness (builder F8).
- 3.3 "Find a policy by name" with `filter=name==`: an empty result is taken for "absent" before V3.3 is answered (M4).
- 3.4 sample: names with dots (builder F7; no verification item covers the characters of a name); the custom service is referenced and its create is not shown (builder F9); the host mask form is stated in the sample only (builder F36).
- 3.5 error table: HTTP statuses and error numbers joined in one row with no rule for which decides (builder F35).
- 3.6 profile document: a "candidate", untested (builder F2).
- 3.6 acceptance: F4 and F8 without a stated proof of "removed again" and "untouched" (conformance 9); F9 injected fault (conformance 1); F10 "as P10" (conformance 10); F12 "within the deadline" not measured (conformance 10); F13 names only (conformance 8).
- 3.7 "The Builder provides the lab" (OD-LAB).

Check Point (Part 4):

- 4.2 `apply_block_rule` and `verify_status`: no comparison of content and position (decision D3); `verify_status` reports from the name and the installation state alone.
- 4.2 step 7, 4.5 "Installation result": no state for an installation that succeeded with the read-back not completed (decision D2); `health_check` signs in read-only and does not send the read that the read-back uses.
- 4.2 and 4.6 (K2): a published, not installed rule met again with `activate: true` is not covered (decision D4).
- 4.2 `activate`: nothing says what it reads back (OD-ACTIVATE); K7 failed batch (M5).
- 4.2 `apply_provider_block`: the position of an existing accept rule is not checked (conformance 19).
- 4.2 and 4.5: no rule for a budget that runs out while a publish or installation task runs (builder F19), nor for a publish or installation request that gets no answer (builder F18).
- 4.3 "Find a rule by name" with a filter and `limit: 50`: an empty or cut result is taken for "absent" (M4, builder F8).
- 4.4 sample: names with dots (builder F7, against V4.1); the service object is referenced and its create is not shown (builder F9).
- 4.5 "Installation result" and "Locks": a removal that fails after the publish leaves the deletion published and not installed (builder F20).
- 4.6 profile document: "candidates", untested (builder F2).
- 4.6 acceptance: K4 and K8 without a stated proof (conformance 9); no clean-failure criterion with an injected fault at all (conformance 1); K10 "as P10" (conformance 10); K12 "within the deadline" not measured (conformance 10); K13 names only (conformance 8).
- 4.7 "The Builder provides the lab" (OD-LAB).

All three parts: the open decisions of Part A apply to them as they stand (deadline, addresses, TLS, answer size, list fault, provider block identifier, `activate()`, failed batch, the input of `verify_status`). Each part also needs its own statement of how the module decides that a rule above allows the same traffic (A.2.14), of the proof of absence (A.4.6), of which configuration the list reads (A.4.8) and of the privileges a read cannot prove (A.4.3).

## Decisions on the open questions

16 blocks, decided by the Client on 2026-10-11 in this order. In version 2 each block now reads `DECIDED` where it stands.

| Order | Id | Question in short | Decided | Where |
|---|---|---|---|---|
| 1 | OD-DEADLINE | Is the deadline a hard bound on the whole call | (a) hard bound; deadline set at integration, default 30 s, not in the context | A.2.11 |
| 2 | OD-VERIFY-INPUT | What does `verify_status` compare the content against, having a rule name only | (a) the method takes the rule payload | A.4, below the method table |
| 3 | OD-LIST-FAULT | How does `list_managed_rules` report a fault | (a) a result object (`ListResult`) | A.4, below the method table |
| 4 | OD-PROVIDER-ID | How does `remove_provider_block` learn the pass rule's name | (b) two parameters | A.4, below the method table |
| 5 | OD-ACTIVATE | What must `activate()` read back | (a) list the managed rules and read each one back | A.4, below the method table |
| 6 | OD-COMMIT-ADMIN | How is the commit administrator known and checked | (a) required or equal to the user name, and proved against the firewall | 1.2 |
| 7 | OD-REMOVE-UNDO | What happens to staged deletions when a removal fails | retry with incremental backoff inside the deadline, then restore the rule at its position and the objects | 1.5 |
| 8 | OD-ERRTABLE | How is an error body read when its codes disagree | (a) the top-level code decides | 1.5 |
| 9 | OD-COMMIT-UNKNOWN | What after a commit request with no answer | no repeat, no undo, retryable fault with `retry_after_seconds` (default 900); the Client's platform stores and settles it | 1.3 |
| 10 | OD-UNDO-BUDGET | What when the budget runs out before the undo is done | (a) a reserved share of the budget (default 20 percent), leftovers named | A.2.8 |
| 11 | OD-BATCH | Who removes a batch whose commit failed | (a) the module names the staged rules; the Rules Engine acts | A.4, below the method table |
| 12 | OD-ADDR | Which addresses may `mgmt_url` resolve to | (a) resolve once, refuse by rule and allow-list, connect to that address | A.2.13 |
| 13 | OD-TLS | Which TLS versions may be negotiated | (a) TLS 1.3 only, no option | A.2.12 |
| 14 | OD-SIZE | A ceiling on answer size and on returned text | (a) fixed ceilings: 4 MiB per answer, 10,000 list entries, 1,024 characters per returned string | A.2.13 |
| 15 | OD-XML | Which encodings of an XML answer are accepted | (a) UTF-8 only | 1.5 |
| 16 | OD-LAB | Whose lab run is required for acceptance | (a) both labs, as version 1 says | A.10 |
| 17 | OD-COMMIT-BLOCKED | What when the device refuses the module's scoped activation because of other administrators' uncommitted changes | `blocked_commit_policy`: `undo_and_retry` (default), `keep_staged`, `full_commit_with_consent` only with `blocked_commit_consent: true`; decided 2026-10-12 | A.2.7, A.7, 1.2, 1.5 |

## Changes of 2026-10-13: the lab facts of 2026-10-11 and OD-COMMIT-BLOCKED

These rows are not counted in the totals above, which cover the sources of version 2 as first drafted. Facts F1 to F5 are the measurements on the PAN-OS 11.1.15 lab firewall of 2026-10-11 (sandbox account), recorded in `sow/vendor-facts-palo-alto-pan-os-v2.md`.

| Change | Source | Where in version 2 |
|---|---|---|
| Document status and the list of changes name the lab facts and the 17th decision | This round | Header |
| OD-COMMIT-BLOCKED added as a DECIDED rule, vendor-neutral: class `BLOCKED_BY_OTHER_ADMIN`, the three policies, consent required for an activation that includes others' changes | Client decision of 2026-10-12; fact F4 | A.2.7 |
| Result field `committed_for_others` added to the sample and defined | OD-COMMIT-BLOCKED | A.7 |
| Error class `BLOCKED_BY_OTHER_ADMIN` added to the class table, `retryable: true` | OD-COMMIT-BLOCKED | A.7, error classes |
| Activation table, PAN-OS row: others' changes only under OD-COMMIT-BLOCKED with consent | OD-COMMIT-BLOCKED | A.4, "Activation step per vendor" |
| `vendor_options` gains `blocked_commit_policy` and `blocked_commit_consent` | OD-COMMIT-BLOCKED | 1.2 |
| V1.21 proof: the `self`-marked entry of `show admins`, type "XML API" | Fact F1 | 1.2, OD-COMMIT-ADMIN |
| The full commit request added to the endpoint table, consent only | OD-COMMIT-BLOCKED | 1.3, endpoints |
| Wait after a restart: "API Key Certificate Not Configured" until the boot auto-commit finishes; a caller waits for a keyed `success` | Fact F2 | 1.3, "Sessions after a restart" |
| Commit scope: the full commit allowed only under OD-COMMIT-BLOCKED with consent | OD-COMMIT-BLOCKED | 1.5, "Commit scope" |
| The code 13 refusal with its device text, its parse and the policy per method | Fact F4 | 1.5, "Commit blocked by another administrator" |
| Lock listing needs `<vsys>`; the device text without it | Fact F3 | 1.5, "Locks" |
| Error table row: XML code 13 with the blocked text is `BLOCKED_BY_OTHER_ADMIN` | Fact F4 | 1.5, error classification |
| V1.21 marked VERIFIED for the owner of the key; the partial commit for another administrator stays open | Fact F1 | 1.6, V1.21 |
| P8 rewritten: the default policy fails cleanly and names the administrator; `keep_staged` stays staged, then enforced | Fact F4, OD-COMMIT-BLOCKED | 1.6, P8 |
| Decision table gains row 17, OD-COMMIT-BLOCKED | Client decision of 2026-10-12 | This file, "Decisions on the open questions" |

## Changes of 2026-10-13: consent covers all pending changes (round-3 findings S7 and C2 part B)

Decided by the owner on 2026-10-13. These rows are not counted in the totals above.

| Change | Source | Where in version 2 |
|---|---|---|
| OD-COMMIT-BLOCKED, `full_commit_with_consent`: the consent covers every pending change on the device; `committed_for_others` names the administrators the device named in its refusal; the result carries `may_include_unlisted: true` | Owner decision on round-3 findings S7 and C2 part B (`reviews/round-3-review.md`) | A.2.7 |
| Result field `may_include_unlisted` added to the sample and defined; the definition of `committed_for_others` restated as the administrators the device named | Same | A.7 |
