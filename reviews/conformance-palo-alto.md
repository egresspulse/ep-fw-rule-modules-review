# Conformance review: palo_alto_panos against the statement of work

Scope: `palo_alto_panos/src/` and `palo_alto_panos/tests/` at commit 3e1c6b0,
judged against `sow/statement-of-work-common-contract-and-palo-alto.md`
(Part A and Part 1), `sow/PYTHON.md` and `sow/vendor-facts-palo-alto-pan-os.md`.
Only code, tests and command output were used as evidence. The module's
README and `docs/` were treated as claims and not relied on.

Line numbers below refer to the files as they are at commit 3e1c6b0.

## 1. Counts

| Category | Items | MET | PARTLY MET | NOT MET |
|---|---|---|---|---|
| A. Design rules A.2.1 to A.2.13 | 13 | 8 | 5 | 0 |
| B. Interface methods of A.4 | 12 | 6 | 6 | 0 |
| C. Error classes of A.7 | 14 | 12 | 2 | 0 |
| D. Activation requirement of Part 1 | 9 | 8 | 1 | 0 |
| E. Acceptance criteria P1 to P13 (test design) | 13 | 7 | 5 | 1 |
| F. Verification items V1.1 to V1.11 (isolation) | 11 | 10 | 1 | 0 |
| G. A.3 and PYTHON.md | 10 | 6 | 3 | 1 |
| H. Tests and evidence of A.9 | 5 | 1 | 2 | 2 |

E scores the design of each integration test only. No integration test has
ever run against a firewall and no lab recording exists, so no acceptance
criterion has been shown to pass (see finding 2).

### A. Design rules

| Rule | Score | Source | Reason |
|---|---|---|---|
| A.2.1 Independent plug-in | MET | src/palo_alto_panos/*.py | Every import is the standard library or the package itself (AST scan of src, no other import found). |
| A.2.2 One block is one rule | MET | translate.py:533-552 | `plan_block` builds one rule from the payload's own source, destination and service objects; no group, no shared rule. |
| A.2.3 Names from the Rules Engine | MET | translate.py:208-227 | `check_name` returns the name unchanged or raises `ValidationFailure`; nothing is shortened or rewritten. |
| A.2.4 Managed prefix | MET | translate.py:217, translate.py:966-990 | Every name must start with the prefix; object deletion is filtered by the prefix; only the partial commit of the module's administrator is sent. |
| A.2.5 Query before write | MET | adapter.py:287-294 | Rule and all objects are read before any write; a matching rule returns `already_present` with no write (replay test proves no write). |
| A.2.6 Read back after activation | PARTLY MET | adapter.py:411-423 | `apply_*` and `remove_*` read the running configuration after the job, but `activate()` returns state `enforced` without reading anything back (finding 13). |
| A.2.7 A person always wins | PARTLY MET | assumptions.py:168-175, translate.py:347 | No lock request exists in src; but lock detection rests on guessed message text (V1.5) and `commit_admin` is never checked against the key's owner (finding 12). |
| A.2.8 Clean failure | PARTLY MET | adapter.py:1111-1152 | Apply paths undo their writes; a removal that fails after its deletes leaves the deletions staged (finding 5). |
| A.2.9 No hidden lifetime | MET | translate.py:469-487 | `ttl_seconds` is only appended to the description; no code acts on it. |
| A.2.10 Stateless between calls | MET | adapter.py:192-194 | Only an in-memory key dictionary; no file or environment access in src (grep for `open(`, `os.environ`, `getenv` found none). |
| A.2.11 Bounded calls | PARTLY MET | transport.py:458, transport.py:236-241 | Demonstrated: a call with a 2 s budget returned after 3.01 s (finding 4). |
| A.2.12 Secrets and TLS | MET | transport.py:156-180, redact.py | Verification is always on against `ca_pem` only; loopback tests show wrong CA and wrong host name refused; redaction by value and by name is tested. |
| A.2.13 Transport hardening | MET | transport.py:211-221 | Hand-built opener with no redirect and no proxy handler; loopback tests show a 302 is returned unfollowed and environment proxies are ignored. |

### B. Interface methods

All twelve signatures match the `FirewallAdapter` Protocol: `mypy --strict`
accepted `adapter: FirewallAdapter = PaloAltoPanosAdapter()` (exit 0).

| Method | Score | Source | Reason |
|---|---|---|---|
| capabilities | MET | adapter.py:200-216 | Static, no network; carries every field A.4.1 lists plus `fqdn_max_resolved_addresses`. |
| authenticate | MET | adapter.py:218-225, 596-616 | Keygen for user_password; an API key is accepted unsent and reported `verified: false`. |
| refresh_session | MET | adapter.py:227-234 | Repeats keygen; with an API key returns `AUTH_FAILED` as section 1.3 requires. |
| health_check | MET | adapter.py:236-268 | One REST list with a page of one and the system information request; no write. |
| apply_block_rule | PARTLY MET | adapter.py:289-294, 1073-1093 | A rule already staged is returned `staged` and never committed even when the payload says `activate: true` (finding 3). |
| remove_block_rule | PARTLY MET | adapter.py:307-321, 1111-1152 | Success path meets A.4.5; failure after the deletes leaves staged deletions (finding 5). |
| verify_status | PARTLY MET | adapter.py:336-341 | A disabled rule in force is returned as a failed `CONFLICT`, outside the four states of A.4.6 (finding 15); read-back depends on a privilege the SOW role omits (finding 6). |
| list_managed_rules | PARTLY MET | adapter.py:373-376, contract.py:292-302 | Every failure, transient ones included, is raised as `IncompleteListError`; A.7 forbids raising a transient fault (finding 14). |
| apply_provider_block | PARTLY MET | adapter.py:1154-1195 | Same staged-but-not-committed path as apply_block_rule (adapter.py:1191-1192); an existing pass rule's position is never checked (finding 19). |
| remove_provider_block | PARTLY MET | adapter.py:399-409 | Shares `_remove_rules`, so finding 5 applies. |
| activate | MET | adapter.py:411-423 | One partial commit, one job; "no changes to commit" is success. |
| close | MET | adapter.py:427-438 | Sends nothing (PAN-OS has no key logout), drops held keys, safe twice. |

### C. Error classes

| Class | Score | Source | Reason |
|---|---|---|---|
| AUTH_FAILED | MET | classify.py:204-205, 288-292 | REST 16, XML 16 and 22, keygen refusal; renewal once (adapter.py:696-707); retryable false. See finding 11 for REST code 7. |
| PERMISSION_DENIED | MET | classify.py:61, 295-302 | REST 7 and XML 403; retryable false. |
| VALIDATION | MET | classify.py:208-214 | REST 3 with causes 12, 17, 18 and every payload or context refusal; retryable false. |
| CONFLICT | MET | classify.py:212-213, adapter.py:815-816 | REST 6, cause 8, and the module's own comparisons; retryable false. |
| NOT_FOUND | PARTLY MET | classify.py:59, 72, 75; adapter.py:902-911 | Missing anchor is checked before writes; a missing zone or log profile is not checked and would most likely surface as VALIDATION (finding 16, HYPOTHESIS). |
| LOCKED | PARTLY MET | classify.py:206-207, 293-294 | REST 10 is mapped; every other lock refusal is recognised only by guessed text (assumptions.py:168-175). Retryable true. |
| RATE_LIMITED | MET | classify.py:174-175 | HTTP 429 without a body code; retryable true; the vendor documents no rate answer. |
| QUOTA_EXCEEDED | MET | classify.py:62 | REST 8; retryable false. |
| TIMEOUT | MET | classify.py:58, 88-93 | REST 4, socket timeout, budget spent; retryable true. |
| UNREACHABLE | MET | transport.py:196-199 | Refused, DNS failure, reset; retryable true; loopback test shows a closed port. |
| TLS | MET | transport.py:185-193 | Verification and handshake failures; retryable false; loopback tests. |
| ACTIVATION_FAILED | MET | adapter.py:1047-1050 | Job finished with FAIL; undo runs; retryable true. |
| ACTIVATION_BLOCKED | MET | (never produced) | Correct for PAN-OS: the partial commit activates only the module's own changes (A.4 table). |
| VENDOR_ERROR | MET | contract.py:59-67 | Retryable only for 5xx; 3xx and unknown answers are not retryable. |

### D. Activation requirement of Part 1

| Item | Score | Source | Reason |
|---|---|---|---|
| Objects and rules over REST | MET | translate.py:663-793 | All object and rule requests are `/restapi/<ver>/...`. |
| Partial commit for one administrator over XML | PARTLY MET | xmlapi.py:136-150, translate.py:347, adapter.py:890-900 | The command is right; with an API key the SOW default ("the account that owns the key") is not implemented and `commit_admin` is required and unchecked (finding 12). |
| Job polling | MET | adapter.py:1025-1057 | Polls `<show><jobs><id>` every 2 s until finished or the budget ends. |
| Budget spent while the job runs | MET | adapter.py:1054-1056 | State `activating` with `activation_id`; nothing undone. |
| "No changes to commit" is success | MET | xmlapi.py:185-187 | Recognised and treated as success. |
| Read-back after the commit | MET | adapter.py:1095-1109 | Reads the running configuration and compares; see finding 6 for the privilege it needs. |
| Never a full or forced commit | MET | xmlapi.py:136-150 | `commit_request` is the only commit builder; grep of src finds no `<commit></commit>`, `force` or `commit-all`. |
| Never a lock | MET | xmlapi.py (all builders) | No request in src takes, removes or overrides a lock. |
| Commit failure removes the call's staging | MET | adapter.py:1047-1050 | `keep_staged = False` then the undo runs (replay test `apply_block_rule_commit_failed.json`). |

### E. Acceptance criteria

| Criterion | Score | Integration test | Would it prove the criterion on a real firewall? | What unit and replay tests already prove |
|---|---|---|---|---|
| P1 Apply | MET | test_acceptance.py:80 | Yes, given working lab commands. | Request order, commit, job poll and read-back before `enforced` (replay apply_block_rule.json). |
| P2 Idempotent | MET | test_acceptance.py:93 | Yes: asserts no write and no commit. | Reads only (replay idempotent). |
| P3 Conflict | MET | test_acceptance.py:108 | Yes. | CONFLICT with no write (replay conflict). |
| P4 Placement | MET | test_acceptance.py:119 | Yes; asserts no write for a missing anchor. | `where=top`, `where=before&dst=`, NOT_FOUND before any write. |
| P5 Remove | MET | test_acceptance.py:148 | Yes. | Delete order, shared object kept, second removal writes nothing. |
| P6 Verify and list | MET | test_acceptance.py:165 | Yes. | Enforced, staged, absent states; paging and partial list error. |
| P7 Staged batch | MET | test_acceptance.py:182 | Yes. | One commit, one job (replay activate.json). |
| P8 Person not disturbed | PARTLY MET | test_acceptance.py:205 | Not fully: the staged-object check reads the running configuration (finding 9). | LOCKED, partial commit only, undo sent (replay locked). |
| P9 Clean failure | NOT MET | test_acceptance.py:237 | No: the injected fault is retried by the transport and the call succeeds (finding 1, demonstrated). | Undo after a refused rule create (replay clean_failure). |
| P10 Provider block | PARTLY MET | test_acceptance.py:260 | No third source is probed (finding 10). | One PUT, no write to the deny rule. |
| P11 Authentication | PARTLY MET | test_acceptance.py:287 | The renewal attempt is not observed; an API key cannot be renewed (finding 10). | User/password: one renewal then AUTH_FAILED (replay auth_expired_key). |
| P12 Transport | PARTLY MET | test_acceptance.py:310 | Accepts TIMEOUT for an unreachable address and does not time the call (finding 10). | Loopback TLS, redirect, proxy, closed port; secrets not logged. |
| P13 Scope | PARTLY MET | test_acceptance.py:327 | Compares only the set of `name=` attributes; a change inside an unmanaged entry is invisible (finding 8). | Prefix filter on deletes (unit test). |

### F. Verification items

Search method: grep of every src file except assumptions.py for the assumed
literals (`drop`, `allow`, `log-end`, `log-setting`, `Objects/Services`,
`localhost`, `FIN`, `OK`, `FAIL`, `limit`, `offset`, `ip-netmask`,
`disabled`, `negate-*`, `sw-version`, `show><system`, `<jobs><all`, 63,
1024, 429, 14). Only documented values (envelope keys, member lists,
`<show><jobs><id>`) and SOW tables were found outside assumptions.py.

| Item | Score | Source | Reason |
|---|---|---|---|
| V1.1 | MET | assumptions.py:74 | Pattern only; `rest_version` is required. |
| V1.2 | MET | assumptions.py:84-90 | Used via `assumptions.` in translate.py:729-734. |
| V1.3 | MET | assumptions.py:99-109 | Used via translate.py:466, 636. |
| V1.4 | MET | assumptions.py:126-158 | Used via xmlapi.py:170-172, 249-284. |
| V1.5 | MET | assumptions.py:168-175 | Used via classify.py:156-159. |
| V1.6 | MET | assumptions.py:183-191 | Used via classify.py:310-322, xmlapi.py:159-161. |
| V1.7 | PARTLY MET | classify.py:170-173 | 401 to AUTH_FAILED and 403 to PERMISSION_DENIED for an answer without a code are unverified status mappings held in classify.py, not in assumptions.py (finding 17). |
| V1.8 | MET | assumptions.py:212-217 | Not used by code. |
| V1.9 | MET | assumptions.py:223 | Reported as `None` by capabilities. |
| V1.10 | MET | assumptions.py:232-235 | Used via translate.py:77, 219-226. |
| V1.11 | MET | assumptions.py:243-247 | Used via xmlapi.py:164-167, 237-246. |

### G. A.3 and PYTHON.md

| Item | Score | Source | Reason |
|---|---|---|---|
| Standard library only at run time | MET | src | AST scan: no import outside the standard library and the package. |
| `urllib`, no vendor SDK, every request visible | MET | transport.py, translate.py, xmlapi.py | Each request is an `HttpRequest` with method, path, query and body. |
| Translation in pure functions | MET | translate.py, classify.py | No I/O in either module. |
| Type hints in `typing` forms | PARTLY MET | translate.py:491 | `frozenset[str]` instead of `FrozenSet[str]`; everything else uses `typing` forms; mypy strict passes. |
| Docstrings (PEP 257) and a comment per function | PARTLY MET | adapter.py:132, 245, 282, 315, 333, 366, 389, 402, 418, 600, 661, 671, 691, 945, 959; contract.py:300; translate.py:100; transport.py:211, 288 | Nested functions and several `__init__` methods have no docstring. |
| Line length 88 | PARTLY MET | tests/unit (16 lines, listed in finding 7) | src passes flake8; 16 lines in tests are over 88. |
| `mypy --strict` | MET | gate output | Exit 0. |
| `ruff`, `black --check` | MET | gate output | Exit 0 for both. |
| `flake8` | NOT MET | gate output | Exit 1: 18 findings in tests (16 E501, 2 E203). |
| No suppressed deprecation warning | MET | gate output | `pytest -W error` passes; no `filterwarnings` in src. |

### H. Tests and evidence of A.9

| Item | Score | Source | Reason |
|---|---|---|---|
| A.9.1 Unit tests, coverage of translation and classification >= 90 % | MET | coverage output | translate.py 99 %, classify.py 99 %, total 99 % with branches. |
| A.9.2 Integration tests, one command | PARTLY MET | tests/integration/test_acceptance.py | 13 tests exist and are selected by `pytest -m integration`; never run; P9 cannot pass. |
| A.9.3 Recorded exchanges from the lab | NOT MET | tests/recordings/ | Only `synthetic/` exists; no `lab/` folder. |
| A.9.4 Before-and-after configuration exports and comparison | NOT MET | repository | No export files; P13 compares name sets in memory only. |
| A.9.5 Least-privilege account and PERMISSION_DENIED test | PARTLY MET | test_acceptance.py:287 | A test exists but never ran; the module's own read-back needs a privilege outside the SOW role (finding 6). |

## 2. Gate results

Environment: Python 3.14.6 (installed with `uv python install 3.14`; the
system Python was 3.11), venv at `../venv`, tools installed from
`requirements-dev.txt` (pip exit 0, all pinned versions present). `openssl`
is present (OpenSSL 3.0.13); 0 tests were skipped because of it (the 8
loopback tests in `test_wire_loopback.py` ran and passed).

| Command | Exit | Last lines |
|---|---|---|
| `pytest -W error -q` | 0 | `500 passed, 13 deselected in 5.89s` |
| `pytest -W error -q --cov --cov-branch --cov-report=term-missing` | 0 | `TOTAL 1870 7 582 7 99%` / `500 passed, 13 deselected in 5.87s` |
| `mypy --strict src` | 0 | `Success: no issues found in 9 source files` |
| `ruff check .` | 0 | `All checks passed!` |
| `black --check -l 88 .` | 0 | `All done!` / `21 files would be left unchanged.` |
| `flake8 --max-line-length 88 src tests` | 1 | `tests/unit/test_xmlapi.py:21:89: E501 line too long (90 > 88 characters)` / `tests/unit/test_xmlapi.py:99:89: E501 line too long (89 > 88 characters)` (18 lines in all; `flake8 src` alone exits 0) |
| `bandit -r src --severity-level medium` | 0 | `Medium: 0` / `High: 0` (one Low: B405 import of xml.etree at xmlapi.py:24) |
| `semgrep scan --config auto ...` | 2 | NOT RUN: `requests.exceptions.ProxyError: HTTPSConnectionPool(host='semgrep.dev', port=443) ... Tunnel connection failed: 403 Forbidden`. The rule set could not be downloaded in this environment. This gate is not passed and not failed. |
| `pytest -q -m integration -rs` (extra) | 0 | `13 skipped, 500 deselected` (reason: no lab firewall) |

Coverage per file: adapter.py 99 %, assumptions.py 100 %, classify.py 99 %,
contract.py 99 %, redact.py 100 %, translate.py 99 %, transport.py 99 %,
xmlapi.py 100 %.

## 3. Findings, most serious first

### Finding 1: the P9 integration test cannot pass; its fault is retried away

- CLAIM: The fault the P9 test injects is a `WireFailure` with `sent=False`. The transport retries any request that provably never left, so the second copy reaches the firewall, the rule is created and the call succeeds. The test then fails on `assert not result.succeeded`, and the clean-failure path is never exercised on a real firewall.
- EVIDENCE: lab.py:117 `outcome = WireFailure("unreachable", "fault injected by the test", False)` and lab.py:116 clears the trigger after one use; transport.py:359 `return (not outcome.sent) or request.retry_ambiguous`. A simulation that copies the injection logic over scripted answers printed:
  `INJECTED POST /restapi/v11.1/Policies/SecurityRules?...` then `sent POST /restapi/v11.1/Policies/SecurityRules?...` then `sent POST .../SecurityRules:move?...&where=top` and `succeeded: True state: staged error: None`, `created_objects: ['EP-src-10-0-1-10', 'EP-dst-blocked-a-lab-example', 'EP-svc-tcp-443']`.
- SOURCE: tests/integration/lab.py:113-119; tests/integration/test_acceptance.py:237-257; src/palo_alto_panos/transport.py:349-362
- CAVEAT: Shown with a scripted wire, not on a firewall. A real firewall would answer the second POST; that is the point.
- CONFIDENCE: high
- SEVERITY: blocker (P9 cannot pass, so the module cannot be accepted under A.10 with this suite)
- FIX: Inject a fault the transport does not retry, for example a REST answer `{"code":3,...}` with a 400 status, or a failure that persists for every attempt of that request; and assert the DELETE requests and the absence of the objects in the candidate configuration.

### Finding 2: no lab evidence exists for any acceptance criterion

- CLAIM: The integration tests have never run, no lab recording exists, and there is no before-and-after configuration export or verification report answer from a lab. A.9.2 to A.9.5 and the 1.6 deliverables are not delivered.
- EVIDENCE: `pytest -q -m integration -rs` gave `13 skipped, 500 deselected` with reason `no lab firewall: set PANOS_LAB_URL ...`; `ls tests/recordings` lists only `synthetic`; tests/integration/test_acceptance.py:4 says "They have never been run"; tests/unit/test_assumptions.py checks every recording carries `"marker": "SYNTHETIC"`.
- SOURCE: palo_alto_panos/tests/recordings/; tests/integration/test_acceptance.py:1-11
- CAVEAT: None of the eleven verification items can be closed without a lab.
- CONFIDENCE: high
- SEVERITY: blocker (for acceptance; not a defect of the code)
- FIX: Run the suite on PAN-OS 11.1 and the newest 12.x, keep `tests/recordings/lab/`, store the configuration exports, and replace the synthetic recordings and `assumptions.py` values with what the lab shows.

### Finding 3: a staged rule is never committed by a later call that asks for activation

- CLAIM: When the rule already exists in the candidate configuration with the same content but is not in force, `apply_block_rule` with `activate: true` returns `succeeded: true`, `state: staged`, `already_present: true` and sends no commit. A.6 says `activate: true` means "run the activation step in this call". Combined with section 1.3 (a job still running at the end of the budget leaves the changes staged) this means: if that job later fails, the rule and its objects stay in the candidate configuration, every retry of the same payload returns `staged` success, and the half-finished block waits for anyone's next commit, which section 1.5 sets out to prevent.
- EVIDENCE: Simulation output: requests `GET rule`, three `GET object`, `POST /api/?type=config&action=show...`, `POST /api/?type=op&cmd=<show><jobs><all>...` and then `succeeded True state staged already_present True`. The unit test asserts this behaviour on purpose: test_adapter_rules.py:441 `test_rule_already_staged_is_reported_staged_and_not_committed`.
- SOURCE: src/palo_alto_panos/adapter.py:289-294, 1073-1093 (and 1191-1192 for the provider block)
- CAVEAT: The SOW does not spell out this case; A.2.5 says "nothing is written", and a commit is arguably not a write. The finding rests on A.6 `activate` and on 1.5.
- CONFIDENCE: high
- SEVERITY: should-fix
- FIX: When the rule matches but is not in force and `activate` is true, run the partial commit and the read-back (a commit is not a configuration write), or return a failed result that tells the caller to call `activate()`.

### Finding 4: a call can run past its deadline budget

- CLAIM: Each attempt hands the whole remaining budget to the socket as a per-operation timeout. Connect, TLS handshake and the wait for the answer header are each bounded separately, so one request can take several times the remaining budget. A.2.11 requires the method to return before the budget expires.
- EVIDENCE: Loopback TLS server that waits 1.5 s before the handshake and 1.5 s before the answer; `verify_status` with `deadline_seconds: 2` printed `deadline_seconds=2 elapsed=3.01` and `{"succeeded": false, "state": "failed", "error_class": "TIMEOUT"}`. transport.py:458 `outcome = self._wire.send(url, request.method, all_headers, body, remaining)`; `_read_bounded` (transport.py:265-282) checks the clock only between body chunks.
- SOURCE: src/palo_alto_panos/transport.py:236-241, 265-282, 458
- CAVEAT: The unit test test_adapter_rules.py:297 uses a scripted wire and cannot see this. Name resolution of `mgmt_url` is not bounded by a socket timeout at all; that part is HYPOTHESIS (not tested).
- CONFIDENCE: high
- SEVERITY: should-fix
- FIX: Track an absolute end time inside the wire: set the socket timeout to the time left before each blocking step (connect, handshake, header read), or run the exchange on a socket whose timeout is refreshed from the deadline; resolve the host name with a bounded step or require an address.

### Finding 5: a failed removal leaves its deletions staged

- CLAIM: `remove_block_rule` and `remove_provider_block` register no undo for their deletes. When the commit is refused (for example by a commit lock) or a later step fails, the deletions of the rule and its objects stay in the candidate configuration. Section 1.5 (Locks) says the module deletes what it staged in that call; A.2.8 says it discards its own staged changes; P8 says nothing of the call remains staged. The next partial commit of the module (for example an `activate()` for another batch) or a commit by another person then removes the block.
- EVIDENCE: Simulation with a commit lock answer: requests `GET rule`, `GET rules`, `DELETE rule`, three `DELETE object`, `POST /api/?type=commit&action=partial...`, result `succeeded False error LOCKED retryable True state failed`, detail `commit: Other administrators are holding device-wide commit locks.` with no "not undone" note. adapter.py:1118-1120: "An undo is not possible for a deletion; a failed removal is finished by calling the method again."
- SOURCE: src/palo_alto_panos/adapter.py:1111-1152
- CAVEAT: A retried removal does converge (the rule is then read from the running configuration). The apply paths already restore deleted entries by `POST` of the entry as read (adapter.py:1228-1231), so an undo is possible.
- CONFIDENCE: high
- SEVERITY: should-fix
- FIX: Register an undo for each delete (re-create the entry as read, then move the rule back to its old place), or at least report the staged deletions in `error_detail`.

### Finding 6: the read-back and verify_status need a privilege the SOW role does not grant

- CLAIM: The running configuration is read with the XML API request `type=config&action=show`. The Admin Role of section 1.6 enables only Commit and Operational Requests on the XML API. The module's own constant lists a third feature, `Configuration`. If PAN-OS enforces the role as described, every `enforced` read-back and every `verify_status` fails with `PERMISSION_DENIED` under the SOW role.
- EVIDENCE: assumptions.py:139 `return (("type", "config"), ("action", "show"), ("xpath", xpath))`; assumptions.py:123-125 "the administrator role needs the XML API feature "Configuration", which the statement of work does not grant"; assumptions.py:217 `ADMIN_ROLE_XML_FEATURES = ("Commit", "Operational Requests", "Configuration")`.
- SOURCE: src/palo_alto_panos/assumptions.py:115-140, 217; src/palo_alto_panos/xmlapi.py:170-172; src/palo_alto_panos/adapter.py:819-829
- CAVEAT: HYPOTHESIS that PAN-OS refuses `type=config` without that feature; not checked on a firewall. V1.4 is open.
- CONFIDENCE: medium
- SEVERITY: should-fix (needs a decision on the SOW role)
- FIX: Decide in the SOW: add the Configuration feature to the role, or confirm in the lab an operational command that shows the running rulebase, and record the answer under V1.4 and V1.8.

### Finding 7: the flake8 gate fails

- CLAIM: The gate `flake8 --max-line-length 88 src tests` exits 1. A.3 requires the code to pass flake8 at 88 characters; PYTHON.md requires lines of at most 88 characters.
- EVIDENCE: 18 lines, for example `tests/unit/test_adapter_rules.py:1255:89: E501 line too long (108 > 88 characters)` and `tests/support.py:174:43: E203 whitespace before ':'`. `flake8 --max-line-length 88 src` exits 0.
- SOURCE: tests/support.py:174, 315; tests/unit/test_adapter_rules.py:50, 60, 418, 457, 458, 460, 724, 801, 914, 1146, 1152, 1247, 1255; tests/unit/test_transport.py:264; tests/unit/test_xmlapi.py:21, 99
- CAVEAT: black and ruff pass, because black does not split long string literals and ruff's default rule set has no E501.
- CONFIDENCE: high
- SEVERITY: should-fix
- FIX: Split the long string literals; configure flake8 to ignore E203 (the black-compatible setting) or rewrite the two slices.

### Finding 8: the P13 scope test cannot see a change inside an unmanaged entry

- CLAIM: P13 and A.9.4 require a comparison showing changes only under names with the managed prefix. The test compares only the set of `name="..."` attributes before and after. A changed member list, action or position of an existing non-managed rule leaves that set unchanged and passes. No export is stored as evidence.
- EVIDENCE: lab.py:87 `return set(re.findall(r'name="([^"]*)"', exported.stdout))`; test_acceptance.py:337 `assert all(name.startswith(PREFIX) for name in before ^ after)`.
- SOURCE: tests/integration/lab.py:83-87; tests/integration/test_acceptance.py:327-337
- CAVEAT: none.
- CONFIDENCE: high
- SEVERITY: should-fix
- FIX: Save both exports to files, remove every subtree whose name carries the prefix, and require the remainders to be identical; keep the files as A.9.4 evidence.

### Finding 9: the P8 test checks for staged objects in the running configuration

- CLAIM: P8 requires that nothing of the call remains staged. The test checks the source object with `export_names()`, whose command prints the running configuration, where a staged object can never appear. Only the rule is checked in the candidate configuration (through `verify_status`).
- EVIDENCE: lab.py:29 `PANOS_LAB_EXPORT_CMD command that prints the running configuration`; test_acceptance.py:231-234 `names = export_names()` then `... ["source"]["object_name"] not in names`.
- SOURCE: tests/integration/test_acceptance.py:205-234; tests/integration/lab.py:29
- CAVEAT: none.
- CONFIDENCE: high
- SEVERITY: should-fix
- FIX: Read the candidate configuration (for example a REST `GET` of each object by name) after the LOCKED result.

### Finding 10: the P10, P11 and P12 tests check less than their criteria

- CLAIM: P10 requires that a third source does not reach the destination; the test probes only the two exempt sources. P11 requires one renewal attempt and then `AUTH_FAILED`; the test uses an API key, which the module cannot renew, and does not look at the exchanges. P12 requires `UNREACHABLE` within the deadline; the test also accepts `TIMEOUT` and measures no time.
- EVIDENCE: test_acceptance.py:267-273 (two exempt sources, then `reaches(source_a ...)`, `reaches(source_b ...)` only); test_acceptance.py:292-297 (`credentials={"kind": "api_key", ...}`, only `error_class` asserted); test_acceptance.py:319 `assert nowhere.error_class in ("UNREACHABLE", "TIMEOUT")`.
- SOURCE: tests/integration/test_acceptance.py:260-325
- CAVEAT: The replay test `auth_expired_key.json` shows one renewal for a user/password session, on synthetic data.
- CONFIDENCE: high
- SEVERITY: should-fix
- FIX: Add a third workload to P10; in P11 use a user/password session whose key is expired by the lab and count the keygen requests; in P12 use an address that refuses connections (or a closed port) and assert the elapsed time is below the budget.

### Finding 11: a revoked key answered with REST code 7 becomes PERMISSION_DENIED with no renewal

- CLAIM: The vendor fact sheet quotes a knowledge base answer for an unauthorized request as REST code 7 with message "Unauthorized" and a `panui_auth` cause. The module maps REST 7 to `PERMISSION_DENIED`, which does not trigger the renewal of A.4.2. If PAN-OS answers an expired or revoked key this way, P11 ("one renewal attempt and then AUTH_FAILED") fails.
- EVIDENCE: vendor-facts-palo-alto-pan-os.md:215 `{"code":7,"message":"Unauthorized","details":[...{"code":5,"module":"panui_auth","description":"Unauthorized"}]}`; simulation with that answer and a user/password context: requests `POST /api/?type=keygen`, `GET .../SecurityRules...`, result `error PERMISSION_DENIED retryable False` (no second keygen). test_adapter_rules.py:712 asserts no renewal on REST 7.
- SOURCE: src/palo_alto_panos/classify.py:61, 202-222
- CAVEAT: HYPOTHESIS that the supported releases answer a dead key this way; the module follows the SOW table of 1.5, which maps REST 7 to PERMISSION_DENIED.
- CONFIDENCE: medium
- SEVERITY: should-fix (raise with the Client; confirm in the lab)
- FIX: Treat REST 7 with a `panui_auth` cause or the message "Unauthorized" as a stale key (renew once), and add the case to V1.7.

### Finding 12: with an API key the commit administrator is required and never checked

- CLAIM: Section 1.2 gives `commit_admin` the default "the account that owns the key". With `credentials.kind = api_key` the module has no default and refuses the call with VALIDATION; when the option is given, the name is used in the partial commit without any check that it is the key's own account. A wrong name would commit another administrator's pending changes (A.2.7), or commit nothing.
- EVIDENCE: translate.py:347 `commit_admin = options.get("commit_admin", username)` (username is None for an API key); adapter.py:897-900 `raise ValidationFailure("vendor_options.commit_admin is required with an API key")`; xmlapi.py:144-150 puts the name into `<admin><member>`.
- SOURCE: src/palo_alto_panos/translate.py:347-351; src/palo_alto_panos/adapter.py:890-900, 1005-1012
- CAVEAT: HYPOTHESIS whether PAN-OS lets one administrator partial-commit another administrator's changes; not checked. The unit test test_adapter_rules.py:415 notes that a wrong `commit_admin` commits nothing and is undone.
- CONFIDENCE: medium
- SEVERITY: note
- FIX: Find the key owner (lab item) or document the deviation in the SOW; refuse a `commit_admin` that differs from `credentials.username` for user/password contexts.

### Finding 13: activate() reports `enforced` without reading anything back

- CLAIM: `activate()` returns `state: enforced` after the job finishes, and also after "There are no changes to commit.", without a read of any rule. A.2.6 allows `enforced` only after a read-back. A caller that sees `enforced` may assume its staged rules are in force.
- EVIDENCE: adapter.py:419-423 `job = self._commit(call)`, `self._await_job(call, job)`, `return self._done(call, STATE_ENFORCED, activation_id=job)`.
- SOURCE: src/palo_alto_panos/adapter.py:411-423
- CAVEAT: A.4.9 takes no rule names, so a read-back needs a list or the caller's `verify_status`; P7 does call `verify_status` afterwards.
- CONFIDENCE: high
- SEVERITY: note
- FIX: Return a neutral state (or `absent` with `rule_id` null) from `activate()`, or read back every managed rule that was staged before the commit.

### Finding 14: list_managed_rules raises for transient faults

- CLAIM: A.7 says a transient vendor fault is never raised as an exception. `list_managed_rules` raises `IncompleteListError` for every failure, UNREACHABLE and TIMEOUT included.
- EVIDENCE: adapter.py:373-375 `if not result.succeeded: raise IncompleteListError(result)`; test_adapter_rules.py:890 asserts the exception for `UNREACHABLE` with `retryable` true.
- SOURCE: src/palo_alto_panos/adapter.py:352-376; src/palo_alto_panos/contract.py:292-302
- CAVEAT: The interface return type `List[ManagedRule]` leaves no room for an error result; the SOW itself conflicts here.
- CONFIDENCE: high
- SEVERITY: note (SOW decision)
- FIX: Have the Client choose: an exception type for list failures, or a result type for A.4.8.

### Finding 15: verify_status returns a failed CONFLICT for a disabled rule

- CLAIM: A.4.6 names four states. A rule in force but disabled is returned as `succeeded: false`, `error_class: CONFLICT`, state `failed`.
- EVIDENCE: adapter.py:339-340 `if not running.enabled: raise _conflict(f"rule {name} is in force but disabled")`; test_adapter_rules.py:804.
- SOURCE: src/palo_alto_panos/adapter.py:336-341
- CAVEAT: The behaviour is defensible (a disabled rule blocks nothing); it is a deviation from the stated result shape, not a safety fault.
- CONFIDENCE: high
- SEVERITY: note
- FIX: Agree the behaviour with the Client; for example return `absent` with `observed.enabled = false`.

### Finding 16: a missing zone or log profile will most likely be VALIDATION, not NOT_FOUND

- CLAIM: Section 1.5 maps a missing configured zone, virtual system or log profile to NOT_FOUND. The module does not check them before writing; it relies on the vendor's answer to the rule create. The vendor's only example of a rule referring to something absent is REST code 3 with cause 12 ("Invalid Object ... is not an allowed keyword"), which the module maps to VALIDATION.
- EVIDENCE: classify.py:208-214 (code 3 is refined only by causes 7, 8, 13); vendor-facts-palo-alto-pan-os.md:132-133.
- SOURCE: src/palo_alto_panos/classify.py:202-222; src/palo_alto_panos/adapter.py:295-299
- CAVEAT: HYPOTHESIS: no firewall answer for a missing zone or log profile was seen.
- CONFIDENCE: low
- SEVERITY: note
- FIX: Confirm the answer in the lab; if it is code 3 cause 12, read the zones and log profile before the first write and return NOT_FOUND.

### Finding 17: two unverified HTTP status mappings live outside assumptions.py

- CLAIM: The status fallbacks for an answer without a code (401 to AUTH_FAILED with a key renewal, 403 to PERMISSION_DENIED) are V1.7 facts but sit in classify.py; assumptions.py:196-199 says two status values are used and defines only 429. The delete-in-use cause code 10 under module `panui_mgmt` (classify.py:52) is also an unrecorded assumption about the REST shape.
- EVIDENCE: classify.py:170-173 `if http_status == 401: ...`, `if http_status == 403: ...`; classify.py:52 `CAUSE_REFERENCE_COUNT = 10`.
- SOURCE: src/palo_alto_panos/classify.py:52, 168-176; src/palo_alto_panos/assumptions.py:196-204
- CAVEAT: test_assumptions.py only searches for the literals it lists, which do not include these.
- CONFIDENCE: high
- SEVERITY: note
- FIX: Move the two statuses and the reference-count cause to assumptions.py under V1.7 and UNNUMBERED.

### Finding 18: the close test passes when close() does nothing

- CLAIM: `test_close_sends_nothing_and_drops_the_held_key` promises that the held key is dropped. Its last assertion expects an `AssertionError` from an exhausted recording, which is raised on the first request whether or not a key is held.
- EVIDENCE: With `PaloAltoPanosAdapter.close` replaced by a no-op through a pytest plugin, the test still printed `1 passed`; with `close` replaced by a function that raises, it printed `1 failed` (so the replacement took effect).
- SOURCE: tests/replay/test_replay_methods.py:461-477
- CAVEAT: The code of close() itself (adapter.py:437-438) does delete the keys; only the test is weak.
- CONFIDENCE: high
- SEVERITY: note
- FIX: After `close`, give the adapter a wire that expects a keygen first and assert that a keygen is sent.

### Finding 19: an existing pass rule's position is never checked

- CLAIM: A.4.7 requires the pass rule directly ahead of the deny rule. The module moves the pass rule only when it creates it. An existing pass rule with the planned content is accepted wherever it sits, and `already_present: true` can be returned for a provider block whose pass rule is below the deny rule (the exemption then never applies).
- EVIDENCE: adapter.py:1212-1215 (move only on create); adapter.py:1165-1178 (content compared, order not read).
- SOURCE: src/palo_alto_panos/adapter.py:1154-1232
- CAVEAT: Needs someone to move the rule by hand.
- CONFIDENCE: high
- SEVERITY: note
- FIX: Read the rule order once (the list call already exists) and move the pass rule when it is not directly ahead.

### Finding 20: the integration teardown removes every managed rule on the lab firewall

- CLAIM: The fixture lists every rule with the prefix and removes each one after every test, not only the rules the test created. A.10 has the Client run the suite on its own lab firewall, where other `EP-` rules may exist.
- EVIDENCE: test_acceptance.py:56-59 `for rule in adapter.list_managed_rules(ctx): ... adapter.remove_block_rule(ctx, rule.rule_id)`.
- SOURCE: tests/integration/test_acceptance.py:50-62
- CAVEAT: none.
- CONFIDENCE: high
- SEVERITY: note
- FIX: Remove only the rule names the tests define (RULE_A, RULE_B, RULE_C and the provider pair).

### Finding 21: small deviations from the PYTHON.md forms and the SOW tables

- CLAIM: `frozenset[str]` is used instead of the `typing` form; nested functions and several `__init__` methods have no docstring; `vendor_options.tls_min_version` and `Context.request_id` are additions to the key tables of A.5 and 1.2.
- EVIDENCE: translate.py:491 `payload: Any, settings: Settings, allowed: frozenset[str]`; AST scan listed 19 functions without docstrings in src (adapter.py:132, 245, 282, ...); translate.py:54 `"tls_min_version"`; contract.py:120 `request_id: Optional[str] = None`.
- SOURCE: src/palo_alto_panos/translate.py:46-56, 491; src/palo_alto_panos/contract.py:106-120
- CAVEAT: The additions are optional and do not change the SOW keys.
- CONFIDENCE: high
- SEVERITY: note
- FIX: Use `FrozenSet[str]`; add one-line docstrings; list the two additions in the SOW or drop them.

### Specific checks

| Check | Result | Evidence |
|---|---|---|
| A write not preceded by a read of the current state | NOT FOUND for configuration writes | Every create is preceded by a read by name (adapter.py:287-288, 1157-1159); the PUT of the pass rule follows its read (adapter.py:1158, 1221); undo writes replay entries already read; object deletes in removal follow a full rule list (adapter.py:1136). The commit in `activate()` is sent without a read; a commit is not a configuration write. |
| A failure path that leaves an object or a rule behind | FOUND | Finding 5 (removal leaves staged deletions). By design, a commit that may be running keeps the staged objects (adapter.py:1008-1023, 1054-1056); combined with finding 3 they can stay staged indefinitely. Undo failures are named in `error_detail` (adapter.py:513-517). |
| A result that says a block is in force when the firewall was never asked | FOUND (weak form) | `activate()` returns `enforced` with no read (finding 13); for "no changes to commit" nothing about any rule was asked. Every other `enforced` follows a running-configuration read (adapter.py:341, 1085-1088, 1106-1109). |
| A place where the module invents a rule or object name | NOT FOUND | All firewall names come from the payload through `check_name`. The provider block `rule_id` is a JSON text made of the two payload names (translate.py:599-606); it is an identifier, not a firewall name. The object description "EP managed" (translate.py:43) is a fixed text, not a name. |
| Behaviour that depends on a file, setting or environment outside the repository | NOT FOUND in the module code | No `open(`, `os.environ` or `getenv` in src; proxies of the environment are ignored (loopback test). HYPOTHESIS, not checked: the TLS library's system configuration (OpenSSL configuration file) and the system resolver still apply to every call. The integration tests depend on `PANOS_LAB_*` variables and lab commands by design; pyproject.toml:8 deselects them from a plain `pytest` run. |

## 4. What was not reviewed, and what needs a lab firewall

Not reviewed:

- `semgrep` could not be run (rule download refused by the network policy of this environment).
- The unit tests in test_classify.py, test_translate.py, test_transport.py and test_xmlapi.py were run (all pass) and their names scanned, but their assertions were not read line by line; the adapter, replay, assumption, redaction, loopback and integration tests were read in full.
- Whether the pinned tool versions are the latest releases (A.3) was not checked.
- The synthetic recordings were exercised through the replay tests; their individual JSON content was not read.
- The module's README and docs/ were not used as evidence and were not checked for accuracy beyond a search for gate claims.

Cannot be judged without a lab firewall (all eleven verification items are open):

- Every assumed wire value: the REST version segment (V1.1), the drop rule keys (V1.2), the service object resource (V1.3), the running-configuration read and its privilege (V1.4, finding 6), lock answers (V1.5), finished job values (V1.6), status codes (V1.7, finding 11), role item names (V1.8), the effect on established sessions (V1.9), the accepted name characters (V1.10), and the system information request (V1.11).
- The paging parameters `limit` and `offset`, and whether the health check's page of one is accepted.
- Whether a partial commit by administrator leaves other administrators' changes uncommitted on the supported releases (P8).
- Whether the drop action discards silently and the traffic log shows the rule (P1), and every traffic outcome of P1 and P10.
- Whether the classification of a missing zone or log profile is NOT_FOUND (finding 16).

## 5. Times

- Started: `Sat Oct 10 01:39:17 UTC 2026`
- Finished: `Sat Oct 10 01:52:26 UTC 2026`
