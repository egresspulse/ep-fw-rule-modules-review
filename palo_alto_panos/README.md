# palo_alto_panos: rule module for PAN-OS firewalls

One Python package that turns a block decision into one drop rule on one Palo Alto Networks firewall, proves the rule is in force, and removes it on request. It implements Part A (common contract) and Part 1 (Palo Alto Networks) of the statement of work "Firewall Rule Integration Modules", version 2, with the 16 decisions the Client took on 2026-10-11 and the owner decisions D1 to D4.

**Status: built and tested without a firewall; ready for the lab.** No request of this module has reached a PAN-OS device. What the lab firewall showed on 2026-10-09 (device facts) is built in and marked VERIFIED in `src/palo_alto_panos/assumptions.py`; everything else there is NOT VERIFIED and listed in `docs/verification-report.md`. The acceptance suite in `tests/acceptance/` is ready to run against PAN-OS 11.1 with one command (below); until it has run, the acceptance criteria are unproven on a device.

Runtime imports: the Python standard library only. Python 3.14.

## Layout

| Path | Content |
|---|---|
| `src/palo_alto_panos/contract.py` | Types of Part A: `Context`, the result types of A.4.11 and A.7, the `FirewallAdapter` protocol |
| `src/palo_alto_panos/adapter.py` | `PaloAltoPanosAdapter`: every method of A.4, the order of requests, undo |
| `src/palo_alto_panos/translate.py` | Pure functions: validation, request bodies, rule comparison and position check |
| `src/palo_alto_panos/classify.py` | Pure functions: vendor answer to error class (section 1.5) |
| `src/palo_alto_panos/transport.py` | `urllib` transport: TLS 1.3 only, pinned CA bundle, no redirects, no proxies, a hard deadline on the socket, retries |
| `src/palo_alto_panos/xmlapi.py` | Key, commit, job and read requests of the XML API; guarded XML parsing (UTF-8 only) |
| `src/palo_alto_panos/assumptions.py` | Every value that rests on a vendor fact the vendor does not settle, item by item V1.1 to V1.21 |
| `src/palo_alto_panos/limits.py` | The ceilings of OD-SIZE |
| `src/palo_alto_panos/redact.py` | The one redaction function |
| `tests/unit`, `tests/replay`, `tests/acceptance` | The test levels (below) |
| `docs/integration-notes.md` | The contract for the Client's platform: results, states, the retry record, notification hooks |
| `docs/admin-role.md`, `docs/verification-report.md`, `docs/sow-findings.md` | Role, verification items, builder notes |

## Use

```python
from palo_alto_panos import Context, PaloAltoPanosAdapter

adapter = PaloAltoPanosAdapter(deadline_seconds=30.0)
ctx = Context.from_mapping(context_json)        # the object of A.5
result = adapter.apply_block_rule(ctx, payload)  # the object of A.6
print(result.to_dict())                          # the object of A.7
```

`Context.from_mapping` raises `ContextError` when a required field is missing, the one exception A.7 allows. Everything else comes back as a result object, `list_managed_rules` included (`ListResult`). One adapter object serves one call at a time; it starts no thread and writes nothing to disk. See `docs/integration-notes.md` for what the platform does with each result.

## Configuration

### Constructor arguments

| Argument | Default | Meaning |
|---|---|---|
| `wire_factory` | `UrllibWire` | Builds the transport from the CA bundle and the resolved address; tests pass a fake |
| `deadline_seconds` | `30.0` | Hard bound on every call, from entry to return (OD-DEADLINE) |
| `undo_share` | `0.2` | Share of the deadline every writing call keeps for its undo steps (OD-UNDO-BUDGET) |
| `retry_after_seconds` | `900` | Returned when the fate of a commit is unknown (OD-COMMIT-UNKNOWN) |
| `remove_commit_attempts` | `3` | Attempts of a removal commit refused by a lock or a failed job (OD-REMOVE-UNDO) |
| `remove_commit_first_delay` | `2.0` | First wait between those attempts, seconds |
| `remove_commit_factor` | `2.0` | Growth of each further wait |
| `address_allow_list` | `()` | CIDR networks the address of `mgmt_url` must fall in; empty allows all but loopback, link-local, unspecified and multicast (OD-ADDR) |
| `resolver` | system resolver | `(host, port, seconds_left) -> [IP, ...]`; pass one with a hard timeout to bound name lookups exactly |
| `clock`, `sleep`, `jitter` | system | For tests |

### Context keys (A.5)

| Key | Required | Rule |
|---|---|---|
| `vendor` | yes | `palo_alto_panos` |
| `mgmt_url` | yes | `https://host[:port]` and nothing more. The host is resolved once per call; a refused address is `VALIDATION` before any connection; a host name that cannot be encoded is `VALIDATION` |
| `credentials` | yes | `{"kind": "api_key", "api_key": ...}` or `{"kind": "user_password", "username": ..., "password": ...}`. `token` is `VALIDATION`. A key with a line break is `VALIDATION` |
| `ca_pem` | yes | PEM bundle; the server certificate is verified against it only, and against the host name |
| `managed_prefix` | no, `EP-` | Every name the module touches begins with it; at most 32 characters |
| `placement` | no, `{"mode": "top"}` | `top`, or `before` with `anchor` (an existing rule name) |
| `request_id` | no | Request id for the methods without a payload; generated when absent |
| anything else | | `VALIDATION`, `deadline_seconds` included (it is a constructor argument now) |

### `vendor_options`

| Key | Default | Meaning |
|---|---|---|
| `rest_version` | required | REST version segment, for example `v11.1` (V1.1) |
| `vsys` | `vsys1` | Virtual system of the objects and rules |
| `from_zones`, `to_zones` | `["any"]` | Zones of the rule |
| `log_setting` | none | An existing log forwarding profile |
| `commit_admin` | the `username` with `user_password` | Administrator named in the partial commit. Required with `api_key`; with `user_password` it must equal `username`. With an API key the module proves once per process that the key belongs to it (V1.21) before its first commit, and commits nothing when the proof fails |
| `blocked_commit_policy` | `undo_and_retry` | What to do when another administrator's uncommitted changes block the partial commit: `undo_and_retry`, `keep_staged` or `full_commit_with_consent` (see "Failure handling") |
| `blocked_commit_consent` | `false` | Must be `true` for `full_commit_with_consent` to send a full commit |
| anything else | | `VALIDATION`, `tls_min_version` included (OD-TLS) |

## Request sequence of each method

REST paths are `/restapi/<rest_version>/...` with `location=vsys&vsys=<vsys>`. XML API requests are `POST /api/` with `type` and `cmd` in the query string (`XML_API_FIELDS_IN_QUERY`, NOT VERIFIED). The API key travels only in the header `X-PAN-KEY`. With `user_password` the first request of a call that holds no key is the key request (`type=keygen`, user and password in the form body). "Read in force" below is the operational command `show config running` with the xpath of the rule (decision D1); when it answers "No such node" the rulebase node is read too, and the rule is absent only when that read succeeds and does not list it (proof of absence, section 1.3). "Node read" is that read of the rulebase node; it also gives the order of the rules in force.

| Method | Requests, in order |
|---|---|
| `capabilities` | none |
| `authenticate` | `user_password`: the key request (`verified: true` on success). `api_key`: none, `verified: false` |
| `refresh_session` | `user_password`: the key request. `api_key`: none, `AUTH_FAILED` |
| `health_check` | REST list of security rules; system information (`show system info`); node read. Nothing written |
| `apply_block_rule` | 1. With `activate` and an API key, once per process: the V1.21 proof read. 2. `GET` the rule by name; `GET` the source, destination and service objects. 3. Rule present: every match field is compared (D3), a difference is `CONFLICT` with `observed`. Then: read in force and each object in force; in force with the planned object values and in place (node read) is `enforced`, `already_present`. Otherwise the staged position is checked (REST list) and, with `activate` true, the commit and read-back of steps 7 and 8 run in this call (D4). 4. `placement before`: `GET` the anchor (`NOT_FOUND`). 5. `POST` each missing object, `POST` the rule. 6. `POST ...SecurityRules:move` (`where=top` or `before`), then the REST list to check the staged position. 7. `activate` false: `staged`. Else the partial commit, then `show jobs id` every 2 seconds. 8. Read in force, each object in force (value), and node read (content and position) |
| `verify_status` | Read in force. Found: compare (D3), read each object of the rule in force and compare its value (C1), node read (position): `enforced` or `CONFLICT`. Not in force: `GET` the rule (candidate); absent: `absent`; found: compare, `GET` each object (value), REST list (position), job list: `staged` or `activating` |
| `remove_block_rule` | 1. V1.21 proof read (API key, once). 2. `GET` the rule; when absent there, read in force; absent in both: `absent`, no write. 3. REST list (to find objects other rules use and the rule's successor). 4. `DELETE` the rule; `GET` and `DELETE` each managed object no other rule uses. 5. Partial commit and job; a commit refused by a lock or a failed job is repeated with backoff, then the deletions are restored. 6. Read in force (proof of absence) |
| `list_managed_rules` | One REST list; complete only when its entries number `@total-count` |
| `apply_provider_block` | As `apply_block_rule` for the deny rule and the pass rule; the pass rule must sit directly ahead of the deny rule (A.4.7). A changed exempt list is one `PUT` of the pass rule; addresses no longer used are deleted |
| `remove_provider_block` | As `remove_block_rule`, for both rules, one commit |
| `activate` | V1.21 proof read (API key, once); REST list; partial commit and job; REST list and node read, and every managed rule is checked in force (OD-ACTIVATE) |
| `close` | none; keys held for that firewall are forgotten |

The commit is `type=commit&action=partial&cmd=<commit><partial><admin><member>NAME</member></admin></partial></commit>`. The one exception is the full commit (`type=commit&cmd=<commit></commit>`), sent only under `blocked_commit_policy: full_commit_with_consent` with `blocked_commit_consent: true` after the partial commit was refused with code 13 (see below). The module contains no function that builds a forced commit, and none that sets, removes or reads a lock.

`rule_id` of a block rule is its name; of a provider block, the deny rule's name (OD-PROVIDER-ID).

## Failure handling

- Every write registers its undo first. A call that fails before a commit was accepted undoes in reverse order: created rules and objects are deleted, a changed pass rule is put back, a deleted rule is re-created at its former position and deleted objects are re-created.
- A commit whose fate is unknown (sent, no readable answer) is not repeated and nothing is undone: `retryable: true`, the staged names in `created_objects` and `error_detail`, `retry_after_seconds` set (OD-COMMIT-UNKNOWN).
- A commit job still running at the deadline is `state: activating`, `TIMEOUT`, `retryable: true`, `activation_id` set.
- A commit that succeeded and whose read-back did not complete is `state: in_force_unproven`, `retryable: true`, nothing undone (D2).
- A commit job that failed is `ACTIVATION_FAILED` and the call's staged changes are undone; `activate()` leaves the batch staged and names it (OD-BATCH).
- What the undo cannot finish within the deadline is named in `error_detail` and `created_objects` (OD-UNDO-BUDGET).

**Blocked by another administrator.** PAN-OS 11.1.15 refuses the module's partial commit (XML code 13, measured 2026-10-11) while another administrator has uncommitted changes in the same rulebase. The module returns `BLOCKED_BY_OTHER_ADMIN`, `retryable: true`, with the administrators and rule names the device listed in `error_detail`, and follows `vendor_options.blocked_commit_policy` (decided 2026-10-12): `undo_and_retry` (the default) takes the call's change back and sends no further commit (`state: failed`); `keep_staged` leaves it in the candidate (`state: staged`) for the next call with `activate: true`; `full_commit_with_consent` sends one full commit only when `blocked_commit_consent` is `true`; the consent covers every pending change on the device, and the result then names in `committed_for_others` the administrators the device listed in its refusal, with `may_include_unlisted: true` because changes the device did not list are committed too (without the consent it behaves as `undo_and_retry`; the full commit is also withheld when the device's list is empty or a line of it cannot be read). `apply_block_rule`, `apply_provider_block` and `activate()` read the policy; the removals always take their change back. The platform's part (retry record, notification) is in `docs/integration-notes.md`, section 9.

## Limits

- **Deadline.** One deadline per call, enforced on the socket before every connect, handshake and read; a slow answer cannot hold a call past it. A name lookup in progress is bounded only by the system resolver (see `transport.resolve`); an IP literal or a `resolver` argument avoids that.
- **Retries.** At most 3 attempts per request, backoff with full jitter (1, 2, then up to 8 seconds), `Retry-After` honoured, all within the deadline. A request is repeated only when its first copy provably never left, when the firewall asked to slow down (429), or (except the commit) after a 5xx or an unanswered request.
- **TLS.** TLS 1.3 only; no option lowers it. Verified for the management interface of 11.1.15 with a TLS 1.3 profile (V1.20).
- **Sizes (OD-SIZE).** An answer over 4 MiB or a list over 10,000 entries is `VENDOR_ERROR`; every string returned from a firewall answer is redacted, then cut to 1,024 characters.
- **XML.** UTF-8 only; an answer with a NUL byte, not starting with `<`, or with a DOCTYPE or ENTITY declaration is refused before parsing.
- **Names.** Letters, digits, spaces, hyphens, underscores; 63 characters (V1.10).
- **Lists.** `list_managed_rules` reads the candidate configuration (the REST API's view).
- **Tags** of the payload are validated and not written (section 1.4); `ttl_seconds` goes into the rule description.
- **No Panorama-pushed rules.** The target firewall must not receive security rules pushed from Panorama. The module reads the firewall's own rulebase only; pushed pre-rules are not read, so an allow pre-rule above the block would not be reported as a conflict (conformance C7).
- **Out of scope:** everything section 1.7 lists, Panorama first.

## Tests

From this folder: `python3 -m venv ../venv && . ../venv/bin/activate && pip install -r requirements-dev.txt` (Python 3.14; the pinned test and lint tools of A.3), then:

| Level | Command | Needs |
|---|---|---|
| Unit and replay (default run) | `pytest -W error -q` | `openssl` for the loopback TLS tests (they fail, never skip, without it) |
| Coverage | `pytest -W error -q --cov --cov-branch --cov-report=term-missing` | nothing more |
| Lab acceptance | see below | a PAN-OS 11.1 firewall and two API keys |

The default run deselects the `lab` marker (and the retired `integration` marker); it has no skipped test.

- **Unit tests** cover translation, classification, validation, redaction in every A.8 form, the deadline against slow local TLS servers, the address policy, and every method against `FakeFirewall` (`tests/fakefw.py`, a stateful model of a PAN-OS firewall with a narrow role, locks, jobs and a second administrator). `tests/unit/test_scenarios_offline.py` runs every acceptance scenario against that model.
- **Replay tests** drive each method against `tests/recordings/synthetic/`, generated from the model by `python tests/synthetic.py` and marked `SYNTHETIC`; a unit test checks they are current.

### Lab acceptance suite

The one command, from this folder:

```
PANOS_LAB_URL=https://<address> PANOS_LAB_CA_FILE=<lab CA PEM> PANOS_LAB_KEY_FILE=<file with the narrow key> PANOS_LAB_WIDE_KEY_FILE=<file with the wide key> PANOS_LAB_REFUSING_URL=https://<management address>:8443 pytest -m lab -W error -p no:cacheprovider tests/acceptance
```

| Variable | Default | Meaning |
|---|---|---|
| `PANOS_LAB_URL` | required | https URL of the management interface |
| `PANOS_LAB_CA_FILE` | required | PEM of the CA that signed its certificate |
| `PANOS_LAB_KEY_FILE` | required | File with the API key of the narrow role (`ep-fw-api`) |
| `PANOS_LAB_WIDE_KEY_FILE` | required | File with the API key of the wide role (`ep-fw-api-wide`), the "second administrator" |
| `PANOS_LAB_REFUSING_URL` | required | https URL of a port the firewall refuses, such as `https://<management address>:8443`; P12 expects `UNREACHABLE` only, retryable, within the deadline |
| `PANOS_LAB_ADMIN` | `ep-firewall-svc` | Account of the narrow key |
| `PANOS_LAB_WIDE_ADMIN` | `ep-firewall-svc-wide` | Account of the wide key |
| `PANOS_LAB_REST_VERSION` | `v11.1` | |
| `PANOS_LAB_VSYS` | `vsys1` | |
| `PANOS_LAB_FROM_ZONE`, `PANOS_LAB_TO_ZONE` | `trust`, `untrust` | Zones of the test traffic (P10, scenario 3) |
| `PANOS_LAB_ANCHOR` | `lab-allow-outbound` | The lab's allow rule |
| `PANOS_LAB_SOURCES` | `192.0.2.10,192.0.2.11,192.0.2.12` | Three test sources |
| `PANOS_LAB_DESTINATION` | `198.51.100.10` | Test destination address |
| `PANOS_LAB_FQDN` | `blocked.acceptance.example` | Test FQDN destination |
| `PANOS_LAB_DEADLINE_SECONDS` | `120` | Deadline of the adapter under test |
| `PANOS_LAB_JOB_SECONDS` | `600` | Longest wait for a commit of the suite itself |
| `PANOS_LAB_RECORD_DIR` | `tests/recordings/lab` | Recordings go to `<run id>/` inside |

A missing required variable fails every lab test with the list of what is missing; nothing is skipped. Around the whole session the suite exports the running configuration before the first test and after the clean-up, compares the parts outside the run, writes `export-before.sanitized.xml`, `export-after.sanitized.xml` and `export-outside-run.diff` (every hash, key and password value replaced by REMOVED) into the run's folder, and searches every recorded file and log line for both keys in every A.8 spelling.

**Out of reach of this suite**, for want of inputs the lab does not give it: P1's traffic proof (no workload: P10 and scenario 1 use the firewall's `test security-policy-match` instead), and of P11 the renewal of an expired key (no password), the role minus one privilege (no third account) and `close()` against a device (it sends nothing; the replay tests cover it). **No person may use the wide account during a run:** the suite commits that account's pending changes (`second_commit`), so a person's work under it would be committed too. Keys are read only from the files, never printed, logged or put in a URL. Every object the suite makes is named `EP-ACCEPT-<run id>-...` and the context's `managed_prefix` is that run prefix; the session clean-up deletes everything with that prefix from the candidate and the running configuration and commits as the module's account, even after a failure, and touches nothing else. The scenarios: health check; add a block; the same request again; a moved, a narrowed, a re-addressed, a one-application and a disabled copy (CONFLICT); remove; staged then activate (D4); list; config lock and commit lock (LOCKED); FQDN destination; missing zone (V1.13); P4, P5 (a shared object; an object of a rule outside the managed prefix; a missing vsys), P6, P7, P8 (another administrator's uncommitted change blocks the partial commit: the default `undo_and_retry`, and `keep_staged`), P9 (fault on every attempt), P10 (policy match of three sources), P11, P12 (every A.8 spelling of both keys in log lines, results and recordings), P13 (whole-configuration comparison outside the prefix), P14 (read-back refused); and the V1.21 probe.

## Building the lab

The lab of 2026-10-09 (VM-Series, PAN-OS 11.1.15) holds what the suite needs: the narrow role and account, the wide role and account, the zones `trust` and `untrust`, the rule `lab-allow-outbound`, a TLS 1.3 SSL/TLS service profile and a certificate signed by the lab CA. See `docs/admin-role.md` and `device-facts/palo-alto-lab-2026-10-09/`. Section 1.7 of the statement of work also asks for the newest 12.x.
