# palo_alto_panos: rule module for PAN-OS firewalls

One Python package that turns a block decision into one drop rule on one Palo Alto Networks firewall, proves the rule is in force, and removes it on request. It implements Part A (common contract) and Part 1 (Palo Alto Networks) of the statement of work "Firewall Rule Integration Modules".

**Status: built without a firewall.** No request of this module has ever reached a PAN-OS device. Every vendor fact that the vendor's published examples do not show is an assumption, held in `src/palo_alto_panos/assumptions.py` and listed in `docs/verification-report.md`. The recorded exchanges under `tests/recordings/synthetic/` were written by hand. The integration tests exist and have never been run.

Runtime imports: the Python standard library only. Python 3.14.

## Layout

| Path | Content |
|---|---|
| `src/palo_alto_panos/contract.py` | Types of Part A: `Context`, `Capabilities`, `RuleResult`, `ManagedRule`, error classes, the `FirewallAdapter` protocol |
| `src/palo_alto_panos/adapter.py` | `PaloAltoPanosAdapter`: every method of A.4, the order of requests, undo |
| `src/palo_alto_panos/translate.py` | Pure functions: validation, request bodies, reading of REST answers |
| `src/palo_alto_panos/classify.py` | Pure functions: vendor answer to error class (section 1.5) |
| `src/palo_alto_panos/transport.py` | `urllib` transport: pinned CA bundle, no redirects, no proxies, deadline, retries |
| `src/palo_alto_panos/xmlapi.py` | Key, commit, job and read requests of the XML API; guarded XML parsing |
| `src/palo_alto_panos/assumptions.py` | Every value that rests on an unverified vendor fact |
| `src/palo_alto_panos/redact.py` | The one redaction function |
| `tests/unit`, `tests/replay`, `tests/integration` | The three test levels (below) |
| `docs/` | Admin role, verification report, findings about the statement of work, timing log |

## Use

```python
from palo_alto_panos import Context, PaloAltoPanosAdapter

adapter = PaloAltoPanosAdapter()
ctx = Context.from_mapping(context_json)        # the object of A.5
result = adapter.apply_block_rule(ctx, payload)  # the object of A.6
print(result.to_dict())                          # the object of A.7
```

`Context.from_mapping` raises `ContextError` when a required field is missing (the one exception A.7 allows). Everything else comes back as a result: a transient fault is `succeeded: false` with `retryable: true`, never an exception. The single exception to that is `list_managed_rules`, whose return type has no room for an error: it raises `IncompleteListError`, which carries the same classified result.

One adapter object serves one caller at a time. It sends one request at a time, starts no thread and writes nothing to disk.

## Configuration keys

Connection context (A.5):

| Key | Required | Rule |
|---|---|---|
| `vendor` | yes | `palo_alto_panos` |
| `mgmt_url` | yes | `https://host[:port]` and nothing more: no path, query, fragment or credentials |
| `credentials` | yes | `{"kind": "api_key", "api_key": ...}` or `{"kind": "user_password", "username": ..., "password": ...}`. `token` is refused on this vendor. |
| `ca_pem` | yes | PEM bundle. The server certificate is verified against this bundle only; the system trust store is not loaded. |
| `managed_prefix` | no, `EP-` | Every name the module touches must begin with it |
| `deadline_seconds` | no, `25` | Budget of one call, positive number |
| `placement` | no, `{"mode": "top"}` | `top`, or `before` with `anchor` (an existing rule name). `container` is refused. |
| `request_id` | no | Addition to A.5: correlation id for the methods that take no payload. Generated per call when absent. |

`vendor_options` (an unknown key is `VALIDATION`):

| Key | Default | Meaning |
|---|---|---|
| `rest_version` | none, required | Version segment of the REST path, as listed by the firewall's `/restapi-doc`, in the form `v<major>.<minor>` |
| `vsys` | `vsys1` | Virtual system of the objects and rules |
| `from_zones` | `["any"]` | Source zones of the rule |
| `to_zones` | `["any"]` | Destination zones of the rule |
| `log_setting` | none | Name of an existing log forwarding profile |
| `commit_admin` | the `username` of `user_password` credentials | Administrator named in the partial commit. **Required with an API key** for every method that commits, because the module cannot learn the owner of a key from the firewall. |
| `tls_min_version` | `1.3` | Addition to the statement of work. `1.3` or `1.2`. With `1.2` only ECDHE suites with AES-GCM or ChaCha20-Poly1305 are offered. See finding F25. |

## Request sequence of each method

REST paths are `/restapi/<rest_version>/...` with `location=vsys&vsys=<vsys>`; XML API requests are `POST /api/`. The API key travels in the header `X-PAN-KEY`, never in a URL. With `user_password` credentials the first request of the first call is the key request (`POST /api/?type=keygen`, user and password in the form body); the key is then held in memory.

| Method | Requests, in order |
|---|---|
| `capabilities` | none |
| `authenticate` | `user_password`: the key request. `api_key`: none; the result says `verified: false`. |
| `refresh_session` | `user_password`: the key request. `api_key`: none; `AUTH_FAILED`. |
| `health_check` | `GET Policies/SecurityRules` with a page of one (assumed parameter); `POST /api/?type=op` system information (V1.11) |
| `apply_block_rule` | 1. `GET` rule by name. 2. `GET` source address, destination address, service object. 3. Rule present: compare; different content is `CONFLICT`; same content reads the running configuration and ends with `already_present: true`. 4. `placement.mode = before`: `GET` anchor rule; absent is `NOT_FOUND`. 5. `POST` each missing object. 6. `POST` rule. 7. `POST Policies/SecurityRules:move` (`where=top`, or `where=before&dst=<anchor>`). 8. `activate: true`: partial commit, then job status until finished. 9. Read the rule from the running configuration (V1.4). |
| `remove_block_rule` | 1. `GET` rule; when absent, read the running configuration; absent in both is success with no write. 2. `GET` all rules. 3. `DELETE` rule. 4. `DELETE` each managed address and service object of the rule that no other rule uses. 5. Partial commit, job status. 6. Read the running configuration to confirm absence. |
| `verify_status` | 1. Read the rule from the running configuration: present is `enforced`. 2. Else `GET` rule (candidate): absent is `absent`. 3. Else job list (assumed): a running commit job of the module's administrator is `activating`, otherwise `staged`. |
| `list_managed_rules` | `GET` all rules; continued with assumed paging parameters only when the answer states more entries than it holds |
| `apply_provider_block` | 1. `GET` deny rule, `GET` pass rule. 2. `GET` destination, service and each exempt source object. 3. `POST` missing objects. 4. Deny rule absent: `POST` it and move it to the placement. 5. Pass rule absent and exempt list not empty: `POST` it and move it `before` the deny rule. Pass rule present with other sources: one `PUT`. Exempt list empty and pass rule present: `DELETE` it. 6. Objects of removed exempt sources that no rule uses: `GET` rules, `GET` object, `DELETE` object. 7. Commit, job status, read both rules from the running configuration. |
| `remove_provider_block` | As `remove_block_rule`, for the pass rule and the deny rule together, one commit |
| `activate` | Partial commit, job status. "There are no changes to commit." is success. |
| `close` | none; the keys held for this firewall are forgotten |

The commit is always `type=commit&action=partial&cmd=<commit><partial><admin><member>NAME</member></admin></partial></commit>`. The module contains no function that builds a full or a forced commit, and none that sets, removes or reads a lock.

`rule_id` of a block rule is the rule name. `rule_id` of a provider block is a small JSON text naming both rules (`{"deny_rule":"...","pass_rule":"..."}`), because `remove_provider_block` receives nothing else.

## Failure handling

- Every write registers its undo. A call that fails before a commit was accepted runs the undo steps in reverse order: created rules and objects are deleted, a changed pass rule is put back as it was read.
- Nothing is undone once a commit may have been accepted (a job id was returned, or the commit request got no answer). The result then lists what is staged in `created_objects`, and `verify_status` completes the picture.
- A commit job that finishes with a failure is `ACTIVATION_FAILED` and the staged changes of the call are undone.
- A job still running when the budget ends is `state: activating`, `error_class: TIMEOUT`, `retryable: true`, `activation_id` set.
- A removal cannot be undone. A removal that fails after the rule was deleted from the candidate configuration is finished by calling it again.
- Undo steps that fail are named in `error_detail` ("not undone: ...") and in `created_objects`.

## Limits

- **Unverified vendor facts.** See `docs/verification-report.md`. A wrong assumption shows as a failing call in the lab, not as silent success: the module reports `enforced` only after reading the rule back from the running configuration.
- **Deadline.** Each attempt gets the remaining budget as its socket timeout and the body read is bounded in total. A socket timeout bounds each blocking operation, not their sum, so connect plus handshake plus headers of one request can together exceed the remaining budget by a small factor. Calls that write hold back a quarter of the budget (at most 5 seconds) for undo steps.
- **Retries.** At most three attempts per request, backoff 1, 2, 4, 8 seconds with full jitter, `Retry-After` honoured. The commit is repeated only when its first copy provably never left (connection refused, name not resolved) or was refused for rate.
- **TLS.** TLS 1.3 by default; whether the management interface of every supported release negotiates it is not confirmed (`tls_min_version`). Certificates must pass the strict X.509 checks of the Python default context. A firewall addressed by IP needs that IP in the certificate's subject alternative names. The module cannot select a hybrid post-quantum key exchange group; the TLS library's default group list applies.
- **Connections.** One new connection per request.
- **Answer size.** A REST answer is read up to 64 MiB and an XML answer is parsed up to 8 MiB. A larger answer is cut or refused and the call ends with `VENDOR_ERROR`.
- **Addresses.** The module applies no policy to the address `mgmt_url` resolves to (private addresses are normal for a management interface) and does not pin the resolved address between requests. The caller decides which URLs it hands to the module.
- **Names.** Letters, digits, spaces, hyphens, underscores; 63 characters. A dot is refused (V1.10).
- **Lists.** `list_managed_rules` reads the candidate configuration, which is what the REST API serves: it includes staged rules and excludes rules whose deletion is staged.
- **Tags** of the payload are validated and not written (section 1.4).
- **Out of scope:** everything section 1.7 lists, Panorama first.

## Tests

Run from this folder with the virtual environment active.

| Level | Command | Needs |
|---|---|---|
| Unit and replay | `python -m pytest -W error -q` | nothing; `tests/unit/test_wire_loopback.py` needs an `openssl` command and is skipped without one |
| Coverage | `python -m pytest -W error --cov=src/palo_alto_panos --cov-branch --cov-report=term-missing -q` | nothing |
| Integration | `python -m pytest -m integration tests/integration` | a lab firewall and the `PANOS_LAB_*` variables described in `tests/integration/lab.py`; skipped otherwise |

- **Unit tests** cover translation, classification (every row of the tables of section 1.5 and A.7), name and comment limits, redaction with each credential kind, the retry and deadline arithmetic, and the adapter's rules with a scripted wire. `test_wire_loopback.py` runs the real `urllib` wire against a TLS server on 127.0.0.1 whose certificate is made at test start and deleted at test end.
- **Replay tests** drive each method against a file of `tests/recordings/synthetic/` and fail on the first request that differs in method, path, query, key header or body.
- **Integration tests** are one per acceptance criterion P1 to P13. They save recorded exchanges under `tests/recordings/lab/`.

### Recorded exchanges

`tests/recordings/synthetic/*.json`: `header.marker` is `SYNTHETIC`, `header.depends_on` lists the verification items the file rests on, and `exchanges` is the ordered list of requests and answers. Secrets are replaced by `***REDACTED***`. These files were written by hand from the vendor's published examples and from `assumptions.py`; they prove that the module sends what its author intended, not that PAN-OS accepts it.

When a lab confirms or corrects an assumption: change `assumptions.py`, replace the affected synthetic recordings with recorded ones, and run the tests. No other source file should need a change; `tests/unit/test_assumptions.py` fails when an assumed value is written into another module.

## Building the lab

Not done in this delivery. Section 1.7 of the statement of work names what is needed: a VM-Series firewall (PAN-OS 11.1 and the newest 12.x), one test workload behind it, the module's administrator with the role of `docs/admin-role.md`, and a second administrator for P8.
