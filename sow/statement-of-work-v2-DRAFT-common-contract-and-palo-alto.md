# Statement of Work: Firewall Rule Integration Modules

| Field | Value |
|---|---|
| Client | EgressPulse |
| Builder | The external programmer engaged under this statement of work |
| Document status | Working draft, version 2, 2026-10-10; lab facts of 2026-10-11 and decision OD-COMMIT-BLOCKED of 2026-10-12 folded in on 2026-10-13 |
| Delivery order | 1. Palo Alto Networks, 2. Cisco, 3. Fortinet, 4. Check Point |
| Deliverable form | One independent plug-in module per vendor, written in Python, with tests, recorded API exchanges and documentation |
| Attached | `PYTHON.md`, the Client's Python coding conventions |

Changes from version 1 (every source item, with the section where it landed, is in `statement-of-work-v2-change-log.md`):

- Part A and Part 1 are revised after the pilot build of the Palo Alto module and the reviews of it. Parts 2, 3 and 4 are not in this file; they are unchanged and are rebuilt later.
- "Enforced" now means content and position: A.2.5, A.2.6 and the new A.2.14.
- A repeated call with `activate: true` on a rule that is only staged commits it in that call: A.2.5, A.6.
- New result state `in_force_unproven` for an activation that succeeded and could not be proved: A.7.
- The result types of the interface are defined field by field: A.4.11. The result gains `observed`; the context gains `request_id` and the credential field names: A.5, A.7.
- PAN-OS: the read of the running configuration is an operational command; the role is unchanged; what the role can read is stated: 1.2, 1.3, 1.6, 1.7.
- PAN-OS: "absent" must be proved by a read of the parent node: 1.3.
- PAN-OS: verification items V1.4 and V1.8 are VERIFIED, V1.1 and V1.11 in part; items V1.12 to V1.21 are new: 1.6.
- Acceptance criteria and required evidence are rewritten so that a passing test proves its criterion; a skipped test is a failed test: A.9, A.10, 1.6.
- 16 questions were decided by the Client on 2026-10-11. Each decision stands where its rule belongs, marked `DECIDED`.
- A 17th, OD-COMMIT-BLOCKED, was decided on 2026-10-12: what the module does when the device refuses its scoped activation because of other administrators' uncommitted changes: A.2.7, A.7, 1.5.
- The lab facts of 2026-10-11 (PAN-OS 11.1.15): V1.21 VERIFIED (1.2, 1.6); the wait after a restart (1.3); the lock listing needs the virtual system (1.5); the blocked partial commit (1.5).

The full statement of work has five parts; this file holds Part A and Part 1 only. Part A is the common contract and is attached to every vendor statement of work. Parts 1 to 4 are the vendor statements of work, each complete in itself when read together with Part A. A vendor module is accepted on its own; no module depends on another.

---

# Part A: Common Contract (applies to every vendor module)

## A.1 Purpose

The Client runs a Rules Engine that decides which outbound connections of a customer's cloud workload must be blocked. The Rules Engine validates every decision, formats it as a standard JSON payload, and hands it to a vendor module. The vendor module does one job: it turns that payload into a deny rule on one specific firewall, proves the rule is in force, reports the result, and later removes the rule on request.

The Builder delivers the vendor module as standalone code. The Client integrates the delivered code into its platform itself. The Builder needs no access to the Client's platform, source code or customers.

## A.2 Design rules for every module

1. **Independent plug-in.** One module per vendor. A module shares no state with another module and imports nothing from another module. The only thing the modules have in common is the interface and the data contract of this Part A.
2. **One block is one rule.** Every block is one discrete deny rule that bears the `rule_name` given in the payload, matches the one source address given in the payload, and matches the one destination given in the payload. The module does not merge blocks into a shared rule or a shared address group. (The provider block of A.4.7 is the one defined exception.)
3. **Names come from the Rules Engine.** The rule name and every object name are supplied in the payload. The module never invents, shortens or alters a name. A name that the vendor cannot accept is refused with error class `VALIDATION`.
4. **Managed prefix.** Every rule and object the module creates has a name that begins with the configured managed prefix (default `EP-`). The module never changes or deletes a rule or object whose name does not begin with that prefix, and never changes any other part of the firewall configuration (routing, interfaces, users, VPN, decryption, firmware, other policies).
5. **Query before write.** Before it creates a rule the module reads the firewall for a rule of that name. A rule already present that matches the payload (A.2.14) is success with `already_present: true`; no rule and no object is written. A rule present under that name that does not match (A.2.14) is error class `CONFLICT`; nothing is written. When the matching rule is not yet in force and `activate` is true, the module must run the activation step and the read-back of A.2.6 in that same call. That call must end in `enforced`, in `in_force_unproven` (A.7) or in a failure. It must not return success with state `staged`.
6. **Read back after activation.** A rule is reported as `enforced` only after the module has read it back from the firewall by name after the vendor's activation step (commit, deploy, publish and install, or immediate) has finished successfully, and only when the rule read back matches the payload (A.2.14). When the activation step finished successfully and the read-back did not complete, the module must return state `in_force_unproven` (A.7). In that case the module must not undo the change.
7. **A person always wins.** The module never takes, breaks or overrides a configuration lock, a commit lock, a policy lock or a session that a person holds. A lock held by someone else is error class `LOCKED` with `retryable: true`. The module never activates another administrator's pending changes where the vendor's interface allows the two to be separated; where it does not, the vendor part of this document states the required behavior.

   > OD-COMMIT-BLOCKED, DECIDED by the Client, 2026-10-12. When the device refuses an activation scoped to the module's own administrator because other administrators have uncommitted changes that the device will not separate from the module's, the call ends with error class `BLOCKED_BY_OTHER_ADMIN`, `retryable: true`, and an `error_detail` that names the administrators and the objects the device listed (redacted as A.8 requires). What the module then does is set by the context field `vendor_options.blocked_commit_policy`:
   >
   > - `undo_and_retry` (the default, also when the field is absent): the module removes its own staged change of that call through the clean-failure path of A.2.8 and sends no further activation request; `state: failed`.
   > - `keep_staged`: the module leaves its change staged and sends no further activation request; `state: staged`, `succeeded: false`. The next call with `activate: true` retries the activation.
   > - `full_commit_with_consent`: only when the context also carries `vendor_options.blocked_commit_consent: true`, the module sends one activation that includes the other administrators' changes, waits for it, reads back as A.2.6 requires, and names in the result field `committed_for_others` the administrators the device named in its refusal. The consent covers every pending change on the device: the activation commits all of them, also changes the device did not list or that were staged after the refusal, so the result also carries `may_include_unlisted: true` (decided by the owner on 2026-10-13, round-3 review findings S7 and C2 part B). Without that consent it behaves as `undo_and_retry` and says so in `error_detail`.
   >
   > Any other value of either field is `VALIDATION`. The module never sends an activation that includes another administrator's changes under the first two policies, and never without the consent field. `activate()` and `verify_status()` that meet the refusal return the same class. The vendor part states how the device signals the refusal.
8. **Clean failure.** When a call fails part of the way, the module removes the objects it created for that call and nothing else, and discards its own staged, uncommitted changes. No object created by the module outlives the last rule that uses it.

   > OD-UNDO-BUDGET, DECIDED by the Client, 2026-10-11: option (a). Every call that writes keeps a share of its deadline for its undo steps (a constant the Client sets at integration, default 20 percent): the forward steps stop when only that share is left. Whatever the module could not undo is named in `error_detail` and in `created_objects`.

9. **No hidden lifetime.** A rule stays until `RemoveBlockRule` is called. `ttl_seconds` in the payload is carried into the rule's comment for the reader and is not acted on by the module.
10. **Stateless between calls.** The module keeps nothing on disk. An in-memory session or token may be reused within one process. Every fact the module needs arrives in the call.
11. **Bounded calls.** Every method runs under a deadline set when the adapter is built (OD-DEADLINE below) and returns before it expires. No call blocks without a timeout. No background threads.

    > OD-DEADLINE, DECIDED by the Client, 2026-10-11: option (a), configured at integration. The deadline is a hard bound on the whole call: the call returns no later than the deadline after entry, counting name resolution, connection, handshake, every read of a slow answer, every wait named by a `Retry-After` header and every undo step. The deadline is set when the Client builds the module's adapter (a constructor argument, default 30 seconds) and is not a value of the context; a context that carries `deadline_seconds` is `VALIDATION`. The setting is the ceiling, so no customer can lengthen a call.

12. **Secrets.** Credentials arrive in the connection context. The module never writes a credential, token, session id or API key to a log, an error message, a result or a recorded exchange. TLS verification is always on; the server certificate is verified against the CA bundle supplied in the context, and there is no switch that turns verification off.

    > OD-TLS, DECIDED by the Client, 2026-10-11: option (a). TLS 1.3 only, with no option; a firewall that cannot negotiate it is error class `TLS`. PAN-OS 11.1.15 speaks TLS 1.3 and accepts it as its minimum (VERIFIED 2026-10-09).

13. **Transport hardening.** The module never follows an HTTP redirect; a 3xx answer is `VENDOR_ERROR`. It ignores proxy settings from the environment and connects only to the host of `mgmt_url`.

    > OD-ADDR, DECIDED by the Client, 2026-10-11: option (a). The module resolves the host of `mgmt_url` once, inside the deadline, refuses loopback, link-local, unspecified and multicast addresses and any address outside an allow-list that the Client passes in when it builds the adapter (`VALIDATION`), connects to that same resolved address, and verifies the certificate against the host name. An empty allow-list allows every address that the fixed rule does not refuse.

    > OD-SIZE, DECIDED by the Client, 2026-10-11: option (a). Fixed ceilings, constants the Client may change at integration: 4 MiB per answer, 10,000 entries per list, 1,024 characters per string of firewall text returned to the caller. An answer over the ceiling is `VENDOR_ERROR` (never cut and read); every returned string is cut after redaction.

14. **Match on content and position.** A rule on the firewall matches the payload only when every item of this list agrees with what the module would write for that payload: the sources, the destinations, the service, the action, the enabled state, the negation of the source and of the destination, the zones, the application, the user, the schedule, and every other match field the vendor part names. The position must also hold: no enabled rule that allows the same traffic may sit above the block rule in the order in which the firewall evaluates its rules. Any difference in content or position is error class `CONFLICT`. A rule that differs is never reported as `already_present` and never as `enforced`. This rule applies to `apply_block_rule` on a rule that already exists, to the read-back of A.2.6, to `verify_status`, and to the pass rule of a provider block (A.4.7). The check of the position costs one read of the rule order for each check of the position. Each vendor part states the vendor's fields and how the module decides that a rule above allows the same traffic.

## A.3 Implementation language and dependencies

- Python 3.14, the version the Client runs.
- The code follows the Client's Python conventions in `PYTHON.md`, which is attached to this statement of work and is part of it: PEP 8 with lines of at most 88 characters, PEP 257 docstrings, type hints on every function in the `typing` module forms (`List[str]`, `Dict[str, int]`), a comment for each function and for each design decision, defensive handling of edge cases, unit tests documented with docstrings, installs inside a virtual environment, and no suppressed deprecation warning.
- The code passes `mypy --strict`, `ruff`, `black --check` and `flake8`, the last three configured for the 88-character line. The last three must pass on the source code and on the test code. The delivery must carry the configuration files of these tools, so that each tool gives the same result in the delivered folder standing alone.
- Runtime dependencies: the Python standard library only. HTTP is done with `urllib` from the standard library, as in the Client's existing adapters; no third-party HTTP client. Test-only dependencies (for example `pytest`) are allowed, version-pinned to the latest release, under permissive licenses only (MIT, BSD, Apache-2.0). The delivery must declare every test-only dependency, with its pinned version, in a requirements file.
- No vendor SDK or third-party wrapper for the firewall API (for example `pan-os-python`, `fmcapi`, `fortiosapi`, `cp_mgmt_api_python_sdk`). Every request the module sends must be visible in the module's own code as a method, a URL and a body, because the Client re-implements the wire protocol from the delivered code and the recorded exchanges.
- All vendor translation logic (payload to request bodies, response to result) is in pure functions with no I/O, separate from the transport.

## A.4 Plug-in interface

Every module implements this interface. Method names are normative. `ctx` is the connection context of A.5.

```python
class FirewallAdapter(Protocol):
    def capabilities(self) -> Capabilities: ...
    def authenticate(self, ctx: Context) -> AuthResult: ...
    def refresh_session(self, ctx: Context) -> AuthResult: ...
    def health_check(self, ctx: Context) -> HealthResult: ...
    def apply_block_rule(self, ctx: Context, rule_payload: Dict[str, Any]) -> RuleResult: ...
    def remove_block_rule(self, ctx: Context, rule_id: str) -> RuleResult: ...
    def verify_status(self, ctx: Context, rule_payload: Dict[str, Any]) -> RuleResult: ...
    def list_managed_rules(self, ctx: Context) -> ListResult: ...
    def apply_provider_block(self, ctx: Context, block_payload: Dict[str, Any]) -> RuleResult: ...
    def remove_provider_block(self, ctx: Context, rule_name: str, pass_rule_name: str) -> RuleResult: ...
    def activate(self, ctx: Context) -> RuleResult: ...
    def close(self, ctx: Context) -> None: ...
```

| # | Method | Contract |
|---|---|---|
| A.4.1 | `capabilities()` | Static descriptor, no network call: vendor tag, supported software versions, supported destination kinds, maximum lengths of rule name, object name and comment, allowed name characters, activation model (`immediate`, `commit`, `deploy`, `publish_install`), and whether activation can be limited to the module's own changes. |
| A.4.2 | `authenticate()` / `refresh_session()` | Obtain or renew the vendor session or token. Called implicitly by every other method when no valid session exists. An expired session met in the middle of a call is renewed once and the request repeated once; a second refusal is `AUTH_FAILED`. Where the credential is static and the vendor has nothing to obtain, the vendor part states whether `authenticate` sends a request; where it sends none, the result must say `verified: false` (A.4.11). |
| A.4.3 | `health_check()` | Read-only. Proves reachability, TLS, sign-in and every privilege that a read can prove, and returns the device model, serial or identifier, and software version. It must send the same read that the read-back of A.2.6 uses, so that an account that cannot read back fails here with `PERMISSION_DENIED` and not after its first block. A privilege that only a write or an activation can prove is not proved here; the vendor part names each such privilege. Writes nothing, stages nothing, takes no lock. |
| A.4.4 | `apply_block_rule()` | Validate the payload, query for the rule by name (A.2.5) and compare a rule found as A.2.14 requires, create the source and destination objects that do not exist yet, create the deny rule at the configured placement with logging on, activate when `activate` is true, read the rule back (A.2.6), return the vendor-native rule id. |
| A.4.5 | `remove_block_rule()` | Delete the rule, then delete each object the rule used that nothing else on the firewall still uses, activate, confirm by a read that the rule is absent. A rule that is already absent is success. An object that a rule or group outside the managed prefix still uses must stay. A delete that the vendor refuses because the object is still in use is not a failure of the call; the object stays. |
| A.4.6 | `verify_status()` | Read-only query for one rule by name. Returns state `enforced`, `staged`, `activating` or `absent`, the vendor-native rule id, and the rule's source, destination and action as read from the firewall, in `observed` (A.7). A rule that is present and does not match (A.2.14), a disabled rule included, is `succeeded: false`, `state: failed`, `error_class: CONFLICT`, with `observed` filled. The method takes the rule payload and compares all of A.2.14 (OD-VERIFY-INPUT, below the table). `absent` is returned only when the module has proved that the rule is absent; the vendor part states the proof. This is the call the Rules Engine uses to detect a rule that an administrator removed or changed. |
| A.4.7 | `apply_provider_block()` / `remove_provider_block()` | Block one destination for every source except a list of exempt source addresses: one pass rule for the exempt sources placed directly ahead of one deny rule for all sources, both bearing names from the payload. Calling it again with a changed exempt list changes the existing pass rule in place; the deny rule is never removed and re-created to do so. An empty exempt list means the deny rule alone: when the list becomes empty the pass rule is deleted. An exempt source object that the changed list no longer names, and that nothing else uses, is deleted (A.2.8). On every call the module checks that an existing pass rule still sits directly ahead of the deny rule; a pass rule elsewhere is `CONFLICT` (A.2.14). See OD-PROVIDER-ID below the table. |
| A.4.8 | `list_managed_rules()` | Read-only. Every rule on the firewall whose name begins with the managed prefix, with its vendor-native id, name, source, destination, action and enabled flag. Paginates until complete; a partial list is an error, never a short answer. The vendor part states which configuration the list reads (staged or in force) and how the module knows the list is complete. See OD-LIST-FAULT below the table. |
| A.4.9 | `activate()` | Run the vendor's activation step once for everything the module has staged, for a caller that applied several rules with `activate: false`. On a vendor whose changes are immediate it returns success without a request. See OD-ACTIVATE and OD-BATCH below the table. |
| A.4.10 | `close()` | End the vendor session (logout) where the vendor has one. Safe to call twice. |

Decisions on the interface (2026-10-11).

> OD-LIST-FAULT, DECIDED by the Client, 2026-10-11: option (a). `list_managed_rules` returns `ListResult` (A.4.11): the rules and the error fields of A.7. A fault is `succeeded: false` with an empty `rules` list; no exception is raised for a vendor fault by any method.

> OD-PROVIDER-ID, DECIDED by the Client, 2026-10-11: option (b). `remove_provider_block(ctx, rule_name, pass_rule_name)` takes both names from the Rules Engine. The `rule_id` returned for a provider block is the name of the deny rule.

> OD-ACTIVATE, DECIDED by the Client, 2026-10-11: option (a). After the activation step finished, `activate()` lists the managed rules and reads each one back as A.2.6 and A.2.14 require. It reports `enforced` only when every managed rule is in force and matches its position rule; otherwise it reports the first fault and names in `error_detail` each managed rule that is not proved. "There are no changes to commit." is followed by the same proof.

> OD-BATCH, DECIDED by the Client, 2026-10-11: option (a). When the activation step of `activate()` fails, the module leaves the batch staged and names in the result every managed rule that is staged and not in force; the Rules Engine removes or retries them.

> OD-VERIFY-INPUT, DECIDED by the Client, 2026-10-11: option (a). `verify_status` takes the rule payload of A.6 in place of the name and compares all of A.2.14 (content and position). The payload's `activate` field is ignored by this method; it writes nothing.

### A.4.11 Result types

`RuleResult` is the result of A.7. The other types named in the interface have these fields. A vendor part may add fields and names each one it adds.

| Type | Field | Type of the field | Meaning |
|---|---|---|---|
| `Capabilities` | `vendor` | string | The vendor tag of the vendor part |
| | `supported_versions` | list of string | The software releases the module supports |
| | `destination_kinds` | list of string | Of `fqdn`, `ip`, `cidr` |
| | `max_rule_name_length`, `max_object_name_length`, `max_comment_length` | integer | The limits the module enforces before any request |
| | `allowed_name_characters` | string | The characters the module accepts in a rule name and an object name |
| | `activation_model` | string | `immediate`, `commit`, `deploy` or `publish_install` |
| | `activation_scoped_to_own_changes` | boolean | Whether the activation step can be limited to the module's own changes |
| `AuthResult` | `request_id`, `succeeded`, `retryable`, `error_class`, `error_detail` | as in A.7 | As in A.7 |
| | `verified` | boolean | True only when the firewall accepted the credential in this call |
| `HealthResult` | `request_id`, `succeeded`, `retryable`, `error_class`, `error_detail` | as in A.7 | As in A.7 |
| | `model`, `serial`, `software_version` | string or null | As read from the firewall |
| `ListResult` | `request_id`, `succeeded`, `retryable`, `error_class`, `error_detail`, `vendor_response` | as in A.7 | As in A.7 |
| | `rules` | list of `ManagedRule` | Every managed rule when `succeeded` is true; empty otherwise (OD-LIST-FAULT) |
| `ManagedRule` | `rule_id`, `name` | string | The vendor-native id and the name |
| | `source`, `destination` | list of string | As the firewall holds them; where the vendor's rule holds object names, the names, not resolved to addresses |
| | `action` | string | The vendor's own word for the action |
| | `enabled` | boolean | |

### Activation step per vendor

A write through a vendor's interface is not always in force when the write returns. Each module must run the activation step of its vendor, wait for it to finish, and only then report `enforced` (A.2.6). The requirement per vendor:

| Vendor | Is a write in force at once? | Activation step the module must run | How the module knows it finished | Whose changes the step activates |
|---|---|---|---|---|
| Palo Alto Networks (PAN-OS) | No. A write changes the candidate configuration only. | A commit through the XML API, always the partial commit limited to the module's own administrator (1.3, 1.5) | The commit returns a job id; the module polls the job to its end | The module's own only; others' only under OD-COMMIT-BLOCKED with consent (A.2.7, 1.5) |
| Cisco (Management Center) | No. A write changes the policy on the Management Center only. | A deployment request for each target device (2.3, 2.5) | The request returns a task id; the module polls the task to its end | Every pending change of the device, including other administrators'; governed by `deploy_policy` (2.5) |
| Fortinet (FortiOS) | Yes. | None. `activate()` succeeds without a request (3.5). | The write's own answer, then the read-back | Not applicable |
| Check Point (Management API) | No. A write is private to the module's session. | Two steps: `publish`, then `install-policy` on the target gateways (4.3, 4.5) | Each returns a task id; the module polls each task to its end | Publish: the module's own session only. Install: everything published to the policy package at that moment |

A module that writes a rule and returns without running and confirming its vendor's activation step has not met this statement of work. The result states of A.7 map to this table: `staged` is written and not yet activated, `activating` is an activation step still running, `enforced` is activated and read back, `in_force_unproven` is activated with the read-back not completed.

## A.5 Connection context

```json
{
  "vendor": "palo_alto_panos",
  "mgmt_url": "https://fw1.example.net",
  "credentials": {"kind": "api_key", "api_key": "<secret>"},
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "managed_prefix": "EP-",
  "request_id": "0b6f0c1e-6d0e-4a55-9a43-6f1f3a2c9d11",
  "placement": {"mode": "top"},
  "vendor_options": {}
}
```

- `credentials.kind` is `api_key`, `token` or `user_password`; each vendor part names the kinds it accepts. The secret fields are `api_key` for `api_key`, `token` for `token`, and `username` and `password` for `user_password`. A kind the vendor part does not accept is `VALIDATION`.
- `request_id` is optional. It serves the methods that take no payload (`remove_block_rule`, `list_managed_rules`, `health_check`, `activate`, `remove_provider_block`, `authenticate`, `refresh_session`), which A.7 and A.8 require to echo and log one. When a payload carries a `request_id`, that one is used. When neither carries one, the module generates one for the call.
- `placement.mode` is `top` (ahead of every rule in the target rulebase), `before` (directly ahead of the rule named in `placement.anchor`) or `container` (inside the vendor's named grouping given in `placement.container`). Each vendor part maps these to its own object model.
- `vendor_options` carries the vendor-specific settings each vendor part defines (virtual system, policy name, policy package, zones, target devices). An unknown key is error class `VALIDATION`.

## A.6 Rule payload (input from the Rules Engine)

```json
{
  "schema_version": "1.0",
  "request_id": "0b6f0c1e-6d0e-4a55-9a43-6f1f3a2c9d11",
  "rule_name": "EP-10.100.5.194-anthropic-a1b2c3d4",
  "action": "block",
  "source": {"kind": "ip", "value": "10.100.5.194", "object_name": "EP-src-10.100.5.194"},
  "destination": {"kind": "fqdn", "value": "api.anthropic.com", "object_name": "EP-dst-api.anthropic.com"},
  "service": {"protocol": "tcp", "port": 443, "object_name": "EP-svc-tcp-443"},
  "ttl_seconds": null,
  "comment": "EP provider=Anthropic risk=85 detection=7f3c https://app.example.net/detections/7f3c",
  "tags": ["7f3c", "Anthropic", "risk=85"],
  "activate": true
}
```

The names in this sample contain dots. A vendor may refuse a dot in a name, and a vendor part may therefore refuse this sample as it stands (A.2.3). The Rules Engine sends names that conform to what `capabilities()` of the module reports.

| Field | Type | Rule |
|---|---|---|
| `schema_version` | string | `1.0`. Any other value is `VALIDATION`. |
| `request_id` | string | Echoed in every log line and in the result. |
| `rule_name` | string | The identifier of the rule on the firewall. Begins with the managed prefix. |
| `action` | string | `block`. The module writes the vendor's silent drop action, never a reset or a reject that answers the sender. |
| `source.kind` | string | `ip` (one IPv4 or IPv6 host address). |
| `destination.kind` | string | `fqdn` (the normal case), `ip` or `cidr`. The module writes exactly the kind it is given and never resolves a name itself. |
| `source.object_name`, `destination.object_name` | string | Names of the address objects to create or reuse. An object that exists under that name with a different value is `CONFLICT`. Two values that mean the same address (a host address with and without its host mask) are the same value. |
| `service` | object | `protocol` is `tcp` or `udp`; `port` is 1 to 65535; `object_name` is the name of the service object to create or reuse on a vendor that needs one. |
| `ttl_seconds` | integer or null | Informational only (A.2.9). |
| `comment` | string | Written to the rule's description or comment field. Longer than the vendor's limit is `VALIDATION`; the module never truncates. |
| `tags` | array of string | Written to the vendor's tag or custom fields where the vendor has them; otherwise ignored. |
| `activate` | boolean | `true`: the call must end with the rule in force, also when the rule was already staged by an earlier call (A.2.5). `false`: stage only and return state `staged`. |

A field that this table does not name is `VALIDATION`.

The provider block payload of A.4.7 has the same fields, with `source` replaced by `"exempt_sources": [{"kind": "ip", "value": "...", "object_name": "..."}]` and with `rule_name` joined by `"pass_rule_name": "..."`.

## A.7 Result (output to the Rules Engine)

```json
{
  "request_id": "0b6f0c1e-6d0e-4a55-9a43-6f1f3a2c9d11",
  "succeeded": true,
  "state": "enforced",
  "rule_id": "<vendor-native id>",
  "rule_name": "EP-10.100.5.194-anthropic-a1b2c3d4",
  "already_present": false,
  "retryable": false,
  "error_class": null,
  "error_detail": null,
  "activation_id": null,
  "created_objects": ["EP-src-10.100.5.194", "EP-dst-api.anthropic.com"],
  "observed": null,
  "retry_after_seconds": null,
  "vendor_response": {"http_status": 200, "vendor_code": null, "excerpt": ""},
  "committed_for_others": null,
  "may_include_unlisted": null
}
```

`committed_for_others` is null, or the list of administrators the device named in its refusal when an activation under `blocked_commit_policy: full_commit_with_consent` may have run (OD-COMMIT-BLOCKED, A.2.7). `may_include_unlisted` is null when `committed_for_others` is null, and `true` when it is set: that activation commits every pending change on the device, so changes of administrators the list does not name may have been committed too.

`state` is one of `enforced`, `staged`, `activating`, `absent`, `in_force_unproven`, `failed`. A transient vendor fault is never raised as an exception: it is returned as `succeeded: false` with `retryable: true`. An exception is allowed only for a programming error in the caller, and the only such error is a missing required field of the context. Every other value of the context or of a payload that the module cannot accept, whatever its type or size, is `VALIDATION`. Every answer of the firewall that the module cannot read is `VENDOR_ERROR`, returned after the undo steps of A.2.8.

`in_force_unproven` means that the vendor's activation step finished successfully and the read that proves its result (A.2.6) did not complete, because it was refused, timed out or met a transport fault. In this state `succeeded` is false. `retryable` is true, whatever the error class; here it means that the caller may call `verify_status` again, not that it should repeat the write, and it overrides the table of error classes. `error_class` is the class of the read that failed. `activation_id` names the activation. `error_detail` says that the activation succeeded and that the proof is missing. The module must leave the change in place and must undo nothing. The caller must not take this state for a block in force; it proves the block with `verify_status`. After a removal the state means that the removal was activated and that the proof of absence is missing (a drafting proposal beyond decision D2, which speaks of a block that stays in place; for the Client to confirm).

`retry_after_seconds` is null, or the time after which the caller should settle the state with `verify_status`; it is set only when the fate of an activation request is unknown (OD-COMMIT-UNKNOWN, 1.3).

`observed` is null, or the rule as read from the firewall: `{"source": [...], "destination": [...], "service": [...], "action": "...", "enabled": true}`. Where the vendor's rule holds object names, `observed` carries the names and does not resolve them to addresses. `verify_status` fills it whenever it found the rule. A `CONFLICT` under A.2.14 fills it and names the field that differs in `error_detail`.

### Error classes (the same for every vendor; for state `in_force_unproven` see A.7 for `retryable`)

| `error_class` | Meaning | `retryable` |
|---|---|---|
| `AUTH_FAILED` | Credentials refused, or the session refused again after one renewal | false |
| `PERMISSION_DENIED` | Signed in, but the account lacks a needed privilege | false |
| `VALIDATION` | The payload or context is not acceptable to the module or to the vendor | false |
| `CONFLICT` | A rule or object of that name exists with different content, or the rule's position does not hold (A.2.14) | false |
| `NOT_FOUND` | A configured policy, layer, zone, device or anchor does not exist | false |
| `LOCKED` | A person or another session holds a lock the module must not take | true |
| `RATE_LIMITED` | The vendor asked the module to slow down | true |
| `QUOTA_EXCEEDED` | A vendor capacity limit (objects, rules, sessions) is reached | false |
| `TIMEOUT` | The deadline budget ran out before the vendor answered | true |
| `UNREACHABLE` | No connection, DNS failure, connection refused | true |
| `TLS` | The server certificate did not verify against the supplied CA bundle | false |
| `ACTIVATION_FAILED` | The vendor's commit, deploy or install step reported failure | true |
| `ACTIVATION_BLOCKED` | The rule is staged, and the vendor's activation step would also activate changes made by someone else (A.2.7) | true |
| `BLOCKED_BY_OTHER_ADMIN` | The device refused the activation scoped to the module's administrator because of other administrators' uncommitted changes (OD-COMMIT-BLOCKED, A.2.7) | true |
| `VENDOR_ERROR` | Any other vendor response the module does not recognise (5xx is retryable, the rest is not) | by status |

### Retry inside a call

At most three attempts per HTTP request. Exponential backoff with full jitter: base 1 second, factor 2, cap 8 seconds. A `Retry-After` header is honoured when present. Retries stop when the deadline budget cannot cover another attempt, and the call returns `TIMEOUT` with `retryable: true`. The Rules Engine owns every retry beyond that.

## A.8 Logging

Structured JSON lines on a standard `logging` logger named after the module. Every line carries `request_id`, the method, the HTTP method and path (no query secrets), the HTTP status and the elapsed milliseconds. Request and response bodies are logged only at debug level and only after the redaction function has removed every credential field. A unit test feeds each credential kind through the logger and fails if the secret appears. The test must feed each secret in these forms and must fail if the secret, or a part of it that a cut of the text left over, appears in a log line, a result or an exception text: as sent; URL-encoded; JSON-escaped; XML-escaped; inside an XML element whose start tag carries an attribute or a space; inside a text that is cut to a shorter length; and with a line break at its end.

## A.9 Tests and evidence required for every module

A test is evidence only when it fails if the behavior it names is absent. The Client may check any test by disabling that behavior in the delivered code; a test that still passes is not evidence, and its criterion counts as not met.

1. **Unit tests** for all translation logic and all error classification, run with a mocked transport, no network. Line coverage of the translation and classification code at or above 90 percent.
2. **Integration tests** run with one command against a lab firewall of the vendor (a virtual appliance is sufficient), covering every acceptance criterion of the vendor part. A test that is skipped, deselected or not run counts as failed; the run must report zero skipped tests. The tests must change and remove only what the same run created. They must not remove a rule or object that existed before the run, whatever its name.
3. **Recorded exchanges.** For every acceptance criterion, the full sequence of HTTP requests and responses as sent and received in the lab, stored as files, with every secret replaced by a fixed marker. The Client replays these files against its own implementation. An exchange that was written by hand or generated, and not received from a firewall, is not evidence for an acceptance criterion and must be marked as such in its file.
4. **Before-and-after configuration evidence.** An export of the firewall configuration before and after the integration test run, with a comparison showing that only names with the managed prefix were added, changed or removed. The comparison must cover the whole content of the two exports, not the names alone: a difference in any rule, object or setting whose name does not bear the managed prefix, a changed position of such a rule included, fails the test. The two exports and the comparison are delivered as files.
5. **Least-privilege account.** The exact steps to create the firewall account the module uses, with the smallest set of privileges that passes the integration tests, and a test showing that an account with less privilege produces `PERMISSION_DENIED`.

## A.10 Delivery order and acceptance

The modules are delivered and accepted one at a time, in this order: Palo Alto Networks, Cisco, Fortinet, Check Point. Work on a module begins when the previous module has been accepted. A module is accepted when every item of its deliverables checklist is delivered and every acceptance criterion of its vendor part passes in the Builder's lab and again when the Client runs the integration tests against its own lab firewall. A criterion whose test was skipped, or whose only evidence is an exchange not received from a firewall (A.9.3), has not passed.

> OD-LAB, DECIDED by the Client, 2026-10-11: option (a). Both labs, as version 1 says: the Builder's lab first, then the Client's lab.

All delivered code, tests, recorded exchanges and documents are work made for the Client, and the Client owns them on acceptance.

---

# Part 1: Palo Alto Networks (PAN-OS)

## 1.1 Executive Summary and Module Scope

This module applies and removes drop rules on one Palo Alto Networks next-generation firewall through the firewall's own PAN-OS management interface. It writes address objects and security rules with the PAN-OS REST API, activates them with a commit limited to its own administrator account through the PAN-OS XML API, and proves the result by reading the rule back.

| Item | Value |
|---|---|
| Vendor tag | `palo_alto_panos` |
| Target | A PAN-OS firewall (hardware or VM-Series), addressed directly at its management interface |
| Supported software | PAN-OS 11.1, 11.2 and 12.1. PAN-OS 12.2 is also in the vendor's standard support on 2026-10-09 and is not a supported release of this module. The integration tests run on 11.1 and on the newest 12.1 release the Builder can license. |
| Not targeted | Panorama, Cloud NGFW, Prisma Access, Strata Cloud Manager (see 1.7) |
| Interfaces used | PAN-OS REST API (`/restapi/<version>/...`) for objects and rules; PAN-OS XML API (`/api/`) for the key, the commit, the job status and the reads of the running configuration |
| Activation model | `commit`, limited to the module's own administrator (`capabilities().activation_scoped_to_own_changes` is true) |
| Device facts | A fact marked VERIFIED in this part was seen on a VM-Series firewall running PAN-OS 11.1.15 on 2026-10-09. No fact is verified on 11.2 or 12.1 yet. |

Vendor references: PAN-OS REST API guide (`docs.paloaltonetworks.com/ngfw/api/get-started-with-the-pan-os-rest-api` and its pages "Access the PAN-OS REST API", "PAN-OS REST API Request and Response Structure", "Work With Address Objects", "Create a Security Policy Rule"), and the XML API pages "Generate an API Key", "Commit" and "PAN-OS XML API Error Codes". The firewall also serves its own reference at `https://<firewall>/restapi-doc`, which is the authority for field names on the tested version. On PAN-OS 11.1.15 that page redirects to the web login (VERIFIED 2026-10-09), so it is read with an account that may use the web interface, not with the module's account.

## 1.2 Architecture and Plug-In Interface

The module is the only component that speaks PAN-OS. The Rules Engine passes the context of A.5 and the payload of A.6 and receives the result of A.7. Nothing vendor-specific crosses that boundary except the keys of `vendor_options`.

```
Rules Engine --(payload A.6)--> palo_alto_panos module --(HTTPS)--> PAN-OS management interface
             <--(result A.7)---                         REST: objects, rules   XML: keygen, commit, jobs, running configuration
```

`vendor_options` for this module:

| Key | Default | Meaning |
|---|---|---|
| `vsys` | `vsys1` | Virtual system that holds the objects and the rule (`location=vsys&vsys=<vsys>`) |
| `rest_version` | none, required | Version segment of the REST path, as listed by the firewall's `/restapi-doc` (for example `v11.1`). VERIFIED on PAN-OS 11.1.15, 2026-10-09: `/restapi/v11.1/` answers. |
| `from_zones` | `["any"]` | Source zones of the rule |
| `to_zones` | `["any"]` | Destination zones of the rule |
| `log_setting` | none | Name of an existing log forwarding profile to attach to the rule |
| `commit_admin` | the account that owns the key | Administrator name used in the partial commit |
| `blocked_commit_policy` | `undo_and_retry` | `undo_and_retry`, `keep_staged` or `full_commit_with_consent` (OD-COMMIT-BLOCKED, A.2.7; 1.5) |
| `blocked_commit_consent` | `false` | A bool; must be `true` for `full_commit_with_consent` to send a full commit |

> OD-COMMIT-ADMIN, DECIDED by the Client, 2026-10-11: option (a). `commit_admin` is required with `api_key`, and with `user_password` it must equal `username` (any other value is `VALIDATION`). Before its first commit in a process the module proves by a read that the key belongs to that administrator. The read is verification item V1.21, VERIFIED on PAN-OS 11.1.15, 2026-10-11: the operational command `<show><admins></admins></show>` lists one entry per session with `admin`, `from`, `type`, `session-start`, `idle-for` and `session-expiry`; a session opened with an API key reads `type` "XML API" (not "API"); the entry of the session that made the request carries an empty `self` child, and no other entry does. The proof holds when the entry marked `self` names `commit_admin` and is an XML API session.

Object model. One block is three address or service objects at most and one security rule, all in the configured virtual system:

| Payload element | PAN-OS object |
|---|---|
| `source` (`ip`) | Address object, type `ip-netmask`, value `<ip>/32` (or `/128`) |
| `destination` (`fqdn`) | Address object, type `fqdn` |
| `destination` (`ip`) | Address object, type `ip-netmask`, value `<ip>/32` (or `/128`) |
| `destination` (`cidr`) | Address object, type `ip-netmask`, value as given |
| `service` | Service object named `service.object_name` (protocol and destination port) |
| the block | Security rule named `rule_name`: the source object, the destination object, application `any`, the service object, action drop, log at session end |

Method behavior on PAN-OS:

- `apply_block_rule`: (1) `GET` the rule by name; apply A.2.5 and compare a rule found as A.2.14 and "Match on PAN-OS" below require. (2) `GET` each object by name (the two address objects and the service object); create the missing ones with `POST`; an object present with another value is `CONFLICT`. (3) `POST` the security rule. (4) Place it: `POST ...SecurityRules:move` with `where=top`, or `where=before&dst=<anchor>`. `placement.mode = container` is `VALIDATION` on this vendor. After the move and before any commit the module checks the position of the new rule ("Match on PAN-OS" below); a failed check is `CONFLICT` and the module removes what it staged in that call (A.2.8). (5) When `activate` is true, commit (below) and wait for the job. This step also runs when step 1 found a matching rule that is not yet in force (A.2.5). (6) Read the rule back from the running configuration with the operational command of 1.3 and compare it as A.2.14 requires. (7) Return `rule_id` equal to the rule name, which is the native identifier of a PAN-OS rule within its virtual system.
- `remove_block_rule`: delete the rule first, then each object nothing else references (PAN-OS refuses to delete an object that is still referenced; a delete refused for that reason leaves the object and is not a failure), commit, confirm absence by the proof of absence of 1.3.
- `verify_status`: read the rule from the running configuration with the operational command of 1.3 (`enforced` when it matches, A.4.6), else from the candidate configuration (`staged`, or `activating` when the job list of 1.3 shows a commit job of the commit administrator still running), else `absent`, and `absent` only by the proof of absence of 1.3.
- `apply_provider_block`: a pass rule (action allow) whose sources are the exempt source objects, placed directly `before` a drop rule with source `any`; both to the one destination object. A changed exempt list is a `PUT` of the pass rule. On every call the module reads the rule order and checks that the pass rule sits directly ahead of the drop rule (A.4.7).
- `activate`: one partial commit for everything staged by the module's administrator.
- `list_managed_rules`: the REST list of 1.3. The REST API serves the candidate configuration, so the list holds rules that are staged and not yet in force, and does not hold a rule whose deletion is staged. The list is complete only when the number of entries received equals the total the answer states (`@total-count`); any other answer is a partial list (A.4.8).
- `health_check`: one read-only REST list call, the system information request of the XML API for model, serial and software version, and one read of the running configuration with the operational command of 1.3 (the parent node of the rules). No commit, no lock. A refusal of any of the three is a failed health check. The right to write through the REST API and the right to commit cannot be proved by a read and are not proved here; a missing one shows as `PERMISSION_DENIED` on the first `apply_block_rule`.
- `authenticate`: with `credentials.kind = api_key` the module has nothing to obtain; it sends no request and returns `verified: false`. `health_check` proves the key.

Match on PAN-OS (A.2.14). The module compares these fields of a rule: `from`, `to`, `source`, `destination`, the negation of the source and of the destination, `source-user`, `application`, `service`, `category`, `source-hip`, `destination-hip`, the schedule, `action` and the disabled state. The JSON keys of the negation, the schedule and the disabled state are confirmed in the lab (V1.15). For the position the module reads the rules in their order: the rules in force with the operational command of 1.3, and for a rule that is only staged the REST list (V1.19). A rule above the block rule is an allow rule for the same traffic when all of these hold: its action is allow; it is enabled; and the module cannot show from that rule's own fields that it cannot match the block's zones, source, destination and service. A member that the module cannot resolve to addresses with the reads its role allows (`any`, a dynamic address group, an address group not yet in force, a region) counts as a possible match. This test is the drafting of decision D3 for PAN-OS; the actions of a PAN-OS rule are listed in the fact sheet version 2, and allow is the only one that passes traffic. Such a rule above the block rule is `CONFLICT`.

## 1.3 Vendor API and Authentication Specification

Authentication. The module accepts `credentials.kind = api_key` (preferred) or `user_password`; `token` is `VALIDATION`. With `user_password` it obtains a key and holds it in memory only:

```
POST https://<firewall>/api/?type=keygen
Content-Type: application/x-www-form-urlencoded

user=<user>&password=<password>
```

Every later request carries the key in the header `X-PAN-KEY: <key>`. The key is never placed in a URL. A key stops working when its lifetime elapses (Device > Setup > Management > Authentication Settings > API Key Lifetime), when the account's password changes, when the account is deleted, or when the API key certificate is changed; the module then answers as A.4.2 requires. `refresh_session` repeats the key request when it holds a user and password, and otherwise returns `AUTH_FAILED`.

Facts about the key, VERIFIED on PAN-OS 11.1.15, 2026-10-09:

- A key was 164 characters long on a firewall with no API key certificate, and 737 characters long after an API key certificate (RSA 4096) and a key lifetime of 43200 minutes were configured in the same step, so the cause of the length is not isolated. The module must accept a key of either length.
- Setting the password hash of an account stops that account's key at once, before any commit.
- Changing the API key certificate stops every existing key at the commit.

Sessions after a restart, VERIFIED on PAN-OS 11.1.15, 2026-10-11: after a stop and start the configuration is intact, but for about three minutes after the management web server first answers, every keyed XML API request is answered "API Error: API Key Certificate Not Configured", until the boot-time auto-commit has finished (`<show><jobs><all></all></jobs></show>` then lists the job of type `AutoCom` with status `FIN` and result `OK`). From power-on to the first keyed answer took about seven minutes. A caller (the Client's platform, or a test suite) must therefore wait until a keyed operational request answers with status `success` before it makes any call of A.4 after a restart; an answer of that text in that window is not a refused key and must not change the stored credentials. A call of A.4 made inside that window returns the class the table of 1.5 gives for that answer.

Endpoints used:

| Purpose | Method and path |
|---|---|
| Read one address object | `GET /restapi/<ver>/Objects/Addresses?location=vsys&vsys=<vsys>&name=<object>` |
| Create an address object | `POST /restapi/<ver>/Objects/Addresses?location=vsys&vsys=<vsys>&name=<object>` |
| Delete an address object | `DELETE /restapi/<ver>/Objects/Addresses?location=vsys&vsys=<vsys>&name=<object>` |
| Read, create, delete a service object | The same three calls on the service resource listed by `/restapi-doc` |
| Read one rule | `GET /restapi/<ver>/Policies/SecurityRules?location=vsys&vsys=<vsys>&name=<rule>` |
| List rules | `GET /restapi/<ver>/Policies/SecurityRules?location=vsys&vsys=<vsys>` |
| Create a rule | `POST /restapi/<ver>/Policies/SecurityRules?location=vsys&vsys=<vsys>&name=<rule>` |
| Change a rule (provider block) | `PUT /restapi/<ver>/Policies/SecurityRules?location=vsys&vsys=<vsys>&name=<rule>` |
| Move a rule | `POST /restapi/<ver>/Policies/SecurityRules:move?location=vsys&vsys=<vsys>&name=<rule>&where=top` (or `where=before&dst=<anchor>`) |
| Delete a rule | `DELETE /restapi/<ver>/Policies/SecurityRules?location=vsys&vsys=<vsys>&name=<rule>` |
| Commit own changes | `POST /api/?type=commit&action=partial&cmd=<commit><partial><admin><member>ADMIN</member></admin></partial></commit>` |
| Commit every administrator's changes (OD-COMMIT-BLOCKED, `full_commit_with_consent` with consent only) | `POST /api/?type=commit&cmd=<commit></commit>` |
| Commit job status | `POST /api/?type=op&cmd=<show><jobs><id>JOB</id></jobs></show>` |
| List of jobs (for `activating`) | An operational command, confirmed in the lab (V1.18) |
| Read one rule from the running configuration | `POST /api/` with `type=op` and `cmd=<show><config><running><xpath>RULES/entry[@name='<rule>']</xpath></running></config></show>` |
| Read the parent node of the rules from the running configuration | The same command with the xpath `RULES` |
| Read the rules in force, in their order | `POST /api/` with `type=op` and `cmd=<show><running><security-policy></security-policy></running></show>` |
| System information | `POST /api/` with `type=op` and `cmd=<show><system><info></info></system></show>` |

`RULES` stands for `devices/entry[@name='localhost.localdomain']/vsys/entry[@name='<vsys>']/rulebase/security/rules`.

The reads of the running configuration, VERIFIED on PAN-OS 11.1.15, 2026-10-09, with a key whose role has only Commit and Operational Requests on the XML API:

- The operational command with an xpath returns the rule (HTTP 200, status `success`).
- The configuration requests `type=config&action=show` and `type=config&action=get` are refused with HTTP 403 and the text "API Error: Type [config] not authorized for user role." The module must not use a `type=config` request.
- The command for the rules in force answers HTTP 200 with status `success`. The lab rulebase held one security rule, so how the answer gives the order and the index was not observed (V1.19).
- NOT VERIFIED: the fact sheet version 2 states that in the lab the fields `type` and `cmd` were sent in the body of the `POST`, form-encoded, and the key in the header; the lab files do not record the request form.

Proof of absence. The read of one rule from the running configuration answers HTTP 200 with status `error` and the text "No such node" both when the rule does not exist and when the path is wrong (VERIFIED on PAN-OS 11.1.15, 2026-10-09: the two answers were the same). The module must not read that answer as absence. The module returns `absent`, and confirms a removal, only when the read of the parent node of the rules succeeds and the rule names it lists do not hold the name. When the read of the parent node does not succeed, the result is never `absent`: it is the class of the fault. That the read of the parent node succeeds and lists the rule names is stated in the lab notes and was not among the measured requests. Whether "No such node" on the parent node means a missing virtual system (`NOT_FOUND`) or an empty rulebase is left to V1.16. What the parent node answers when the rulebase holds no rule at all is confirmed in the lab (V1.16).

A REST change alters the candidate configuration only. PAN-OS documents that a commit through the XML API is required before the change is in force. The commit answer carries a job id (`<job>4</job>`); the module polls the job until it finishes or the deadline budget is spent. When the budget is spent first, the result is `succeeded: false`, `state: activating`, `error_class: TIMEOUT`, `retryable: true`, with `activation_id` set to the job id, and `verify_status` completes the picture on a later call. The answer "There are no changes to commit." is success.

> OD-COMMIT-UNKNOWN, DECIDED by the Client, 2026-10-11: the module does not repeat the commit and undoes nothing. It returns the transport fault with `retryable: true`, the staged names in `created_objects` and `error_detail`, and `retry_after_seconds` (A.7), whose value is a constant the Client sets at integration (default 900 seconds). The module keeps no record of it (A.2.10): the Client's platform stores the result, settles the state with `verify_status` after that interval, and notifies whom it chooses. The platform side is described for its builder in the module's integration notes.

## 1.4 Data Mapping and Payload Translation

| Rules Engine field | PAN-OS field | Note |
|---|---|---|
| `rule_name` | rule `@name` and the `name` query parameter | Up to 63 characters; letters, digits, spaces, hyphens, underscores. Any other character is `VALIDATION`. |
| `source.object_name`, `destination.object_name` | address object `@name` | Up to 63 characters, same documented character set. A dot is not in the documented set; the Builder confirms in the lab whether PAN-OS accepts one (V1.10), and `capabilities()` reports the confirmed set so that the Rules Engine sends conforming names. Until V1.10 is answered a dot is `VALIDATION`, in a rule name and in an object name. |
| `source.value` | `ip-netmask` | Host address with `/32` or `/128` appended |
| `destination.value` (`fqdn`) | `fqdn` | Written as given |
| `destination.value` (`ip`) | `ip-netmask` | Host address with `/32` or `/128` appended |
| `destination.value` (`cidr`) | `ip-netmask` | Written as given |
| existing address object | `ip-netmask` | Compared by meaning: `10.0.1.10` equals `10.0.1.10/32` (A.6) |
| `service` | service object, referenced in rule `service.member` | |
| `action: block` | rule `action` | The drop action, not the deny action and not a reset action. The Builder confirms in the lab that it discards without answering the sender (V1.2). |
| `comment` | rule `description` | Up to 1,024 characters on a rule; 1,023 on an address object |
| `tags` | not written | PAN-OS tags are separate objects that must exist first; the module creates none |
| `vendor_options.from_zones`, `to_zones` | rule `from.member`, `to.member` | |
| `vendor_options.log_setting` | rule `log-setting` | Only when given |

Sample translation. Input: the payload of A.6 with object names that fit PAN-OS (`EP-src-10-100-5-194`, `EP-dst-api-anthropic-com`, `EP-svc-tcp-443`) and `rule_name` `EP-10-100-5-194-anthropic-a1b2c3d4`. Requests sent, in order, after the four reads that found nothing (the rule, the two address objects and the service object). The create of the service object `EP-svc-tcp-443` is sent after the two address creates and before the rule; its resource and body are verification item V1.3 and are not shown:

```
POST /restapi/v11.1/Objects/Addresses?location=vsys&vsys=vsys1&name=EP-src-10-100-5-194
{"entry":[{"@location":"vsys","@vsys":"vsys1","@name":"EP-src-10-100-5-194",
  "ip-netmask":"10.100.5.194/32","description":"EP managed"}]}

POST /restapi/v11.1/Objects/Addresses?location=vsys&vsys=vsys1&name=EP-dst-api-anthropic-com
{"entry":[{"@location":"vsys","@vsys":"vsys1","@name":"EP-dst-api-anthropic-com",
  "fqdn":"api.anthropic.com","description":"EP managed"}]}

POST /restapi/v11.1/Policies/SecurityRules?location=vsys&vsys=vsys1&name=EP-10-100-5-194-anthropic-a1b2c3d4
{"entry":[{"@location":"vsys","@vsys":"vsys1","@name":"EP-10-100-5-194-anthropic-a1b2c3d4",
  "from":{"member":["any"]},"to":{"member":["any"]},
  "source":{"member":["EP-src-10-100-5-194"]},
  "destination":{"member":["EP-dst-api-anthropic-com"]},
  "source-user":{"member":["any"]},"category":{"member":["any"]},
  "application":{"member":["any"]},"service":{"member":["EP-svc-tcp-443"]},
  "source-hip":{"member":["any"]},"destination-hip":{"member":["any"]},
  "action":"drop","log-end":"yes",
  "description":"EP provider=Anthropic risk=85 detection=7f3c https://app.example.net/detections/7f3c"}]}

POST /restapi/v11.1/Policies/SecurityRules:move?location=vsys&vsys=vsys1&name=EP-10-100-5-194-anthropic-a1b2c3d4&where=top

POST /api/?type=commit&action=partial&cmd=<commit><partial><admin><member>ep-firewall-svc</member></admin></partial></commit>
  -> <response status="success" code="19"><result><job>4</job></result></response>

POST /api/?type=op&cmd=<show><jobs><id>4</id></jobs></show>      (repeated until the job has finished)

POST /api/   type=op, cmd=<show><config><running><xpath>devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules/entry[@name='EP-10-100-5-194-anthropic-a1b2c3d4']</xpath></running></config></show>

POST /api/   type=op, cmd=<show><running><security-policy></security-policy></running></show>
```

The envelope (`entry`, `@location`, `@vsys`, `@name`), the `fqdn` and `ip-netmask` keys, the member lists of a rule and the move parameters are taken from the vendor's published examples. The vendor's examples show an allow rule only; the keys `action: drop`, `log-end` and `description` on a rule, and the service resource, are confirmed by the Builder from `/restapi-doc` on the lab firewall (verification items in 1.6). The commit answer is the vendor's documented example (XML API page "Commit"), shortened; no commit was sent in the lab. The two reads at the end are the read-back and the read of the rule order; their request form is VERIFIED on PAN-OS 11.1.15, 2026-10-09.

## 1.5 Resilience, Rate Limiting and Lifecycle Management

- **Idempotency.** As A.2.5: one `GET` by name for the rule and for each object before any `POST`. A second `apply_block_rule` with the same payload, on a rule that is in force, sends reads only.
- **XML answers.** The key, commit, job and running-configuration requests of the XML API answer in XML. The module parses them with `xml.etree.ElementTree` from the standard library, and refuses any answer that contains a document type declaration or an entity declaration before it is parsed (`VENDOR_ERROR`). An answer of HTTP 200 may carry status `error` with no code (VERIFIED on PAN-OS 11.1.15, 2026-10-09: "No such node"); the module classifies on the status of the answer and not on the HTTP status alone.

  > OD-XML, DECIDED by the Client, 2026-10-11: option (a). UTF-8 only: an answer that holds a NUL byte, or that does not begin with `<` after optional white space, is refused as `VENDOR_ERROR` before the check for declarations and before the parser.

- **Concurrency and rate.** PAN-OS documents no request rate limit and recommends at most five concurrent API calls. The module sends one request at a time per firewall. The retry rules of A.7 apply.
- **Commit scope.** The commit is the partial commit limited to the module's administrator. The module never sends a forced commit, and sends a full commit (`<commit></commit>`) only under OD-COMMIT-BLOCKED with `blocked_commit_policy: full_commit_with_consent` and `blocked_commit_consent: true`. Otherwise changes other administrators have in the candidate configuration stay uncommitted.
- **Commit blocked by another administrator.** VERIFIED on PAN-OS 11.1.15, 2026-10-11: while another administrator has uncommitted changes in the same rulebase, the partial commit limited to the module's administrator is refused with XML API status `error`, code `13`, and the text "This operation is blocked because of following changes by other administrators:", one line per change in the form "<rule> modified by <administrator> in vsys vsys1 rulebase security rules", and "To proceed with the operation, please select all of these administrators." Only a commit that includes those administrators proceeds. The module classifies code 13 with that first line as `BLOCKED_BY_OTHER_ADMIN`, reads each "<rule> modified by <administrator> in <location>" line into `error_detail` (a line it cannot read is kept as it came, and the class still holds), and applies `blocked_commit_policy` (OD-COMMIT-BLOCKED, A.2.7). `apply_block_rule`, `apply_provider_block` and `activate()` read the policy; `activate()` stages nothing itself, so under `undo_and_retry` its batch stays staged and is named (OD-BATCH). The removals restore what they deleted, whatever the policy (OD-REMOVE-UNDO). Code 13 with any other text keeps its row of the table below.
- **Locks.** The module sets no config lock and no commit lock and removes none. When a write or the commit is refused because another administrator holds a lock, the result is `LOCKED`, retryable, and the module deletes what it staged in that call. A reader of the locks (a test suite, the platform) must name the virtual system: VERIFIED on PAN-OS 11.1.15, 2026-10-11, `<show><config-locks><vsys>vsys1</vsys></config-locks></show>` and `<show><commit-locks><vsys>vsys1</vsys></commit-locks></show>` list the locks, while the same commands without `<vsys>` are answered "Failed to list config locks. vsys not provided".

  > OD-REMOVE-UNDO, DECIDED by the Client, 2026-10-11: retry, then restore. When a removal's commit is refused (a lock, a failed commit job), the module repeats the commit with an incremental backoff inside the deadline; the number of attempts, the first delay and the factor are constants the Client sets at integration. A lock held by a person is never taken or broken (A.2.7). When the attempts are used up, the module restores the rule at its former position and the objects it deleted, in the candidate configuration, reading the position and the entries before the delete, and returns `LOCKED` or `ACTIVATION_FAILED` with `retryable: true`. The module does not retry the removal on a later occasion; the Rules Engine does.

- **Commit failure.** A commit job that finishes with a failure is `ACTIVATION_FAILED`; the module then deletes the rule and the objects it created in that call from the candidate configuration, so that a later commit by anyone does not activate a half-finished block. For a batch committed by `activate()` the module leaves the batch staged and names the rules (OD-BATCH, A.4).
- **Read-back failure.** When the commit job finished successfully and the read-back of the rule did not complete, the result is state `in_force_unproven` (A.7), and the module deletes nothing. The same holds when the proof of absence after a removal did not complete (a drafting proposal beyond decision D2; for the Client to confirm).
- **Name resolution.** PAN-OS resolves an FQDN address object at commit and refreshes it by the record's TTL, with a configurable minimum refresh time (default 30 seconds). PAN-OS maps a limited number of addresses to one FQDN object (32 per the vendor's knowledge base). `capabilities()` reports this number as `fqdn_max_resolved_addresses` (integer), a field this vendor part adds to `Capabilities` (A.4.11).

Error classification:

| Condition on PAN-OS | `error_class` |
|---|---|
| REST error code 16 (unauthorized); XML error code 16; key refused at keygen; XML error code 22 (session timed out) after one renewal | `AUTH_FAILED` |
| REST error code 7 (forbidden); XML error code 403 with insufficient admin rights | `PERMISSION_DENIED` |
| REST error code 3 (bad request), module cause 12 (invalid object), 17 or 18 (invalid or malformed command) | `VALIDATION` |
| REST error code 5; module cause 7 or 13, for a configured zone, anchor rule, virtual system or log profile | `NOT_FOUND` |
| REST error code 6; module cause 8 (object not unique) with different content | `CONFLICT` |
| A lock held by another administrator; REST error code 10 (aborted, concurrency) | `LOCKED` |
| XML error code 13 with the text "This operation is blocked because of following changes by other administrators" (VERIFIED 2026-10-11) | `BLOCKED_BY_OTHER_ADMIN` |
| REST error code 8 (resource exhausted) | `QUOTA_EXCEEDED` |
| REST error code 4 (gateway timeout); no answer within the budget | `TIMEOUT` |
| Connection refused, reset, DNS failure | `UNREACHABLE` |
| Certificate does not verify | `TLS` |
| Commit job finished with failure | `ACTIVATION_FAILED` |
| REST error codes 2, 13, 14, 15; any other answer | `VENDOR_ERROR` |

The module classifies on the error code in the response body (`code` and `details[].causes[].code`), not on the HTTP status alone.

> OD-ERRTABLE, DECIDED by the Client, 2026-10-11: option (a). The top-level code decides the class. A cause code is read only when its module is `panui_mgmt`, and only to refine top-level code 3: cause 7 or 13 gives `NOT_FOUND`, cause 8 gives `CONFLICT`. Cause 10 is read only on a refused delete of an object and means "leave the object". A malformed request can therefore never be reported as an absent rule.

Three points of the table that the lab settles, not a decision:

- An XML API answer of HTTP 403 whose text says "not authorized for user role" is `PERMISSION_DENIED` (VERIFIED on PAN-OS 11.1.15, 2026-10-09; the answer carried no response status and no code). The answer to an invalid, expired or revoked key is not yet recorded (V1.12). An XML API answer of HTTP 403 that matches neither recorded text is `VENDOR_ERROR`.
- The vendor's published answer for a rule that names something missing is REST code 3 with cause 12, which the table classifies as `VALIDATION`, while A.7 names a missing zone under `NOT_FOUND`. The Builder records in the lab what PAN-OS answers for a zone and for a log forwarding profile that do not exist (V1.13). The module must not guess: until V1.13 is answered it follows the table. The role of 1.6 cannot read zones through the REST API (VERIFIED on PAN-OS 11.1.15, 2026-10-09: HTTP 403). The operational command `show config running` of 1.3 does return the zones in force under that role (VERIFIED on PAN-OS 11.1.15, 2026-10-09: it returns the whole running configuration). A zone that is staged and not yet committed cannot be read before the write.
- The vendor's knowledge base shows REST code 7 with the message "Unauthorized". Whether a supported release answers an expired or revoked key with REST code 7 or with code 16 is recorded in the lab (V1.12).

## 1.6 Deliverables and Acceptance Criteria

Deliverables:

- [ ] Source code of the `palo_alto_panos` module implementing every method of A.4, meeting A.2 and A.3
- [ ] Unit tests (A.9.1) for translation, error classification, name validation and redaction
- [ ] Integration test suite (A.9.2), one command, against a PAN-OS lab firewall
- [ ] Recorded exchanges (A.9.3) for every acceptance criterion below, on PAN-OS 11.1 and on the newest 12.1 release tested
- [ ] Before-and-after configuration exports and their comparison (A.9.4)
- [ ] Admin Role profile document (A.9.5): the exact XML API and REST API settings of the role (Commit and Operational Requests enabled on the XML API tab; address objects, service objects and security rules enabled on the REST API tab; everything else disabled), as tested. The item names on PAN-OS 11.1.15 are `commit` and `op` on the XML API, and `objects/addresses`, `objects/services` and `policies/security-rules` on the REST API (VERIFIED 2026-10-09). The document must state what this role can read (1.7).
- [ ] Verification report: the lab-confirmed answer to each verification item below, each with its recorded exchange
- [ ] README: configuration keys, the request sequence of each method, known limits, how to run the tests, how to build the lab

Verification items (facts the vendor's published examples do not show; the Builder confirms each on the lab firewall and records it). An item marked VERIFIED was confirmed by the Client on PAN-OS 11.1.15 on 2026-10-09; the Builder records it again on each release it tests.

| # | Item to confirm |
|---|---|
| V1.1 | The REST version segment each supported PAN-OS release accepts. VERIFIED for PAN-OS 11.1 (11.1.15, 2026-10-09): `v11.1`. Open for 11.2 and 12.1. |
| V1.2 | The JSON keys and values of a drop rule: `action`, `log-end`, `description`, `log-setting` |
| V1.3 | The REST resource and body of a service object |
| V1.4 | The call that reads a rule from the running configuration, as distinct from the candidate configuration. VERIFIED on PAN-OS 11.1.15, 2026-10-09: the operational command `show config running` with an xpath (1.3) returns the rule under the role of this document; `type=config&action=show` is refused with HTTP 403 under that role. |
| V1.5 | The exact response, REST and XML, when another administrator holds a config lock and when another holds a commit lock |
| V1.6 | The job status fields and values of a finished commit, successful and failed |
| V1.7 | The HTTP status that accompanies each REST error code |
| V1.8 | The exact item names of the Admin Role profile's REST API tab. VERIFIED on PAN-OS 11.1.15, 2026-10-09: `objects/addresses`, `objects/services`, `policies/security-rules`, each set to enable, read-only or disable; the XML API items are `commit`, `config`, `export`, `import`, `iot`, `log`, `op`, `report`, `user-id`. |
| V1.9 | Whether a drop rule ends a connection that is already established, and after how long |
| V1.10 | The characters PAN-OS accepts in a rule name and an object name beyond the documented set, the dot in particular |
| V1.11 | The XML API request that returns model, serial number and software version for `health_check`. VERIFIED in part on PAN-OS 11.1.15, 2026-10-09: the system information request of 1.3 answers with status `success` under the role of this document. Open: the names of the three fields in its answer. |
| V1.12 | The XML API answer to an invalid, an expired and a revoked key, as distinct from the answer to a missing role privilege; and the REST error code (16 or 7) for the same three keys |
| V1.13 | The REST answer when a rule names a zone, and a log forwarding profile, that does not exist |
| V1.14 | The paging parameters of a REST list, if there are any, and the largest list one answer returns |
| V1.15 | The JSON keys and values of a disabled rule, of a negated source and destination, and of a schedule |
| V1.16 | The REST answer to a read by name that finds nothing and to a list of an empty rulebase; and the answer of the read of the parent node of 1.3 when the rulebase holds no rule |
| V1.17 | The answer to a move that changes nothing (a rule that is already first) |
| V1.18 | The operational command that lists the jobs, and the fields that name a job's type, state and administrator |
| V1.19 | The form of the answer of the command for the rules in force (1.3): how the order and the index are given, and whether a disabled rule appears; and that the REST list returns the rules in rulebase order |
| V1.20 | Whether PAN-OS 11.2 and 12.1 offer TLS 1.3 on the management interface, and what a firewall with no SSL/TLS service profile negotiates. On PAN-OS 11.1.15 the profile offers the minimum versions `tls1-0`, `tls1-1`, `tls1-2` (the default) and `tls1-3`; with TLS 1.3 set as minimum and maximum the management interface answered requests that demanded TLS 1.3; before any profile was set it also accepted TLS 1.2 with `ECDHE-RSA-AES256-SHA` (VERIFIED 2026-10-09). |
| V1.21 | Whether a read tells the module which administrator owns the API key in use, and whether PAN-OS runs a partial commit that names an administrator other than the one signed in. VERIFIED on PAN-OS 11.1.15, 2026-10-11, for the owner of the key: `<show><admins></admins></show>` marks the entry of the requesting session with an empty `self` child, and an API-key session reads `type` "XML API" (1.2). The second question is not part of that record and stays open. |

Acceptance criteria (each is an integration test with a recorded exchange; A.9 applies: a skipped test is a failed test, and a test must fail when the behavior it names is absent):

- [ ] **P1 Apply.** `apply_block_rule` with an FQDN destination returns `enforced`; a lab workload at the source address can no longer complete a TLS handshake to the destination; the same workload still reaches a second destination; a second workload at another address still reaches the blocked destination; the firewall's traffic log shows the drop under the rule name.
- [ ] **P2 Idempotent.** The same call again returns `succeeded: true`, `already_present: true`, the same `rule_id`, and the recording shows no write request and no commit. Separately: a rule applied with `activate: false` and applied again with the same payload and `activate: true` returns `enforced`, and the recording of the second call shows no write request and exactly one commit.
- [ ] **P3 Conflict.** A rule of the same name with another destination returns `CONFLICT` and the recording shows no write request. The same holds, each in a test of its own, for a rule of the same name that is limited to one zone, limited to one application, or disabled. A matching rule that a second administrator moved below an allow rule for the same traffic returns `CONFLICT` from `apply_block_rule` and from `verify_status`.
- [ ] **P4 Placement.** With `mode: top` the rule is first in the rulebase; with `mode: before` it is directly ahead of the anchor; a missing anchor is `NOT_FOUND` and nothing remains staged. "Nothing remains staged" is proved as in P8.
- [ ] **P5 Remove.** `remove_block_rule` returns `absent`; the rule and its unshared objects are gone from the running configuration; an object shared with a second managed rule remains; an object that a rule without the managed prefix uses remains; a second removal of the same rule is success. With a `vsys` that does not exist, `remove_block_rule` and `verify_status` do not return `absent`.
- [ ] **P6 Verify and list.** `verify_status` reports `enforced` for the rule; after an administrator deletes the rule by hand and commits, it reports `absent`; `list_managed_rules` returns every rule with the managed prefix and no other rule.
- [ ] **P7 Staged batch.** Three rules applied with `activate: false` report `staged`; one `activate` call commits them with one job; all three read back as `enforced` from `verify_status`.
- [ ] **P8 A person is not disturbed.** While a second administrator has an uncommitted change in the same rulebase, `apply_block_rule` with the default policy returns `failed`, `BLOCKED_BY_OTHER_ADMIN`, `retryable: true`, names that administrator and rule in `error_detail`, leaves nothing of the call in the candidate configuration and leaves the other change uncommitted (OD-COMMIT-BLOCKED); with `keep_staged` it returns `staged` and the block is staged and not in force, and once the other administrator has committed the same call with `activate: true` returns `enforced`. While a second administrator holds a config lock, and separately a commit lock, the call returns `LOCKED`, the lock is untouched, and nothing of the call remains staged. "Nothing remains staged" is proved in the candidate configuration: after the call a REST read by name of the rule and of each object of the call finds nothing. A read of the running configuration does not prove it.
- [ ] **P9 Clean failure.** A failure injected after the objects are created and before the rule is created leaves no object of that call behind. The failure must hold for every attempt the module makes at the rule create, so that a retry cannot remove it. The test fails when the call returns `succeeded: true`. After the call a REST read by name of each object of the call finds nothing, and the recording shows the delete of each object the call created.
- [ ] **P10 Provider block.** With two exempt sources, both reach the destination and a third source does not, and the test probes the third source before the change of the list as well as after it; removing one exempt source changes the pass rule in place (the recording shows a `PUT` of the pass rule and no delete of the deny rule) and that source is then blocked.
- [ ] **P11 Authentication.** With `user_password` credentials, an expired or revoked key yields one renewal attempt and then `AUTH_FAILED`: the recording shows exactly one key request after the first refusal. With `api_key` credentials, a refused key yields `AUTH_FAILED` and the recording shows no key request. An account with the role of this document minus one privilege yields `PERMISSION_DENIED`, and the test names the privilege it removed. After `close()`, the next call under `user_password` sends a new key request; this test must fail when `close()` does nothing.
- [ ] **P12 Transport.** A wrong CA bundle yields `TLS`. An address that refuses the connection yields `UNREACHABLE` and no other class. The test measures the time of that call and fails when it exceeds the deadline set for the adapter. No secret appears in any log line, result or recording of the whole run: the test searches them for every secret the run used, in the forms of A.8.
- [ ] **P13 Scope.** The configuration comparison of A.9.4 shows changes only under names with the managed prefix. The comparison covers the whole content of the two exports; a comparison of names alone does not pass.
- [ ] **P14 Read-back failure.** With the read of the running configuration refused after a commit job that succeeded (for example a second administrator sets the account's password after the job poll, which stops its key at once), `apply_block_rule` returns `state: in_force_unproven`, `succeeded: false`, `retryable: true` and the job id in `activation_id`; the recording shows no delete; a later `verify_status` with the read restored returns `enforced`. The recording of `health_check` shows the read of the parent node of the rules with the operational command of 1.3.

## 1.7 Assumptions and Out of Scope

Assumptions:

- The Client or its customer provides network reachability from the caller to the firewall's management interface over HTTPS, and the CA certificate that signs the management certificate.
- A dedicated administrator account exists for the module, with the Admin Role profile of this document, used by nothing and nobody else. The partial commit by administrator depends on that.
- The role of this document is narrow for writing and not for reading. With Operational Requests alone the account can read the whole running configuration, the password hashes of every administrator and the encrypted private keys included (VERIFIED on PAN-OS 11.1.15, 2026-10-09). For this role, least privilege concerns writing: the role enables only `commit`, `op` and the three REST items (no write by this account was tested, and `op` also runs operational `request` commands, some of which change the device); it does not mean that the account cannot read it. The key of this account must be kept as a secret of the same weight as an administrator's.
- The firewall can resolve names through its configured DNS server or DNS proxy; FQDN address objects do not work otherwise.
- The zones, the anchor rule and the log forwarding profile named in the context exist.
- The Builder provides the lab: a VM-Series firewall with an evaluation or pay-as-you-go license, one test workload behind it, and a second administrator account for the tests of P8. (Both labs are required: OD-LAB in A.10.)

Out of scope:

- Panorama (device groups, pre-rules, commit and push), Cloud NGFW, Prisma Access and Strata Cloud Manager
- URL filtering profiles, custom URL categories, application overrides, and any match on a URL path
- Decryption policy, NAT policy, routing, interfaces, zones, user and role management, certificates, software updates
- Dynamic address groups, external dynamic lists and tag registration through the User-ID interface
- Reading or forwarding the firewall's logs
- Creating the administrator account or the Admin Role profile through the API
- High availability configuration; on an active/passive pair the module addresses the active unit and relies on the pair's own configuration synchronisation

---

