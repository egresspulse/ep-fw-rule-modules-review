# Statement of Work: Firewall Rule Integration Modules

| Field | Value |
|---|---|
| Client | EgressPulse |
| Builder | The external programmer engaged under this statement of work |
| Document status | Working draft, 2026-10-09 |
| Delivery order | 1. Palo Alto Networks, 2. Cisco, 3. Fortinet, 4. Check Point |
| Deliverable form | One independent plug-in module per vendor, written in Python, with tests, recorded API exchanges and documentation |
| Attached | `PYTHON.md`, the Client's Python coding conventions |

This document has five parts. Part A is the common contract and is attached to every vendor statement of work. Parts 1 to 4 are the vendor statements of work, each complete in itself when read together with Part A. A vendor module is accepted on its own; no module depends on another.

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
5. **Query before write.** Before it creates a rule the module reads the firewall for a rule of that name. A rule already present with the same source, destination and action is success with `already_present: true`; nothing is written. A rule present under that name with a different source, destination or action is error class `CONFLICT`; nothing is written.
6. **Read back after activation.** A rule is reported as `enforced` only after the module has read it back from the firewall by name after the vendor's activation step (commit, deploy, publish and install, or immediate) has finished successfully.
7. **A person always wins.** The module never takes, breaks or overrides a configuration lock, a commit lock, a policy lock or a session that a person holds. A lock held by someone else is error class `LOCKED` with `retryable: true`. The module never activates another administrator's pending changes where the vendor's interface allows the two to be separated; where it does not, the vendor part of this document states the required behavior.
8. **Clean failure.** When a call fails part of the way, the module removes the objects it created for that call and nothing else, and discards its own staged, uncommitted changes. No object created by the module outlives the last rule that uses it.
9. **No hidden lifetime.** A rule stays until `RemoveBlockRule` is called. `ttl_seconds` in the payload is carried into the rule's comment for the reader and is not acted on by the module.
10. **Stateless between calls.** The module keeps nothing on disk. An in-memory session or token may be reused within one process. Every fact the module needs arrives in the call.
11. **Bounded calls.** Every method takes a `deadline_seconds` budget and returns before it expires. No call blocks without a timeout. No background threads.
12. **Secrets.** Credentials arrive in the connection context. The module never writes a credential, token, session id or API key to a log, an error message, a result or a recorded exchange. TLS verification is always on; the server certificate is verified against the CA bundle supplied in the context, and there is no switch that turns verification off.
13. **Transport hardening.** The module never follows an HTTP redirect; a 3xx answer is `VENDOR_ERROR`. It ignores proxy settings from the environment and connects only to the host of `mgmt_url`.

## A.3 Implementation language and dependencies

- Python 3.14, the version the Client runs.
- The code follows the Client's Python conventions in `PYTHON.md`, which is attached to this statement of work and is part of it: PEP 8 with lines of at most 88 characters, PEP 257 docstrings, type hints on every function in the `typing` module forms (`List[str]`, `Dict[str, int]`), a comment for each function and for each design decision, defensive handling of edge cases, unit tests documented with docstrings, installs inside a virtual environment, and no suppressed deprecation warning.
- The code passes `mypy --strict`, `ruff`, `black --check` and `flake8`, the last three configured for the 88-character line.
- Runtime dependencies: the Python standard library only. HTTP is done with `urllib` from the standard library, as in the Client's existing adapters; no third-party HTTP client. Test-only dependencies (for example `pytest`) are allowed, version-pinned to the latest release, under permissive licenses only (MIT, BSD, Apache-2.0).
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
    def verify_status(self, ctx: Context, rule_name: str) -> RuleResult: ...
    def list_managed_rules(self, ctx: Context) -> List[ManagedRule]: ...
    def apply_provider_block(self, ctx: Context, block_payload: Dict[str, Any]) -> RuleResult: ...
    def remove_provider_block(self, ctx: Context, rule_id: str) -> RuleResult: ...
    def activate(self, ctx: Context) -> RuleResult: ...
    def close(self, ctx: Context) -> None: ...
```

| # | Method | Contract |
|---|---|---|
| A.4.1 | `capabilities()` | Static descriptor, no network call: vendor tag, supported software versions, supported destination kinds, maximum lengths of rule name, object name and comment, allowed name characters, activation model (`immediate`, `commit`, `deploy`, `publish_install`), and whether activation can be limited to the module's own changes. |
| A.4.2 | `authenticate()` / `refresh_session()` | Obtain or renew the vendor session or token. Called implicitly by every other method when no valid session exists. An expired session met in the middle of a call is renewed once and the request repeated once; a second refusal is `AUTH_FAILED`. |
| A.4.3 | `health_check()` | Read-only. Proves reachability, TLS, sign-in and sufficient privilege, and returns the device model, serial or identifier, and software version. Writes nothing, stages nothing, takes no lock. |
| A.4.4 | `apply_block_rule()` | Validate the payload, query for the rule by name (A.2.5), create the source and destination objects that do not exist yet, create the deny rule at the configured placement with logging on, activate when `activate` is true, read the rule back (A.2.6), return the vendor-native rule id. |
| A.4.5 | `remove_block_rule()` | Delete the rule, then delete each object the rule used that no other managed rule still uses, activate, confirm by a read that the rule is absent. A rule that is already absent is success. |
| A.4.6 | `verify_status()` | Read-only query for one rule by name. Returns state `enforced`, `staged`, `activating` or `absent`, the vendor-native rule id, and the rule's source, destination and action as read from the firewall. This is the call the Rules Engine uses to detect a rule that an administrator removed. |
| A.4.7 | `apply_provider_block()` / `remove_provider_block()` | Block one destination for every source except a list of exempt source addresses: one pass rule for the exempt sources placed directly ahead of one deny rule for all sources, both bearing names from the payload. Calling it again with a changed exempt list changes the existing pass rule in place; the deny rule is never removed and re-created to do so. An empty exempt list means the deny rule alone. |
| A.4.8 | `list_managed_rules()` | Read-only. Every rule on the firewall whose name begins with the managed prefix, with its vendor-native id, name, source, destination, action and enabled flag. Paginates until complete; a partial list is an error, never a short answer. |
| A.4.9 | `activate()` | Run the vendor's activation step once for everything the module has staged, for a caller that applied several rules with `activate: false`. On a vendor whose changes are immediate it returns success without a request. |
| A.4.10 | `close()` | End the vendor session (logout) where the vendor has one. Safe to call twice. |

### Activation step per vendor

A write through a vendor's interface is not always in force when the write returns. Each module must run the activation step of its vendor, wait for it to finish, and only then report `enforced` (A.2.6). The requirement per vendor:

| Vendor | Is a write in force at once? | Activation step the module must run | How the module knows it finished | Whose changes the step activates |
|---|---|---|---|---|
| Palo Alto Networks (PAN-OS) | No. A write changes the candidate configuration only. | A commit through the XML API, always the partial commit limited to the module's own administrator (1.3, 1.5) | The commit returns a job id; the module polls the job to its end | The module's own only |
| Cisco (Management Center) | No. A write changes the policy on the Management Center only. | A deployment request for each target device (2.3, 2.5) | The request returns a task id; the module polls the task to its end | Every pending change of the device, including other administrators'; governed by `deploy_policy` (2.5) |
| Fortinet (FortiOS) | Yes. | None. `activate()` succeeds without a request (3.5). | The write's own answer, then the read-back | Not applicable |
| Check Point (Management API) | No. A write is private to the module's session. | Two steps: `publish`, then `install-policy` on the target gateways (4.3, 4.5) | Each returns a task id; the module polls each task to its end | Publish: the module's own session only. Install: everything published to the policy package at that moment |

A module that writes a rule and returns without running and confirming its vendor's activation step has not met this statement of work. The result states of A.7 map to this table: `staged` is written and not yet activated, `activating` is an activation step still running, `enforced` is activated and read back.

## A.5 Connection context

```json
{
  "vendor": "palo_alto_panos",
  "mgmt_url": "https://fw1.example.net",
  "credentials": {"kind": "api_key", "api_key": "<secret>"},
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "managed_prefix": "EP-",
  "deadline_seconds": 25,
  "placement": {"mode": "top"},
  "vendor_options": {}
}
```

- `credentials.kind` is `api_key`, `token` or `user_password`; each vendor part names the kinds it accepts.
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

| Field | Type | Rule |
|---|---|---|
| `schema_version` | string | `1.0`. Any other value is `VALIDATION`. |
| `request_id` | string | Echoed in every log line and in the result. |
| `rule_name` | string | The identifier of the rule on the firewall. Begins with the managed prefix. |
| `action` | string | `block`. The module writes the vendor's silent drop action, never a reset or a reject that answers the sender. |
| `source.kind` | string | `ip` (one IPv4 or IPv6 host address). |
| `destination.kind` | string | `fqdn` (the normal case), `ip` or `cidr`. The module writes exactly the kind it is given and never resolves a name itself. |
| `source.object_name`, `destination.object_name` | string | Names of the address objects to create or reuse. An object that exists under that name with a different value is `CONFLICT`. |
| `service` | object | `protocol` is `tcp` or `udp`; `port` is 1 to 65535; `object_name` is the name of the service object to create or reuse on a vendor that needs one. |
| `ttl_seconds` | integer or null | Informational only (A.2.9). |
| `comment` | string | Written to the rule's description or comment field. Longer than the vendor's limit is `VALIDATION`; the module never truncates. |
| `tags` | array of string | Written to the vendor's tag or custom fields where the vendor has them; otherwise ignored. |
| `activate` | boolean | `true`: run the activation step in this call. `false`: stage only and return state `staged`. |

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
  "vendor_response": {"http_status": 200, "vendor_code": null, "excerpt": ""}
}
```

`state` is one of `enforced`, `staged`, `activating`, `absent`, `failed`. A transient vendor fault is never raised as an exception: it is returned as `succeeded: false` with `retryable: true`. An exception is allowed only for a programming error in the caller (a missing required field of the context).

### Error classes (the same for every vendor)

| `error_class` | Meaning | `retryable` |
|---|---|---|
| `AUTH_FAILED` | Credentials refused, or the session refused again after one renewal | false |
| `PERMISSION_DENIED` | Signed in, but the account lacks a needed privilege | false |
| `VALIDATION` | The payload or context is not acceptable to the module or to the vendor | false |
| `CONFLICT` | A rule or object of that name exists with different content | false |
| `NOT_FOUND` | A configured policy, layer, zone, device or anchor does not exist | false |
| `LOCKED` | A person or another session holds a lock the module must not take | true |
| `RATE_LIMITED` | The vendor asked the module to slow down | true |
| `QUOTA_EXCEEDED` | A vendor capacity limit (objects, rules, sessions) is reached | false |
| `TIMEOUT` | The deadline budget ran out before the vendor answered | true |
| `UNREACHABLE` | No connection, DNS failure, connection refused | true |
| `TLS` | The server certificate did not verify against the supplied CA bundle | false |
| `ACTIVATION_FAILED` | The vendor's commit, deploy or install step reported failure | true |
| `ACTIVATION_BLOCKED` | The rule is staged, and the vendor's activation step would also activate changes made by someone else (A.2.7) | true |
| `VENDOR_ERROR` | Any other vendor response the module does not recognise (5xx is retryable, the rest is not) | by status |

### Retry inside a call

At most three attempts per HTTP request. Exponential backoff with full jitter: base 1 second, factor 2, cap 8 seconds. A `Retry-After` header is honoured when present. Retries stop when the deadline budget cannot cover another attempt, and the call returns `TIMEOUT` with `retryable: true`. The Rules Engine owns every retry beyond that.

## A.8 Logging

Structured JSON lines on a standard `logging` logger named after the module. Every line carries `request_id`, the method, the HTTP method and path (no query secrets), the HTTP status and the elapsed milliseconds. Request and response bodies are logged only at debug level and only after the redaction function has removed every credential field. A unit test feeds each credential kind through the logger and fails if the secret appears.

## A.9 Tests and evidence required for every module

1. **Unit tests** for all translation logic and all error classification, run with a mocked transport, no network. Line coverage of the translation and classification code at or above 90 percent.
2. **Integration tests** run with one command against a lab firewall of the vendor (a virtual appliance is sufficient), covering every acceptance criterion of the vendor part.
3. **Recorded exchanges.** For every acceptance criterion, the full sequence of HTTP requests and responses as sent and received in the lab, stored as files, with every secret replaced by a fixed marker. The Client replays these files against its own implementation.
4. **Before-and-after configuration evidence.** An export of the firewall configuration before and after the integration test run, with a comparison showing that only names with the managed prefix were added, changed or removed.
5. **Least-privilege account.** The exact steps to create the firewall account the module uses, with the smallest set of privileges that passes the integration tests, and a test showing that an account with less privilege produces `PERMISSION_DENIED`.

## A.10 Delivery order and acceptance

The modules are delivered and accepted one at a time, in this order: Palo Alto Networks, Cisco, Fortinet, Check Point. Work on a module begins when the previous module has been accepted. A module is accepted when every item of its deliverables checklist is delivered and every acceptance criterion of its vendor part passes in the Builder's lab and again when the Client runs the integration tests against its own lab firewall.

All delivered code, tests, recorded exchanges and documents are work made for the Client, and the Client owns them on acceptance.

---

# Part 1: Palo Alto Networks (PAN-OS)

## 1.1 Executive Summary and Module Scope

This module applies and removes drop rules on one Palo Alto Networks next-generation firewall through the firewall's own PAN-OS management interface. It writes address objects and security rules with the PAN-OS REST API, activates them with a commit limited to its own administrator account through the PAN-OS XML API, and proves the result by reading the rule back.

| Item | Value |
|---|---|
| Vendor tag | `palo_alto_panos` |
| Target | A PAN-OS firewall (hardware or VM-Series), addressed directly at its management interface |
| Supported software | PAN-OS 11.1, 11.2 and 12.1 (all in the vendor's standard support on 2026-10-09). The integration tests run on 11.1 and on the newest 12.x the Builder can license. |
| Not targeted | Panorama, Cloud NGFW, Prisma Access, Strata Cloud Manager (see 1.7) |
| Interfaces used | PAN-OS REST API (`/restapi/<version>/...`) for objects and rules; PAN-OS XML API (`/api/`) for the key, the commit and the job status |
| Activation model | `commit`, limited to the module's own administrator (`capabilities().activation_scoped_to_own_changes` is true) |

Vendor references: PAN-OS REST API guide (`docs.paloaltonetworks.com/ngfw/api/get-started-with-the-pan-os-rest-api` and its pages "Access the PAN-OS REST API", "PAN-OS REST API Request and Response Structure", "Work With Address Objects", "Create a Security Policy Rule"), and the XML API pages "Generate an API Key", "Commit" and "PAN-OS XML API Error Codes". The firewall also serves its own reference at `https://<firewall>/restapi-doc`, which is the authority for field names on the tested version.

## 1.2 Architecture and Plug-In Interface

The module is the only component that speaks PAN-OS. The Rules Engine passes the context of A.5 and the payload of A.6 and receives the result of A.7. Nothing vendor-specific crosses that boundary except the keys of `vendor_options`.

```
Rules Engine --(payload A.6)--> palo_alto_panos module --(HTTPS)--> PAN-OS management interface
             <--(result A.7)---                         REST: objects, rules   XML: keygen, commit, jobs
```

`vendor_options` for this module:

| Key | Default | Meaning |
|---|---|---|
| `vsys` | `vsys1` | Virtual system that holds the objects and the rule (`location=vsys&vsys=<vsys>`) |
| `rest_version` | none, required | Version segment of the REST path, as listed by the firewall's `/restapi-doc` (for example `v11.1`) |
| `from_zones` | `["any"]` | Source zones of the rule |
| `to_zones` | `["any"]` | Destination zones of the rule |
| `log_setting` | none | Name of an existing log forwarding profile to attach to the rule |
| `commit_admin` | the account that owns the key | Administrator name used in the partial commit |

Object model. One block is three address or service objects at most and one security rule, all in the configured virtual system:

| Payload element | PAN-OS object |
|---|---|
| `source` (`ip`) | Address object, type `ip-netmask`, value `<ip>/32` (or `/128`) |
| `destination` (`fqdn`) | Address object, type `fqdn` |
| `destination` (`ip`, `cidr`) | Address object, type `ip-netmask` |
| `service` | Service object named `service.object_name` (protocol and destination port) |
| the block | Security rule named `rule_name`: the source object, the destination object, application `any`, the service object, action drop, log at session end |

Method behavior on PAN-OS:

- `apply_block_rule`: (1) `GET` the rule by name; apply A.2.5. (2) `GET` each object by name; create the missing ones with `POST`; an object present with another value is `CONFLICT`. (3) `POST` the security rule. (4) Place it: `POST ...SecurityRules:move` with `where=top`, or `where=before&dst=<anchor>`. `placement.mode = container` is `VALIDATION` on this vendor. (5) When `activate` is true, commit (below) and wait for the job. (6) Read the rule back from the running configuration. (7) Return `rule_id` equal to the rule name, which is the native identifier of a PAN-OS rule within its virtual system.
- `remove_block_rule`: delete the rule first, then each object no other managed rule references (PAN-OS refuses to delete an object that is still referenced), commit, confirm absence.
- `verify_status`: read the rule from the running configuration (`enforced`), else from the candidate configuration (`staged`, or `activating` when a commit job of the module is still running), else `absent`.
- `apply_provider_block`: a pass rule (action allow) whose sources are the exempt source objects, placed directly `before` a drop rule with source `any`; both to the one destination object. A changed exempt list is a `PUT` of the pass rule.
- `activate`: one partial commit for everything staged by the module's administrator.
- `health_check`: one read-only REST list call with a page of one, plus the system information request of the XML API for model, serial and software version. No commit, no lock.

## 1.3 Vendor API and Authentication Specification

Authentication. The module accepts `credentials.kind = api_key` (preferred) or `user_password`. With `user_password` it obtains a key and holds it in memory only:

```
POST https://<firewall>/api/?type=keygen
Content-Type: application/x-www-form-urlencoded

user=<user>&password=<password>
```

Every later request carries the key in the header `X-PAN-KEY: <key>`. The key is never placed in a URL. A key stops working when its lifetime elapses (Device > Setup > Management > Authentication Settings > API Key Lifetime), when the account's password changes, when the account is deleted, or when the API key certificate is changed; the module then answers as A.4.2 requires. `refresh_session` repeats the key request when it holds a user and password, and otherwise returns `AUTH_FAILED`.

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
| Commit job status | `POST /api/?type=op&cmd=<show><jobs><id>JOB</id></jobs></show>` |

A REST change alters the candidate configuration only. PAN-OS documents that a commit through the XML API is required before the change is in force. The commit answer carries a job id (`<job>4</job>`); the module polls the job until it finishes or the deadline budget is spent. When the budget is spent first, the result is `state: activating` with `activation_id` set to the job id, and `verify_status` completes the picture on a later call. The answer "There are no changes to commit." is success.

## 1.4 Data Mapping and Payload Translation

| Rules Engine field | PAN-OS field | Note |
|---|---|---|
| `rule_name` | rule `@name` and the `name` query parameter | Up to 63 characters; letters, digits, spaces, hyphens, underscores. Any other character is `VALIDATION`. |
| `source.object_name`, `destination.object_name` | address object `@name` | Up to 63 characters, same documented character set. A dot is not in the documented set; the Builder confirms in the lab whether PAN-OS accepts one (V1.10), and `capabilities()` reports the confirmed set so that the Rules Engine sends conforming names. |
| `source.value` | `ip-netmask` | Host address with `/32` or `/128` appended |
| `destination.value` (`fqdn`) | `fqdn` | Written as given |
| `destination.value` (`ip`, `cidr`) | `ip-netmask` | |
| `service` | service object, referenced in rule `service.member` | |
| `action: block` | rule `action` | The drop action, not the deny action and not a reset action. The Builder confirms in the lab that it discards without answering the sender (V1.2). |
| `comment` | rule `description` | Up to 1,024 characters on a rule; 1,023 on an address object |
| `tags` | not written | PAN-OS tags are separate objects that must exist first; the module creates none |
| `vendor_options.from_zones`, `to_zones` | rule `from.member`, `to.member` | |
| `vendor_options.log_setting` | rule `log-setting` | Only when given |

Sample translation. Input: the payload of A.6 with object names that fit PAN-OS (`EP-src-10-100-5-194`, `EP-dst-api-anthropic-com`, `EP-svc-tcp-443`) and `rule_name` `EP-10-100-5-194-anthropic-a1b2c3d4`. Requests sent, in order, after the three reads that found nothing:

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
```

The envelope (`entry`, `@location`, `@vsys`, `@name`), the `fqdn` and `ip-netmask` keys, the member lists of a rule and the move parameters are taken from the vendor's published examples. The vendor's examples show an allow rule only; the keys `action: drop`, `log-end` and `description` on a rule, and the service resource, are confirmed by the Builder from `/restapi-doc` on the lab firewall (verification items in 1.6).

## 1.5 Resilience, Rate Limiting and Lifecycle Management

- **Idempotency.** As A.2.5: one `GET` by name for the rule and for each object before any `POST`. A second `apply_block_rule` with the same payload sends reads only.
- **XML answers.** The key, commit and job requests of the XML API answer in XML. The module parses them with `xml.etree.ElementTree` from the standard library, and refuses any answer that contains a document type declaration or an entity declaration before it is parsed (`VENDOR_ERROR`).
- **Concurrency and rate.** PAN-OS documents no request rate limit and recommends at most five concurrent API calls. The module sends one request at a time per firewall. The retry rules of A.7 apply.
- **Commit scope.** The commit is always the partial commit limited to the module's administrator. The module never sends a full commit and never sends a forced commit. Changes other administrators have in the candidate configuration stay uncommitted.
- **Locks.** The module sets no config lock and no commit lock and removes none. When a write or the commit is refused because another administrator holds a lock, the result is `LOCKED`, retryable, and the module deletes what it staged in that call.
- **Commit failure.** A commit job that finishes with a failure is `ACTIVATION_FAILED`; the module then deletes the rule and the objects it created in that call from the candidate configuration, so that a later commit by anyone does not activate a half-finished block.
- **Name resolution.** PAN-OS resolves an FQDN address object at commit and refreshes it by the record's TTL, with a configurable minimum refresh time (default 30 seconds). PAN-OS maps a limited number of addresses to one FQDN object (32 per the vendor's knowledge base). `capabilities()` reports this number as `fqdn_max_resolved_addresses`.

Error classification:

| Condition on PAN-OS | `error_class` |
|---|---|
| REST error code 16 (unauthorized); XML error code 16; key refused at keygen; XML error code 22 (session timed out) after one renewal | `AUTH_FAILED` |
| REST error code 7 (forbidden); XML error code 403 with insufficient admin rights | `PERMISSION_DENIED` |
| REST error code 3 (bad request), module cause 12 (invalid object), 17 or 18 (invalid or malformed command) | `VALIDATION` |
| REST error code 5; module cause 7 or 13, for a configured zone, anchor rule, virtual system or log profile | `NOT_FOUND` |
| REST error code 6; module cause 8 (object not unique) with different content | `CONFLICT` |
| A lock held by another administrator; REST error code 10 (aborted, concurrency) | `LOCKED` |
| REST error code 8 (resource exhausted) | `QUOTA_EXCEEDED` |
| REST error code 4 (gateway timeout); no answer within the budget | `TIMEOUT` |
| Connection refused, reset, DNS failure | `UNREACHABLE` |
| Certificate does not verify | `TLS` |
| Commit job finished with failure | `ACTIVATION_FAILED` |
| REST error codes 2, 13, 14, 15; any other answer | `VENDOR_ERROR` |

The module classifies on the error code in the response body (`code` and `details[].causes[].code`), not on the HTTP status alone.

## 1.6 Deliverables and Acceptance Criteria

Deliverables:

- [ ] Source code of the `palo_alto_panos` module implementing every method of A.4, meeting A.2 and A.3
- [ ] Unit tests (A.9.1) for translation, error classification, name validation and redaction
- [ ] Integration test suite (A.9.2), one command, against a PAN-OS lab firewall
- [ ] Recorded exchanges (A.9.3) for every acceptance criterion below, on PAN-OS 11.1 and on the newest 12.x tested
- [ ] Before-and-after configuration exports and their comparison (A.9.4)
- [ ] Admin Role profile document (A.9.5): the exact XML API and REST API settings of the role (Commit and Operational Requests enabled on the XML API tab; address objects, service objects and security rules enabled on the REST API tab; everything else disabled), as tested
- [ ] Verification report: the lab-confirmed answer to each verification item below, each with its recorded exchange
- [ ] README: configuration keys, the request sequence of each method, known limits, how to run the tests, how to build the lab

Verification items (facts the vendor's published examples do not show; the Builder confirms each on the lab firewall and records it):

| # | Item to confirm |
|---|---|
| V1.1 | The REST version segment each supported PAN-OS release accepts |
| V1.2 | The JSON keys and values of a drop rule: `action`, `log-end`, `description`, `log-setting` |
| V1.3 | The REST resource and body of a service object |
| V1.4 | The call that reads a rule from the running configuration, as distinct from the candidate configuration |
| V1.5 | The exact response, REST and XML, when another administrator holds a config lock and when another holds a commit lock |
| V1.6 | The job status fields and values of a finished commit, successful and failed |
| V1.7 | The HTTP status that accompanies each REST error code |
| V1.8 | The exact item names of the Admin Role profile's REST API tab |
| V1.9 | Whether a drop rule ends a connection that is already established, and after how long |
| V1.10 | The characters PAN-OS accepts in a rule name and an object name beyond the documented set, the dot in particular |
| V1.11 | The XML API request that returns model, serial number and software version for `health_check` |

Acceptance criteria (each is an integration test with a recorded exchange):

- [ ] **P1 Apply.** `apply_block_rule` with an FQDN destination returns `enforced`; a lab workload at the source address can no longer complete a TLS handshake to the destination; the same workload still reaches a second destination; a second workload at another address still reaches the blocked destination; the firewall's traffic log shows the drop under the rule name.
- [ ] **P2 Idempotent.** The same call again returns `succeeded: true`, `already_present: true`, the same `rule_id`, and the recording shows no write request and no commit.
- [ ] **P3 Conflict.** A rule of the same name with another destination returns `CONFLICT` and the recording shows no write request.
- [ ] **P4 Placement.** With `mode: top` the rule is first in the rulebase; with `mode: before` it is directly ahead of the anchor; a missing anchor is `NOT_FOUND` and nothing remains staged.
- [ ] **P5 Remove.** `remove_block_rule` returns `absent`; the rule and its unshared objects are gone from the running configuration; an object shared with a second managed rule remains; a second removal of the same rule is success.
- [ ] **P6 Verify and list.** `verify_status` reports `enforced` for the rule; after an administrator deletes the rule by hand and commits, it reports `absent`; `list_managed_rules` returns every rule with the managed prefix and no other rule.
- [ ] **P7 Staged batch.** Three rules applied with `activate: false` report `staged`; one `activate` call commits them with one job; all three read back as `enforced`.
- [ ] **P8 A person is not disturbed.** While a second administrator has an uncommitted change in the candidate configuration, a block is applied and enforced and the other administrator's change is still uncommitted. While a second administrator holds a config lock, and separately a commit lock, the call returns `LOCKED`, the lock is untouched, and nothing of the call remains staged.
- [ ] **P9 Clean failure.** A failure injected after the objects are created and before the rule is created leaves no object of that call behind.
- [ ] **P10 Provider block.** With two exempt sources, both reach the destination and a third source does not; removing one exempt source changes the pass rule in place (the recording shows a `PUT` of the pass rule and no delete of the deny rule) and that source is then blocked.
- [ ] **P11 Authentication.** An expired or revoked key yields one renewal attempt and then `AUTH_FAILED`; an account with the role of this document minus one privilege yields `PERMISSION_DENIED`.
- [ ] **P12 Transport.** A wrong CA bundle yields `TLS`; an unreachable address yields `UNREACHABLE` within the deadline; no secret appears in any log line or recording.
- [ ] **P13 Scope.** The configuration comparison of A.9.4 shows changes only under names with the managed prefix.

## 1.7 Assumptions and Out of Scope

Assumptions:

- The Client or its customer provides network reachability from the caller to the firewall's management interface over HTTPS, and the CA certificate that signs the management certificate.
- A dedicated administrator account exists for the module, with the Admin Role profile of this document, used by nothing and nobody else. The partial commit by administrator depends on that.
- The firewall can resolve names through its configured DNS server or DNS proxy; FQDN address objects do not work otherwise.
- The zones, the anchor rule and the log forwarding profile named in the context exist.
- The Builder provides the lab: a VM-Series firewall with an evaluation or pay-as-you-go license, one test workload behind it, and a second administrator account for the tests of P8.

Out of scope:

- Panorama (device groups, pre-rules, commit and push), Cloud NGFW, Prisma Access and Strata Cloud Manager
- URL filtering profiles, custom URL categories, application overrides, and any match on a URL path
- Decryption policy, NAT policy, routing, interfaces, zones, user and role management, certificates, software updates
- Dynamic address groups, external dynamic lists and tag registration through the User-ID interface
- Reading or forwarding the firewall's logs
- Creating the administrator account or the Admin Role profile through the API
- High availability configuration; on an active/passive pair the module addresses the active unit and relies on the pair's own configuration synchronisation

---

