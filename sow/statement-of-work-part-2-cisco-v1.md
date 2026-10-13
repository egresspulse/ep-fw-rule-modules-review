# Part 2: Cisco (Secure Firewall Management Center)

## 2.1 Executive Summary and Module Scope

This module applies and removes block rules on Cisco Secure Firewall Threat Defense devices. A Threat Defense device that is managed by a Secure Firewall Management Center takes its access rules only from that Management Center, so the module speaks the Management Center REST API: it writes network objects and one access rule into the access control policy assigned to the device, deploys the policy to the device, and proves the result.

| Item | Value |
|---|---|
| Vendor tag | `cisco_fmc` |
| Target | Threat Defense devices (hardware or virtual) managed by an on-premises or virtual Secure Firewall Management Center |
| Supported software | Management Center 7.4 and later, with managed devices on a release that Management Center supports. The integration tests run on 7.4 and on the newest release the Builder can license. |
| Not targeted | Cloud-delivered Firewall Management Center, devices managed locally by Firewall Device Manager, ASA, Meraki (see 2.7) |
| Interface used | Management Center REST API, `/api/fmc_platform/v1/...` (token) and `/api/fmc_config/v1/domain/{domainUUID}/...` (configuration) |
| Activation model | `deploy`. `capabilities().activation_scoped_to_own_changes` is false: see 2.5 |

Vendor references: Secure Firewall Management Center REST API Quick Start Guide (chapters "Connecting with a Client" and "Objects in the REST API"), the REST API configuration guide chapter "Secure Firewall Management Center REST API for Access Control Policy", and the API Explorer on the Management Center itself, which is the authority for schemas on the tested version.

## 2.2 Architecture and Plug-In Interface

```
Rules Engine --(payload A.6)--> cisco_fmc module --(HTTPS)--> Management Center --(deploy)--> Threat Defense device(s)
             <--(result A.7)---                    objects, access rule, deployment request, task status
```

`vendor_options` for this module:

| Key | Default | Meaning |
|---|---|---|
| `domain_uuid` | the `DOMAIN_UUID` header of the token answer | Domain that holds the policy |
| `access_policy` | none, required | Name of the access control policy the rule is written to |
| `target_devices` | none, required | Names of the devices the policy is deployed to after a change |
| `source_zones`, `destination_zones` | none | Names of existing security zones to restrict the rule to |
| `dns_resolution` | `IPV4_AND_IPV6` | `dnsResolution` of an FQDN object: `IPV4_ONLY`, `IPV6_ONLY` or `IPV4_AND_IPV6` |
| `deploy_policy` | `own_only` | `own_only`, `deploy_all` or `stage_only` (see 2.5) |

Object model:

| Payload element | Management Center object |
|---|---|
| `source` (`ip`) | Host object (`type: Host`) |
| `destination` (`fqdn`) | FQDN object (`type: FQDN`) |
| `destination` (`ip`) | Host object |
| `destination` (`cidr`) | Network object (`type: Network`) |
| `service` | Port object named `service.object_name` |
| the block | Access rule named `rule_name` in the configured policy: action `BLOCK`, enabled, source network, destination network, destination port, logging at the beginning of the connection, events sent to the Management Center |

Placement on this vendor:

| `placement.mode` | Request |
|---|---|
| `top` | `insertBefore=1` (the rule index of the first rule) |
| `before` | The module reads the anchor rule's index (`metadata.ruleIndex`) by name and sends `insertBefore=<index>` |
| `container` | `category=<placement.container>`; the category must exist or the result is `NOT_FOUND` |

Method behavior:

- `apply_block_rule`: (1) read the policy id by name; (2) read the policy lock state, and return `LOCKED` when another user holds it; (3) read the rule by name and apply A.2.5; (4) read each object by name and create the missing ones; (5) `POST` the access rule with the placement parameter; (6) when `activate` is true, deploy as 2.5 describes and follow the task; (7) read the rule back by its id and confirm each target device is no longer listed as having pending changes; (8) return `rule_id` equal to the rule's UUID.
- `remove_block_rule`: `DELETE` the rule by UUID, delete the objects no other managed rule uses, deploy, confirm.
- `verify_status`: `absent` when no rule of that name is in the policy; `staged` when the rule is in the policy and a target device still lists the policy as pending; `activating` while a deployment task of the module runs; `enforced` when the rule is in the policy and every target device is up to date.
- `apply_provider_block`: a pass rule (action `ALLOW`) with the exempt host objects as source, inserted at the index of a `BLOCK` rule with no source restriction, so that it is evaluated first. A changed exempt list is a `PUT` of the pass rule.
- `health_check`: token request, one `GET` of the configured policy, one `GET` of the device list entry for each target device. Read-only.
- `close`: the Management Center REST API has no logout request that the module depends on; the module discards its tokens.

## 2.3 Vendor API and Authentication Specification

Authentication accepts `credentials.kind = user_password` only.

```
POST https://<management_center>/api/fmc_platform/v1/auth/generatetoken
Authorization: Basic <base64 user:password>
(empty body)
```

The answer carries the tokens in headers: `X-auth-access-token`, `X-auth-refresh-token` and `DOMAIN_UUID`. Every later request carries `X-auth-access-token`. A token is valid for 30 minutes and can be refreshed three times with `POST /api/fmc_platform/v1/auth/refreshtoken` (both token headers sent); after the third refresh the module requests a new token with the user and password. The vendor states that one account cannot be used by the web interface and the API at the same time and that the other session is logged out without warning, so the module's account is used by the module alone.

Endpoints used (all under `/api/fmc_config/v1/domain/{domainUUID}`):

| Purpose | Method and path |
|---|---|
| Find the policy | `GET /policy/accesspolicies` |
| Policy lock state | `GET /policy/operational/policylocks` |
| Find a host, network or FQDN object by name | `GET /object/hosts`, `/object/networks`, `/object/fqdns` with the `filter` parameter (`nameOrValue:<name>`), then an exact comparison of the name in the module |
| Create an object | `POST /object/hosts`, `/object/networks`, `/object/fqdns` |
| Delete an object | `DELETE /object/hosts/{id}` (and the same for the other kinds) |
| Find a rule by name | `GET /policy/accesspolicies/{policyId}/accessrules?filter=name:<name>`, then an exact comparison of the name in the module |
| List rules | `GET /policy/accesspolicies/{policyId}/accessrules?limit=1000&expanded=true`, following the paging links |
| Create a rule | `POST /policy/accesspolicies/{policyId}/accessrules?insertBefore=<index>` or `?category=<name>` |
| Change a rule | `PUT /policy/accesspolicies/{policyId}/accessrules/{ruleId}` |
| Delete a rule | `DELETE /policy/accesspolicies/{policyId}/accessrules/{ruleId}` |
| Devices with pending changes | `GET /deployment/deployabledevices?expanded=true` |
| Pending changes of one device | `GET /deployment/deployabledevices/{deviceId}/pendingchanges` |
| Deploy | `POST /deployment/deploymentrequests` |
| Follow the deployment | `GET /job/taskstatuses/{taskId}` |

The vendor documents that a change is not in force on a device until it is deployed.

## 2.4 Data Mapping and Payload Translation

| Rules Engine field | Management Center field | Note |
|---|---|---|
| `rule_name` | access rule `name` | The length limit of a rule name is confirmed in the lab (V2.1) and reported by `capabilities()` |
| `source.object_name`, `destination.object_name` | object `name` | At most 64 characters; no leading space, no trailing semicolon |
| `source.value` | Host `value` | |
| `destination.value` (`fqdn`) | FQDN `value`, with `dnsResolution` from `vendor_options` | Letters, digits and hyphens between the dots; must begin and end with a letter or digit |
| `destination.value` (`ip`, `cidr`) | Host or Network `value` | |
| `service` | port object, referenced in `destinationPorts.objects` | |
| `action: block` | `action: "BLOCK"` | Never `BLOCK_RESET` or an interactive block |
| `comment` | `newComments[0]` | |
| `tags` | not written | Access rules have no tag field |
| logging | `logBegin: true`, `sendEventsToFMC: true` | Logged at the beginning of the connection. The Builder confirms that this produces the block event (V2.2). |

Sample translation. Input: the payload of A.6. Requests sent, in order, after the reads that found nothing (UUIDs shortened):

```
POST /api/fmc_config/v1/domain/e276abec-.../object/hosts
{"name":"EP-src-10.100.5.194","type":"Host","value":"10.100.5.194","description":"EP managed"}
  -> 201 {"id":"0050-...-a1", ...}

POST /api/fmc_config/v1/domain/e276abec-.../object/fqdns
{"name":"EP-dst-api.anthropic.com","type":"FQDN","value":"api.anthropic.com",
 "dnsResolution":"IPV4_AND_IPV6","description":"EP managed"}
  -> 201 {"id":"0050-...-b2", ...}

POST /api/fmc_config/v1/domain/e276abec-.../policy/accesspolicies/0050-...-p9/accessrules?insertBefore=1
{"type":"AccessRule","name":"EP-10.100.5.194-anthropic-a1b2c3d4","action":"BLOCK","enabled":true,
 "sourceNetworks":{"objects":[{"id":"0050-...-a1","name":"EP-src-10.100.5.194","type":"Host"}]},
 "destinationNetworks":{"objects":[{"id":"0050-...-b2","name":"EP-dst-api.anthropic.com","type":"FQDN"}]},
 "destinationPorts":{"objects":[{"id":"0050-...-c3","name":"EP-svc-tcp-443","type":"ProtocolPortObject"}]},
 "logBegin":true,"logEnd":false,"sendEventsToFMC":true,
 "newComments":["EP provider=Anthropic risk=85 detection=7f3c https://app.example.net/detections/7f3c"]}
  -> 201 {"id":"0050-...-r7","metadata":{"ruleIndex":1,"section":"Mandatory"}, ...}

GET  /api/fmc_config/v1/domain/e276abec-.../deployment/deployabledevices?expanded=true
  -> {"items":[{"version":"1688031258587","device":{"id":"9670dd78-...","name":"ftd-1"},"canBeDeployed":true, ...}]}

POST /api/fmc_config/v1/domain/e276abec-.../deployment/deploymentrequests
{"type":"DeploymentRequest","version":"1688031258587","forceDeploy":false,"ignoreWarning":false,
 "deviceList":["9670dd78-..."],"deploymentNote":"EP rule EP-10.100.5.194-anthropic-a1b2c3d4"}
  -> 202 {"metadata":{"task":{"id":"133143986189"}}, ...}

GET  /api/fmc_config/v1/domain/e276abec-.../job/taskstatuses/133143986189     (repeated until the task has finished)
```

The object bodies, the rule field names, the action values, the placement parameters and the deployment request body are taken from the vendor's reference. The vendor publishes no example of a `BLOCK` rule whose networks are a Host and an FQDN object; the Builder confirms the exact body from the API Explorer of the lab Management Center (verification items in 2.6).

## 2.5 Resilience, Rate Limiting and Lifecycle Management

- **Idempotency.** As A.2.5. The vendor's `filter` parameters are not documented as exact matches, so the module compares names itself and never trusts a filter result as a match.
- **Rate limits.** The Management Center accepts 300 GET requests a minute from one address (120 on releases before 7.6), one write request at a time on a device, and ten concurrent connections from one address, and answers HTTP 429 beyond that. The module sends one request at a time, keeps its own count of requests in the last minute, and treats 429 as `RATE_LIMITED`. A request body may not exceed 2,048,000 bytes; a list page holds 25 items by default and up to 1,000 with `limit`.
- **Token lifetime.** The module tracks the age of its token and refreshes before the 30 minutes pass, and requests a new token after three refreshes.
- **Policy lock.** The module reads the lock state before every write. A policy locked by another user is `LOCKED`. The module sets no lock and never overrides one.
- **Deployment scope.** A deployment through the Management Center REST API deploys every pending change of the device, including changes other administrators have saved and not yet deployed; the vendor's guide states that selective deployment is not available through the REST API. The module therefore follows `vendor_options.deploy_policy`:

| `deploy_policy` | Behavior |
|---|---|
| `own_only` (default) | Before deploying, the module reads the pending changes of each target device. When every pending change was made by the module's own account, it deploys. When any pending change was made by another user, it does not deploy and returns `succeeded: false`, `state: staged`, `error_class: ACTIVATION_BLOCKED`, `retryable: true`. The rule stays in the policy and takes effect with the next deployment by anyone. |
| `deploy_all` | The module deploys whatever is pending for the target devices. For a customer that accepts this in writing. |
| `stage_only` | The module never deploys. Every apply and remove returns `state: staged`; `verify_status` reports `enforced` once the customer's own deployment has brought the device up to date. |

- **Deployment request.** `forceDeploy` is always false and `ignoreWarning` is always false. A deployment the Management Center refuses or that ends in failure is `ACTIVATION_FAILED`; the rule stays staged and the result says so.
- **Established connections.** The vendor documents that a newly deployed block rule applies to new connections and does not end connections that are already established. The module does nothing about them; the result of a successful apply is still `enforced`.
- **Name resolution.** An FQDN object works only when DNS is configured in the device's platform settings. The device resolves the name when the object is first deployed and again on its timer. The vendor documents a limit on the addresses kept for one FQDN; `capabilities()` reports it as `fqdn_max_resolved_addresses` after confirmation in the lab (V2.6).

Error classification:

| Condition on the Management Center | `error_class` |
|---|---|
| HTTP 401 on the token request; HTTP 401 on a call after one new token | `AUTH_FAILED` |
| HTTP 403 | `PERMISSION_DENIED` |
| HTTP 400; HTTP 422 | `VALIDATION` |
| HTTP 404 on a configured policy, category, zone or device; a name lookup that finds nothing for those | `NOT_FOUND` |
| A rule or object of the name exists with other content | `CONFLICT` |
| The policy is locked by another user | `LOCKED` |
| HTTP 429 (both forms: too many requests, too many writes) | `RATE_LIMITED` |
| Pending changes of another user under `own_only` | `ACTIVATION_BLOCKED` |
| Deployment task ended in failure | `ACTIVATION_FAILED` |
| No answer within the budget | `TIMEOUT` |
| Connection refused, reset, DNS failure | `UNREACHABLE` |
| Certificate does not verify | `TLS` |
| HTTP 5xx; any other answer | `VENDOR_ERROR` |

The error body has the form `{"error":{"category":"...","messages":[{"description":"..."}],"severity":"ERROR"}}`; the module copies the description into `error_detail`.

## 2.6 Deliverables and Acceptance Criteria

Deliverables:

- [ ] Source code of the `cisco_fmc` module implementing every method of A.4, meeting A.2 and A.3
- [ ] Unit tests (A.9.1), including the three `deploy_policy` branches and the token refresh count
- [ ] Integration test suite (A.9.2), one command, against a lab Management Center with at least one managed Threat Defense device
- [ ] Recorded exchanges (A.9.3) for every acceptance criterion below, on 7.4 and on the newest release tested
- [ ] Before-and-after exports of the access control policy and the object lists, and their comparison (A.9.4)
- [ ] User role document (A.9.5): the custom role with the smallest permission set that passes the tests (candidates: Object Manager with Modify Object Manager; Access Control Policy with Modify Access Control Policy; Deploy Configuration to Devices; the permission that reads task status), as tested
- [ ] Verification report: the lab-confirmed answer to each verification item below
- [ ] README: configuration keys, request sequences, the three deployment behaviors, limits, how to run the tests, how to build the lab

Verification items:

| # | Item to confirm |
|---|---|
| V2.1 | The maximum length and the allowed characters of an access rule name and of an object name |
| V2.2 | The exact body of a `BLOCK` rule with a Host source, an FQDN destination and a port object, and the logging fields that produce a connection event for a blocked connection |
| V2.3 | The endpoint and body of a TCP or UDP port object |
| V2.4 | Whether the `name:` rule filter and the `nameOrValue:` object filter match exactly or by substring, and from which release each is available |
| V2.5 | The HTTP status and error body when a rule is written to a policy another user has locked, and when a name already exists |
| V2.6 | The number of addresses the device keeps for one FQDN object, and the re-resolution interval |
| V2.7 | The fields of the pending-changes answer that name the user who made each change |
| V2.8 | The status values of a deployment task, finished successfully and finished in failure |
| V2.9 | Whether the deployment request field `selectedPoliciesforDevices` is honoured by the tested on-premises releases, and what it limits |
| V2.10 | Whether a second token request for the same account ends the first token |
| V2.11 | That the first rule of a policy has index 1, and how `insertBefore` behaves across the mandatory and default sections |

Acceptance criteria (each is an integration test with a recorded exchange):

- [ ] **C1 Apply.** `apply_block_rule` with an FQDN destination returns `enforced` after the deployment task succeeds; a lab workload at the source address can no longer open a new TLS connection to the destination; it still reaches a second destination; a second workload still reaches the blocked destination; the Management Center shows a connection event for the block under the rule name.
- [ ] **C2 Idempotent.** The same call again returns `already_present: true` with the same `rule_id`; the recording shows no write and no deployment.
- [ ] **C3 Conflict.** A rule of the same name with another destination returns `CONFLICT`, with no write.
- [ ] **C4 Placement.** `top` puts the rule at index 1; `before` puts it directly ahead of the anchor; `container` puts it in the named category; a missing category or anchor is `NOT_FOUND` with nothing left behind.
- [ ] **C5 Remove.** The rule and its unshared objects are gone after deployment; a shared object remains; a second removal is success.
- [ ] **C6 Verify and list.** `verify_status` reports `enforced`; after an administrator deletes the rule in the web interface and deploys, it reports `absent`; `list_managed_rules` returns every managed rule across all pages, and a test with more than 25 managed rules proves the paging.
- [ ] **C7 Staged batch.** Three rules applied with `activate: false` report `staged`; one `activate` call deploys once; all three are then `enforced`.
- [ ] **C8 A person is not disturbed.** With `deploy_policy: own_only` and a pending change saved by a second administrator, the call returns `ACTIVATION_BLOCKED` with `state: staged`, and the recording shows no deployment request. With the policy locked by a second administrator the call returns `LOCKED` with no write. With `deploy_policy: stage_only` no deployment request is ever sent, and after the second administrator deploys, `verify_status` reports `enforced`.
- [ ] **C9 Clean failure.** A failure injected after the objects are created and before the rule is created leaves no object of that call behind.
- [ ] **C10 Provider block.** As P10 of Part 1, with the pass rule evaluated ahead of the block rule and changed in place.
- [ ] **C11 Authentication and rate.** A run longer than the token lifetime completes through refreshes and a new token; a wrong password is `AUTH_FAILED`; a role with one permission removed is `PERMISSION_DENIED`; a burst of reads beyond the documented rate ends in `RATE_LIMITED` handling and then success, with no request lost.
- [ ] **C12 Transport.** Wrong CA bundle is `TLS`; unreachable address is `UNREACHABLE` within the deadline; no secret in any log line or recording.
- [ ] **C13 Scope.** The comparison of A.9.4 shows changes only under names with the managed prefix.

## 2.7 Assumptions and Out of Scope

Assumptions:

- HTTPS reachability from the caller to the Management Center, and the CA certificate that signs its certificate.
- A dedicated Management Center account for the module, used by nothing and nobody else, with the role of this document.
- The access control policy named in the context exists and is assigned to the target devices. The category, zones and anchor rule named in the context exist.
- DNS is configured in the platform settings of every target device and can resolve the blocked names.
- The customer has chosen the `deploy_policy` and understands its effect.
- The Builder provides the lab: a virtual Management Center and one virtual Threat Defense device on evaluation or pay-as-you-go licenses, one test workload behind the device, and a second administrator account for the tests of C8.

Out of scope:

- Cloud-delivered Firewall Management Center (different base address and token scheme), Firewall Device Manager and its separate device API, ASA, Meraki, Umbrella and Secure Access
- Prefilter policies, intrusion, file, SSL and identity policies, URL filtering and URL objects, Security Intelligence lists and feeds, dynamic objects
- Creating or assigning access control policies, categories or zones; device registration; platform settings
- Ending established connections on the device
- Reading connection events or forwarding logs
- Multi-domain discovery beyond the one configured domain; high availability configuration of the Management Center

---

