# Vendor fact sheet 2: Cisco Secure Firewall Management Center REST API

Compiled 2026-10-09 from the vendor's public documentation. Every item names its source URL; items marked NOT VERIFIED were not found in the vendor's documentation and are to be confirmed in a lab.

Method note: Cisco pages were read with a page-to-text tool, so "quoted" strings are as that tool returned them. Spot-check any string you paste into the SOW against the source URL. The cdFMC API reference on developer.cisco.com (API version 1.17.0) is used for schemas because it states its endpoints "are compatible with the endpoints used to communicate with an on-premise FMC". Its paths carry a `/v1/cdfmc` prefix that on-prem does not have.

Source abbreviations:
- QSG-770-OBJ = https://www.cisco.com/c/en/us/td/docs/security/firepower/770/API/REST/secure_firewall_management_center_rest_api_quick_start_guide_770/Objects_In_The_REST_API.html
- QSG-770-ABOUT = https://www.cisco.com/c/en/us/td/docs/security/firepower/770/API/REST/secure_firewall_management_center_rest_api_quick_start_guide_770/About_The_Firepower_Management_Center_REST_API.html
- QSG-770-CONN = https://www.cisco.com/c/en/us/td/docs/security/firepower/770/API/REST/secure_firewall_management_center_rest_api_quick_start_guide_770/Connecting_With_A_Client.html
- QSG-70-OBJ = https://www.cisco.com/c/en/us/td/docs/security/firepower/70/api/REST/firepower_management_center_rest_api_quick_start_guide_70/Objects_In_The_REST_API.html
- ACP-GUIDE = the owner's start page (REST_API_config_guide, access control policy)
- DEVNET = https://developer.cisco.com/docs/cisco-security-cloud-control-firewall-manager/ (page slug given per item)
- CDFMC-DOCS = https://docs.manage.security.cisco.com/cdfmc/ (page file given per item)
- TZ-215918 = https://www.cisco.com/c/en/us/support/docs/security/firepower-management-center/215918-how-to-generate-authentication-token-for.html
- TZ-223159 = https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-management-center/223159-troubleshoot-object-creation-using-fmc.html
- TZ-215972 = https://www.cisco.com/c/en/us/support/docs/security/firepower-management-center/215972-push-objects-in-bulk-to-fmc-using-rest-a.html
- TZ-214505 = https://www.cisco.com/c/en/us/support/docs/security/firepower-management-center/214505-configure-fqdn-based-object-for-access-c.html
- TZ-214698 = https://www.cisco.com/c/en/us/support/docs/security/firepower-ngfw/214698-understand-fqdn-feature-on-firepower-thr.html

## 1. AUTHENTICATION

- **Token request.** `POST https://<management_center_IP_or_name>/api/fmc_platform/v1/auth/generatetoken`. "Include the username and password as a basic authentication header. The POST body should be blank."
  - Example: `curl --request POST 'https://10.10.10.1/api/fmc_platform/v1/auth/generatetoken' --header 'Authorization: Basic Y2lzY291c2VyOmNpc2NwYXBpdXNlcg==' -k -i`
  - Source: TZ-215918; same URL and wording in QSG-770-CONN.
- **Response headers** (all token data is in headers), example from TZ-215918:
  - `X-auth-access-token: aa6f8326-0a0c-4f48-9d85-7a920c0fdca5`
  - `X-auth-refresh-token: 674e87d1-1572-4cd1-b86d-3abec04ca59d`
  - `DOMAIN_UUID: e276abec-e0f2-11e3-8169-6d9ed49b625f`
  - `DOMAINS: [{"name":"Global","uuid":"e276abec-e0f2-11e3-8169-6d9ed49b625f"}]`
- **Lifetime.** "authentication tokens are valid for 30 minutes, and can be refreshed up to three times." Source: QSG-770-CONN, TZ-215918.
- **Refresh.** `POST https://<management_center_IP_or_name>/api/fmc_platform/v1/auth/refreshtoken` with headers `X-auth-access-token:<authentication token value>` and `X-auth-refresh-token:<refresh token value>`. New values come back in the response and replace the old ones. Source: QSG-770-CONN.
- **Use on calls.** Header `X-auth-access-token:<authentication token value>`; the Domain_UUID goes in the URL of all requests. Source: QSG-770-CONN.
- **Same user in UI and API.** "Cisco recommends that you use different accounts for interfacing with the API and the User Interface." "Credentials cannot be used for both interfaces simultaneously, and will be logged out without warning if used for both." Source: QSG-770-CONN. A dedicated API user is therefore needed.
- **NOT VERIFIED:** whether a second generatetoken for the same user invalidates the first API token; the HTTP status of a fourth refresh attempt.

## 2. RATE LIMITS

- **Current text (7.7 guide, section "Rate Limiting").** Source: QSG-770-OBJ.
  - "The API is designed to accept up to 300 GET requests per minute from a single IP address."
  - "The API will only allow a single non-GET (PUT, POST, or DELETE) request at a time on a device."
  - "It permits a maximum of 10 concurrent connections for each IP address. These parameters are fixed and cannot be modified."
  - "If a client exceeds these limits, the API will give an HTTP 429 error."
- **Older versions.** The limit was 120 messages per minute from one IP address. QSG-770-ABOUT, What's New in 7.6: "Maximum number of GET requests increased from 120." The 120 wording itself was seen only in a search-result snippet of the older guides, not fetched directly.
- **Two 429 variants** in the status list (QSG-770-OBJ): "429 Too Many Writes - Parallel add/update/delete operations are blocked." and "429 - Too Many Requests. Too many requests were sent to the API."
- **Payload.** "The API cannot accept a message with a payload greater than 2048000 bytes. ... This is not a configurable parameter." "If a message exceeds this limit, the API will give an HTTP 422 error." Source: QSG-770-OBJ.
- **Bulk.**
  - Rules: "This feature allows as many as 1,000 rules to be addded at once." (QSG-770-OBJ, "Bulk Rule Posting"; typo is in the source.)
  - Objects: "The payload cannot contain more than 1,000 entries in a single Bulk Push"; "Payload size cannot be more than 2MB in a single Bulk Push" (TZ-215972).
- **Paging.** "The REST API will serve only 25 results per page. This can be increased up to 1000 using the limit query parameter." Source: QSG-770-OBJ.
- **NOT VERIFIED:** a Retry-After header on 429; whether the 300/minute figure applies to non-GET requests.

## 3. OBJECTS

- **Endpoints** (on-prem; TZ-223159, QSG-70-OBJ):
  - `POST /api/fmc_config/v1/domain/{domainUUID}/object/hosts`
  - `POST /api/fmc_config/v1/domain/{domainUUID}/object/networks`
  - `POST /api/fmc_config/v1/domain/{domainUUID}/object/fqdns`
  - PUT and DELETE take `/{object_UUID}` appended; bulk create takes `?bulk=true`.
- **Bodies** (TZ-223159, stated for FMC 7.4 or higher):
  - Host: `{"name":"Obj_API_100.1.1.1","type":"Host","value":"100.1.1.1","description":"Host Object Pushed via API"}`
  - Network: `{"name":"Obj_API_network","value":"7.0.0.0/24","overridable":false,"description":"Single Network object created","type":"Network"}`
  - FQDN: `{"name":"TestFQDN","type":"FQDN","value":"cloud.cisco.com","dnsResolution":"IPV4_ONLY","description":"Create Single FQDN Object"}`
- **dnsResolution.** Required; enum `IPV4_ONLY`, `IPV6_ONLY`, `IPV4_AND_IPV6`. Source: DEVNET create-multiple-fqdn-object.
- **FQDN value syntax.** "FQDNs must begin and end with a digit or letter. They can contain only letters, digits, and hyphens internally." Source: CDFMC-DOCS c_network_objects.html.
- **Object name.** "FMC does not accept the name of the object to be greater than 64 characters"; "Object Name should not have space at the beginning of the object name and semicolon at the end". Source: TZ-215972.
  - NOT VERIFIED: the full allowed character set for object names.
- **Where FQDN objects may be used.** Access control rules, prefilter rules and manual NAT rules only; not in identity rules. Source: CDFMC-DOCS c_network_objects.html (search snippet: "You can use FQDN objects in access control rules and prefilter rules, or manual NAT rules, only."). TZ-214698 adds: source and destination network fields only, not SSL policy.
- **Minimum version.** FMC and FTD both 6.3.0 or later. Source: TZ-214698, TZ-214505.
- **Device prerequisite.**
  - "To use an FQDN network object, ensure you have configured the DNS server settings in DNS server groups and the DNS platform settings" (CDFMC-DOCS c_network_objects.html, as returned by search).
  - UI path: "Devices > Platform Settings > DNS"; "Ensure that the System Policy is applied to the FTD after configuring the DNS. (The DNS server configured should resolve the FQDN that will be used)" (TZ-214505).
  - The access rule guidelines also require DNS on data interfaces (CDFMC-DOCS c_guidelines-and-limitations-for-access-control-rules.html, as summarised).
  - Verify on the device with `system support diagnostic-cli` then `show fqdn` (TZ-214505).
- **FQDN behaviour and limits.**
  - "The first instance of the FQDN resolution occurs when the FQDN object is deployed in an access control policy." (TZ-214698)
  - Re-resolution happens when the poll timer or the entry TTL expires, whichever is first; a zero TTL is raised to 60 seconds (TZ-214698).
  - "at most 8 FQDNs per IP address can be handled"; no more than 100 IP addresses per FQDN; "The maximum objects per match criteria per access control rule is 200." (CDFMC-DOCS guidelines page)
- **Lookup by name.** `GET .../object/hosts` with a `filter` query parameter: "To be used in conjunction with `unusedOnly:true` to search for unused objects and `nameOrValue:{nameOrValue}` to search for both name and value. `ids:id1,id2,...`". Source: DEVNET get-all-host-object.
  - `GET /api/fmc_config/v1/domain/{domain_UUID}/object/networkaddresses` lists all network and host objects with the same filtering (QSG-70-OBJ).
  - NOT VERIFIED: that object/fqdns and object/networks accept the same filter (expected, not read); whether nameOrValue is exact or substring match.
- **Permissions.** "Object Manager > Modify Object Manager" for POST/PUT/DELETE; "Object Manager" for GET. Source: QSG-70-OBJ.

## 4. ACCESS RULES

- **Endpoints** (QSG-70-OBJ):
  - `POST /api/fmc_config/v1/domain/{domain_UUID}/policy/accesspolicies/{container_UUID}/accessrules`
  - `GET` the same path (list), or with `/{object_UUID}` appended
  - `PUT` and `DELETE` with `/{object_UUID}` appended
- **Body fields** (DEVNET create-multiple-access-rule):
  - `name` (string, "User-specified name of the access rule.")
  - `type`: "AccessRule"
  - `action`: enum "ALLOW | TRUST | BLOCK | MONITOR | BLOCK_RESET | BLOCK_INTERACTIVE | BLOCK_RESET_INTERACTIVE"
  - `enabled`: "Default is true."
  - `sourceNetworks` / `destinationNetworks`: each an object with `objects` [] (id, name, type) and `literals` [] (type, value)
  - `destinationPorts`: `objects` [] and `literals` []
  - `logBegin`, `logEnd`: default false
  - `sendEventsToFMC`: boolean
  - `newComments`: array of strings
- **Example bodies** (DEVNET):
  - `{"action":"ALLOW","enabled":true,"name":"Rule1","type":"AccessRule","logBegin":false,"logEnd":false,"sendEventsToFMC":false,"destinationPorts":{"objects":[{"id":"ProtocolPortObjectUUID","name":"Bittorrent","type":"ProtocolPortObject"}]},"newComments":["comment1","comment2"]}`
  - `"sourceNetworks":{"objects":[{"id":"networkObjectUUID","name":"network-object-name","overridable":false,"type":"Network"}]}`; destinationNetworks has the same shape.
  - NOT VERIFIED: a Cisco example with action BLOCK, or with a type "Host" or "FQDN" entry in the objects array. BLOCK is in the enum; the type strings Host and FQDN come from the object bodies in item 3.
- **Query parameters** (DEVNET, exact text):
  - `bulk`: "Boolean indicating whether this is a bulk operation."
  - `insertBefore`: "Specifies that the rules will be inserted before the specified rule index. If no section or category is specified, the rules will be added to the section or category before the insertion point. insertBefore takes precedence over insertAfter - if both are specified, the insertBefore parameter will apply."
  - `insertAfter`: same wording with "after".
  - `section`: "Specifies the section into which the rules will be added. If this parameter is not used the section will be the default section. Only mandatory and default are allowed values. If a section is specified, a category cannot be specified."
  - `category`: "Specifies the category into which the rules will be added. If a category is specified it must exist or the request will fail. If a section is specified, a category cannot be specified."
  - insertBefore and insertAfter take a rule INDEX (number), not a rule id or name.
  - The response carries `metadata.ruleIndex`, `metadata.section`, `metadata.category`.
- **Bulk URL.** `https://{fmc_IP_or_name}:{https_port}/api/fmc_config/v1/domain/{domain_UUID}/policy/accesspolicies/{policy_UUID}/accessrules?bulk=true`; the payload is a JSON list; maximum 1,000 rules. Source: QSG-770-OBJ.
- **Status codes.** 201 for a single create, 202 for bulk (DEVNET).
- **Find by name.** `GET .../accessrules?filter=...`: "Filter criteria can be specified using the format `name:filterName;timeRange:true;action:filterAction;...`"; criteria include name, action, sourceNetworks, destinationNetworks, comments, fts. Source: DEVNET get-all-access-rule.
  - NOT VERIFIED: exact versus substring matching of `name:`; the minimum on-prem version that supports this filter.
- **DELETE.** `DELETE .../accessrules/{objectId}` returns 200 with the deleted rule. Bulk form: `?bulk=true&filter=ids:uuid1,uuid2`. Source: DEVNET delete-access-rule.
- **Rule name limit: NOT VERIFIED.**
  - The DEVNET schema shows no maxLength or pattern.
  - The Cisco UI procedure says only "If this is a new rule, enter a Name."
  - The 128-character figure found applies to the FDM API, not FMC.
  - The commonly cited 30-character FMC limit was not found in any Cisco source read.
- **BLOCK versus BLOCK_RESET** (CDFMC-DOCS c_access_control_rule_blocking_actions.html and guidelines page):
  - "Block and Block with reset actions immediately stop traffic from entering the network."
  - "Block with reset rules reset the connection except for web requests met with an HTTP response page."
  - "Block with reset can be CPU-intensive for rules that drop a high rate of TCP traffic."
- **Existing connections.** A new block rule does not end them. Per the guidelines page (as returned by search): "the changes do not apply to established connections at deploy-time. The updated rule is used to match against future connections." Exception: connections under active inspection (for example by an intrusion policy). To end established connections, use the Threat Defense `clear conn` CLI command.
- **Permissions.** "Policies>Access Control>Access Control Policy>Modify Access Control Policy" for POST/PUT/DELETE. Source: QSG-70-OBJ.

## 5. DEPLOYMENT AND POLICY LOCK

- **Deployable devices.** `GET /api/fmc_config/v1/domain/{domainUUID}/deployment/deployabledevices` - "Get a list of all devices with configuration changes which are ready to be deployed."
  - Unexpanded item (ACP-GUIDE): `{"version":"1688031258587","name":"192.168.0.155","type":"DeployableDevice"}`
  - With `expanded=true` (DEVNET get-deployable-device), fields include `version`, `device` {id, name, type}, `canBeDeployed`, `upToDate`, `isDeploying`, `trafficInterruption` (YES/NO/UNDETERMINED/ERROR), and `policyStatusList[]`.
  - `policyStatusList[]` entries carry policy, upToDate, trafficInterrupting, versionTimeStamp and `modifiedUserInfoList[]`.
  - ACP-GUIDE: "To deploy a new or modified configuration, you require the device ID and version."
- **Pending changes.** `GET /api/fmc_config/v1/domain/{domainUUID}/deployment/deployabledevices/{containerUUID}/pendingchanges` - "Get all policy and object changes." Source: QSG-770-OBJ.
- **Deploy.** `POST /api/fmc_config/v1/domain/{domainUUID}/deployment/deploymentrequests`; returns 202.
  - Body (ACP-GUIDE): `{"type":"DeploymentRequest","version":"1688031258587","forceDeploy":false,"ignoreWarning":true,"deviceList":["9670dd78-13e5-11ee-a01c-995c31db76ce"],"deploymentNote":"deploying access policies"}`
  - Field notes (DEVNET create-deployment-request): `deviceList` and `version` are required; `deploymentNote` "max of 512 characters"; `forceDeploy` "should not be used unless needed. Default is `false`."; `ignoreWarning` "Default is `false`."
- **Follow the job.** The response carries `metadata.task.id` and a self link of the form `/api/fmc_config/v1/domain/DomainUUID/job/taskstatuses/133143986189`.
  - `GET /api/fmc_config/v1/domain/{domain_UUID}/job/taskstatuses/{object_UUID}` - "Retrieves information about a previously submitted pending job/task with the specified ID." (QSG-70-OBJ)
  - Optional query `showDetailedDeviceStatus` (for DEVICE_DEPLOYMENT and DEVICE_ROLLBACK); response has status, message, taskType, subTasks (DEVNET get-task-status).
  - Status values as summarised by the tool: COMPLETED, RUNNING, FAILED, PENDING, SUCCESS. NOT VERIFIED as an exact enum; have the programmer read it from the API Explorer.
  - Also `GET /api/fmc_config/v1/domain/{domainUUID}/deployment/jobhistories/{objectId}` (QSG-770-OBJ).
- **Scope of an API deployment - Cisco sources conflict.**
  - Product guide: "Selective deployment is not supported for scheduled deployments and deployments using REST APIs. You can only opt for complete deployment of all the changes in these cases." (CDFMC-DOCS c_selective_policy_deployment_2.html)
  - API schema: an optional field `selectedPoliciesforDevices`, "List of devices for Selective Policy Deployment", with `deviceUUID` and `selectedPolicies` ("List of Policy Types which have to be selectively deployed"). Example: `{"deviceUUID":"...","selectedPolicies":["PG.FIREWALL.NGFWAccessControlPolicy","DNSPolicy","SSLPolicy"]}` (DEVNET create-deployment-request, cdFMC API 1.17.0).
  - Even where selective deployment works, it is by policy TYPE per device, never by user or by individual change. Interdependent policies and shared-object changes are pulled in automatically.
  - No source describes a per-user deployment. Assume an API deploy pushes ALL pending changes for the device, including other administrators' saved changes.
  - NOT VERIFIED: which on-prem version, if any, honours `selectedPoliciesforDevices`.
- **Policy lock.** `POST /api/fmc_config/v1/domain/{domainUUID}/policy/operational/policylocks` (GET also exists).
  - Body: `{"policies":[{"lock":"true","policy":{"id":"00505691-AED0-0ed3-0000-004294990861","type":"AccessPolicy"}}]}`
  - Response includes `"status":"LOCKED","metadata":{"lockedByUser":{"name":"apiuser"}}`. "To unlock the policy, use the POST method and specify "lock": "false" in the Request body." (ACP-GUIDE)
  - Schema also has `lockParentsInHierarchy` (DEVNET policylock).
- **Lock minimum version.** Feature: 7.2.0 (CDFMC-DOCS r_history-for-access-control-policies.html). REST endpoint: listed under "What's New in Version 7.4" in QSG-770-ABOUT. The fetch tool once attributed the endpoint to 7.2, so confirm against the guide.
- **Lock behaviour.**
  - "When locked, other administrators have read-only access to the policy."
  - "The lock does not apply to objects used in the policy."
  - "Your lock remains in place until you explicitly unlock the policy".
  - Unlocking another user's lock needs the permission "Modify Access Control Policy > Override Access Control Policy Lock", enabled by default in Administrator, Access Admin and Network Admin.
  - Source: CDFMC-DOCS t_locking-an-access-control-policy.html.
- **NOT VERIFIED:** the HTTP code and error body the API returns when a rule POST/DELETE hits a policy locked by another user. No Cisco page read shows it. The programmer can detect the condition beforehand with GET policylocks (`status`, `metadata.lockedByUser`).

## 6. ERROR FORMAT

- **Error body** (QSG-770-OBJ, "Response Structure"): `{"error":{"category":"FRAMEWORK","messages":[{"description":"Action is mandatory to be specified."}],"severity":"ERROR"}}`
- **Status list** (QSG-770-OBJ, as returned):
  - 200 OK; 201 Created; 202 Accepted; 204 No Content
  - 400 "Bad Request. Invalid query parameters, including unrecognized parameters, missing parameters, or invalid values."
  - "401 Invalid Session - Invalid session."
  - 404 "Not Found. The provided URL does not match an existing resource."
  - 405 Method Not Allowed
  - 422 "Unprocessable Entity. The payload is too large."
  - "429 Too Many Writes - Parallel add/update/delete operations are blocked."
  - 429 "Too Many Requests. Too many requests were sent to the API."
  - "5xx - A five-hundred series code indicates a server-side error."
- **Extra codes on the cdFMC reference** for access rule create: 400, 401, 403 Forbidden (insufficient permissions). Source: DEVNET.
- **Errors 401 Invalid Session and 429 Too Many Writes** were added in 7.1 (QSG-770-ABOUT).
- **Expired token.** TZ-223159 says an invalid access token occurs "when the session has expired" and requires re-authentication; the JSON body appears only as an image.
- **NOT VERIFIED:**
  - the exact 401 body text;
  - the code and message for a duplicate object or rule name (commonly a 400 with an "already exists" description, but no Cisco text was read);
  - any 503 / server-busy code (the guide lists only a generic 5xx);
  - whether validation failures return 400 versus 422 (the guide ties 422 to payload size only; TZ-223159 shows "Input type mismatch" without a code in text).

## 7. LEAST PRIVILEGE

- **Per-endpoint permissions** (QSG-70-OBJ; the 7.7 guide no longer prints these lines):
  - Objects write: "Object Manager > Modify Object Manager"
  - Objects read: "Object Manager"
  - Access rules write: "Policies>Access Control>Access Control Policy>Modify Access Control Policy"
  - Access rules read: "Policies>Access Control>Access Control Policy"
  - deployabledevices / deploymentrequests: "Deploy Configuration to Devices"
  - taskstatuses: "Modify Devices/Deployment"
- **Rule.** "Each function in the REST API maps to the same permissions in FMC and FDM." Source: https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-management-center/221075-secure-firewall-rest-api-introduction.html (as returned by search).
- **Deploy.** "You must have Administrator, Network Admin, or Security Approver privileges to access the deployment features." Source: CDFMC-DOCS r_requirements-and-prerequisites-for-policy-management.html.
- **Role mapping.**
  - The cdFMC "Edit Only" role corresponds to on-prem Access Admin and similar roles and "cannot deploy policies to the devices".
  - The cdFMC "Admin" role equals on-prem Network Admin and can edit and deploy.
  - Source: CDFMC-DOCS c_web_interface_user_roles_fmc.html.
  - So among predefined on-prem roles, Network Admin is the smallest single role that covers objects, policy edit and deploy.
- **NOT VERIFIED:** the on-prem Administration Guide text for each predefined role; a confirmed minimal custom-role permission set (the three permission paths above are the candidates); whether GET policylocks needs anything beyond access control policy read.

## 8. VERSIONS AND CLOUD-DELIVERED FMC

- **REST API availability.** "any Firewall Management Center running version 6.1 or higher" (QSG-770-ABOUT).
- **Quick Start Guides published.** 6.2.0 through 7.4.1, 7.6.0, 7.7.0, 10.0 and 10.1. Source: https://www.cisco.com/c/en/us/support/security/defense-center/products-programming-reference-guides-list.html
- **Version floors from this sheet.** FQDN objects 6.3; errors 401/429-writes 7.1; policy lock feature 7.2 and policylocks endpoint 7.4; 300 GET/minute from 7.6.
- **Support status today: NOT VERIFIED from Cisco.**
  - Cisco's sustaining bulletin (https://www.cisco.com/c/en/us/products/collateral/security/firewalls/bulletin-c25-743178.html, updated May 26, 2025) has no per-release date table.
  - The third-party site endoflife.ai (not Cisco, as summarised by search) lists 7.0 and 7.2 reaching end of life 2026-11-18, 7.7 on 2027-09-29, and 7.4, 7.6 and 10.0 supported with no date announced.
  - Confirm against Cisco end-of-life notices before putting dates in the SOW.
- **Cloud-delivered FMC** (DEVNET getting-started). The same resource paths sit behind a regional Security Cloud Control base URL plus a `/v1/cdfmc` prefix.
  - Example: `POST https://api.us.security.cisco.com/firewall/v1/cdfmc/api/fmc_config/v1/domain/{domainUUID}/object/fqdns`
  - Regional hosts: api.us / api.eu / api.apj / api.au / api.in / api.uae .security.cisco.com/firewall.
  - There is no generatetoken endpoint. Authentication is a Security Cloud Control API token sent as `Authorization: Bearer $API_TOKEN`; Cisco recommends an API-only user.
  - The domain UUID comes from `GET https://api.us.security.cisco.com/firewall/v1/inventory/managers?q=deviceType:CDFMC`, field `items[0].fmcDomainUid`.
  - An optional `ticket-id` header exists for change tracking.
  - User roles are Security Cloud Control roles (Read Only, Deploy Only, Edit Only, Admin, Super Admin); custom roles cannot be created in cdFMC.
  - Rate limits for cdFMC: NOT VERIFIED (none stated on the pages read).

## 9. FDM-MANAGED STANDALONE DEVICE

Yes, it has its own REST API, and it is a different API from FMC. Cisco: "You can use the Firepower Threat Defense REST API to programmatically interact with a Firepower Threat Defense device that you are managing locally through Firepower Device Manager."

- **Base URL.** `https://[device]/api/fdm/v6/` (the version segment varies; `/api/fdm/latest/` is also used).
- **Authentication.** OAuth 2.0: `POST https://server/api/fdm/v1/fdm/token` with body `{"grant_type":"password","username":"admin","password":"string"}`, then `Authorization: Bearer [access_token]`.
- **Access rules.** `POST /api/fdm/v6/policy/accesspolicies/{parentId}/accessrules`, with optional query `at` (integer position).
- **Body differences from FMC.** `ruleAction` is PERMIT | TRUST | DENY (not BLOCK); `name` is "upto a maximum of 128 characters".
- **Restriction.** "This API call is not allowed on the standby unit in an HA pair."
- **Consequence.** Paths, token scheme, action enum and deployment model all differ, so an FMC module cannot be pointed at an FDM-managed device.
- **Sources.**
  - https://developer.cisco.com/docs/ftd-api-reference/latest/introduction-to-firepower-threat-defense-rest-api/
  - https://developer.cisco.com/docs/ftd-api-reference/latest/addaccessrule
  - https://developer.cisco.com/docs/ftd-api-reference-v1/authenticating-your-rest-api-client-using-oauth/
- **NOT VERIFIED:** the FDM deploy endpoint and its behaviour (not read).
