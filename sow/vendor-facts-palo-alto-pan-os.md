# Vendor fact sheet 1: Palo Alto Networks PAN-OS API

Compiled 2026-10-09 from the vendor's public documentation. Every item names its source URL; items marked NOT VERIFIED were not found in the vendor's documentation and are to be confirmed in a lab.

FACT SHEET: PAN-OS API for per-block DENY rules (firewall first), researched 2026-10-09

Reading notes:
- Quotes were extracted with a page-to-text tool, not copied by eye. Re-check any string against the source URL before relying on it.
- Palo Alto's own curl examples open with a single quote and close with a double quote; reproduced as extracted.
- The old versioned doc URLs (/pan-os/10-1/, /pan-os/10-2/) now serve the unified guide, and every REST example in it uses the literal `v11.0`.
- "NOT VERIFIED" means I found no Palo Alto text for it. Nothing below is filled from memory.

---

**1. API KEY**

(a) Keygen is a POST to `/api/?type=keygen` with the admin user and password in the body.
(b) `curl -H "Content-Type: application/x-www-form-urlencoded" -X POST https://firewall/api/?type=keygen -d 'user=<user>&password=<password>'`
(c) https://docs.paloaltonetworks.com/ngfw/api/api-authentication-and-security/generate-api-key

- **Keygen response:** not shown on the current page. The PAN-OS 10.0 (EoL) page "Get Your API Key" shows:
  `<response status="success"><result><key>gJlQWE56987nBxIqyfa62sZeRtYuIo2BgzEA9UOnlZBhU==</key></result></response>`
  Source: https://docs.paloaltonetworks.com/pan-os/10-0/pan-os-panorama-api/get-started-with-the-pan-os-xml-api/get-your-api-key
- **Header:** `X-PAN-KEY: <key>`. Example: `curl -X POST 'https://firewall/api?&type=config&action=get&xpath=/config/devices/entry[@name=%27localhost.localdomain%27]/network/interface/ethernet' -H 'X-PAN-KEY: ****'`. Same source as (c).
- **Other ways to pass the key:** key as a query parameter on XML API requests, or Basic Authentication. Source: https://docs.paloaltonetworks.com/ngfw/api/api-authentication-and-security
- **Key lifetime:** "Select Device > Setup > Management. Edit Authentication Settings to specify the API Key Lifetime (min)."
  - Range "1-525600 minutes"; default "0, which means that the keys will never expire".
  - A commit is required after setting it.
  - Source: https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/firewall-administration/manage-firewall-administrators/configure-administrative-accounts-and-authentication/configure-api-key-lifetime
- **API key certificate:**
  - Generate a certificate with an RSA key of at least 3,072 bits; it must be a self-signed CA certificate in the shared location.
  - Select it under Device > Setup > Management > Authentication Settings > API Key Certificate, then commit.
  - "The firewall will invalidate all existing API keys." Regenerate the key with type=keygen afterwards.
  - Source: the generate-api-key page in (c).
- **Revocation:** there is no per-key revoke call in the docs.
  - "PAN-OS invalidates generated API keys, when: The user who generated the API key is deleted. The user's password changes. The token lifetime elapses. The API Key certificate is reconfigured. The API Key certificate expires. PAN-OS can't decrypt the API key." (generate-api-key page)
  - "Select Expire all API Keys to reset currently valid API keys." (configure-api-key-lifetime page)
  - "The Expire all API Keys button will only affect the local device the API key was generated with." (generate-api-key page)

---

**2. REST URI FORMAT**

(a) Base path is `/restapi/<PAN-OS version>/<resource URI>?<query parameters>`.
(b) `curl -X GET "https://<IP address or FQDN of the firewall or Panorama>/restapi/<PAN-OS version>/<resource URI>?<query parameters>request body"`
(c) https://docs.paloaltonetworks.com/ngfw/api/get-started-with-the-pan-os-rest-api/pan-os-rest-api-request-response-structure

- **Firewall query parameters** (quoted):
  - "name (name) of the resource"
  - "location (vsys, predefined, shared, panorama-pushed) of the resource"
  - "virtual system (vsys) name for the resource, if location is vsys or panorama-pushed"
  - "input format (input-format). JSON is default, or XML"
  - "output format (output-format) JSON default, or XML"
- **Resource URIs:** `/restapi/v11.0/Objects/Addresses`, `/restapi/v11.0/Objects/Tags`, `/restapi/v11.0/Objects/CustomURLCategories`, `/restapi/v11.0/Objects/LogForwardingProfiles`, `/restapi/v11.0/Policies/SecurityRules`.
  - The page introduces the table as "the PAN-OS 11.1 REST API resource URIs" while printing `v11.0`.
  - Source: https://docs.paloaltonetworks.com/ngfw/api/get-started-with-the-pan-os-rest-api/access-the-rest-api
- **On-box reference:** "https://<IP_address>/restapi-doc" (same page).
- **Version strings per release: NOT VERIFIED.** The docs contain only `v11.0`, and I found no Palo Alto table mapping PAN-OS releases to accepted version segments.
  - A Palo Alto KB article uses `https://firewall/restapi/v10.2/Objects/Addresses?location=vsys&vsys=vsys1`, which shows `v10.2` exists. Source: https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA14u000000HFGjCAO
  - No Palo Alto source confirmed v11.1, v11.2, v12.1 or v12.2. The programmer should read /restapi-doc on the target firewall.
- **End of life** (Palo Alto End-of-Life Summary, read 2026-10-09):

| Version | Release | Standard support ends | Extended support ends |
|---|---|---|---|
| 12.2 | 2026-07-30 | 2029-07-30 | 2030-07-30 |
| 12.1 | 2025-08-28 | 2028-08-28 | 2029-08-28 |
| 11.2 | 2024-05-02 | 2027-05-02 | 2027-08-31 |
| 11.1 | 2023-11-03 | 2027-05-03 | 2027-08-31 |
| 11.0 | 2022-11-17 | 2024-11-17 | none |
| 10.2 | 2022-02-27 | 2025-08-27 | 2027-03-31 |
| 10.1 | 2021-05-31 | 2024-12-01 | 2026-03-31 |
| 9.1 | 2019-12-13 | 2024-06-30 | none |
| 8.1 | 2018-03-01 | 2022-03-01 | none |

  - As of today: past all support are 8.1, 9.1, 10.1 and 11.0. 10.2 is in extended support only ("Extended Support date updated as of May 12, 2026"). In standard support are 11.1, 11.2, 12.1 and 12.2.
  - Source: https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary

---

**3. ADDRESS OBJECTS**

(a) Endpoint is `/restapi/<ver>/Objects/Addresses`, with name and location in the query string and repeated in the body.
(b) FQDN create:
```
POST https://10.2.1.4/restapi/v11.0/Objects/Addresses?location=shared&name=web-servers-production
-H 'X-PAN-KEY: ****'
{"entry":[{"@location":"shared","@name":"web-servers-production","description":"what is this for?","fqdn":"docs.paloaltonetworks.com","tag":{"member":["blue"]}}]}
```
(c) https://docs.paloaltonetworks.com/ngfw/api/pan-os-rest-api-use-cases/work-with-address-objects-rest-api

- **ip-netmask:** no create example is given. The key is shown only in a GET response: `{"@location":"vsys","@name":"Peer1","@vsys":"vsys1","ip-netmask":"172.0.0.1/24"}`. A POST body for ip-netmask is therefore inferred from the response shape, not quoted.
- **Other calls on the same page:**
  - Edit: `PUT .../Objects/Addresses?location=shared&name=web-servers-production` with the full body; response `{"@code":"20","@status":"success","msg":"command succeeded"}`.
  - Rename: `POST https://10.5.196.4/restapi/v11.0/Objects/Addresses:rename?location=shared&name=web-servers-production&newname=web-server-publish`
  - Delete: `DELETE https://10.2.1.4/restapi/v11.0/Objects/Addresses?location=shared&name=web-server-production`
  - List: `GET https://10.2.1.4/restapi/v11.0/Objects/Addresses?location=vsys&vsys=vsys1`; response has `"@code":"19"`, `"result":{"@count":"3","@total-count":"3","entry":[...]}`.
- **Tags:** the tag must be an existing tag object. The only tag-create example is on Panorama: `POST https://<Panorama>/restapi/v11.1/objects/tags?location=device-group&device-group=SD-WAN_Branch&name=Low-Cost-Paths` with body `{"entry":{"@name":"Low-Cost-Paths","comments":"Groups two low cost broadband links and a backup link"}}` (same page). Tag name limits: NOT VERIFIED.
- **Field limits** (web interface help, Objects > Addresses, https://docs.paloaltonetworks.com/ngfw/help/11-2/objects/objects-addresses):
  - Name: "up to 63 characters"; "is case-sensitive, must be unique, and can contain only letters, numbers, spaces, hyphens, and underscores."
  - Description: "up to 1,023 characters".
- **FQDN resolution and refresh:**
  - "The FQDN initially resolves at commit time. An FQDN entry is subsequently refreshed based on the TTL of the FQDN if the TTL is greater than or equal to the Minimum FQDN Refresh Time; otherwise the FQDN entry is refreshed at the Minimum FQDN Refresh Time." (same help page)
  - "The FQDN is resolved by the system DNS server or a DNS proxy object, if a proxy is configured." Source: https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-address-object-to-represent-ip-addresses/create-an-address-object
  - Minimum FQDN Refresh Time: "range is 0 to 14,400; default is 30" (seconds). FQDN Stale Entry Timeout: "range is 0 to 10,080; default is 1,440" (unit not captured). Source: https://docs.paloaltonetworks.com/ngfw/networking/dns/use-case-1-firewall-requires-dns-resolution
- **FQDN limits:**
  - "The firewall maps up to 32 IP addresses to that FQDN object." (KB "How to Configure and Test FQDN Objects", PAN-OS 7.1 and higher) https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClHJCA0
  - With "Load Balanced DNS" enabled on the object: "the system maintains an aggregate list of up to 100 unique resolved IP addresses that have not yet reached their individual time-to-live (TTL) expiration". The release that introduced it was not stated. https://docs.paloaltonetworks.com/ngfw/networking/dns
  - "32 IPv4 and 32 IPv6, total not exceeding 512B" appeared only in search snippets; I could not find it on a page I fetched. NOT VERIFIED.
  - Maximum number of FQDN address objects per firewall model: NOT VERIFIED.

---

**4. SECURITY RULES**

(a) Endpoint is `/restapi/<ver>/Policies/SecurityRules`, with `location=vsys&vsys=<vsys>&name=<rule>`.
(b) Documented create (an allow rule):
```
POST https://10.2.1.4/restapi/v11.0/Policies/SecurityRules?location=vsys&vsys=vsys1&name=rule-example1
{"entry":[{"@location":"vsys","@name":"rule-example1","@vsys":"vsys1","action":"allow",
"application":{"member":["email-collaboration-apps"]},"category":{"member":["any"]},
"destination":{"member":["any"]},"from":{"member":["zone-edge1"]},
"source-hip":{"member":["any"]},"destination-hip":{"member":["any"]},
"service":{"member":["application-default"]},"source":{"member":["any"]},
"source-user":{"member":["any"]},"to":{"member":["any"]}}]}
```
(c) https://docs.paloaltonetworks.com/ngfw/api/pan-os-rest-api-use-cases/create-security-policy-rule-rest-api

- **Deny body: NOT VERIFIED as a quoted example.**
  - The docs show only `"action":"allow"`. The web help lists the actions as "Allow (default), Deny, Drop, Reset client, Reset server, Reset both client and server, Send ICMP Unreachable", but the JSON value "deny" is not quoted anywhere I read.
  - `"log-setting":"log-forwarding-LS"` and `"log-start":"yes"` appear in the Panorama pre-rule example (source in item 10).
  - `"log-end"`, `"description"` and `"tag"` on a security rule are not shown in any doc example. Confirm them from /restapi-doc on the firewall.
- **Address object in a rule:** `"source":{"member":["web-servers-production"]}` via PUT to the same URL. If the object does not exist:
  `{"code":3,"message":"Invalid Object","details":[{"@type":"CauseInfo","causes":[{"code":12,"module":"panui_mgmt","description":"Invalid Object: rule-example1 -> source 'web-servers-production' is not an allowed keyword..."}]}]}` (same page).
- **Field limits** (https://docs.paloaltonetworks.com/ngfw/help/11-2/policies/policies-security/building-blocks-in-a-security-policy-rule):
  - Name: "The name is case-sensitive and can have up to 63 characters, which can be letters, numbers, spaces, hyphens, and underscores."
  - Description: "up to 1,024 characters".
- **Methods table** ("Resource Methods and Query Parameters (REST API)", https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-rest-api/methods-supported-rest-api). The example lines below are the extraction tool's rendering of the table, not character-exact quotes.
  - Read: GET with name optional and location required. The table has no separate "read one by name" row; adding `name=<rule>` is how one rule is fetched. `GET https://<IP>/restapi/v11.0/<resource>?location=location&output-format=json`
  - Create: POST, name and location required, body required.
  - Modify: PUT, name and location required, body required.
  - Delete: `DELETE https://<IP>/restapi/v11.0/<resource>?location=location&name=name`
  - Rename: `POST https://<IP>/restapi/v11.0/<resource>:rename?location=location&name=name&newname=newname`
  - Move (policies only): `POST https://<IP>/restapi/v11.0/<resource>:move?location=location&name=name&where=<value>&dst=<policy>`
    - "where: required, valid values: top, bottom, before, after"
    - "dst: required, when where is before or after"
  - A fully written-out SecurityRules:move URL with `where=top` is not in the docs; it is composed from this table.
  - vsys is required when location is vsys or panorama-pushed. `shared` is valid for Objects only on a firewall.
- **Delete order:** XML error code 10 "Reference count not zero - Object cannot be deleted as there are other objects that refer to it. For example, address object still in use in policy." So delete the rule before its address objects. Source in item 5.

---

**5. RESPONSE AND ERROR FORMAT**

(a) Success and error bodies have different shapes; errors carry a top-level REST code plus module-level causes.
(b) Success: `{"@code":"19","@status":"success","result":{"@count":"3","@total-count":"3","entry":[...]}}`; a write returns `{"@code":"20","@status":"success","msg":"command succeeded"}`.
Error: `{"code":3,"details":[{"@type":"CauseInfo","causes":[{"code":7,"description":"Missing Query Parameter: name","module":"panui_restapi"}]}],"message":"Missing Query Parameter: name"}`
(c) https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-rest-api/pan-os-rest-api-request-response-structure

- **Error fields:** `code` is the REST error code; `details.causes.code` is the "Module-level error code; if panui_mgmt module, found in Error Codes reference" (the XML API table).
- **Top-level REST codes** (https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-rest-api/pan-os-rest-api-error-codes):

| Code | Description |
|---|---|
| 1 | The operation was canceled, typically by the caller. |
| 2 | Unknown internal server error. |
| 3 | Bad request. The caller specified an invalid parameter. |
| 4 | Gateway timeout. A firewall or Panorama module timed out before a backend operation completed. |
| 5 | Not found. The requested entity was not found. |
| 6 | Conflict. The entity that the caller attempted to create already exists. |
| 7 | Forbidden. The caller does not have permission to execute the specified operation. |
| 8 | Resource exhausted. |
| 9 | Failed precondition. |
| 10 | Aborted because of conflict. A typical cause is a concurrency issue. |
| 11 | Out of range. |
| 12 | Not implemented. |
| 13 | Internal server error. |
| 14 | Service unavailable. |
| 15 | Internal server error (data loss). |
| 16 | Unauthorized. The request does not have valid authentication credentials to perform the operation. |

- **Module-level / XML API codes** (https://docs.paloaltonetworks.com/ngfw/api/getting-started/pan-os-xml-api-error-codes):

| Code | Name |
|---|---|
| 400 | Bad request |
| 403 | Forbidden ("including invalid key or insufficient admin access rights") |
| 1 | Unknown command |
| 2-5 | Internal errors |
| 6 | Bad Xpath |
| 7 | Object not present |
| 8 | Object not unique |
| 10 | Reference count not zero |
| 11 | Internal error |
| 12 | Invalid object |
| 13 | Object not found |
| 14 | Operation not possible ("moving a rule up one position when it is already at the top") |
| 15 | Operation denied |
| 16 | Unauthorized |
| 17 | Invalid command |
| 18 | Malformed command |
| 19-20 | Success |
| 21 | Internal error |
| 22 | Session timed out ("The session for this query timed out.") |

- **Mapping to your five cases:**

| Case | REST top-level code | Module-level (XML) code |
|---|---|---|
| Object not found | 5 | 7 or 13 |
| Already exists / not unique | 6 | 8 |
| Invalid | 3 | 12 |
| Unauthorized | 16 (credentials) or 7 (permission) | 16 |
| Session timed out | no REST code named so (4 is gateway timeout) | 22 |

- **Real "unauthorized" example** (Palo Alto KB): `{"code":7,"message":"Unauthorized","details":[{"@type":"CauseInfo","causes":[{"code":5,"module":"panui_auth","description":"Unauthorized"}]}]}` https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA14u000000HFGjCAO
- **HTTP status code for each REST error code: NOT VERIFIED.** The REST pages do not map them; only 400 and 403 appear, in the XML table.
- **Conflict in the docs:** the current unified page (/ngfw/api/.../pan-os-rest-api-request-response-structure) prints the XML table under the REST structure, while the 11.1 page links the separate REST table above. The programmer should branch on both `code` and `details[].causes[].code`.

---

**6. CUSTOM URL CATEGORY**

(a) Endpoint: `/restapi/v11.0/Objects/CustomURLCategories` (https://docs.paloaltonetworks.com/ngfw/api/get-started-with-the-pan-os-rest-api/access-the-rest-api).
(b) **Request body: NOT VERIFIED.** No Palo Alto page I could read shows a JSON body for this resource; a LIVEcommunity thread on it returned HTTP 403. Take the schema from /restapi-doc.
(c) Field rules (https://docs.paloaltonetworks.com/ngfw/help/11-2/objects/objects-custom-objects-url-category):
  - Name "up to 31 characters", "Use only letters, numbers, spaces, hyphens, and underscores".
  - Description "up to 255 characters".
  - Types "URL List" and "Category Match" ("Specify between 2-4 categories").
  - "Each URL added or imported can have a maximum of 255 characters".
  - Used "in a URL filtering profile or as match criteria in policy rules".
- **Use in a rule:** the rule body has a `"category":{"member":["any"]}` field (rule example, item 4). Putting a custom category name in that member list is implied by the field and the help text, not shown in an example.

---

**7. COMMIT**

(a) Commit is an XML API call; REST changes only touch the candidate configuration.
(b) Calls and responses:
  - Full: `curl -X POST 'https://firewall/api?type=commit&cmd=<commit></commit>"`
  - Force: `curl -X POST 'https://firewall/api?type=commit&cmd=<commit><force></force></commit>"`
  - Partial, one administrator: `curl -X POST 'https://firewall/api?&type=commit&action=partial&cmd=<commit><partial><admin><member>$admin-name</member></admin></partial></commit>"` ("To commit admin-level changes on a firewall, include the administrator name in the request.")
  - Partial, one administrator with exclusions: `curl -X POST 'https://firewall/api?&type=commit&action=partial&cmd=<commit><partial><device-and-network>excluded</device-and-network><shared-object>excluded</shared-object><admin><member>socadmin</member></admin></partial></commit>"`
  - Job id response: `<response status="success" code="19"><result><msg><line>Commit job enqueued with jobid 4</line></msg><job>4</job></result></response>`
  - Nothing to commit: `<response status="success" code="19"><msg>There are no changes to commit.</msg></response>`
  - Poll: `curl -X POST 'https://firewall/api?type=op&cmd=<show><jobs><id>4</id></jobs></show>"`
  - Poll response (the only one in the docs, an in-progress job) has these fields: `<job><tenq>2021/07/21 14:33:55</tenq><tdeq>14:33:55</tdeq><id>4</id><user>admin</user><type>Commit</type><status>ACT</status><queued>NO</queued><stoppable>yes</stoppable><result>PEND</result><tfin></tfin><description></description><positionInQ>0</positionInQ><progress>55</progress><warnings><line>...</line></warnings><details></details></job>`
(c) https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit

- **Finished-job values (status FIN, result OK / FAIL): NOT VERIFIED.** They appeared only in a search summary, on no Palo Alto page I fetched.
- **Is a commit needed:** yes.
  - "After you configure the firewalls and Panorama using the REST API, you must use the XML API or the other management interfaces to commit your changes to the running configuration." (REST structure page, item 2)
  - "This is required to activate any candidate configuration." (commit page)
- **Locks** (https://docs.paloaltonetworks.com/ngfw/help/11-2/web-interface-basics/lock-configurations):
  - Config lock: "Blocks other administrators from changing the candidate configuration. Only a superuser or the administrator who set the lock can remove it."
  - Commit lock: "Blocks other administrators from committing changes made to the candidate configuration. The commit queue does not accept new commits until all locks are released."
  - "The firewall automatically removes the lock after completing the commit for which the administrator set the lock."
  - Automatic lock setting: Device > Setup > Management > General Settings > "Automatically Acquire Commit Lock".
- **What the API returns when another administrator holds a lock: NOT VERIFIED.** No Palo Alto doc gives the XML or REST response body.
  - The nearest text is a KB article: with Automatically Acquire Commit Lock enabled, when "any of the admins try to do a partial commit, it will throw an error 'Other administrators are holding device-wide commit locks.'" It does not say the API returns that string. https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA14u000000g1wTCAQ
  - Lock inspection through the API (`type=op&cmd=<show><commit-locks/></show>`, `<show><config-locks/></show>`) came only from a LIVEcommunity search snippet; the thread returned HTTP 403. NOT VERIFIED.
  - The CLI commands `show commit-locks` and `request commit-lock remove` are in the KB article.

---

**8. LEAST PRIVILEGE**

(a) An Admin Role profile has separate XML API and REST API tabs; XML API features are Enable/Disable, REST API endpoints are Enable/Read Only/Disable.
(b) Quotes:
  - "Select an Admin Role profile. Go to Device > Admin Roles and select or create an admin role." / "Enable or disable XML API features from the list, such as Report, Log, and Configuration." / "Assign the admin role to an administrator account." / "As a best practice, set up a separate admin account for XML API access."
  - "Click the icons for specific XML API features to set the permitted access privileges (Enable or Disable)."
  - "Click the icons for specific REST API features to set the permitted access privileges (Enable, Read Only, or Disable)."
  - Role name "up to 31 characters"; role scope "Device or Virtual System".
(c) https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/pan-os-api-authentication/enable-api-access and https://docs.paloaltonetworks.com/ngfw/help/11-2/device/device-admin-roles

- **XML API feature list** (quoted from the Panorama > Admin Roles help; the firewall help page does not enumerate it): Report, Log, Configuration, Operational Requests, Commit, User-ID Agent, Export, Import.
  - "Commit - Permissions to commit Panorama and firewall configurations."
  - "Operational Requests - Permissions to run operational commands on Panorama and firewalls."
  - REST API endpoint categories: Objects, Policies, Network, Device.
  - Source: https://docs.paloaltonetworks.com/ngfw/help/10-1/panorama-web-interface/panorama-admin-roles
- **Derived setting, not a quoted Palo Alto recipe:**
  - XML API tab: Commit enabled, and Operational Requests enabled (the job poll is a `type=op` call); everything else disabled.
  - REST API tab: the Addresses and Security Rules endpoints enabled; everything else disabled.
- **The per-endpoint item names inside the REST API tab** (for example "Objects > Addresses", "Policies > Security Rules"): NOT VERIFIED. The docs list only the four categories.
- **Supported admin types:** "Dynamic roles: Superuser, Superuser (readonly), Device admin, Device admin (readonly), Vsys admin, Vsys admin (readonly)" and "Role-based Admins: Device, Vsys, Panorama."

---

**9. RATE LIMIT / CONCURRENCY**

(a) The only documented guidance is five concurrent calls.
(b) "For performance considerations, limit the number of concurrent API calls to five. The suggested limit ensures that there is no performance impact to the firewall web interface as the management plane web server handles requests from both the API and the web interface. Limits may vary depending on the type of request."
(c) https://docs.paloaltonetworks.com/ngfw/api/get-started-with-the-pan-os-rest-api (full wording on https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-rest-api/pan-os-rest-api)

- Requests-per-second limit, 429 behaviour, Retry-After: NOT VERIFIED (nothing found).
- Related: "Panorama queues commit operations and performs them in the order that administrators initiate the commits." (source in item 10)

---

**10. PANORAMA DIFFERENCES**

On Panorama the location values are "predefined, shared, device-group, panorama-pushed", and `device-group=<name>` is required when `location=device-group` (REST structure page, item 2). Rules live in pre- and post-rulebases with their own resources; the documented example is `PUT 'http://10.2.1.7/restapi/v11.0/Policies/SecurityPreRules?LOCATION=device-group&device-group=devicegroup-7&name=allow-dns'` with a body carrying `"@device-group":"devicegroup-7","@location":"device-group"`, `"log-setting":"log-forwarding-LS"`, `"log-start":"yes"` and `"target":{"negate":"no"}`. "Pre Rules are added to the top of the rule order and are evaluated first" (https://docs.paloaltonetworks.com/ngfw/api/pan-os-rest-api-use-cases/work-with-policy-rules-on-panorama-rest-api). The resource name SecurityPostRules is NOT VERIFIED; only SecurityPreRules appears in a quoted example. A change needs two steps: a commit on Panorama (the same `type=commit` call), then a push with commit-all, `curl -X POST 'https://panorama/api?type=commit&action=all&cmd=<commit-all><shared-policy><device-group><entry name="<device-group-name>"/></device-group></shared-policy></commit-all>"`. Variants add `<include-template>no</include-template>`, `<validate-only></validate-only>`, or a `<devices><entry name="<serial_number>">` target. "Panorama XML API pushes device group configuration changes only to managed firewalls directly associated with the impacted device group. Panorama does not automatically push the changes to any managed firewalls associated with its child device groups." (https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit-all). "A template or device group configuration push will fail if a firewall assigned to the template or device group has a commit or config lock that an administrator set locally on that firewall." (https://docs.paloaltonetworks.com/panorama/administration/administer-panorama/manage-locks-for-restricting-configuration-changes). On the firewall, Panorama-pushed objects are read at `location=panorama-pushed`. "Expire all API Keys ... will only affect the local device", and the 10.0 (EoL) key page states "Panorama and all of the firewalls that it manages must have the same master key."
