# Vendor fact sheet 1: Palo Alto Networks PAN-OS API (version 2)

Version 2, 2026-10-10. Version 1 is `1-palo-alto-pan-os.md`. What changed: each fact that a lab firewall confirmed or contradicted carries a line that begins "VERIFIED on PAN-OS 11.1.15, 2026-10-09:" or "CONTRADICTED on PAN-OS 11.1.15, 2026-10-09:", and item 11, "Measured on the lab device", is new. Added 2026-10-13: item 12, the measurements of 2026-10-11 (F1 to F5), each marked "VERIFIED on PAN-OS 11.1.15, 2026-10-11:". The device was one VM-Series firewall running PAN-OS 11.1.15. Nothing here was seen on PAN-OS 11.2, 12.1 or 12.2. Every other line is the text of version 1, unchanged, with its NOT VERIFIED marks.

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
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: every request of the lab probe carried the key in the header `X-PAN-KEY` on a `POST` to `/api/`, and the requests the role allows were answered with status `success`.
- **Other ways to pass the key:** key as a query parameter on XML API requests, or Basic Authentication. Source: https://docs.paloaltonetworks.com/ngfw/api/api-authentication-and-security
- **Key lifetime:** "Select Device > Setup > Management. Edit Authentication Settings to specify the API Key Lifetime (min)."
  - Range "1-525600 minutes"; default "0, which means that the keys will never expire".
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: a lifetime of 43200 minutes was set on the device. The range and the default were not tested.
  - A commit is required after setting it.
  - Source: https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/firewall-administration/manage-firewall-administrators/configure-administrative-accounts-and-authentication/configure-api-key-lifetime
- **API key certificate:**
  - Generate a certificate with an RSA key of at least 3,072 bits; it must be a self-signed CA certificate in the shared location.
  - Select it under Device > Setup > Management > Authentication Settings > API Key Certificate, then commit.
  - "The firewall will invalidate all existing API keys." Regenerate the key with type=keygen afterwards.
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: changing the API key certificate invalidated every existing key at the commit. The lab certificate was a self-signed RSA 4096 certificate created on the device. With it a key was 737 characters long; without it a key was 164 characters long and the device reported that the key was generated "with the deprecated algorithm".
  - Source: the generate-api-key page in (c).
- **Revocation:** there is no per-key revoke call in the docs.
  - "PAN-OS invalidates generated API keys, when: The user who generated the API key is deleted. The user's password changes. The token lifetime elapses. The API Key certificate is reconfigured. The API Key certificate expires. PAN-OS can't decrypt the API key." (generate-api-key page)
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: for "The user's password changes": setting the password hash of an account invalidated that account's key at once, before the commit. For "The API Key certificate is reconfigured": see the line above. The other four cases were not tested.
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
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: `https://<address>/restapi-doc` redirects to the login. It is a page of the web interface and is not served to a bare request.
- **Version strings per release: NOT VERIFIED.** The docs contain only `v11.0`, and I found no Palo Alto table mapping PAN-OS releases to accepted version segments.
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: `/restapi/v11.1/` answers. This verifies the segment for PAN-OS 11.1 only. The segments of 11.2, 12.1 and 12.2 stay NOT VERIFIED.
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
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: for the XML API row "403 Forbidden ... insufficient admin access rights" of the table below: a `type=config` request under a role without the `config` item was answered with HTTP 403 and the text "API Error: Type [config] not authorized for user role." (133 bytes; the body carried no `status` and no `code` attribute). The answer to an invalid key was not tested.
  - CONTRADICTED on PAN-OS 11.1.15, 2026-10-09: for a read, the tables below suggest that a missing object is reported with code 7 or 13 ("Object not present", "Object not found"). On the device a read of the running configuration for a rule that does not exist was answered with HTTP 200, status `error`, the text "No such node" and no `code` attribute. A wrong path got the same answer. See item 11.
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
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: a REST request for a resource that the role disables (NAT rules, zones, tags) was answered with HTTP 403; the body and its code were not recorded. A REST request for security rules, addresses and services under the role was answered with HTTP 200. The status for every other code stays NOT VERIFIED.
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
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: a role holds separate XML API and REST API settings. The three REST items in use each take enable, read-only or disable. The XML API items were written as enable or disable.
(b) Quotes:
  - "Select an Admin Role profile. Go to Device > Admin Roles and select or create an admin role." / "Enable or disable XML API features from the list, such as Report, Log, and Configuration." / "Assign the admin role to an administrator account." / "As a best practice, set up a separate admin account for XML API access."
  - "Click the icons for specific XML API features to set the permitted access privileges (Enable or Disable)."
  - "Click the icons for specific REST API features to set the permitted access privileges (Enable, Read Only, or Disable)."
  - Role name "up to 31 characters"; role scope "Device or Virtual System".
(c) https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/pan-os-api-authentication/enable-api-access and https://docs.paloaltonetworks.com/ngfw/help/11-2/device/device-admin-roles

- **XML API feature list** (quoted from the Panorama > Admin Roles help; the firewall help page does not enumerate it): Report, Log, Configuration, Operational Requests, Commit, User-ID Agent, Export, Import.
  - CONTRADICTED on PAN-OS 11.1.15, 2026-10-09: the list of eight is not complete for a firewall. The role on the device has nine XML API items: `commit`, `config`, `export`, `import`, `iot`, `log`, `op`, `report`, `user-id`. The item `iot` is not in the quoted list. The quoted names map to the device names as far as the names show: Commit is `commit`, Configuration is `config`, Operational Requests is `op`.
  - "Commit - Permissions to commit Panorama and firewall configurations."
  - "Operational Requests - Permissions to run operational commands on Panorama and firewalls."
  - REST API endpoint categories: Objects, Policies, Network, Device.
  - Source: https://docs.paloaltonetworks.com/ngfw/help/10-1/panorama-web-interface/panorama-admin-roles
- **Derived setting, not a quoted Palo Alto recipe:**
  - XML API tab: Commit enabled, and Operational Requests enabled (the job poll is a `type=op` call); everything else disabled.
  - REST API tab: the Addresses and Security Rules endpoints enabled; everything else disabled.
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: a role with only `commit` and `op` enabled on the XML API, and only `objects/addresses`, `objects/services` and `policies/security-rules` enabled on the REST API, was created and used. Its key read security rules, addresses and services through the REST API (HTTP 200) and was refused NAT rules, zones and tags (HTTP 403). Note: the derived setting above names two REST endpoints; the statement of work requires service objects as well, and the role on the device enables that third item.
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: the item Operational Requests (`op`) serves more than the job poll. With `op` alone the account read the whole running configuration. See item 11.
- **The per-endpoint item names inside the REST API tab** (for example "Objects > Addresses", "Policies > Security Rules"): NOT VERIFIED. The docs list only the four categories.
  - VERIFIED on PAN-OS 11.1.15, 2026-10-09: the three item names in use are `objects/addresses`, `objects/services` and `policies/security-rules`. The role schema of the device holds 90 REST items and 231 web interface items in all; the other names were not recorded here.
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

---

**11. MEASURED ON THE LAB DEVICE**

Facts that version 1 does not have. All were seen on one VM-Series firewall running PAN-OS 11.1.15 on 2026-10-09. Two API keys were used: one of an account whose role enables only `commit` and `op` on the XML API (the narrow role), and one of an account whose role enables `config` as well (the wide role). Both roles enable the same three REST items.

(a) Reading the running configuration

| Request (all `POST /api/`, fields in the form body, key in the header `X-PAN-KEY`) | Narrow role | Wide role |
|---|---|---|
| `type=op`, `cmd=<show><system><info></info></system></show>` | HTTP 200, status `success`, 2274 bytes | the same |
| `type=config`, `action=show`, xpath of one rule that exists | HTTP 403, "API Error: Type [config] not authorized for user role." | HTTP 200, status `success`, the rule (496 bytes) |
| `type=config`, `action=show`, xpath of a rule that does not exist | HTTP 403, the same text | HTTP 200, status `error`, "No such node" (72 bytes) |
| `type=config`, `action=show`, a wrong path | HTTP 403, the same text | HTTP 200, status `error`, "No such node" (72 bytes) |
| `type=config`, `action=get` (candidate), one rule that exists | HTTP 403, the same text | HTTP 200, status `success`, code 19, the rule (577 bytes) |
| `type=op`, `cmd=<show><config><running><xpath>RULES/entry[@name='<rule>']</xpath></running></config></show>`, a rule that exists | HTTP 200, status `success`, the rule (496 bytes) | the same |
| The same command for a rule that does not exist | HTTP 200, status `error`, "No such node" (72 bytes) | the same |
| The same command with a wrong path | HTTP 200, status `error`, "No such node" (72 bytes) | the same |
| `type=op`, `cmd=<show><config><running></running></config></show>` (no xpath) | HTTP 200, status `success`, the whole running configuration (64772 bytes) | the same |
| `type=op`, `cmd=<show><running><security-policy></security-policy></running></show>` | HTTP 200, status `success`, every rule in force, in order, with its index (1293 bytes) | the same |

`RULES` stands for `devices/entry[@name='localhost.localdomain']/vsys/entry[@name='<vsys>']/rulebase/security/rules`. The xpath of the operational command has no leading `/config/`; the xpath of the `type=config` requests has it.

What follows from the table:

- A read of the running configuration does not need the `config` item. The operational command with an xpath is enough.
- A rule that does not exist and a path that is wrong give the same answer. The lab notes state that a read of the parent node (`RULES`) succeeds and lists the rule names, which tells the two apart. That read is not among the ten requests of the table.
- The `op` item is not a narrow permission for reading. With it alone the account read the entire running configuration, the password hashes of every administrator and the encrypted private keys included.
- The answers of the two `error` rows carried no `code` attribute.

(b) REST API under the role

- `/restapi/v11.1/` answers.
- Security rules, addresses and services: HTTP 200 with either key.
- NAT rules, zones and tags: HTTP 403 with either key. The account therefore cannot read a zone through the REST API.

(c) TLS on the management interface

- The SSL/TLS service profile offers these minimum versions: `tls1-0`, `tls1-1`, `tls1-2` (the default), `tls1-3`.
- With TLS 1.3 set as minimum and maximum, the management interface answered the requests of the table above, which were sent by a client that demanded TLS 1.3.
- Before any profile was set, the management interface also accepted TLS 1.2 with the suite `ECDHE-RSA-AES256-SHA`.

(d) API keys

- Without an API key certificate a key is 164 characters long, and the device reports key generation "with the deprecated algorithm".
- With an API key certificate (self-signed, RSA 4096, created on the device) a key is 737 characters long.
- Changing the API key certificate invalidates every existing key at the commit.
- Setting the password hash of an account invalidates that account's key at once, before the commit.
- A key lifetime of 43200 minutes was set.

(e) Roles and accounts

- A role can be created through the XML API, without the web interface. A role created that way holds only what is written into it; the lab wrote every item of the role's schema.
- XML API items of a role: `commit`, `config`, `export`, `import`, `iot`, `log`, `op`, `report`, `user-id`.
- REST API items in use: `objects/addresses`, `objects/services`, `policies/security-rules`, each enable, read-only or disable. The schema holds 90 REST items and 231 web interface items in all.
- The device has two built-in accounts besides `admin`: `__vm_series` and `__telemetryuser`.

(f) Other requests that were used

- Configuration log: `type=log&log-type=config` (read with the built-in `admin` account).
- Certificate signing request: the operational command `request certificate generate` with `signed-by external` creates the key pair and the request on the device (ECDSA P-256 in the lab); `type=export&category=certificate&format=pkcs10` exports the request; `type=import&category=certificate` imports the signed certificate. The private key does not leave the device.

(g) Not measured in that session

No request of the rule module was sent: no create of an address object, a service object or a rule, no move, no partial commit by the role's account, no job poll, no lock by a second administrator. The resolution of an FQDN address object was not tested. The names of the fields in the answer of the system information request were not recorded. Items of this sheet that concern those points keep their marks from version 1.

---

**12. MEASURED ON THE LAB DEVICE, 2026-10-11**

PAN-OS 11.1.15 on the VM-Series lab firewall, sandbox account, 2026-10-11. Every entry below was verified by a command on the device; the device text is quoted as the device answered it.

(a) F1. Who owns the key in use (V1.21)

- VERIFIED on PAN-OS 11.1.15, 2026-10-11: the operational command `<show><admins></admins></show>` lists one `entry` per session, each with the children `admin`, `from`, `type`, `session-start`, `idle-for` and `session-expiry`.
- VERIFIED on PAN-OS 11.1.15, 2026-10-11: a session opened with an API key reads `type` "XML API" (not "API").
- VERIFIED on PAN-OS 11.1.15, 2026-10-11: the entry of the session that made the request carries an empty `self` child (`<self/>`); no other entry does. The module's V1.21 proof uses the `self`-marked entry: it holds when that entry names `commit_admin` and reads `type` "XML API".
- Not settled by this entry: whether PAN-OS runs a partial commit that names an administrator other than the one signed in (the second half of V1.21).

(b) F2. After a stop and start

- VERIFIED on PAN-OS 11.1.15, 2026-10-11: after a stop and start the configuration is intact.
- VERIFIED on PAN-OS 11.1.15, 2026-10-11: for about three minutes after the management web server first answers, a keyed XML API request is answered "API Error: API Key Certificate Not Configured", until the boot-time auto-commit finishes; `<show><jobs><all></all></jobs></show>` then lists that job with type `AutoCom`, status `FIN`, result `OK`.
- VERIFIED on PAN-OS 11.1.15, 2026-10-11: from power-on to the first keyed answer with status `success` took about 7 minutes.
- Consequence: a client must wait until a keyed operational request answers with status `success` before any call; the text above in that window is not a refused key.

(c) F3. Listing the locks

- VERIFIED on PAN-OS 11.1.15, 2026-10-11: over the XML API the lock listings need the virtual system named: `<show><config-locks><vsys>vsys1</vsys></config-locks></show>` and `<show><commit-locks><vsys>vsys1</vsys></commit-locks></show>`.
- VERIFIED on PAN-OS 11.1.15, 2026-10-11: without `<vsys>` the device answers "Failed to list config locks. vsys not provided".

(d) F4. A partial commit blocked by another administrator

- VERIFIED on PAN-OS 11.1.15, 2026-10-11: the partial commit scoped to the module's administrator, `<commit><partial><admin><member>ep-firewall-svc</member></admin></partial></commit>`, is refused while another administrator has uncommitted changes in the same rulebase. The answer has XML API status `error`, code `13`, and the text:

```
This operation is blocked because of following changes by other administrators:
<rule> modified by <admin> in vsys vsys1 rulebase security rules
To proceed with the operation, please select all of these administrators.
```

- VERIFIED on PAN-OS 11.1.15, 2026-10-11: only a commit that includes those administrators proceeds.
- Decided rule: OD-COMMIT-BLOCKED, the `blocked_commit_policy` of `palo_alto_panos/docs/integration-notes.md` section 9 (`undo_and_retry` by default, `keep_staged`, `full_commit_with_consent` with `blocked_commit_consent`); statement of work version 2, A.2.7 and 1.5.

(e) F5. The acceptance suite on the device

- VERIFIED on PAN-OS 11.1.15, 2026-10-11: across runs 3 and 5 of that day, 29 of the 33 tests of `tests/acceptance` passed.
- The four others: the lock scenario in its two cases, config lock and commit lock (the listing without `<vsys>`, fixed by F3, not re-run); P8 (F4, now the policy of OD-COMMIT-BLOCKED); the p12 closed-port leg (the lab's security group drops instead of refusing, so the answer is `TIMEOUT`, not `UNREACHABLE`).
- VERIFIED on PAN-OS 11.1.15, 2026-10-11: a commit job takes a steady 65 seconds on the VM-Series lab firewall.

(f) The lab, not the device

- Observed 2026-10-11 and not a fact of PAN-OS or of the module: the management security group of the lab admits one client address. A client whose public address changes during a run loses the device, and every request then dies at the TLS handshake. Pin the client's address for a lab run.
