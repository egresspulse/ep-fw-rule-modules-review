# Security review: palo_alto_panos module

Scope: every file under `palo_alto_panos/src/palo_alto_panos/` at commit
`3e1c6b0` (main), read completely: `__init__.py`, `adapter.py`,
`assumptions.py`, `classify.py`, `contract.py`, `redact.py`, `translate.py`,
`transport.py`, `xmlapi.py`. Requirements taken from
`sow/statement-of-work-common-contract-and-palo-alto.md` (A.2, A.5, A.6, A.7,
A.8, 1.3, 1.5) and the house cryptography rules given for this review. The
module's README and docs were read only to see what they claim; they are not
used as evidence.

Proof tests: `reviews/security-poc/` (pytest, dummy values only, network use
limited to TLS servers the tests start on 127.0.0.1). Run from the repository
root with `pytest -p no:cacheprovider -q reviews/security-poc`.

## 1. Summary

| Classification | Count |
|---|---|
| CONFIRMED, critical | 0 |
| CONFIRMED, high | 0 |
| CONFIRMED, medium | 1 |
| CONFIRMED, low | 4 |
| CONFIRMED, informational | 0 |
| NEEDS VALIDATION | 3 |
| REJECTED | 14 |

## 2. Tool results

Environment note: the brief asks for Python 3.14. No 3.14 interpreter is
installed in this environment (`/usr/bin/python3.11`, `python3.12`,
`python3.13` only), and installing one would have meant downloading it from a
host other than the package index. The virtual environment was built with
Python 3.13.16 from `requirements-dev.txt`. Every result below is from 3.13.16;
behaviour on 3.14 is HYPOTHESIS (unverified) to be the same.

`openssl` is present (`OpenSSL 3.0.13 30 Jan 2024`). No proof test was
skipped because of it (0 skipped).

| Command (from `palo_alto_panos/`) | Exit status | Last lines |
|---|---|---|
| `pytest -W error -q` | 0 | `500 passed, 13 deselected in 6.44s` |
| `bandit -r src --severity-level medium` | 0 | `No issues identified.` / `Total lines skipped (#nosec): 0` / `Total potential issues skipped due to specifically being disabled (e.g., #nosec BXXX): 1` / totals by severity `Low: 1, Medium: 0, High: 0` |
| `semgrep scan --config auto --severity WARNING --severity ERROR --error src` | not run | see below |
| `pytest -p no:cacheprovider -W error -q reviews/security-poc` (repository root) | 0 | `24 passed in 15.83s` |

The one Low bandit item (below the requested threshold, shown by a run
without `--severity-level`) is `B405:blacklist` on
`src/palo_alto_panos/xmlapi.py:24`, the import of `xml.etree.ElementTree`.

semgrep was not run. Its own help text states: "Using `--config auto` will
log in to the Semgrep Registry with your project URL" and the rules are
fetched from that registry. The rules of this review allow no external host
other than the package index, so the command was not executed and no semgrep
result exists. The `nosemgrep` suppression in section 4 is therefore judged
by reading only.

## 3. Findings

### F1. A slow answer holds a call far past its time budget (CONFIRMED, medium)

CLAIM. A firewall (or anything on the path that holds a certificate the
supplied CA bundle accepts) that sends its answer slowly keeps a public
method running far longer than `deadline_seconds`. Lower-trust party: the
device answer. What it controls: the pace of the status line, header lines
and body. Control that should stop it: A.2.11 ("Every method takes a
`deadline_seconds` budget and returns before it expires. No call blocks
without a timeout."). Result: with a budget of 1 second, `health_check`
returned after 6.02 seconds, for both a slow body and a slow header line.

EVIDENCE.

```
transport.py:265 def _read_bounded(answer: Any, started: float, timeout: float) -> bytes:
transport.py:274     while size <= MAX_BODY_BYTES:
transport.py:275         chunk = answer.read(_READ_CHUNK_BYTES)
...
transport.py:280         if time.monotonic() - started > timeout:
transport.py:281             raise TimeoutError("the answer did not finish in time")
```

The clock is checked only after a read of up to 64 KiB returns. The socket
timeout handed to `urllib` (`transport.py:239`, the remaining budget) bounds
each single receive, not the read of the whole chunk, and the status line and
headers are read by `http.client` before `_read_bounded` is reached at all.
Proof test `reviews/security-poc/test_f1_slow_answer_deadline.py` (24 bytes,
one every 0.25 s, budget 1.0 s):

```
deadline_seconds=1.0 elapsed=6.02s error_class=TIMEOUT detail='REST list call: the deadline budget cannot cover the wait before a retry'
deadline_seconds=1.0 elapsed=6.02s error_class=TIMEOUT detail='REST list call: the deadline budget cannot cover the wait before a retry'
```

SOURCE. `palo_alto_panos/src/palo_alto_panos/transport.py:239-241`,
`transport.py:265-282`.

CAVEAT. The overrun shown is six times the budget for one request. The
overrun grows with the number of slowly sent bytes (up to 64 KiB per chunk,
each byte up to one socket timeout apart); that it can reach minutes or hours
is HYPOTHESIS (unverified), derived from the code, not measured. The peer
must complete a TLS handshake with a certificate the supplied CA accepts, so
the realistic sources are the device itself, a broken device, or a party
that holds such a certificate. Name resolution (`getaddrinfo`) also has no
timeout; that was not tested.

CONFIDENCE. High (reproduced twice, deterministic).

SEVERITY. Medium. The demonstrated result is a call of the Rules Engine held
six times beyond its budget, which A.2.11 forbids.

FIX. Enforce the deadline on the socket, not between chunks: before each
receive, set the socket timeout to the time left in the request's share of
the budget (for example by reading from `answer.fp` with `settimeout(min(t,
end - now))` per receive, or by reading with `answer.read1()` /
`readinto` in small pieces and re-arming the timeout each time), and apply
the same bound to the status line and headers (wrap the connection socket so
every `recv` uses the remaining time). The last point the module controls is
`UrllibWire.send`.

### F2. A context value lowers TLS from 1.3 to 1.2 (CONFIRMED, low)

CLAIM. `vendor_options.tls_min_version = "1.2"` is accepted from the
connection context and makes the module negotiate TLS 1.2. Lower-trust
party: the tenant, who controls `vendor_options`. Control that should stop
it: the house rule "TLS 1.3 only". Result: a TLS 1.2 session with a server
that refuses 1.3 completes and an HTTP answer is read.

EVIDENCE.

```
transport.py:64 TLS_FLOORS: Dict[str, ssl.TLSVersion] = {
transport.py:65     "1.3": ssl.TLSVersion.TLSv1_3,
transport.py:66     "1.2": ssl.TLSVersion.TLSv1_2,
transport.py:177     context.minimum_version = TLS_FLOORS[floor]
translate.py:54          "tls_min_version",
translate.py:352     tls_floor = options.get("tls_min_version", DEFAULT_TLS_FLOOR)
adapter.py:468           wire = self._wire_factory(settings.ca_pem, settings.tls_floor)
```

`reviews/security-poc/test_f2_tls12_switch.py` (loopback server limited to
TLS 1.2):

```
default floor -> WireFailure(kind='tls', detail='TLS handshake failed: TLSV1_ALERT_PROTOCOL_VERSION', sent=False)
floor 1.2 -> status 200, server saw ['TLSv1.2']
```

SOURCE. `transport.py:61-71`, `transport.py:156-180`, `translate.py:46-56`,
`translate.py:352-354`, `adapter.py:468`.

CAVEAT. Certificate and host name verification stay on with the 1.2 floor,
and only `ECDHE+AESGCM:ECDHE+CHACHA20` suites are offered
(`transport.py:71`, `transport.py:178-179`); the session shown is forward
secret with an AEAD cipher. The README and `docs/sow-findings.md` (F25)
disclose the option as an addition awaiting a decision by the owner. The
finding is the breach of the house rule, not a demonstrated decryption.

CONFIDENCE. High.

SEVERITY. Low.

FIX. Remove `"1.2"` from `TLS_FLOORS` and `"tls_min_version"` from
`VENDOR_OPTION_KEYS`, so the floor is fixed at 1.3 in `build_tls_context`.
If the lab shows a supported release cannot negotiate 1.3, take the
exception as a recorded decision of the owner in code (a constant), not as a
value the tenant can set.

### F3. Numeric edge values make public methods raise instead of returning (CONFIRMED, low)

CLAIM. Three values reach Python exceptions that `_run` does not catch, so
they escape the public methods. Lower-trust party: the tenant, through the
context and the rule id. Control that should stop it: A.7 ("An exception is
allowed only for a programming error in the caller (a missing required field
of the context)"). Result: `health_check`, `activate` and `close` raise
`OverflowError`; `remove_provider_block` raises `ValueError`; no request is
sent in any case.

EVIDENCE.

```
translate.py:279     if isinstance(value, bool) or not isinstance(value, (int, float)):
translate.py:281     seconds = float(value)
translate.py:619         handle = json.loads(rule_id)
translate.py:620     except (json.JSONDecodeError, RecursionError) as error:
translate.py:483         comment = f"{comment} ttl={ttl}s".strip()
adapter.py:497       except ValidationFailure as refused:
adapter.py:499       except _Abort as stop:
adapter.py:434           base_url = translate.settings_from_context(ctx).base_url
adapter.py:435       except ValidationFailure:
```

`reviews/security-poc/test_f3_exceptions_escape.py`:

```
health_check: OverflowError: int too large to convert to float
activate: OverflowError: int too large to convert to float
close: OverflowError: int too large to convert to float
remove_provider_block: ValueError: Exceeds the limit (4300 digits) for integer string conversion: value has 5000 digits; use sys.set_int_max_str_digits() to increase the limit
```

The deadline case is built with `Context.from_mapping(json.loads(...))` and a
401-digit `deadline_seconds`, which `json.loads` accepts. The provider rule
id case is a string of 5000 digits; `json.loads` raises a plain `ValueError`,
which is not `json.JSONDecodeError`. The third test shows `apply_block_rule`
raising `ValueError` for `ttl_seconds = 10**5000` in a payload dict.

SOURCE. `translate.py:277-284`, `translate.py:609-621`,
`translate.py:479-483`, `adapter.py:464-502`, `adapter.py:427-438`.

CAVEAT. The `ttl_seconds` case cannot come from a payload parsed by Python's
`json`, which refuses an integer of more than 4300 digits; it needs a dict
built some other way. The other two cases come from plain JSON text. The
effect is a raised exception in the caller instead of a `VALIDATION` result;
no secret appears in the messages shown.

CONFIDENCE. High.

SEVERITY. Low.

FIX. In `translate._deadline`, catch `OverflowError` from `float()` and also
refuse values above a fixed ceiling, raising `ValidationFailure`. In
`parse_provider_rule_id`, catch `ValueError` (the parent of
`JSONDecodeError`) and refuse a `rule_id` longer than a fixed length before
parsing. In `_description`, refuse `ttl_seconds` above a fixed ceiling before
formatting. As a backstop at the last point the module controls, make `_run`
(and `close`) turn any other exception from `settings_from_context` or the
body into a `VENDOR_ERROR` result with no exception text that could hold a
secret.

### F4. A key echoed by the firewall survives redaction in part or in whole (CONFIRMED, low)

CLAIM. The result excerpt is cut to 300 bytes, and the DEBUG log body to
4096 bytes, before redaction. A key that straddles the cut is no longer a
whole value and has lost its closing quote or tag, so neither redaction by
value nor redaction by name removes the part that remains. A key written in
JSON with escaped slashes (`\/`, a legal JSON spelling) is not one of the
forms redaction looks for and survives whole. Lower-trust party: the device
answer. Control that should stop it: A.2.12 (no key in a result or log line)
and `redact`. Result: the first 20 characters of a dummy key in
`vendor_response.excerpt`; a full slash-escaped dummy key in the excerpt; the
first 16 characters of a dummy key in a DEBUG log line.

EVIDENCE.

```
adapter.py:766  raw = reply.body[:EXCERPT_CHARACTERS].decode("utf-8", errors="replace")
adapter.py:767  text = str(redact(raw, call.secrets))
transport.py:506  debug["response_body"] = outcome.body[:4096]
transport.py:507  self._logger.debug(json.dumps(redact(debug, self._secrets), sort_keys=True))
redact.py:347     forms.update({secret, quote(secret, safe=""), quote_plus(secret)})
```

`reviews/security-poc/test_f4_excerpt_redaction.py`:

```
excerpt tail: 'xxxxxxxxxxDUMMYKEYabcdefghijkl'
excerpt: '{"code":3,"message":"xxxxxxxxxxxxxxxxxxxDUMMY\\/KEY\\/abcdefghijklmnop"}'
```

SOURCE. `adapter.py:760-768`, `transport.py:500-507`, `redact.py:338-358`.

CAVEAT. A device answer has to contain the key. The key request answer is
never excerpted (`adapter.py:629`, `excerpt=False`) and its DEBUG log line is
redacted by the `<key>` name pattern unless it is longer than 4096 bytes. No
real PAN-OS answer was seen echoing a key; whether one does is HYPOTHESIS
(unverified). The party that sends the key already holds it; the harm is the
copy that lands in the Rules Engine's results or logs.

CONFIDENCE. High for the mechanism; low for how often a real device would
trigger it.

SEVERITY. Low.

FIX. Redact the whole body first and cut afterwards in both places
(`redact(reply.body.decode(...))[:EXCERPT_CHARACTERS]`, and the same at
`transport.py:506` with 4096). In `_known_forms`, also add the JSON-escaped
and XML-escaped spellings of each secret (`json.dumps(secret)[1:-1]`, the
same with `/` replaced by `\/`, and `html.escape(secret)`).

### F5. A REST answer far below the read cap costs many times its size in memory (CONFIRMED, low)

CLAIM. The read cap bounds bytes (64 MiB), not the objects that `json.loads`
builds from them. Lower-trust party: the device answer. Control that should
stop it: the bound on reads, `MAX_BODY_BYTES`. Result: a 4 MiB 2xx answer
made of empty JSON objects raised peak traced memory of `health_check` to
about 101 MiB, 25 times the answer.

EVIDENCE.

```
transport.py:58  MAX_BODY_BYTES = 64 * 1024 * 1024
adapter.py:716           body = json.loads(reply.body.decode("utf-8"))
```

`reviews/security-poc/test_f5_parse_amplification.py`:

```
body=4194328 bytes peak=105708745 bytes ratio=25.2 cap=67108864
```

SOURCE. `transport.py:56-59`, `adapter.py:709-722`.

CAVEAT. Measured at 4 MiB only. That an answer just under the 64 MiB cap
would take about 1.6 GB is HYPOTHESIS (unverified), a linear extrapolation of
the measured ratio. Each call reads one answer at a time and drops it, so the
peak is per request. The XML path is bounded at 8 MiB before parsing
(`xmlapi.py:42`, `xmlapi.py:83-84`).

CONFIDENCE. High for the measured ratio.

SEVERITY. Low.

FIX. Lower the read cap to what the module needs (the rule list of a large
vsys is the largest answer; a few MiB is HYPOTHESIS (unverified) to be
enough) and refuse, as `VENDOR_ERROR`, any body that reaches the cap instead
of returning it cut (`transport.py:274` returns a cut body without saying
so).

### NV1. `mgmt_url` may name any address, and part of the answer is returned (NEEDS VALIDATION)

CLAIM. `_base_url` accepts any host name or IP literal, loopback and private
ranges included, and every reply's first 300 bytes are returned in
`vendor_response.excerpt`, along with the HTTP status. A tenant who sets
`mgmt_url` to an internal HTTPS service and supplies a CA bundle that the
service's certificate chains to can make the module connect there (sending
the tenant's own `X-PAN-KEY`) and read back up to 300 bytes of the answer.

EVIDENCE.

```
translate.py:249     host = parts.hostname or ""
translate.py:250     if not _HOST.match(host) and not _is_ip(host):
```

`reviews/security-poc/test_nv_targets.py`, a loopback service on 127.0.0.1:

```
error_class=VENDOR_ERROR excerpt='INTERNAL-ONLY status page: build=dummy-1.2.3 owner=dummy-team'
```

SOURCE. `translate.py:230-253`, `adapter.py:760-768`.

CAVEAT. The decisive facts are outside this repository: whether a tenant can
set `mgmt_url` freely, what HTTPS services the Rules Engine host can reach,
and whether their certificates chain to a CA a tenant can name (a CA
certificate is public, so an internal service with a publicly trusted or
known-CA certificate would qualify). The SOW requires connecting "only to
the host of `mgmt_url`" (A.2.13), which the module does; it sets no rule on
which hosts are allowed.

FIX (if validated). Refuse loopback, link-local, unspecified and multicast
literals in `_base_url`; let the integrator pass an allow-list of address
ranges; check the resolved address against it in `UrllibWire.send` before
connecting; and do not excerpt an answer that is not a recognised PAN-OS
error body.

### NV2. `commit_admin` can name another administrator in the partial commit (NEEDS VALIDATION)

CLAIM. `vendor_options.commit_admin` overrides the signed-in user, even with
`user_password` credentials, and is the name placed in
`<commit><partial><admin><member>...`. If PAN-OS lets the module's account
run a partial commit for another administrator, the module activates that
person's pending changes, which A.2.7 and 1.5 forbid.

EVIDENCE.

```
translate.py:347     commit_admin = options.get("commit_admin", username)
adapter.py:1011          admin = call.settings.commit_admin or ""
xmlapi.py:146            f"{_xml_text(admin)}"
```

`reviews/security-poc/test_nv_targets.py` (fake wire, no network):

```
signed in as 'ep-svc'; commit cmd '<commit><partial><admin><member>admin</member></admin></partial></commit>'; state=enforced
```

SOURCE. `translate.py:347-351`, `adapter.py:1005-1023`,
`xmlapi.py:136-150`, `adapter.py:866-884`.

CAVEAT. Whether a PAN-OS device accepts a partial commit naming another
administrator from this account, and with which role privilege, is device
behaviour not shown in this repository. With an API key the module cannot
learn the key's owner (stated in `docs/sow-findings.md` F12), so the name is
trusted as given.

FIX (if validated). With `user_password`, refuse a `commit_admin` that
differs from `username` (`VALIDATION`). With an API key, resolve the key's
owner from the device if a request for that exists, else document that the
caller must supply the dedicated account name and that the role must not
hold the privilege to commit for other administrators.

### NV3. The read-back of the running configuration may need a broad XML API privilege (NEEDS VALIDATION)

CLAIM. `verify_status` and every read-back use `type=config&action=show`
(`assumptions.py:86-97`). `assumptions.py:80-82` and
`ADMIN_ROLE_XML_FEATURES` (`assumptions.py:174`) state that this probably
needs the XML API feature "Configuration", which also permits configuration
writes through the XML API. If so, the key the module holds can change any
part of the configuration, not only the objects and rules A.9.5 calls for,
which widens the effect of a leaked key.

EVIDENCE. `assumptions.py:72-97`, `assumptions.py:174`, `xmlapi.py:170-172`,
`adapter.py:819-829`.

SOURCE. As above.

CAVEAT. Device behaviour (V1.4) decides it; nothing here was run against a
device.

FIX (if validated). Read the running rule with an operational request that
the "Operational Requests" feature covers, if PAN-OS offers one, or record
the wider role as an accepted risk of the owner.

### Rejected candidates

| # | Candidate | Why rejected | Evidence |
|---|---|---|---|
| R1 | Redirect followed to another host | The opener has no redirect handler; a 3xx is returned as an answer and classified `VENDOR_ERROR`. | `transport.py:213-221`; `test_rejected_controls.py::test_redirect_is_not_followed` (302 to a second loopback listener: status 302, `VENDOR_ERROR`, 0 connections to the target) |
| R2 | Proxy variables of the environment used | No `ProxyHandler` is installed. | `transport.py:213-221`; `test_proxy_environment_is_ignored` (HTTPS_PROXY, https_proxy, ALL_PROXY, all_proxy set to a loopback listener: 0 connections to it) |
| R3 | Switch that turns certificate or host name verification off | None exists; `check_hostname = True` and `CERT_REQUIRED` are set unconditionally, only the given bundle is trusted. | `transport.py:156-180`; `test_wrong_ca_is_tls`, `test_host_name_mismatch_is_tls` (both `TLS`, no request reached the server) |
| R4 | XML entity or DOCTYPE accepted | `parse_answer` decodes UTF-8 and refuses `DOCTYPE` or `ENTITY` after `<!` (optional white space, any case) before the only `ET.fromstring` call; an encoding declaration does not change what is parsed. | `xmlapi.py:39`, `xmlapi.py:83-98`; `test_declarations_are_refused` (4 cases); grep shows `xmlapi.py:96` is the only parse site |
| R5 | Deep XML nesting crashes the parser | 200000 nested elements parse without error. | `test_deep_nesting_does_not_crash` |
| R6 | XPath injection | Rule names pass `check_name` (`^[A-Za-z0-9 _-]+$` and a deny list of quotes and brackets), vsys passes `^[A-Za-z0-9_.-]{1,31}$`; `placement.anchor` is not placed in an xpath, only in URL-encoded query values. | `translate.py:81`, `translate.py:87`, `translate.py:208-227`, `assumptions.py:86-97`, `translate.py:779-787` |
| R7 | XML command injection (commit, job) | `commit_admin` must match `^[A-Za-z0-9._@-]{1,63}$` and is escaped; a job id from the device is escaped with `html.escape` before it enters a command. | `translate.py:88`, `xmlapi.py:113-156` |
| R8 | Header injection | The supplied key and a key from the device must match `^[\x21-\x7e]+$`; the host must match a host pattern or be an IP literal; control characters are refused in `mgmt_url`. | `translate.py:93`, `translate.py:296-300`, `adapter.py:633`, `translate.py:230-253` |
| R9 | Injection into URL path or query; key in a URL | Path parts are fixed or regex-checked (`rest_version`); query values go through `urlencode(..., quote_via=quote)`; `mgmt_url` with a path, query, fragment or user info is refused; the key travels only in `X-PAN-KEY` and the password only in the form body. | `transport.py:99-113`, `translate.py:230-253`, `adapter.py:691-694`, `xmlapi.py:125-133` |
| R10 | A held key shared between two contexts | Held keys are indexed by base URL, user and password; a second context reaches a key only with the same password. | `adapter.py:194`, `adapter.py:640-652`, `adapter.py:1272-1278` |
| R11 | Deletion or change of something the module does not own | Every rule name and rule id passes `check_name` with the managed prefix; objects are deleted only when `unreferenced` finds them with the prefix and unused by other rules; the undo writes back only entries read by the same name. The prefix is a context value, but the same tenant supplies the credentials, so it gains no reach beyond the key it already holds. | `translate.py:208-227`, `translate.py:966-990`, `adapter.py:1111-1152`, `adapter.py:1234-1257` |
| R12 | Full or forced commit | `commit_request` is the only commit builder and always builds the partial commit for one administrator (see NV2 for which one). | `xmlapi.py:136-150` |
| R13 | Unbounded retries or waits (other than F1) | At most 3 attempts; a `Retry-After` wait or backoff that does not fit the remaining budget ends the call; job polling stops when the budget cannot cover another poll; list paging is capped at 1000 pages and each page by the budget. | `transport.py:47-50`, `transport.py:446-473`, `adapter.py:1054-1057`, `adapter.py:106`, `adapter.py:841` |
| R14 | Secrets in object representations, exceptions or INFO logs; weak algorithms; hard-coded secrets | Key and password fields are `repr=False` in `Credentials`, `Settings`, `HttpRequest.form`; INFO lines carry the path without its query; error details pass `redact`; grep finds no MD5, SHA-1, DES, 3DES, RC4, `hashlib`, `hmac` or literal secret; randomness is `secrets.SystemRandom`. No digest comparison exists, so constant-time comparison does not apply. | `contract.py:78-90`, `translate.py:105-129`, `transport.py:95`, `transport.py:475-499`, `adapter.py:525`, `adapter.py:190`; `test_no_secret_in_object_representations`; bandit: no medium or high issue |

## 4. Suppression comments in src

`grep -rnE "nosec|nosemgrep|noqa|type: ?ignore" src` finds two; there is no
`noqa` and no `type: ignore`.

| Location | Comment | Stated reason | Judgement |
|---|---|---|---|
| `xmlapi.py:20-24` | `# nosemgrep: python.lang.security.use-defused-xml.use-defused-xml` on the `import xml.etree.ElementTree as ET` line | "parse_answer refuses every DOCTYPE and ENTITY declaration before this parser sees an answer, and the statement of work forbids a third-party parser (A.3, Part 1 section 1.5)." | Justified. A.3 allows only the standard library at run time and 1.5 names `xml.etree.ElementTree`. The guard is real (R4) and `xmlapi.py:96` is the only parse site. Weakness: the suppression sits on the import and so covers any parse call added to this file later; a test that fails when a second parse site appears, or a comment that points to `parse_answer` as the only allowed caller, would keep the reason true. semgrep was not run (section 2), so whether the rule ID matches a current rule was not checked. |
| `xmlapi.py:95-96` | `# nosec B314` on `root = ET.fromstring(text)` | "False positive: the guard above has refused every declaration." | Justified, for the same reasons; the guard runs on the same decoded text three lines earlier. |

## 5. What was not reviewed

- The tests, recordings and lab code under `palo_alto_panos/tests/` (only run,
  not reviewed), and the module's docs beyond checking two claims.
- Behaviour on Python 3.14 (not installed; see section 2).
- semgrep results (not run; see section 2).
- Any real PAN-OS device: the classification answers, lock texts, job
  fields, running-configuration read, and NV2 and NV3 are untested.
- Name resolution time (`getaddrinfo` has no timeout) and connection time to
  a host with several addresses; not tested.
- The integrator's side: how the Rules Engine stores results and logs, who
  may set `mgmt_url`, `ca_pem` and `vendor_options`, and how it reacts to an
  escaped exception.
- Concurrency: the adapter is documented as one caller at a time; sharing one
  adapter object between threads (the `_keys` dict) was not examined.
- Memory exposure of secrets inside the process (Python strings cannot be
  wiped; the held-key dict keeps the password as part of its index until
  `close`); noted, not treated as a finding.

## 6. Times

Started: `Sat Oct 10 01:40:10 UTC 2026` (output of `date -u`).

Finished: `Sat Oct 10 01:50:45 UTC 2026` (output of `date -u`).
