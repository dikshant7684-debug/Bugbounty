# Server-Side Request Forgery (SSRF)

## Contents

- [Basic SSRF](#basic-ssrf)
- [Blind SSRF](#blind-ssrf)
- [SSRF to Cloud Metadata](#ssrf-to-cloud-metadata)
- [SSRF Filter Bypasses](#ssrf-filter-bypasses)
- [SSRF via URL Parameters and Parsers](#ssrf-via-url-parameters-and-parsers)
- [SSRF Chaining (Internal Services)](#ssrf-chaining-internal-services)

Related: [file-security.md](file-security.md) for XXE (an SSRF-adjacent parser flaw), [cloud-security.md](cloud-security.md) for metadata-service hardening, [api-security.md](api-security.md) for webhook/API URL inputs, [../methodologies/web-application-testing.md](../methodologies/web-application-testing.md).

SSRF: the server fetches an attacker-controlled URL. Proof is always a callback to a researcher-controlled domain (false/true) or a harmless timing/status signal — never actual cloud credentials from a real environment, never internal-service exploitation beyond the minimal canary, only against in-scope assets and only where the program permits SSRF testing.

---

### Basic SSRF

**Technical explanation.** A server-side fetch (URL preview, webhook test, image import, PDF generation, `?url=`/`?callback=` parameter) retrieves an attacker-supplied URL, returning some or all of the response to the attacker. Full-read SSRF exposes the fetched body.

**Root cause.** User-controlled URL fetched server-side without allowlist/validation (CWE-918, OWASP A10:2021).

**Common vulnerable patterns.**
- `requests.get(user_url)` in preview/import/webhook features.
- URL parameters: `url`, `callback`, `redirect_uri` (server-fetch variants), `image_url`, `feed`, `pdf_url`.
- URL parsers disagreeing with validators (see filter bypasses).

**Where to look for it.** Link previews, "import from URL", avatar-by-URL, webhook testers, RSS/feed readers, document/PDF generators, health-check/ping features, oEmbed endpoints.

**Reconnaissance indicators.**
- Feature fetches arbitrary URLs (public URL import works).
- Response body/timing reflects fetched content; errors differ for unreachable hosts.
- Server IP appears in callbacks (your listener shows source).

**Detection methodology.**
1. Submit your researcher-controlled listener URL (`https://canary.yourdomain.example/listener`) to the feature.
2. Confirm the server fetched it (listener hit with server User-Agent/source, path token unique per test).
3. Vary scheme/host/port only within your listener to map controls (http vs https, redirects).
4. Full-read check: host a known body at your listener and see whether the app returns it to you.

**Safe testing methodology.** Your own listener domain only. Do NOT point SSRF at cloud metadata endpoints, internal hosts, localhost services, or third-party URLs to "prove" reach in a real environment — a hit to your controlled external listener plus response/timing behavior proves the primitive; internal reach is shown by controlled experiments (below) only where the program explicitly permits and only to canary listeners you placed via approved means. Never use SSRF to pivot, port-scan broadly, or hit internal admin APIs. Programs vary wildly: some ban metadata/internal targets outright — obey the stricter reading.

**HTTP examples.**

```http
POST /api/preview HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"url":"https://canary.yourdomain.example/ssrf-test-001"}
```

Listener receives:

```http
GET /ssrf-test-001 HTTP/1.1
Host: canary.yourdomain.example
User-Agent: <app-fetcher-ua>
```

Full-read variant: app returns your listener's body in the preview response.

**Relevant parameters and endpoints.** `url`, `callback`, `webhook_url`, `image_url`, `feed_url`, `target`, `dest`; endpoints `/preview`, `/import`, `/webhook/test`, `/embed`, `/pdf`.

**Authentication and authorization considerations.** Note whether the feature requires auth and which role. Unauthenticated SSRF is higher severity. Server-side fetch runs with server network privileges regardless of caller — that is the boundary crossed.

**Common false positives.**
- Feature fetches only allowlisted hosts (test arbitrary host — your listener must fail if allowlisted properly).
- Fetch happens client-side (browser makes the request — check your listener's source/User-Agent; a browser fetch is not SSRF).
- URL stored but never fetched server-side (webhook registration without test/delivery — test delivery).

**Validation procedure.**
1. Unique-token listener URL fetched by server (source IP / UA logged).
2. Control: invalid/non-resolving URL errors without listener hit; allowlisted public URL behaves normally.
3. If claiming full-read: listener body returned to attacker.
4. Record timestamps, feature, auth role.

**Security impact.** Internal network reach, cloud metadata access (separate subtype), internal service abuse, port/host discovery, bypass of IP-based trust ("request came from our server").

**Severity assessment.** High–Critical when full-read or internal/metadata reachable; Medium for blind external-only fetch with no internal route. Downgrade only with tested evidence of egress restrictions — do not assume.

**Remediation.** Allowlist permitted hosts/schemes/ports; resolve and pin IPs (defeat DNS rebinding — see bypasses); block private/link-local/reserved ranges at fetch time (after redirects); disable redirects or re-validate each hop; run fetcher in egress-restricted sandbox with no metadata route; require authz on the feature.

**Professional report example.**
> **Title:** SSRF in URL preview feature (full-read)
> **Severity:** High (CWE-918, OWASP A10:2021) · **Asset:** app.example.com
> **Summary:** `/api/preview` fetches attacker-supplied URLs server-side and returns the body. A researcher listener received the fetch from the application server and its content was returned in the response.
> **Steps:** 1) Submit listener URL with unique token as test user. 2) Listener logs server fetch (UA/IP attached). 3) Listener body appears in preview response. Control: unresolvable host errors with no callback.
> **Impact:** Server-side fetching of arbitrary URLs; internal/metadata reach depends on network controls (not tested against real internal targets per safe-testing rules).
> **Remediation:** Host/scheme allowlist; block private/reserved destinations after resolution and on redirects; egress-isolated fetcher.

---

### Blind SSRF

**Technical explanation.** The server fetches an attacker URL but does not return the body/status meaningfully. Evidence is out-of-band: the callback to your listener, or timing/error differences (existent vs non-existent host/port).

**Root cause.** Same as basic SSRF (CWE-918, OWASP A10:2021); detection differs.

**Common vulnerable patterns.**
- Webhook URLs stored and delivered server-side with no response reflection.
- "Ping"/health-check/embed features returning only success/failure.
- PDF/screenshot jobs fetched asynchronously — callback is the only signal.

**Where to look for it.** Webhook configuration (test buttons, delivery logs), ping/traceroute-like utilities, link unfurling in chat/tickets, import jobs.

**Reconnaissance indicators.**
- Server-side fetch occurs on save/test/delivery (listener hit, possibly delayed/async).
- Timing differs by host resolvability (DNS lookup time) even without body.

**Detection methodology.**
1. Register listener URL; trigger feature; correlate hit timing with the action.
2. Use unique subdomains/paths per test to attribute hits.
3. Timing controls: resolving vs NXDOMAIN listener names for existence signals — on *your* domains only.

**Safe testing methodology.** Listener-only. Timing-based internal probing (localhost port existence) is internal reconnaissance — only where the program explicitly permits SSRF internal testing; otherwise stop at external-callback proof and describe potential internal impact as potential, not proven. Never port-scan.

**HTTP examples.**

```http
POST /api/webhooks HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"url":"https://webhook-canary.yourdomain.example/hook-742","events":["order.created"]}
```

```http
POST /hook-742 HTTP/1.1
Host: webhook-canary.yourdomain.example
User-Agent: <app-webhook-ua>
...delivery payload...
```

**Relevant parameters and endpoints.** `url`/`webhook_url`/`callback_url` on webhook, ping, embed, import-job endpoints.

**Authentication and authorization considerations.** Authenticated webhook config by low-privilege users still yields server-side fetch with server privileges — note role required.

**Common false positives.**
- Listener hit caused by *your own browser* validation (link checker in-page) — verify source IP/UA is the server's, not yours.
- Stored URL never delivered (registration only) — trigger delivery/test send.
- Hit from a third-party scanner/shortener in the chain — trace redirects.

**Validation procedure.**
1. Server-sourced callback correlated to action (unique token).
2. Control URL (different token) produces corresponding distinct hit; bogus host produces none.
3. For timing claims: repeated samples, resolving vs non-resolving, reported honestly.

**Security impact.** Server-side request forgery primitive: internal probing, hitting internal services that trust server origin, SSRF chains. Without body read, data exfiltration needs a blind channel (timing/DNS) — rate accordingly but do not dismiss: blind SSRF to internal admin endpoints that act on GET/POST can be critical.

**Severity assessment.** Medium–High; High when server can reach internal/metadata networks (state as assessed impact with evidence of network position, e.g., server is in VPC — from program/architecture info, not from probing).

**Remediation.** As basic SSRF, plus egress allowlist for webhook destinations, signed deliveries, and no fetch of private ranges.

**Professional report example.**
> **Title:** Blind SSRF via webhook URL (server-side delivery)
> **Severity:** Medium (CWE-918, OWASP A10:2021) · **Asset:** app.example.com
> **Summary:** Webhook deliveries are fetched server-side from user-supplied URLs with no destination restrictions; deliveries reached a researcher listener from the application server.
> **Steps:** 1) Register listener URL (unique path). 2) Trigger test event. 3) Listener receives delivery from server IP/UA (log attached). Body not returned to user.
> **Impact:** Blind server-side requests to arbitrary URLs.
> **Remediation:** Destination allowlist/validation; block private ranges; egress restrictions for webhook workers.

---

### SSRF to Cloud Metadata

**Technical explanation.** If the SSRF target can be influenced to reach the link-local cloud metadata service (AWS IMDS `169.254.169.254`, GCP `metadata.google.internal`, Azure `169.254.169.254`), and the instance has credentials, the response may contain temporary cloud credentials. **In real engagements you almost never fetch real credentials.** Proof standards differ per program.

**Root cause.** SSRF (CWE-918) plus reachable metadata service with credentials attached (CWE-441-adjacent hardening gap; OWASP A10:2021 / cloud).

**Common vulnerable patterns.**
- All basic/blind SSRF features in cloud-hosted apps where IMDSv1 is enabled / hop limit permits.
- Header requirements (GCP requires `Metadata-Flavor: Google`) partially mitigate header-less SSRF — verify, do not assume.
- Containerized fetchers sharing host network/metadata route.

**Where to look for it.** Any SSRF primitive on cloud-hosted targets; fetcher architecture (same VPC?).

**Reconnaissance indicators.**
- SSRF fetches external listener (primitive proven).
- Architecture info (program docs, headers, IP ranges) indicates cloud deployment — *assessment input, not proof of metadata reach alone*.

**Detection methodology (safe).**
1. Prove the SSRF primitive against your listener (above).
2. If — and only if — the program explicitly permits metadata-endpoint requests as proof, and only to the extent of a **single harmless metadata probe that does not retrieve credentials** (e.g., confirming reachability via a benign metadata path if the program allows, or a canary IP approach the program specifies), follow the program's exact proof standard. Many programs define the accepted proof precisely (e.g., "fetch metadata hostname token endpoint and redact secrets" or conversely "callback suffices, do not touch metadata").
3. Absent explicit permission: report the primitive + cloud context and mark metadata impact as *assessed, not demonstrated*.

**Safe testing methodology.** NEVER exfiltrate, use, or retain real cloud credentials. NEVER use metadata credentials to access cloud APIs. If a fetch accidentally returns credentials: stop, do not use them, redact in evidence, notify per program rules, delete local copies. Do not probe metadata repeatedly. This subtype is where programs most often ban testing — default to listener-only proof.

**HTTP examples.**

```http
# CONCEPTUAL ONLY — do not execute against real targets without explicit program permission
GET http://169.254.169.254/latest/meta-data/ HTTP/1.1
Host: 169.254.169.254
```

Accepted evidence in permissive programs is typically a redacted screenshot showing metadata content shape (never the secret values) — exactly per program instructions, which override this file.

**Relevant parameters and endpoints.** Any SSRF-capable parameter (above) on cloud-hosted assets.

**Authentication and authorization considerations.** Impact multiplies if instance role is privileged — but you must not enumerate the role with real credentials. Use program/architecture disclosures only.

**Common false positives.**
- IMDSv2 required (token PUT with TTL header) and SSRF cannot issue PUT/headers — reachability ≠ credential access; assess honestly.
- Egress firewall blocks link-local/metadata from fetcher.
- Fetcher runs outside cloud (third-party rendering service) with no metadata route.

**Validation procedure.** Per program's defined proof standard only. Default: primitive proof (listener) + architecture context, metadata impact stated as conditional.

**Security impact.** Cloud credential theft → full cloud account compromise potential. Catastrophic if realized; hence the strict proof discipline.

**Severity assessment.** Critical *when demonstrated reachable with credentials under the program's proof standard*; High (assessed) for proven SSRF primitive in cloud with IMDSv1-capable architecture. Do not claim Critical on assumption alone where the program requires demonstration — and do not demonstrate by stealing credentials where the program bans it. Follow the program.

**Remediation.** Fix SSRF (allowlists, private-range blocking); enforce IMDSv2 with hop limit 1; block metadata route from application/fetcher workloads; least-privilege instance roles; egress controls.

**Professional report example.**
> **Title:** SSRF primitive in cloud-hosted app; metadata reach assessed-not-demonstrated per program rules
> **Severity:** High (CWE-918, OWASP A10:2021) · **Asset:** app.example.com
> **Summary:** URL-import fetches arbitrary URLs server-side (listener proof attached). Program rules prohibit metadata requests, so IMDS targeted requests were not made; the fetcher runs in the app VPC per [arch disclosure], where IMDSv1 [is enabled per ...]. Metadata credential exposure is therefore conditional on fetcher network position.
> **Steps:** Listener callback + response read demonstrated (basic SSRF steps).
> **Impact:** If fetcher can reach IMDSv1, cloud credentials may be obtainable — recommended fix priority accordingly.
> **Remediation:** SSRF allowlist/private-range blocks; IMDSv2 hop-limit 1; block metadata from app workloads.

---

### SSRF Filter Bypasses

**Technical explanation.** Applications often block SSRF by denylist (private IPs, `localhost`, IP literals) checked before fetching. Bypasses exploit representation mismatches: alternate IP encodings, DNS names resolving to private addresses, redirects to blocked hosts, URL-parser confusion (userinfo `@`, fragments, credentials), 0.0.0.0/[::], and DNS rebinding (TOCTOU between validation resolution and fetch resolution).

**Root cause.** Denylist validation that does not match the fetcher's resolution/parsing (CWE-918, OWASP A10:2021). Correct defense validates the *resolved* IP at connect time and re-validates redirects.

**Common vulnerable patterns.**
- Blocklist of strings: `localhost`, `127.0.0.1`, `169.254.` — bypassed by alternate encodings/names.
- Validation resolves once; fetch re-resolves (rebinding with short-TTL attacker DNS).
- Redirects followed without re-validation (public URL → 302 → internal).
- URL parse confusion: `https://allowed.com@evil.com/` (userinfo), `https://allowed.com#@evil.com/`.

**Where to look for it.** Features that *appear* protected: they reject `127.0.0.1` but fetch external URLs. Error messages distinguishing blocked vs fetched are a map.

**Reconnaissance indicators.**
- Blocked-host errors for literal private IPs but successful fetches for your listener hostname.
- Redirects followed (listener redirect chain works).
- Validation errors mention host/IP checks.

**Detection methodology.**
1. Establish baseline: your listener fetch succeeds; literal loopback/private is blocked (error recorded) — using URL strings for blocked classes only where program permits; prefer proving parser/resolution gaps with *your own hostnames* that resolve appropriately (e.g., your subdomain 302-redirecting to your listener — redirect-bypass proof without touching internal networks).
2. Redirect test: your public listener URL 302s to a second listener URL; if fetcher follows to unrestricted second hop, hop-validation is missing. Point hops only at your infrastructure.
3. Representation tests against your own listener via alternate representations where feasible (your hostname variants). **Testing representations that encode loopback/private IPs (0x7f.1, 2130706433, etc.) is internal-target testing — only if the program explicitly permits; the standard safe proof is the redirect/parser gap to your own host.**

**Safe testing methodology.** Default proof set: (a) external listener fetch, (b) open-redirect hop to your second listener without re-validation, (c) parser-confusion URLs pointing at your domains. Do not use bypasses to reach localhost/internal/metadata in real environments unless the program explicitly authorizes that exact proof. Report bypass *class* with your-host evidence; internal reach stated conditionally.

**HTTP examples.**

```http
POST /api/import HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"url":"https://canary.yourdomain.example/redir1"}
```

Listener `redir1` responds `302 Location: https://canary2.yourdomain.example/final` — server follows it although canary2 was never validated (validation gap proof without internal targets).

**Relevant parameters and endpoints.** Same URL-fetch features as basic SSRF, specifically those with visible blocklists.

**Authentication and authorization considerations.** A bypassable filter is worse than none (false confidence). Note role required for the feature.

**Common false positives.**
- Filter validates resolved IP at connect time and re-validates redirects — bypass attempts to your hosts behave correctly (only allowlisted externals fetched).
- Redirects not followed at all.
- Fetcher runs in sandbox with no private route — representation bypasses fetch nothing internal; prove with listener evidence what actually fetched.

**Validation procedure.**
1. Show intended block (literal private target rejected — as string test only if permitted, else describe via error behavior with your hosts).
2. Show bypass reaching your controlled host (redirect/parser).
3. Conclude internal reach conditionally unless program-authorized internal proof exists.

**Security impact.** SSRF despite controls → internal/metadata impact as in basic/full-read subtypes.

**Severity assessment.** Same as underlying SSRF primitive once bypass proven to your host; Critical only with program-authorized demonstration of sensitive reach.

**Remediation.** Validate resolved IPs (all A/AAAA) at fetch time, pin resolution, re-validate every redirect hop, allowlist schemes/hosts where possible, block reserved/link-local ranges in the dialer itself (custom transport), egress sandbox.

**Professional report example.**
> **Title:** SSRF allowlist bypass via unvalidated redirect hop
> **Severity:** High (CWE-918, OWASP A10:2021) · **Asset:** app.example.com
> **Summary:** Import validates the initial URL host but follows redirects without re-validation. A researcher URL 302-redirecting to a second researcher host was fetched server-side.
> **Steps:** 1) Direct fetch to unlisted listener host B rejected. 2) Fetch to listed/allowed URL A which 302s to B → B fetched (listener logs attached). Internal targets were not accessed per safe-testing rules.
> **Impact:** Validation is bypassable; arbitrary destinations reachable via redirects.
> **Remediation:** Re-validate scheme/host/resolved IP on every redirect hop; consider disabling redirects.

---

### SSRF via URL Parameters and Parsers

**Technical explanation.** Distinct from feature-level SSRF: generic `url`/`callback`/`next`-style parameters, webhook/API URL fields, and parser differentials where the app's *validator* parses a URL differently from the *fetcher* library (`urllib` vs `curl` vs Go/Python/Node parsers, `@` userinfo, `#` fragments, backslashes, scheme-relative `//host`, embedded credentials/ports).

**Root cause.** Parser mismatch between check and use (CWE-918 / CWE-441, OWASP A10:2021). URL parsing is famously inconsistent across libraries.

**Common vulnerable patterns.**
```text
https://trusted.example@attacker-canary.example/     (userinfo confusion)
https://trusted.example%09@attacker-canary.example/  (encoded tab — some parsers strip)
https://trusted.example#@attacker-canary.example/
\/\/attacker-canary.example/path                      (scheme-relative)
https:attacker-canary.example                         (non-standard schemes)
```

**Where to look for it.** URL-import/webhook fields with host allowlists, oEmbed/ unfurl services, "validate URL" helpers in source, mixed-stack systems (validator in Python, fetcher in Node/curl, etc.).

**Reconnaissance indicators.**
- Allowlist present (some hosts rejected) yet parser-variant URLs to your canary fetch successfully.
- Behavior differs between equivalent URLs (normalization differences observable).

**Detection methodology.**
1. Baseline: canary host direct URL rejected by allowlist (if allowlist exists); allowed host works.
2. Parser-variant URLs embedding your canary host in the position the *fetcher* will use; observe which host actually connects (your listener logs show the true fetched host:port/path).
3. Redirect variants as in previous subtype.

**Safe testing methodology.** All variants point at *your* canary domains. The listener log line showing the actually-connected host is the proof. Never variants targeting internal representations without explicit program permission (same rule as above).

**HTTP examples.**

```http
POST /api/webhooks/test HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"url":"https://hooks.trusted.example@canary.yourdomain.example/hook-1"}
```

Validator sees `hooks.trusted.example`; fetcher connects to `canary.yourdomain.example` (listener hit attached).

**Relevant parameters and endpoints.** Any validated URL field: webhooks, imports, previews, callbacks, redirect/post-fetch flows.

**Authentication and authorization considerations.** As per underlying feature. Parser bugs often survive code review because the validator "looks right" — cite both code paths if source is available.

**Common false positives.**
- Single shared parser for validation and fetch (parse once, fetch parsed components) — variants behave consistently.
- Fetcher re-validates resolved IP/host regardless of URL string tricks.
- Variant URL rejected as malformed by both layers.

**Validation procedure.**
1. Direct canary URL blocked (allowlist baseline).
2. Variant URL fetched from server to canary (listener proves connected host).
3. Control: well-formed allowed URL works normally.

**Security impact.** Allowlist-equivalent bypass → full SSRF impact per primitive type.

**Severity assessment.** Matches SSRF primitive (blind vs full-read, network position).

**Remediation.** Parse once with a strict parser; extract scheme/host/port from parsed components; allowlist on components; resolve-and-check IPs; fetch using components (no re-parse); re-validate redirects; prefer vetted URL libraries and shared validation/fetch code paths.

**Professional report example.**
> **Title:** SSRF allowlist bypass via URL userinfo parser confusion
> **Severity:** High (CWE-918, OWASP A10:2021) · **Asset:** app.example.com
> **Summary:** Webhook URL validation parses the host from the authority prefix while the fetcher honors userinfo; `https://hooks.trusted.example@<canary>/...` delivered to researcher infrastructure despite the allowlist rejecting the canary host directly.
> **Steps:** Direct canary URL rejected. Variant URL accepted; listener logged the server fetch with unique token (attached).
> **Impact:** Allowlist bypassed; arbitrary server-side destinations reachable.
> **Remediation:** Parse once, allowlist on parsed host component, block userinfo in URLs, validate resolved IPs.

---

### SSRF Chaining (Internal Services)

**Technical explanation.** Reached internal services/services that trust server-origin requests turn an SSRF primitive into impact: unauthenticated internal admin APIs acting on the request, `GET`-based internal actions, or services reachable only from the VPC. This subtype is about *impact assessment*; active internal exploitation is usually out of bounds.

**Root cause.** SSRF primitive (CWE-918) + internal trust architecture (allowlisting by source IP, unauthenticated internal HTTP services). SSRF is the bug; internal trust is the amplifier.

**Common vulnerable patterns.**
- Internal HTTP admin/health endpoints with no auth, reachable only in-VPC.
- Services trusting `X-Forwarded-For`/source-IP from app tier.
- GET-based internal mutations reachable via SSRF GET.

**Where to look for it.** Architecture disclosures (program docs, engineering blog, headers revealing internal hostnames), error messages leaking internal URLs, JS/source revealing internal service names — as *assessment* inputs.

**Reconnaissance indicators.**
- SSRF primitive proven (listener/full-read/blind).
- Disclosed internal service names/ports in errors/source (do not probe them in real environments without explicit permission).

**Detection methodology.**
1. Prove primitive safely (listener set).
2. Assess internal trust from disclosures/source only.
3. Internal active tests ONLY if the program explicitly authorizes specific internal targets and proof standards (e.g., a planted canary service in a staging VPC). Follow exactly; there is no generic safe internal-probing recipe.

**Safe testing methodology.** Default: no internal requests. Impact section must distinguish demonstrated primitive from hypothetical chain. Programs that authorize internal SSRF proof define canaries precisely — outside that, stop.

**HTTP examples.**

```http
# Hypothetical chain (illustrative — do NOT execute against real internal services)
POST /api/preview {"url":"http://internal-admin.example.invalid/health"}
```

Report language: "If the fetcher can reach internal HTTP services that trust VPC-origin requests (per [disclosure]), actions/data beyond the listener proof may be reachable. Internal targets were not requested."

**Relevant parameters and endpoints.** Any proven SSRF parameter (above sections).

**Authentication and authorization considerations.** The chain crosses from app-user → server → internal-service trust boundary. Document each hop's evidence level: demonstrated vs inferred.

**Common false positives.**
- Fetcher egress-isolated: no route to internal services (primitive is external-only; rate as such).
- Internal services require mTLS/auth the SSRF request cannot satisfy.
- Primitive is allowlisted to external hosts robustly (no bypass proven).

**Validation procedure.** Primitive proof (listener) + disclosure citations for chain hops. Conditional language in report; no invented internal successes.

**Security impact.** Potentially critical (internal admin actions, data) — proportional to demonstrated evidence only.

**Severity assessment.** High/Critical *assessed* when architecture shows internal trust + proven primitive; Critical *demonstrated* only with program-authorized canary proof.

**Remediation.** Fix SSRF; authenticate internal services (mTLS/tokens, never source-IP trust); egress isolation for fetchers; network segmentation.

**Professional report example.**
> **Title:** SSRF in preview feature with potential VPC-internal reach
> **Severity:** High (CWE-918, OWASP A10:2021) · **Asset:** app.example.com
> **Summary:** Preview fetches arbitrary URLs with full-read (listener proof). Per [architecture disclosure], fetchers run in the app VPC where internal services accept VPC-origin requests. Internal services were not accessed (program safe-testing rules); chain impact is assessed.
> **Steps:** Listener fetch + body read demonstrated. Internal hop inferred from disclosure, cited.
> **Impact:** Potential access to internal services trusting server-origin requests.
> **Remediation:** SSRF allowlist + private-range blocking; authenticate internal APIs; isolate fetcher egress.