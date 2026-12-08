# Information Disclosure

## Contents

- [Verbose Errors & Stack Traces](#verbose-errors--stack-traces)
- [Debug Endpoints & Verbose Modes](#debug-endpoints--verbose-modes)
- [Directory Listing & Backup Files](#directory-listing--backup-files)
- [Source Code & Config Exposure](#source-code--config-exposure)
- [Secrets in Client-Side Code](#secrets-in-client-side-code)
- [Metadata & Fingerprinting](#metadata--fingerprinting)
- [Error-Based Enumeration](#error-based-enumeration)

Related: [api-security.md](api-security.md) (excessive data exposure), [jwt-security.md](jwt-security.md) (token disclosure), [file-security.md](file-security.md) (path-based reads), [cloud-security.md](cloud-security.md) (storage exposure), [../methodologies/web-application-testing.md](../methodologies/web-application-testing.md).

Information disclosure is an *enabler* class: individual leaks are often Low, but they arm chains (auth bypass, targeted exploitation, credential attacks). Report the concrete artifact, its sensitivity, and the chain it enables — never inflate "server header present" into a finding, and never download/refute real secrets beyond the minimal proof a program permits (redact, stop, notify).

---

### Verbose Errors & Stack Traces

**Technical explanation.** Error responses include stack traces, SQL fragments, internal paths/hostnames, framework versions, or query parameters that aid attackers in mapping the application for targeted exploitation.

**Root cause.** Debug/error verbosity in production; unhandled exceptions bubbling to clients (CWE-209, OWASP A05:2021).

**Common vulnerable patterns.**
- Framework debug pages in production (Django/Flask debug, Rails dev errors, ASP.NET detailed errors, PHP display_errors).
- SQL errors echoed: table/column names in `?id='` SQLi probes (also an injection indicator — see injection.md).
- 500 bodies with absolute file paths, line numbers, internal hostnames/IPs.
- API errors returning raw exception messages / serialized objects.

**Where to look for it.** Malformed inputs (wrong types, missing fields), nonexistent routes/IDs, oversized payloads, HEAD/OPTIONS anomalies — anywhere an unhandled path triggers a 500.

**Reconnaissance indicators.**
- 500 with trace/path/version content; differential error detail between valid/invalid inputs.
- `Server`/`X-Powered-By` + trace together give a precise stack fingerprint.

**Detection methodology.**
1. Trigger errors with malformed *own* requests (type errors, missing required fields, invalid IDs you own/created or clearly synthetic).
2. Capture full bodies/headers; inventory leaked classes: paths, versions, SQL, hostnames, config fragments.
3. Check whether the leak is consistent (exception handler) or endpoint-specific.

**Safe testing methodology.** Own inputs only. Do not induce errors that dump other users' data (e.g., triggering errors on real objects). If an error body incidentally contains secrets/other users' data: stop, redact, notify per program rules — do not harvest further.

**HTTP examples.**

```http
GET /api/products/abc HTTP/1.1
Host: shop.example.com
```

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json

{"error":"ValueError: invalid literal at /srv/app/products/views.py line 42 ... SELECT * FROM products WHERE id = abc (PostgreSQL 15.2)"}
```

**Relevant parameters and endpoints.** Any endpoint accepting typed input; error pages (404/500 handlers); API validation paths.

**Authentication and authorization considerations.** Unauthenticated error detail is worse (anyone can fingerprint). Note auth required for the trigger.

**Common false positives.**
- Generic errors (`{"error":"internal"}`) with request IDs only — intended.
- Deliberately public version info with no exploitable detail — rate Informational.
- Developer-mode errors only on staging denied production credentials — verify environment.

**Validation procedure.**
1. Reproducible trigger on own request. 2) Leaked elements inventoried. 3) Control: valid request returns clean response.

**Security impact.** Reconnaissance acceleration: targeted injection payloads, path knowledge for traversal/LFI, version-specific exploitation.

**Severity assessment.** Informational–Low standalone typically; Medium when leaks include SQL/schema/config fragments materially enabling another flaw (state the chain explicitly rather than inflating the leak alone).

**Remediation.** Generic client errors with correlation IDs; detailed logs server-side only; disable debug modes in prod; centralized exception handling/filtering at the edge.

**Professional report example.**
> **Title:** Verbose 500 errors disclose stack traces, SQL, and file paths
> **Severity:** Low (CWE-209, OWASP A05:2021) · **Asset:** shop.example.com
> **Summary:** Malformed product IDs return unhandled exceptions containing Python tracebacks, absolute paths, and the executed SQL fragment (own test requests).
> **Steps:** Request with synthetic non-numeric ID; response attached (redacted). Valid requests return clean JSON (control).
> **Impact:** Fingerprinting and SQL-structure disclosure aiding targeted injection/traversal work.
> **Remediation:** Centralized generic error handling; logs server-side; disable debug in production.

---

### Debug Endpoints & Verbose Modes

**Technical explanation.** Administrative/debug interfaces are reachable in production: profiler/toolbars (`__debug__`, `/_profiler`, `debugpy`), health/info actuator-style endpoints leaking environment/config, swagger/docs exposing internal APIs, and `?debug=true` modes expanding verbosity or data.

**Root cause.** Debug tooling deployed to prod; missing guards separating internal diagnostics from public surface (CWE-489 / CWE-200, OWASP A05:2021).

**Common vulnerable patterns.**
- Spring Boot Actuator `/actuator/env|heapdump|configprops` exposed (heapdump class = credential/memory disclosure — minimal proof only per program).
- Django Debug Toolbar / Flask debugger endpoints.
- `/_internal`, `/debug`, `/metrics` (Prometheus) publicly reachable.
- Swagger/OpenAPI UI at `/api-docs` describing internal/admin operations not in public docs.

**Where to look for it.** Conventional paths (`/actuator`, `/debug`, `/profiler`, `/metrics`, `/swagger`, `/api-docs`, `/__debug__`), headers (`X-Debug`), query flags (`?debug=1`), JS bundles referencing diagnostic routes.

**Reconnaissance indicators.**
- Diagnostic paths respond 200 with tooling content; environment/config keys listed.
- Metrics endpoints expose internal service names/paths.

**Detection methodology.**
1. Probe conventional paths with plain GETs (own session/unauthenticated as appropriate); record status/content class.
2. For config/info endpoints: capture *keys/structure* — redact values; do not extract secrets at scale.
3. Heapdump-class endpoints: connection/status evidence only unless the program explicitly defines a tighter proof; never retain/dump a real heap dump to hunt secrets en masse.

**Safe testing methodology.** Read-only probes; minimal bodies. If sensitive material surfaces (keys, tokens, other users' data): stop, redact, notify. Do not use debug endpoints to pivot/execute (e.g., actuator restart/jolokia class) — presence + exposure proof suffices; exploitation needs explicit program permission.

**HTTP examples.**

```http
GET /actuator/env HTTP/1.1
Host: api.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"propertySources":[{"name":"systemEnvironment","properties":{"<keys listed; values redacted>": "..."}}]}
```

**Relevant parameters and endpoints.** `/actuator/*`, `/_profiler/*`, `/debug/*`, `/metrics`, `/swagger-ui`, `?debug=`, performance toolbars.

**Authentication and authorization considerations.** Unauthenticated reachability vs admin-only (even authenticated low-priv reachability is a finding if internal data leaks). Document the guard state precisely.

**Common false positives.**
- Endpoints return 401/403/404 in prod (properly gated) — probe result is the evidence.
- Health-only `/actuator/health` with status OK (intended, minimal).
- Public API docs matching the intended public API (rate by internal-surface content, if any).

**Validation procedure.**
1. Conventional-path probe results tabulated (status + content class). 2) Sensitivity classified with redactions. 3) Controls: gated sibling endpoints behave correctly.

**Security impact.** Config/secret disclosure, internal topology mapping, execution footholds (assessed unless demonstrated under permission).

**Severity assessment.** Medium–High for env/config exposure; Critical only with program-authorized demonstration of credential extraction/exploitation — default to exposure-class claims. Health-only = Informational/none.

**Remediation.** Remove/gate debug tooling in prod (separate admin port/network, mTLS/IP allowlist, auth); disable verbose query modes publicly; metrics authenticated or internal-only.

**Professional report example.**
> **Title:** Actuator environment endpoint publicly exposes configuration keys
> **Severity:** Medium (CWE-200, OWASP A05:2021) · **Asset:** api.example.com
> **Summary:** `GET /actuator/env` returns property sources unauthenticated. Keys/structure are shown redacted; no secret values are reproduced. No exploitation attempted.
> **Steps:** Probe results for `/actuator/health` (200, minimal) vs `/actuator/env` (200, config keys, redacted). Sibling admin endpoints return 401 (control).
> **Impact:** Configuration reconnaissance; if any listed keys hold live secrets, credential exposure follows — recommend immediate review/rotation of flagged keys.
> **Remediation:** Auth/network-gate actuator; expose health only publicly.

---

### Directory Listing & Backup Files

**Technical explanation.** Web servers list directory contents when index files are absent, and leftover backup/editor artifacts (`.bak`, `~`, `.swp`, `.orig`, `.zip` archives, `config.php.bak`, `.git/`) remain web-accessible, disclosing structure and sometimes full source/secrets.

**Root cause.** Server autoindex enabled; deployment hygiene failures leaving artifacts (CWE-548 / CWE-359, OWASP A05:2021).

**Common vulnerable patterns.**
- `GET /uploads/` returns an HTML listing of stored files.
- `/backup.zip`, `/src.zip`, `/app.tar.gz` downloadable.
- `/.git/config`, `/.git/HEAD` accessible (repo reconstruction class — proof by presence/structure only, never reconstruct real repos to extract secrets beyond program-permitted minimal proof).
- Editor backups: `index.php~`, `.index.php.swp`, `config.bak` served as text.

**Where to look for it.** Upload/static roots, root web path artifacts, conventional backup names, directory URLs without trailing index.

**Reconnaissance indicators.**
- Listing pages ("Index of /..."), predictable artifact URLs returning 200 with file content types.

**Detection methodology.**
1. Probe directory roots (own/known public paths from app behavior) for listings.
2. Try conventional artifact filenames with GETs; classify content by headers/first bytes only.
3. For `.git` presence: fetch only structural files (`HEAD`, `config` redacted) to prove exposure — do not clone/reconstruct real repositories unless the program explicitly defines that proof (and even then, minimal).

**Safe testing methodology.** GET probes only; do not download large archives/repos to mine secrets. If artifact content contains credentials/real data: stop, redact, notify, recommend rotation. Listing of *your own uploads dir* still proves the misconfiguration.

**HTTP examples.**

```http
GET /uploads/ HTTP/1.1
Host: app.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: text/html

<h1>Index of /uploads/</h1><a href="canary.png">canary.png</a> ...
```

```http
GET /.git/HEAD HTTP/1.1
Host: app.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: text/plain

ref: refs/heads/main
```

**Relevant parameters and endpoints.** Directory URLs, `/backup*`, `/*.bak`, `/*~`, `/.git/*`, `/uploads/`, static roots.

**Authentication and authorization considerations.** Unauthenticated reachability is the norm for these artifacts. Note if listings expose other users' uploaded filenames (metadata leak) — do not fetch others' files to prove it.

**Common false positives.**
- Listing disabled; custom 403/404 for directories.
- Artifact names return uniform 404 (probe several conventions before concluding).
- `.git` blocked at edge (test the actual host, including subpaths/hostnames).

**Validation procedure.**
1. Listing/artifact 200s captured (small excerpts, redacted). 2) Controls: index-protected dirs behave correctly. 3) Impact classified (structure only vs source/secrets presence — by inspection of minimal excerpts).

**Security impact.** Structure/source disclosure, secret exposure, upload inventory for chaining.

**Severity assessment.** Low for empty/public-only listings; Medium for source/backup exposure; High–Critical only where secrets/credentials are demonstrably present (minimal, redacted proof per program).

**Remediation.** Disable autoindex; remove artifacts from webroots (CI hygiene); deny dotfiles/backup patterns at edge; serve uploads via controllers with authz where private.

**Professional report example.**
> **Title:** Directory listing enabled on `/uploads/` exposes all stored filenames
> **Severity:** Low (CWE-548, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** `GET /uploads/` returns a server listing including other test uploads' filenames. No private files were downloaded.
> **Steps:** Listing captured; index-protected sibling dir returns 403 (control).
> **Impact:** Upload inventory disclosure aids targeted guessing/chaining.
> **Remediation:** Disable autoindex; deny listing; controller-mediated downloads for private files.

---

### Source Code & Config Exposure

**Technical explanation.** Application source code, framework config, environment files, or build artifacts are downloadable: `.env`, `config.*`, `settings.py`, `web.config`, `composer.json` + lock with vendor paths, source maps revealing original sources, or sibling/static misconfigurations serving `../` application trees.

**Root cause.** Webroot overlap with application tree; static-file handlers serving dotfiles/app dirs; debug/static misconfigurations (CWE-200 / CWE-359, OWASP A05:2021).

**Common vulnerable patterns.**
- `GET /.env` returns KEY=VALUE pairs (DB URLs, signing keys).
- `/static/../config/settings.py` traversal-adjacent static serving (cross-link file-security).
- JavaScript source maps (`app.js.map`) disclosing full client source incl. internal comments/endpoints (see also Secrets in Client-Side Code).
- `web.config`, `config.php`, `settings.json` directly requested successfully.

**Where to look for it.** Root paths, static handlers, conventional filenames (`.env`, `config*`, `settings*`, `*.map` beside bundles), misconfigured `../` from static roots (canary-confined per file-security rules).

**Reconnaissance indicators.**
- Conventional config filenames return 200 text; bundle-adjacent `.map` files exist.

**Detection methodology.**
1. GET conventional config paths; classify by content type/first lines.
2. Check bundle source maps presence; note what class of source they reveal (endpoints/comments) without republishing secrets beyond minimal redacted proof.
3. Static-root traversal only to *canary* placements (per file-security safe-testing) — never to read real `.env` beyond the minimal presence proof the program permits (headers/keys-redacted), and never to use disclosed credentials.

**Safe testing methodology.** Minimal excerpts only. Discovered live credentials: do not test/use them, redact, notify immediately per program rules, recommend rotation. Source maps are usually safe to cite structurally.

**HTTP examples.**

```http
GET /.env HTTP/1.1
Host: app.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: text/plain

DB_HOST=... 
APP_KEY=<redacted>
...
```

(Report shows redacted presence proof; values never reproduced/used.)

**Relevant parameters and endpoints.** `/.env`, `/config*`, `/settings*`, `/*.map`, `/static/*` traversal-surface.

**Authentication and authorization considerations.** Typically unauthenticated. The exposure bypasses application auth entirely — that is the point.

**Common false positives.**
- Edge denies dotfiles/config names (403/404 uniform) — verify across paths/casing/encodings the server honors.
- `.env.example` template only (placeholders) — classify correctly.
- Source map served for a deliberately open-source client with no internal material.

**Validation procedure.**
1. Presence + content class proven minimally (redacted). 2) Sensitivity classified (keys present? live-looking?). 3) Controls: correctly-denied siblings.

**Security impact.** Credential compromise (live keys), full source-assisted exploitation, infra mapping.

**Severity assessment.** High–Critical with live secrets (minimal proof); Medium for source-only disclosure enabling targeted bugs; Low for templates/public source.

**Remediation.** Keep secrets/app trees outside webroot; deny dotfiles/config patterns at edge; strip source maps in prod (or gate them); rotate any exposed live credentials; audit static handlers.

**Professional report example.**
> **Title:** `.env` file web-accessible disclosing live configuration keys (redacted)
> **Severity:** Critical (CWE-200, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** `GET /.env` returns environment variables unauthenticated. Key names/structure are documented redacted; no values were used or reproduced. Immediate rotation of flagged keys is recommended — treat as compromised.
> **Steps:** Minimal GET with headers/excerpt class attached (redacted). Denied-path controls noted.
> **Impact:** Database/signing credential exposure enables full compromise chains.
> **Remediation:** Move env outside webroot; edge-deny dotfiles; rotate all exposed secrets; audit access logs.

---

### Secrets in Client-Side Code

**Technical explanation.** JavaScript bundles, mobile apps, desktop clients, and source maps embed material that must never be client-side: fallback signing keys, admin/basic-auth credentials, cloud storage keys with write scope, internal API endpoints/tokens, or feature-flag secrets. Items like public API identifiers (publishable keys) are by-design exceptions — classify by *authority the secret grants*.

**Root cause.** Secrets shipped to untrusted clients; symmetric keys in bundles; over-privileged client credentials (CWE-798 / CWE-200, OWASP A05:2021 / API2:2023 for API keys).

**Common vulnerable patterns.**
- `aws_secret`, signing HMAC keys, JWT HS256 secrets in JS/mobile binaries.
- Hardcoded `admin:` basic credentials or bypass headers/keys checked client-side *and honored* server-side.
- Cloud keys (storage/Firebase) with write/delete on production buckets.
- Internal endpoints + auth headers baked into bundles.

**Where to look for it.** Main JS bundles + chunks + source maps, mobile APK/IPA (own-obtained), desktop apps, public repos tied to the deployment, error messages echoing keys.

**Reconnaissance indicators.**
- High-entropy strings with key-like names (`secret`, `private`, `signing`, `aws_`) in client artifacts (own-obtained copies).
- Client-side checks whose bypass the server also honors (note carefully — usually Info unless server honors the client credential).

**Detection methodology.**
1. Obtain client artifacts through normal product use (your downloads).
2. Inventory candidate secrets by name/context; classify authority: public identifier vs credential vs signing key.
3. Safe authority test: only against *your own test resources* (e.g., a listener/own test bucket object) or by documented scope — never wield a found production key against production data. Presence + scoped-authority analysis usually suffices; usage proof only as the program permits.

**Safe testing methodology.** Redact in reports. Never use leaked credentials against real data/accounts. For cloud keys: at most prove scope metadata against your own test object if program permits explicitly; default to presence+scope-class reporting with notification for rotation.

**HTTP examples.**

```javascript
// illustrative bundle fragment (redacted in real reports)
const CONFIG = {
  apiBase: "https://api.example.com",
  signingSecret: "<redacted>",
  internalAdminKey: "<redacted>"
};
```

```http
# authority probe (only where program permits, own test resource)
GET /api/internal/status HTTP/1.1
Host: api.example.com
X-Internal-Key: <redacted>
```

**Relevant parameters and endpoints.** Bundles/maps/mobile binaries; keys: `*_secret`, `*_key`, `signing`, `private_key`, cloud credentials; internal endpoints referenced.

**Authentication and authorization considerations.** Distinguish app-identity (often public) from user/admin credentials from signing/cloud keys. Server-honored embedded credentials = authentication bypass class (rate accordingly, ownaccounts only).

**Common false positives.**
- Publishable/client-id keys designed public (no authority alone).
- Revoked/rotated/example secrets in archived bundles (check liveness only via safe own-resource probes where permitted — usually document class instead).
- Secrets only in source maps of an open-source client by design.

**Validation procedure.**
1. Artifact + location cited (redacted). 2) Authority class reasoned (what does possession grant?). 3) Minimal safe scope proof only if permitted. 4) Rotation recommendation explicit.

**Security impact.** Full API/cloud compromise potential depending on key authority.

**Severity assessment.** Critical for signing/admin/cloud-write keys live in prod clients; High for internal-only credentials honored by prod APIs; Informational for true public identifiers.

**Remediation.** Remove secrets from clients (short-lived tokens issued per user, server-side signing); scope cloud keys minimally (per-user prefixes, no delete); rotate exposed material; add bundle secret-scanning to CI.

**Professional report example.**
> **Title:** Live signing secret embedded in production web bundle
> **Severity:** Critical (CWE-798, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** The main JS bundle (own download) contains a signing secret used to authenticate API requests (location/function cited, value redacted). The secret was not used against production data.
> **Steps:** Bundle inventory; server code/docs showing secret's authority class; rotation requested.
> **Impact:** Anyone can forge signed requests as the client; depending on checks, impersonation/bypass chains follow.
> **Remediation:** Remove secret; server-side signing with per-user short-lived tokens; rotate; CI secret scanning.

---

### Metadata & Fingerprinting

**Technical explanation.** Low-grade disclosures that fingerprint the stack for targeted exploitation: `Server`/`X-Powered-By` version headers, error-page footers (“Powered by …”), cookie attributes revealing frameworks, TLS/cert details, generator meta tags, OPTIONS responses, `Allow` headers. Rarely findings alone — valuable as recon context and occasionally as hardening reports programs accept.

**Root cause.** Defaults left enabled; banner verbosity (CWE-200, OWASP A05:2021).

**Common vulnerable patterns.**
- `Server: nginx/1.18.0`, `X-Powered-By: PHP/7.4.3`, `Express` headers.
- Generator tags, default error pages with versions, framework-versioned asset paths.
- Stack-revealing cookie names/patterns, verbose TLS/cipher presentation (usually out of scope as findings).

**Where to look for it.** Response headers on every host, error pages, HTML meta/comments, asset URLs.

**Reconnaissance indicators.**
- Versioned banners consistent across hosts; footers naming CMS/framework versions.

**Detection methodology.**
1. Collect headers/meta across hosts/paths (own requests).
2. Correlate versions with known-vulnerable ranges only as *assessment context* — do not claim exploitable CVE presence from a banner alone (patch levels differ).
3. Note where banners aid an already-proven flaw's exploitation.

**Safe testing methodology.** Passive collection from own requests. No version-exploit probing beyond in-scope, program-permitted checks on known issues.

**HTTP examples.**

```http
HTTP/1.1 200 OK
Server: Apache/2.4.49 (Unix)
X-Powered-By: PHP/7.4.3
```

**Relevant parameters and endpoints.** Headers globally; error pages; `OPTIONS` responses.

**Authentication and authorization considerations.** Unaffected; metadata is pre-auth recon.

**Common false positives.**
- Deliberately generic/false banners (record as-is; do not over-index).
- Version present but patched (banner ≫ patch state) — never equate.

**Validation procedure.** Header/meta captures tabulated; claimed relevance tied to a concrete chain or rated Informational/hardening.

**Security impact.** Targeted exploitation efficiency; occasionally version-specific exposure.

**Severity assessment.** Informational standalone in most programs; support other findings as context. Submit alone only where the program accepts hardening reports.

**Remediation.** Suppress/ genericize banners (`ServerTokens Prod`, remove `X-Powered-By`, custom error pages); keep patching regardless (banners are not the control).

**Professional report example.** (Only if program accepts hardening reports.)
> **Title:** Version banners disclose full stack fingerprint
> **Severity:** Informational (CWE-200, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** Responses disclose exact server/PHP versions (captured). No version-specific exploitation was tested.
> **Impact:** Aids targeted vulnerability research against this deployment.
> **Remediation:** Suppress version banners; retain patching discipline.

---

### Error-Based Enumeration

**Technical explanation.** Differential errors/timing reveal account/resource existence: login/reset flows (“user not found” vs “wrong password”), registration (“already exists”), verbose validation distinguishing ID formats/existence, and timing side channels in comparisons.

**Root cause.** Distinct responses for existent vs non-existent identifiers; non-constant-time checks (CWE-204 / CWE-209, OWASP A05:2021; auth-adjacent).

**Common vulnerable patterns.**
- Login: unknown user → “account not found”; known user → “invalid password.”
- Password reset request: exists → “email sent”; not exists → “no such account.”
- Registration: taken → specific error (some enumeration is inherent/UX-accepted — assess per program/docs).
- User-ID endpoints: existent → 403 (exists, forbidden), nonexistent → 404 with different body/timing.

**Where to look for it.** Login, reset, registration, invite, lookup-by-email/id endpoints; any existence oracle.

**Reconnaissance indicators.**
- Message/status/length/timing differences partitioned cleanly by existence (own accounts as the existent class).

**Detection methodology.**
1. Controls: one existent identifier *you own*, one clearly non-existent synthetic identifier (per program rules: fake domains).
2. Compare status/body/length/timing over repeated samples; characterize the oracle precisely.
3. Check rate limiting on the oracle (interaction with api-security rate limits).

**Safe testing methodology.** Your own account + synthetic nonexistent identifiers only. Never enumerate real user bases to prove scope. Timing claims need samples and honest jitter reporting.

**HTTP examples.**

```http
POST /api/auth/login HTTP/1.1
Host: app.example.com
Content-Type: application/json

{"email":"own-test@example.com","password":"wrong-but-own"}
```

```http
HTTP/1.1 401 OK
{"error":"Invalid password"}

# vs synthetic nonexistent:
HTTP/1.1 401 OK
{"error":"Account not found"}
```

**Relevant parameters and endpoints.** `email`/`username` on login/reset/register; `id` existence oracles; invite/lookup endpoints.

**Authentication and authorization considerations.** Pre-auth oracles are the concern. Post-auth ID oracles usually fold into BOLA assessments (existence vs data) — keep the claim precise.

**Common false positives.**
- Uniform responses (modern correct behavior) — verify across flows (reset often differs when login doesn't).
- Registration “already registered” required for UX and accepted by program policy — check policy before reporting.
- Timing differences within jitter (samples required).

**Validation procedure.**
1. Own-existent vs synthetic-nonexistent pair, repeated. 2) Differential isolated (status/body/timing stats). 3) Rate-limit state noted. 4) No real-user enumeration at any point.

**Security impact.** Targeted phishing/credential attacks, user-base mapping, chaining with stuffing (see authentication.md).

**Severity assessment.** Low–Medium; Medium when combined with unthrottled credential attacks or sensitive-population mapping (admin existence). Informational where program accepts the UX tradeoff.

**Remediation.** Uniform generic responses (“if an account exists…”); constant-time-ish handling; rate-limit + monitor oracle endpoints; CAPTCHA/step-up on lookups where feasible.

**Professional report example.**
> **Title:** Login endpoint enumerates accounts via distinct errors
> **Severity:** Medium (CWE-204, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** Login returns “Account not found” for synthetic nonexistent emails and “Invalid password” for the researcher's own existent test account (repeated samples attached). No real accounts were probed.
> **Steps:** Paired own/synthetic requests; status/body comparison; rate-limit notes.
> **Impact:** Pre-auth user-base enumeration enabling targeted credential attacks.
> **Remediation:** Uniform generic login errors; throttling; monitoring.
