# Advanced Vulnerabilities

## Contents

- [Web Cache Poisoning](#web-cache-poisoning)
- [Web Cache Deception](#web-cache-deception)
- [Prototype Pollution](#prototype-pollution)
- [HTTP Request Smuggling / Desync](#http-request-smuggling--desync)
- [ReDoS (Regex Denial of Service) & Algorithmic Complexity](#redos-regex-denial-of-service--algorithmic-complexity)
- [Open Redirection & Redirect Chains](#open-redirection--redirect-chains)
- [Email Header / SMTP Injection](#email-header--smtp-injection)
- [HTTP/2 & Protocol-Level Issues](#http2--protocol-level-issues)

Related: [injection.md](injection.md) (CRLF/header injection mechanics), [xss.md](xss.md) (cache-poisoned XSS chains), [api-security.md](api-security.md) (error handling), [file-security.md](file-security.md) (parser differentials), [../methodologies/web-application-testing.md](../methodologies/web-application-testing.md).

Advanced findings share a theme: component disagreement — cache vs origin, validator vs parser, frontend vs backend, regex vs engine. Proof is always minimal and self-scoped: poison only your own cached copy paths where possible, never degrade shared cache for real users beyond a single canary object, never actually desync production traffic beyond harmless canary requests, and never send algorithmic-complexity payloads at volumes that impact availability.

---

### Web Cache Poisoning

**Technical explanation.** The attacker influences a cache key or an unkeyed input (header, path variant) so a malicious response is stored and served to subsequent victims. Classic vectors: unkeyed `X-Forwarded-Host`/`X-Forwarded-Scheme`/forwarded headers reflected into responses on cacheable pages; fat GET params; request smuggling-adjacent key confusion. The poisoned resource then delivers XSS/redirects/phishing to everyone hitting that cache.

**Root cause.** Cache keys that omit inputs the origin reflects/uses (CWE-524-adjacent, OWASP A05:2021). Correct behavior: anything varying the response must be in the key (`Vary`, keyed headers) or excluded from reflection.

**Common vulnerable patterns.**
- Origin reflects `X-Forwarded-Host` into absolute URLs/scripts while CDN key ignores that header.
- `X-Original-URL`/`X-Rewrite-URL` honored by origin (also an auth-bypass vector — see authorization.md) and cacheable.
- Fat GET parameters reflected but not keyed.
- Cacheable 200 pages reflecting arbitrary headers/query values into HTML.

**Where to look for it.** CDN-fronted apps (response headers: `cf-cache-status`, `x-cache`, `age`), cacheable pages (don't cache authenticated pages — check `Cache-Control`), reflected header values in page source.

**Reconnaissance indicators.**
- Reflections of forwarded headers in HTML/links; cacheable responses (`200` + cache headers) with reflected input; `Vary` missing where reflection varies.

**Detection methodology.**
1. Baseline: fetch target with cache-busting unique query; note cache status headers and reflection points.
2. Send canary values in suspect unkeyed inputs (a unique forwarded-host token pointing at *your* canary domain, never a real phishing domain — a token domain you control).
3. Re-fetch the *same URL without* the canary input: if the cached response contains your canary reflection, poisoning is proven.

**Safe testing methodology.** Canary tokens on domains you control; a single poisoned URL that pollutes one cache path — coordinate with the program: poisoning shared caches affects real users who fetch that path. Prefer obscure cache-busted paths the app itself generates (e.g., your own draft/preview URL) where the primitive still demonstrates. Immediately report with the poisoned URL so the program can purge. Never poison high-traffic canonical pages. Stop at proof; purge assistance offered in report.

**HTTP examples.**

```http
GET /landing?utm_content=canary-9f3a HTTP/1.1
Host: app.example.com
X-Forwarded-Host: canary.yourdomain.example
```

```http
HTTP/1.1 200 OK
cf-cache-status: MISS
Content-Type: text/html

<script src="https://canary.yourdomain.example/assets/app.js"></script>
```

Subsequent plain fetch of `/landing?utm_content=canary-9f3a` (or the canonical path) returns the CDN-cached poisoned HTML (`HIT`) containing the canary host — proof attached.

**Relevant parameters and endpoints.** Forwarded headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`), fat GET params; cacheable landing/product pages.

**Authentication and authorization considerations.** Cache poisoning typically targets unauthenticated cacheable pages. Note whether authenticated pages are (wrongly) cacheable — that escalates to cache deception (next subtype) and data exposure.

**Common false positives.**
- Header reflected but response uncacheable (`no-store`, auth-required) — no persistence, no poisoning.
- CDN keys the header correctly (each variant its own cache entry — canary fetch without header is clean).
- Reflection encodes/validates the host strictly (allowlist).

**Validation procedure.**
1. Clean baseline (cache headers, no reflection). 2) Poison request with canary → reflection in origin response. 3) Clean re-fetch → poisoned cache HIT. 4) Second control path unaffected. 5) Report poisoned URL for purge.

**Security impact.** Stored XSS/phishing for all cache users at that URL; redirect hijacking; cache-mediated credential phishing.

**Severity assessment.** High when poisoned pages are high-traffic or script-injecting; Medium for limited paths. Purge/coordination note required. Programs often want immediate disclosure channel use.

**Remediation.** Key caches on every input that varies responses; never reflect unvalidated forwarded headers; strict host allowlists for absolute URL generation; `Cache-Control: private/no-store` on anything personalized; cache-key audits after origin changes.

**Professional report example.**
> **Title:** Cache poisoning via unkeyed `X-Forwarded-Host` on landing page
> **Severity:** High (CWE-524, OWASP A05:2021) · **Asset:** app.example.com (CDN-fronted)
> **Summary:** The origin builds script URLs from `X-Forwarded-Host`; the CDN cache key ignores that header. A canary forwarded-host value was reflected in the origin response and then served from cache to a headerless follow-up request (canary domain = researcher's).
> **Steps:** 1) Baseline clean fetch. 2) Canary-header request → origin reflection. 3) Headerless re-fetch → cache HIT containing canary host. Poisoned URL: `/landing…` — please purge. No other paths touched.
> **Impact:** Cached script-source control → XSS/phishing for cache users.
> **Remediation:** Key or drop forwarded headers; validate hosts; purge affected cache paths.

---

### Web Cache Deception

**Technical explanation.** Inverse of poisoning: an authenticated user's personalized response is cached and later served to others. The attacker requests a path variant the origin treats as the sensitive page (extensions like `.css`, `/../` tricks, `;` params, trailing-path confusion) while the cache keys/stores it as a static asset — then fetches it unauthenticated and receives the victim's cached page with tokens/PII.

**Root cause.** Cache path normalization disagreement between CDN and origin; caching authenticated responses (CWE-524, OWASP A05:2021).

**Common vulnerable patterns.**
- `GET /account.css` or `/account;.css` while logged in returns account page; CDN caches by path as static; unauthenticated fetch replays it.
- `/settings` + `?x=.js` variants; encoded slashes/dots normalizing differently at edge vs origin.
- `Cache-Control: public`/missing on authenticated pages.

**Where to look for it.** Authenticated pages behind CDN: check cache headers on sensitive GETs; test path-variant normalization between edge and origin (your own account's pages only).

**Reconnaissance indicators.**
- Authenticated pages cacheable (`public`, `s-maxage`, or CDN `HIT` for authenticated content); path normalization quirks (case, dots, semicolons behaving differently).

**Detection methodology.**
1. As own account, fetch a sensitive page; record cache headers/status.
2. Fetch path variants (extension suffixes, `;` params, encoded separators) as own account; find one returning the sensitive page *and* cacheable.
3. Fetch the same variant unauthenticated (fresh session): victim-content-in-cache = proof. Use only your own account's data page — the "victim" is you.

**Safe testing methodology.** Your own accounts/data only. The cache entry created contains *your* test data — purge/report the path. Never trigger deception on real users' sessions (can't — browsers are yours) and never fetch variants to harvest cached real-user content: if an unauthenticated fetch returns unexpected real-looking data, stop, redact, notify immediately.

**HTTP examples.**

```http
GET /account;.css HTTP/1.1   # own authenticated session
Host: app.example.com
Cookie: session=<own-session>
```

```http
HTTP/1.1 200 OK
cf-cache-status: MISS
Cache-Control: public, max-age=3600

... own account page with own email/csrf token (redacted) ...
```

```http
GET /account;.css HTTP/1.1   # no cookies, fresh session
Host: app.example.com
```

```http
HTTP/1.1 200 OK
cf-cache-status: HIT
... same own-account content served unauthenticated ...
```

**Relevant parameters and endpoints.** Authenticated pages (`/account`, `/settings`, `/dashboard`), path-normalization variants (`.css/.js/.png`, `;`, `%2e`, `//`, trailing `/`).

**Authentication and authorization considerations.** The control is `Cache-Control: private, no-store` on authenticated responses plus edge/origin normalization parity. Note cookie `Domain`/account data sensitivity in cached body (tokens = worse).

**Common false positives.**
- Variant returns 404/login redirect (normalization parity holds).
- Authenticated responses `private/no-store` and CDN honors it (unauth fetch = fresh login page).
- Cached content contains no sensitive data (generic shell) — rate by content.

**Validation procedure.**
1. Authenticated variant → sensitive own-page + cacheable proof. 2) Unauthenticated re-fetch → HIT with own data. 3) Canonical path controls: unauthenticated canonical fetch properly redirects. 4) Report path for purge.

**Security impact.** Unauthenticated disclosure of cached authenticated pages — PII, CSRF tokens, account data for whoever's page was cached.

**Severity assessment.** High–Critical when tokens/PII in cached bodies (especially if real users' pages are being cached in prod right now — your own-account proof demonstrates the mechanism). Purge coordination required.

**Remediation.** `private, no-store` on all authenticated responses; CDN bypass rules for authenticated paths; strict path normalization parity (reject/normalize variants at edge); never cache by extension-based assumptions.

**Professional report example.**
> **Title:** Cache deception: `/account;.css` caches authenticated page for unauthenticated reuse
> **Severity:** High (CWE-524, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** The path variant returned the researcher's own account page with cacheable headers and CDN MISS; a headerless/cookieless re-fetch received a cache HIT with the researcher's own data (redacted). Canonical `/account` unauthenticated correctly redirects (control).
> **Steps:** Variant requests + cache-status captures attached; cache path reported for purge. Only the researcher's own account data was involved.
> **Impact:** Authenticated pages can be cached and replayed to unauthenticated parties.
> **Remediation:** `no-store` on authenticated responses; normalization parity; purging; CDN auth-bypass rules.

---

### Prototype Pollution

**Technical explanation.** JavaScript (Node.js server-side, or client via deep-merge libraries) merges attacker-controlled keys recursively into objects; a key-path like `__proto__`, `constructor.prototype` walks to `Object.prototype`, letting the attacker *add/modify properties on every object* — bypassing option-based security checks (auth flags, sandbox escapes, SSRF guards), or planting values later code trusts.

**Root cause.** Unsafe recursive merge/clone with attacker keys, especially `Object.assign`/lodash-merge-class patterns on JSON bodies (CWE-1321, OWASP A08:2021-adjacent).

**Common vulnerable patterns.**
```javascript
// vulnerable shapes
_.merge({}, userInput);            // __proto__ keys pollute
Object.assign(defaults, req.body); // __proto__ in body
JSON.parse + recursive extend(config, parsed)
```
- Deep-merge of request JSON into config/options objects.
- Client-side: `$.extend(true, {}, location.hashParams)` merges feeding later sinks.

**Where to look for it.** APIs accepting nested JSON merged into server objects (settings, feature config, template options); client apps using merge utilities on URL/state data (check bundles for `merge`/`extend` with user data).

**Reconnaissance indicators.**
- Nested JSON accepted and merged (response reflects merged options on own objects); lodash/merge utilities in bundles; settings endpoints accepting arbitrary keys.

**Detection methodology.**
1. Baseline: own-object settings update with benign nested keys; note what's merged/persisted.
2. Pollution probe on own objects: include `__proto__` marker property with a canary value; check whether subsequent requests/objects exhibit the polluted default (e.g., a marker flag appearing in own responses, or behavior change in your own session).
3. Client-side: load page with crafted hash/query in own browser and observe polluted behavior (canary property effect), per xss.md lab rules.

**Safe testing methodology.** Own accounts/objects/browsers. Pollution persists server-side process-wide — a canary `__proto__` marker could affect other users' requests until restart: use canary property *names* and values that are inert (e.g., `pollutionCanary123: "x"`), coordinate/purge by reporting immediately, and prefer demonstrable-but-benign behavioral proof (your own session shows the marker) over options that alter security behavior for others. Never pollute flags that change auth for real sessions. Programs vary — some require lab/codebase proof; static merge-path + own-object persistence may be the ceiling. Obey it.

**HTTP examples.**

```http
PATCH /api/users/me/settings HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"prefs":{"__proto__":{"pollutionCanary9f3a":"present"}}}
```

```http
HTTP/1.1 200 OK

# subsequent own GET shows the canary property materialized on objects that never set it,
# or a documented gadget behavior changes — process-level pollution proven on own requests
```

Client-side variant: crafted `#`/`?` params merged in bundle code — own-browser observation.

**Relevant parameters and endpoints.** Nested JSON bodies on settings/config/profile endpoints; URL hash/query params feeding merges in clients.

**Authentication and authorization considerations.** Impact = whatever checks read polluted defaults (isAdmin-style options, template/SSRF guards). Prove the *gadget* on own account (e.g., own session gains a flag that changes own-object behavior harmlessly) rather than claiming chained RCE without evidence.

**Common false positives.**
- Merge library patched (`__proto__` keys dropped — lodash ≥ current guards) — canary doesn't materialize.
- Shallow assignment of validated DTOs (no recursion into prototypes).
- Pollution occurs but no security-relevant gadget exists (codebase-dependent; report as hardening with static evidence, rate low).

**Validation procedure.**
1. Merge path cited (code/bundle) or black-box merge behavior shown. 2) Canary pollution effect on own requests, replicated. 3) Control: normal keys behave; prototype-clean endpoints unaffected. 4) Immediate report for process restart/purge assessment.

**Security impact.** Authz/option bypasses, gadget-dependent RCE (template engines), DoS via corrupted defaults — evidence-scoped.

**Severity assessment.** Medium standalone with behavioral proof; High–Critical only with a demonstrated security gadget on own accounts. Static-only pattern evidence: Low–Medium (worded as assessed).

**Remediation.** Drop `__proto__`/`constructor`/`prototype` keys in merges; use `Object.create(null)` maps / schema-validated DTOs; patched merge libraries; freeze prototypes where feasible (`Object.freeze(Object.prototype)` in hardened runtimes); server-side option allowlists.

**Professional report example.**
> **Title:** Prototype pollution via settings merge (canary proof, own account)
> **Severity:** Medium–High assessed (CWE-1321, OWASP A08:2021) · **Asset:** api.example.com
> **Summary:** Settings JSON is deep-merged server-side. Sending `__proto__` canary key on the researcher's own account materialized the canary property on subsequent own responses, indicating `Object.prototype` pollution. Canary property/value were inert; no other accounts were touched — please restart/purge as needed.
> **Steps:** Merge-path evidence (bundle/code or black-box merge behavior); benign baseline; pollution requests + follow-up own GETs attached; controls.
> **Impact:** Polluted defaults can bypass option-based checks [gadget: describe/assessed].
> **Remediation:** Filter prototype keys; DTO allowlists; patched merge utilities.

---

### HTTP Request Smuggling / Desync

**Technical explanation.** Front-end (CDN/proxy/LB/WAF) and back-end disagree on request boundaries — `Content-Length` vs `Transfer-Encoding: chunked` parsing (CL.TE, TE.CL, TE obfuscations) — letting one request's tail become the next victim's request-prefix: cache poisoning, credential hijack, WAF bypass. Modern variants include HTTP/2 downgrade desyncs (h2.CL) and 0.CL issues with front-ends ignoring bodies on GET.

**Root cause.** Parser differentials between chained HTTP implementations (CWE-444, OWASP A05:2021).

**Common vulnerable patterns.**
- Front-end honors `Transfer-Encoding`, back-end honors `Content-Length` (or vice versa).
- Obfuscated TE headers (`Transfer-Encoding :`, tab/space variants, duplicate headers) accepted by one side only.
- HTTP/2 pseudo-header/body handling mismatches on downgrade to HTTP/1.1.

**Where to look for it.** Any fronted payment/auth surface (CDN → origin chain); error/timing behaviors differing by TE/CL construction.

**Reconnaissance indicators.**
- Timing/error differentials between CL-only, TE-only, and combined requests (labs have tooling; production testing is heavily restricted — see below).

**Detection methodology (lab-first).** Full desync testing uses timing-based detection tooling against production infra. **In bug bounty, this is usually restricted or banned** because probes can poison queues and affect real users. Accepted discipline:
1. Static/architecture assessment: identify front/back chain from headers; document version/config evidence where available.
2. If the program *explicitly permits* desync testing with defined tooling/timeouts: single, minimal timing probes (canary requests that cause a timing/error differential without leaving poisoned prefixes — self-smuggling tests where the "victim" is your own next request), executed per program instructions exactly.
3. Default: report as assessed from architecture + any permitted minimal evidence; never fire queue-poisoning payloads at shared production queues.

**Safe testing methodology.** There is no generally-safe production desync proof that touches shared connection pools. The ceiling without explicit permission: architecture evidence (front/back fingerprints), differential *error-only* behavior on your own connections, and conditional impact language. Never leave poisoned prefixes for the next user. If a probe accidentally desyncs a shared queue, notify immediately per program channels. Many programs categorically exclude request smuggling testing — check first; the absence of permission ends the inquiry.

**HTTP examples.** Conceptual shapes (do not execute against production without explicit permission):

```http
# CL.TE shape: front uses CL, back uses TE (or reverse)
POST / HTTP/1.1
Host: app.example.com
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

Evidence in permitted tests = timing differentials on self-owned subsequent requests, documented per tooling output redacted to the canary craft.

**Relevant parameters and endpoints.** Whole requests at edge paths; fronted surfaces (login/checkout APIs).

**Authentication and authorization considerations.** Desync impact (hijack/poisoning) is post-auth and cross-user — hence the extreme caution. Self-desync proofs (your request poisons your own next response) are the only acceptable dynamic evidence, and only under explicit permission.

**Common false positives.**
- Uniform CL/TE handling (front/back from same stack, normalized at edge — most modern CDNs normalize; differentials absent).
- Timing noise marketed as desync (repeat samples; cores: labs only).
- 0.CL on GETs where body is ignored by both sides consistently.

**Validation procedure.** Per program standard only. Default report = assessed (architecture + stack evidence), explicitly stating no production desync payloads were sent.

**Security impact.** Request hijacking, cache poisoning, WAF/auth bypass — among the most severe web classes when demonstrated.

**Severity assessment.** Critical when demonstrated under permission; High *assessed* with architecture evidence (worded conditionally). Never claim demonstrated desync without permitted proof.

**Remediation.** Single canonical parser at edge (reject ambiguous CL+TE), normalize/re-serialize requests between tiers, HTTP/2-to-1.1 downgrade hardening, patch front/backends, connection reuse only with strict framing.

**Professional report example.**
> **Title:** CL.TE desync posture between CDN front-end and origin (assessed; no production probes)
> **Severity:** High assessed (CWE-444, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** Response fingerprints identify [front-end] → [origin server] chaining. Per program rules no desync payloads were sent to production queues. [Version/config evidence] indicates [differential handling risk]. If the program permits a defined timing test in a window, the researcher can execute it under supervision.
> **Steps:** Header/fingerprint captures; stack identification; conditional impact analysis.
> **Impact:** If parsers disagree as assessed, queue desync enables poisoning/hijack.
> **Remediation:** Edge normalization/rejection of ambiguous framing; unified parsing; vendor patch review.

---

### ReDoS (Regex Denial of Service) & Algorithmic Complexity

**Technical explanation.** Catastrophic backtracking in regular expressions (or quadratic/cubic algorithms in parsers: XML/JSON nesting, compression bombs in controlled tests only) lets small attacker inputs pin CPU. Authentication/validation filters are classic targets (email validators, WAF patterns, input sanitizers running before auth).

**Root cause.** Evil regexes on untrusted input; unbounded algorithmic work per request (CWE-1333 / CWE-400, OWASP A04:2021).

**Common vulnerable patterns.**
- Nested quantifiers: `(a+)+$`, `(.*a)+$` on user-controlled strings without timeouts.
- Email/URL validators with exponential patterns run synchronously per request.
- Deeply nested JSON/XML structures causing stack/time blowups in parsers (test minimally; some programs require lab proof).

**Where to look for it.** Input validation endpoints (email, URL, slug), search/filter features, log/query parsers, WAF custom rules (assessed only).

**Reconnaissance indicators.**
- Response time superlinear in input length for crafted-but-small strings (own requests, tiny inputs).

**Detection methodology.**
1. Static (if code available): spot nested-quantifier patterns on untrusted fields.
2. Black-box, minimal: time benign inputs of growing length (own requests, small sizes), then a *single* modest crafted input; stop at clear superlinear behavior (seconds, not minutes). Never escalate to outage-scale inputs.
3. Confirm the regex runs server-side (timing on your request) vs client-side only (not a server finding).

**Safe testing methodology.** Tiny, bounded inputs; stop at first clear blowup; never send payloads sized to actually deny service. Many programs require static evidence + timing tables only. Compression bombs/zip bombs: generally do not test in production at all — report assessed (missing decompression limits) from behavior (small nested archive acceptance) only if the program permits even that.

**HTTP examples.**

```http
POST /api/validate-email HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"email":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaa!"}
```

Timing table (own requests): benign lengths linear; crafted near-miss input causes multi-second server CPU on a ~30-char string — repeated once for confirmation, then stopped.

**Relevant parameters and endpoints.** `email`, `url`, `slug`, `q` filter fields; validation utilities.

**Authentication and authorization considerations.** Pre-auth validators are worst (unauthenticated CPU). Note auth required honestly.

**Common false positives.**
- Regex with timeouts/engine protections (RE2-class linear engines, worker timeouts) — timing stays bounded.
- Client-side validation only (server timing unaffected).
- Slow responses from DB/network jitter — repeat samples, compare controls.

**Validation procedure.**
1. Static pattern (if available) or superlinear timing table with controls. 2) Repeat-confirm once. 3) Stop. Bounds stated in the report (input lengths/counts).

**Security impact.** CPU exhaustion → service degradation; auth-path delays.

**Severity assessment.** Medium typically (availability, pre-auth reach raises); High only with strong timing evidence on unauthenticated validators. Do not claim outage potential beyond measured behavior.

**Remediation.** Linear-time regex engines or safe-pattern rewrites; input length caps before validation; per-request CPU timeouts; async validation off the hot path; fuzz regexes in CI.

**Professional report example.**
> **Title:** Catastrophic-backtracking email validator (bounded timing proof)
> **Severity:** Medium (CWE-1333, OWASP A04:2021) · **Asset:** api.example.com
> **Summary:** The email-validation endpoint shows superlinear server time on a ~30-character crafted input (timing table attached, own requests, inputs <40 chars). Testing stopped at first clear blowup; no service impact beyond the single requests occurred.
> **Steps:** Benign-length controls; crafted single probes ×2; static pattern [if available].
> **Impact:** Unauthenticated CPU consumption per request.
> **Remediation:** Safe regex (linear engine), length caps pre-validation, timeouts.

---

### Open Redirection & Redirect Chains

**Technical explanation.** Parameters like `next`/`returnUrl`/`redirect_uri`/`url` direct the browser to attacker-chosen locations after an action (login, logout, payment return). Isolated open redirects are usually Low (phishing aid), but they become security findings when chained: OAuth `redirect_uri` fixation (polluting auth flows — see authentication.md), `javascript:` scheme execution on some stacks, or internal-URL SSRF-adjacent `fetch` variants (server-side redirects are SSRF — see ssrf.md). Distinguish *browser* redirects (this subtype) from server fetches.

**Root cause.** Unvalidated redirect targets, allowlist implemented via substring/prefix checks (`https://app.example.com.evil.com`, `//evil.com`, backslash confusion `\/evil.com`, scheme-relative and control-char variants) (CWE-601, OWASP A01:2021).

**Common vulnerable patterns.**
- `URL=/login?next=<input>` echoed into `Location` without validation.
- Prefix checks: `target.startswith('https://app.example.com')` passes `https://app.example.com.evil.com`.
- Protocol-relative `//evil.com`, `/\evil.com`, `https:evil.com` browser-normalization tricks.
- Post-payment/post-auth returns to arbitrary external URLs (trust transference phishing).

**Where to look for it.** Login/logout flows, OAuth callbacks (strict — see authentication.md), payment returns, link shorteners/interstitials, `?next=` params across the app.

**Reconnaissance indicators.**
- `Location:` reflecting parameter values; subdomain-prefix allowlist shapes.

**Detection methodology.**
1. Baseline legitimate relative redirects.
2. Probe variants pointing at *your canary domain* (and scheme-relative forms): does `Location` leave the app origin do your domain?
3. For OAuth `redirect_uri`: exact-match expectations — a variant that registers/chains is an auth finding (coordinate with authentication.md scope).

**Safe testing methodology.** Canary domains you control; redirects land on your harmless canary page. Never redirect real users. `javascript:`-scheme probes only in your own browser session (execution proof) if program permits; usually report the scheme-acceptance behavior from headers/own browser.

**HTTP examples.**

```http
GET /login?next=https://canary.yourdomain.example/landing HTTP/1.1
Host: app.example.com
```

```http
HTTP/1.1 302 Found
Location: https://canary.yourdomain.example/landing
```

Prefix-bypass variant: `next=https://app.example.com.evil-example.com/` accepted by a `startswith` check (own canary subdomain domain you control, registered for the test).

**Relevant parameters and endpoints.** `next`, `returnUrl`, `return_url`, `redirect`, `redirect_uri`, `url`, `dest`; `/login`, `/logout`, `/oauth/*`, payment return endpoints.

**Authentication and authorization considerations.** Post-auth redirects inherit session trust/phishing leverage. OAuth redirect_uri laxity is auth-critical (token/code leakage to attacker origins) — complexity above a cosmetic open redirect; separate evidence.

**Common false positives.**
- Targets restricted to relative paths / exact host allowlist (variants rejected or normalized in-app).
- Redirect happens but with interstitial warning (some programs accept; note UX).
- Parameter used only for *internal* path composition (no external reach).

**Validation procedure.**
1. Legit redirect baseline. 2) Canary external redirect proven (headers + browser landing). 3) Variant matrix (scheme-relative, prefix-bypass) with own domains. 4) OAuth variants: code/token destination observed on own test accounts only.

**Security impact.** Phishing under trusted domain, OAuth token/code leakage (auth variants), trust transference.

**Severity assessment.** Low for plain browser open redirect; Medium for post-auth/payment-return phishing surfaces; High–Critical for OAuth `redirect_uri` fixation leaking codes/tokens (per authentication.md evidence standards).

**Remediation.** Relative-path-only redirects or exact host allowlists (parse URL, compare host component exactly); reject scheme-relative/backslash/control variants; for OAuth, exact registered redirect URIs only.

**Professional report example.**
> **Title:** Open redirect on post-login `next` parameter (prefix-check bypass)
> **Severity:** Low (CWE-601, OWASP A01:2021) — Medium assessed for post-auth phishing · **Asset:** app.example.com
> **Summary:** `next` accepts external URLs; a prefix check is bypassed by `https://app.example.com.<canary-domain>` (researcher-owned). After own test login, the browser landed on the canary page (headers/video).
> **Steps:** Baseline internal redirect; canary external; prefix variant; controls (relative paths work).
> **Impact:** Trusted-domain phishing immediately post-login.
> **Remediation:** Parse-and-exact-host allowlist or relative-only targets; reject ambiguous forms.

---

### Email Header / SMTP Injection

**Technical explanation.** User input flows into email headers (To/Subject/From) or SMTP commands without stripping CR/LF, letting attackers add headers (`Bcc:` to third parties — spam relaying harms), alter recipients, or in legacy stacks inject SMTP commands. Modern libraries usually encode headers — the vulnerable shape is raw concatenation into header blocks or manual SMTP dialogue.

**Root cause.** CRLF in header-bound input (CWE-93 / CWE-113, OWASP A03:2021-adjacent; see injection.md CRLF mechanics).

**Common vulnerable patterns.**
- Contact forms building `Subject: <input>` by concatenation passed to raw mail APIs.
- `To:` fields accepting newline-separated extra recipients.
- Template variables inserted into headers without encoding (MIME header encoding done wrong: unfolding, encoded-words abuse).

**Where to look for it.** Contact/support forms, invite-by-email, notification preferences (display name → From header), password-reset mailers using user-set names.

**Reconnaissance indicators.**
- `%0d%0a` sequences in mail-bound fields accepted (test observable in resulting mail to *your own* inbox).

**Detection methodology.**
1. Trigger mail to your own test inbox via the feature (own account).
2. Submit canary header-injection attempts (your controlled additional header name with canary value) in name/subject fields.
3. Inspect received mail (your inbox) for the injected header/recipient behavior.

**Safe testing methodology.** Your inboxes/accounts only. Canary headers with unique names; never Bcc real third parties, never relay spam to anyone. Most proof stops at "injected header visible in mail delivered to me." SMTP command-injection execution probes: headers-only, own mail server view; no open-relay exercise.

**HTTP examples.**

```http
POST /contact HTTP/1.1
Host: app.example.com
Content-Type: application/x-www-form-urlencoded

name=Test%0d%0aX-Canary-9f3a:%20present&email=own-test@example.com&message=hello
```

Received mail (own inbox) contains the canary header — header-boundary broken.

**Relevant parameters and endpoints.** `name`, `subject`, `email`, `from_name`; `/contact`, invite endpoints, notification settings.

**Authentication and authorization considerations.** Usually unauthenticated contact flows (worse reach). Note whether SPF/DKIM signing would mitigate third-party delivery (signing covers From domain, not injected Bcc semantics in all stacks — assess honestly).

**Common false positives.**
- Library encodes/strips CR/LF (received mail shows literal/encoded text, no new header).
- Input validated to a strict charset (names with single-line constraints).
- Header injection lands in body only (context confusion).

**Validation procedure.**
1. Baseline clean mail to own inbox. 2) Canary injection visible as header in own received mail. 3) Control: same field without CRLF behaves normally.

**Security impact.** Spam/phishing relaying from trusted domain, recipient manipulation, reputational/IP blocklisting harm.

**Severity assessment.** Low–Medium; Medium+ if Bcc-to-arbitrary-recipient relaying is demonstrated *to your own controlled addresses only* (one canary recipient you own).

**Remediation.** Use mail libraries' header APIs (never concatenation); strip/encode CR/LF in all header-bound fields; validate addresses; sign mail (SPF/DKIM/DMARC) as backstop.

**Professional report example.**
> **Title:** CRLF injection into contact-form email headers
> **Severity:** Medium (CWE-93, OWASP A03:2021) · **Asset:** app.example.com
> **Summary:** The `name` field flows into the `Subject`/display-name header unsanitized. A canary CRLF sequence in the researcher's own submission produced an injected `X-Canary` header in mail delivered to the researcher's inbox (full headers attached).
> **Steps:** Baseline mail; canary submission; received-mail inspection; no third-party recipients involved.
> **Impact:** Header spoofing/recipient manipulation from a trusted sender domain.
> **Remediation:** Library header APIs with CR/LF stripping/encoding; strict field validation.

---

### HTTP/2 & Protocol-Level Issues

**Technical explanation.** Protocol translation layers introduce their own desync/DoS classes: HTTP/2 rapid-reset (CVE-2023-44487-class stream bursts — never exercised in production), CONTINUATION-flood (CVE-2024-27316-class), HTTP/2-to-1.1 downgrade header smuggling (pseudo-headers becoming real headers like `content-length` variants), and h2c upgrade surprises. In bounty work these are overwhelmingly *assessed* from fingerprints/versions; active protocol abuse is banned nearly everywhere.

**Root cause.** Unpatched HTTP/2 implementations; unsafe downgrade translation (CWE-444 / CWE-400, OWASP A05:2021).

**Common vulnerable patterns.**
- Server versions in known CVE ranges (banner/fingerprint evidence).
- Downgrade paths converting forbidden pseudo-headers into backend headers (auth-relevant: e.g., injected internal headers).
- h2c cleartext upgrade accepted unexpectedly.

**Where to look for it.** Edge/origin fingerprints (`Server`, HTTP/2 settings behavior, `:protocol` handling), version banners, program architecture disclosures.

**Reconnaissance indicators.**
- HTTP/2 enabled with identifiable server software/versions; downgrade behavior observable in *response headers* on own requests (e.g., pseudo-header echo tests at policy ceilings).

**Detection methodology.**
1. Fingerprint stack/versions passively (own requests).
2. Map versions to known advisories as assessment context.
3. Active protocol probes **only** if the program explicitly defines them (rare; typically lab-only). Rapid-reset/CONTINUATION floods are never sent in production — full stop.

**Safe testing methodology.** Passive fingerprints + version assessment. Any active h2 abuse testing belongs in labs or program-supervised windows. Report language distinguishes assessed version exposure from demonstrated behavior.

**HTTP examples.**

```http
PRI * HTTP/2.0

SM\r\n\r\n
SETTINGS ... (fingerprint/settings capture on own connection)
```

Evidence = settings/version captures + advisory mapping; no flood traffic.

**Relevant parameters and endpoints.** Protocol-level (whole connections); fronted hosts.

**Authentication and authorization considerations.** Downgrade header injection can forge internal headers (auth bypass class) — but needs the program's permitted proof standard; default to assessed.

**Common false positives.**
- Version banner old but backported/pinned (patch level ≠ banner) — word as assessed exposure.
- Front-end normalizes downgrades strictly (modern CDNs) — no injection path from headers.

**Validation procedure.** Fingerprints + advisory citations + conditional impact; controls = patched sibling stacks if observable.

**Security impact.** DoS classes (assessed), downgrade desync/header smuggling (assessed).

**Severity assessment.** Medium assessed for unpatched fingerprints with known DoS CVEs; higher only with program-authorized demonstration.

**Remediation.** Patch HTTP/2 implementations; rate-limit streams/requests; strict downgrade translation (drop pseudo-headers, don't synthesize); disable h2c where unintended.

**Professional report example.**
> **Title:** HTTP/2 stack fingerprints to versions with known rapid-reset advisories (assessed)
> **Severity:** Medium assessed (CWE-400, OWASP A05:2021) · **Asset:** app.example.com edge
> **Summary:** Fingerprints identify [server/version] in the CVE-2023-44487-affected range; no protocol-abuse traffic was sent (program rules). Mitigations observed: [stream limits headers/ behaviors, if any].
> **Steps:** Passive captures; advisory mapping; control hosts' fingerprints.
> **Impact:** If unpatched despite banners, stream-reset DoS exposure exists at the edge.
> **Remediation:** Upgrade/patch HTTP/2 stack; stream rate limits; verify mitigations.