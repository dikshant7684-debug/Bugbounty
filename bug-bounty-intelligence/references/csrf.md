# CSRF, Clickjacking, CORS & WebSocket Hijacking

## Contents

- [CSRF (Cross-Site Request Forgery)](#csrf-cross-site-request-forgery)
- [Login CSRF](#login-csrf)
- [CSRF Token Bypass](#csrf-token-bypass)
- [Clickjacking](#clickjacking)
- [CORS Misconfiguration](#cors-misconfiguration)
- [WebSocket Hijacking (CSWSH)](#websocket-hijacking-cswsh)

Related: [authentication.md](authentication.md) for session handling, [api-security.md](api-security.md) when APIs rely on cookies, [../methodologies/web-application-testing.md](../methodologies/web-application-testing.md) for the general procedure.

These flaws exploit the ambient authority of the browser: cookies, basic auth, IP allowlists, and TLS client certs are attached automatically. The attacker site makes the victim's browser issue a request the server trusts as the victim's.

---

### CSRF (Cross-Site Request Forgery)

**Technical explanation.** A state-changing request is authenticated solely by ambient credentials (cookies) with no unguessable per-request value, no Origin/Referer/Sec-Fetch validation, and no custom-header requirement. An attacker page (auto-submit form, fetch with credentials, simple request) causes the victim's browser to send the request to the target with the victim's cookies attached.

**Root cause.** Missing anti-CSRF mechanism on cookie-authenticated state-changing endpoints (CWE-352, OWASP A01:2021). Modern mitigations are `SameSite=Lax/Strict`, synchronizer tokens, custom headers, and Origin checks — absence of all of them is the flaw.

**Common vulnerable patterns.**

```html
<!-- attacker page -->
<form action="https://app.example.com/api/settings/email" method="POST">
  <input name="email" value="attacker@example.com">
</form>
<script>document.forms[0].submit()</script>
```

Works when: session cookie is `SameSite=None` (or unset on old stacks), no CSRF token required, and POST accepts form encoding.

**Where to look for it.** Every cookie-authenticated state-changing endpoint: settings/email/password change, profile update, payment method add, admin actions, `POST/PUT/DELETE` APIs accepting form-encoded bodies. Also check GET-based state changes (worse).

**Reconnaissance indicators.**
- No CSRF token field in forms; `SameSite` absent or `None` without `Secure` justification.
- State change succeeds with `Content-Type: application/x-www-form-urlencoded` and no custom header.
- No `Origin`/`Referer` validation (request succeeds with foreign/absent Origin).

**Detection methodology.**
1. Perform the action legitimately; capture request (method, encoding, cookies, headers).
2. Replay cross-site style: form-encoded POST without any token header, from a test page on a different origin (your own local test server), in your own logged-in browser.
3. Check the `SameSite` attribute and test with `Origin: https://evil.example.com` header (via test page — browsers forbid spoofing Origin; the test page *is* the foreign origin).

**Safe testing methodology.** Only against your own test accounts. Point forged actions at canary values on your own account (change *your* email to a second address you control, then revert). Never forge actions on real users. Capturing your own session-change without token + successful cross-origin form submit is sufficient proof; do not chain to account takeover of others. Check program rules — some exclude POST-only CSRF due to SameSite defaults; demonstrate actual browser behavior, do not assume.

**HTTP examples.**

```http
POST /api/settings/email HTTP/1.1
Host: app.example.com
Cookie: session=<own-session>
Content-Type: application/x-www-form-urlencoded
Origin: https://test-attacker.example.com

email=canary-attacker@example.com
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"email":"canary-attacker@example.com"}
```

In a real browser the Origin is the attacker test page's origin; cookies attach only if SameSite permits — record the `Set-Cookie` attributes.

**Relevant parameters and endpoints.** All state-changing cookie-auth endpoints; forms lacking hidden token inputs; `/settings`, `/profile`, `/admin/*`, API `POST/PUT/PATCH/DELETE` with cookie auth.

**Authentication and authorization considerations.** CSRF needs a victim browser with an active session. Note session lifetime and whether re-authentication is required for the action (re-auth greatly reduces impact). API bearer-token auth is generally CSRF-immune since tokens are not ambient — verify the API truly ignores cookies.

**Common false positives.**
- `SameSite=Strict/Lax` correctly blocks cross-site POST cookie attachment in modern browsers (note Lax exceptions for top-level GET — state-changing GETs remain exposed).
- Required custom header (`X-Requested-With`, `Authorization` bearer) makes simple requests impossible.
- Synchronizer token present and validated (test token omission/foreign token — see CSRF Token Bypass).
- Content-Type enforced as `application/json` with preflight — modern browsers block credentialed cross-origin JSON without CORS approval; test preflight behavior rather than assuming.

**Validation procedure.**
1. Baseline legitimate request succeeds.
2. Cross-origin form submit from test page in own browser changes own-account canary value.
3. Control: without session cookie, same request fails; with token-required endpoint, omission fails (for token'd endpoints) — showing the vulnerable endpoint lacks the control.
4. Revert canary change; record `Set-Cookie` SameSite attributes.

**Security impact.** Actions as victim: email/password change (→account takeover chains), settings/payment changes, admin actions, data modification/deletion.

**Severity assessment.** Medium–High for sensitive actions (email/password/payment/admin); Low–Medium for low-impact preference changes. Raise when combined with login CSRF or SameSite=None on auth cookies. Lower when re-authentication or token is required for that action.

**Remediation.** Synchronizer token (per-session/per-request, validated server-side) or custom-header requirement on all cookie-authenticated mutations; enforce `SameSite=Lax` (or `Strict` where feasible) on session cookies; validate `Origin`/`Sec-Fetch-Site` as defense-in-depth; never perform state changes on GET.

**Professional report example.**
> **Title:** CSRF on account email change allows takeover chain
> **Severity:** High (CWE-352, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** Email change accepts cross-site form POSTs with no token; session cookie is `SameSite=None`. A forged request changes the victim's email to an attacker address.
> **Steps:** 1) Log in as test user. 2) Visit researcher test page (different origin) that auto-submits the form with canary email. 3) Own account email changed (screenshot); reverted after. Cookie attributes attached.
> **Impact:** Email change enables password-reset takeover.
> **Remediation:** Add synchronizer tokens; SameSite=Lax minimum; require current-password re-auth for email change.

---

### Login CSRF

**Technical explanation.** The login endpoint itself lacks CSRF protection, so an attacker can log the victim's browser into the *attacker's* account. The victim then enters sensitive data (payment details, private uploads, messages) into an account the attacker controls.

**Root cause.** Same as CSRF (CWE-352) at the authentication endpoint; often compounded by not rotating the session after login or by accepting credentials via cross-site POST.

**Common vulnerable patterns.**
- Login form with no token, `POST` accepted cross-site.
- Session not rotated / pre-session cookie reused post-login.
- OAuth/SAML callback state fixation (related — see authentication.md).

**Where to look for it.** `/login`, SSO/OAuth initiations, mobile-web login endpoints, locale/language login variants.

**Reconnaissance indicators.**
- Login POST succeeds cross-origin with attacker credentials in your browser.
- Pre-login session cookie identical to post-login cookie.

**Detection methodology.**
1. Host a test cross-origin form posting *your second test account's* credentials.
2. Submit from your browser; check whether you are now authenticated as account B.
3. Check session rotation across the login boundary.

**Safe testing methodology.** Only your own two test accounts. Never log a real user's browser into an attacker account. Stop at demonstrating session-as-B; then log out and restore.

**HTTP examples.**

```http
POST /login HTTP/1.1
Host: app.example.com
Content-Type: application/x-www-form-urlencoded
Origin: https://test-attacker.example.com

username=attacker-test@example.com&password=<attacker-test-password>
```

```http
HTTP/1.1 302 Found
Set-Cookie: session=<new-or-same-value>; Path=/; HttpOnly
Location: /dashboard
```

**Relevant parameters and endpoints.** `username`/`email`, `password` on `/login`; pre-auth cookie names; OAuth `state` handling.

**Authentication and authorization considerations.** Core harm is victim data entered into attacker account; severity depends on sensitive features (payments, documents, billing). Combined with session non-rotation, also enables session fixation.

**Common false positives.**
- Login requires CSRF token / custom header / SameSite-protected pre-session handling that blocks cross-site submit.
- Post-login interstitial warns of account switch — unusual; verify behavior.

**Validation procedure.**
1. Start logged out. 2) Cross-origin submit test-account-B credentials. 3) Confirm authenticated as B. 4) Note cookie rotation (or absence). 5) Log out, restore.

**Security impact.** Victim operates in attacker-controlled account; entered payment/PII data exposed to attacker; confusion-based fraud.

**Severity assessment.** Medium typically; High when the app handles payments/documents or session fixation coexists.

**Remediation.** CSRF token on login (or strict SameSite on pre-session cookie + Origin validation), rotate session ID on authentication, warn on account switch.

**Professional report example.**
> **Title:** Login CSRF logs victim into attacker-controlled account
> **Severity:** Medium (CWE-352, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** Login accepts cross-site POSTs; visiting an attacker page authenticates the victim as the attacker's test account, and the session ID is not rotated.
> **Steps:** 1) Logged-out browser. 2) Auto-submitting test form with attacker-test credentials. 3) Dashboard shows attacker-test account; session cookie unchanged across login (attached).
> **Impact:** Victim-entered data lands in attacker account.
> **Remediation:** Token/Origin checks on login; rotate session on auth.

---

### CSRF Token Bypass

**Technical explanation.** A token exists but validation is flawed: missing/empty token accepted, token not tied to session (reusable across accounts), token leaked/fetchable cross-origin, token validated only on some methods/paths, or validation compares loosely (prefix, case, null coercion).

**Root cause.** Incorrect anti-CSRF implementation (CWE-352 / CWE-863-adjacent, OWASP A01:2021). The control is present in forms but not enforced server-side on every route/method.

**Common vulnerable patterns.**
- `if (formToken) validate(formToken)` — omitting the parameter skips validation.
- Empty-token acceptance when both submitted and session tokens are empty (e.g., sessions without a token ever set, or API clients).
- Token from account A accepted for account B (not session-bound).
- Token check on `POST` form route but not on the JSON API equivalent / `PUT` variant.
- Referer/Origin checks with substring matching (`evil-example.com`).

**Where to look for it.** Endpoints that *do* show tokens in HTML — test the enforcement, not the presence. Look for token-named fields (`csrf_token`, `_token`, `authenticity_token`, `__RequestVerificationToken`, `X-CSRF-Token` header).

**Reconnaissance indicators.**
- Token field present in UI but API accepts requests without it (curl test).
- Token value identical across sessions/accounts, or empty in some flows.
- Separate HTML site (token'd) vs JSON API (untoken'd) hitting same handler.

**Detection methodology.**
1. Baseline: legitimate request with valid token succeeds.
2. Negative tests (own account): omit token; empty token; token from account B; garbage token; token via wrong header/param name; alternate method/content-type.
3. Cross-origin form test without token in browser (SameSite permitting).

**Safe testing methodology.** Own accounts only; canary values; revert. Token-theft variants (leaking a token via unrelated flaw) need their own proof — do not assert without evidence.

**HTTP examples.**

```http
POST /api/settings/email HTTP/1.1
Host: app.example.com
Cookie: session=<own-session>
Content-Type: application/json

{"email":"canary2@example.com"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"email":"canary2@example.com"}
```

Succeeds with *no token at all* despite the web UI sending `X-CSRF-Token` — enforcement gap proven.

**Relevant parameters and endpoints.** `csrf_token`, `_token`, `X-CSRF-Token`, `X-XSRF-TOKEN`; all mutating routes including API versions and alternate verbs.

**Authentication and authorization considerations.** Bypass severity = CSRF severity of the underlying action. A token bypass on email change is High; on a cosmetic preference, Low.

**Common false positives.**
- API auth is bearer-token based (CSRF-immune) and the "missing token" API success is expected — verify cookies are ignored by sending a request with a *bogus* cookie and valid bearer vs valid cookie and no bearer.
- Token omission returns success but no state actually changed (idempotent no-op) — verify side effect with canary.
- Framework auto-validates by session cookie presence + custom header (double-submit) — test header omission cross-origin in a real browser; curl-only tests overstate exploitability when SameSite/custom-header requirements exist.

**Validation procedure.**
1. Show UI sends token. 2) Show server accepts mutation without/with foreign token (canary change). 3) Cross-origin browser proof if claiming web CSRF. 4) Revert.

**Security impact.** Full CSRF on the affected actions as victim.

**Severity assessment.** Match underlying action: Medium–High typically.

**Remediation.** Validate a session-bound, unguessable token (or custom header + SameSite) on *every* state-changing route/method/content-type via middleware; reject missing tokens; rotate on auth events.

**Professional report example.**
> **Title:** CSRF token not enforced on JSON settings API (UI enforces it)
> **Severity:** High (CWE-352, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** The web UI sends `X-CSRF-Token`, but the JSON endpoint mutates email with no token and `SameSite=None` cookie, allowing cross-site forged changes.
> **Steps:** 1) Capture legitimate request showing header. 2) Replay without header → canary email changed. 3) Cross-origin test-page submit in browser → changed; reverted.
> **Impact:** Forged email change → takeover chain.
> **Remediation:** Enforce token validation in API middleware for all mutations.

---

### Clickjacking

**Technical explanation.** The app can be framed by a malicious page because it sends no (or weak) `X-Frame-Options` / CSP `frame-ancestors` protections. An attacker overlays the framed app with decoy UI so the victim's clicks perform unintended actions in the real app.

**Root cause.** Missing frame-ancestors/XFO headers on sensitive pages (CWE-1021, OWASP A01:2021). Note: framing alone is the primitive; demonstrated unintended action is the impact.

**Common vulnerable patterns.**

```http
HTTP/1.1 200 OK
Content-Type: text/html
<!-- no X-Frame-Options, no CSP frame-ancestors -->
```

- Sensitive action pages (delete account, transfer, approve) framable.
- `X-Frame-Options: ALLOW-FROM`/`ALLOWALL` legacy values; CSP `frame-ancestors` with `*` or `'self'`-only-intended but wildcarded.
- Login pages framable → credential phishing overlays / login clickjacking variants.

**Where to look for it.** Authenticated action pages, admin panels, payment/cancellation flows, OAuth consent screens (framing consent is especially serious — check program policy).

**Reconnaissance indicators.**
- Responses lack both `X-Frame-Options` and CSP `frame-ancestors` (check the actual action page, not just homepage).
- Page frames cleanly in a test iframe on another origin.

**Detection methodology.**
1. Fetch target page headers (action pages specifically).
2. Frame it in your own test page at another origin; verify rendering (not blocked) in a browser.
3. Demonstrate a plausible click-redirection on your own test account (e.g., decoy button positioned over the real destructive button; click changes canary state).

**Safe testing methodology.** Own accounts. Demonstrate with harmless canary actions (toggle a test setting) — do not actually delete real/test-production data beyond your own throwaway objects. Some programs rate header-only clickjacking Informational without a demonstrated action; always pair framing with an action proof where possible.

**HTTP examples.**

```http
GET /settings HTTP/1.1
Host: app.example.com
Cookie: session=<own-session>
```

```http
HTTP/1.1 200 OK
Content-Type: text/html

<!doctype html>...settings page... (no XFO / frame-ancestors)
```

Test harness page (your origin):

```html
<iframe src="https://app.example.com/settings" style="opacity:0.2;position:absolute;..."></iframe>
<button>Continue</button>
```

**Relevant parameters and endpoints.** Sensitive GET pages that host forms/actions; consent/admin pages.

**Authentication and authorization considerations.** Victim must be logged in. Pages requiring re-auth/password confirmation are less clickjackable in practice — note mitigations honestly.

**Common false positives.**
- `X-Frame-Options: DENY/SAMEORIGIN` or CSP `frame-ancestors 'self'`/`none` on the sensitive page (check every relevant page — homepage protection ≠ settings protection).
- Page frames but the action requires a popup/confirmation the overlay cannot drive — impact limited; state it accurately.
- Modern `SameSite=Strict` session cookie prevents the framed page from being authenticated at all (still check headers; defense may be incidental).

**Validation procedure.**
1. Headers absent on sensitive page. 2) Cross-origin framing renders authenticated page. 3) Overlay drives a canary action. 4) Revert.

**Security impact.** Unintended actions as victim (delete/transfer/approve), consent manipulation, credential-field trickery on framable login pages.

**Severity assessment.** Low–Medium commonly; Medium–High when it drives destructive/financial/admin actions without confirmation. Header-only with no action proof is often Informational.

**Remediation.** `Content-Security-Policy: frame-ancestors 'none'` (or explicit self/partner list) and/or `X-Frame-Options: DENY` on sensitive pages; sensitive actions require confirmation/re-auth.

**Professional report example.**
> **Title:** Clickjacking of account-deletion flow (no frame protections)
> **Severity:** Medium (CWE-1021, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** `/settings/delete` sends no XFO/frame-ancestors and frames cross-origin while authenticated; an overlay aligns a decoy button over the real delete confirmation.
> **Steps:** 1) Headers captured. 2) Researcher test page frames the flow; click on decoy reaches confirmation (own test account, aborted before final delete / canary object used). Video attached.
> **Impact:** Victim clicks can be redirected into destructive actions.
> **Remediation:** frame-ancestors 'none' + XFO DENY on sensitive pages; confirm destructive actions server-side.

---

### CORS Misconfiguration

**Technical explanation.** The API reflects arbitrary `Origin` (or uses `Access-Control-Allow-Origin: *` with credentials) and allows credentialed cross-origin reads. Malicious JS on any origin, running in victim's browser, can *read* responses to authenticated API calls — worse than CSRF because confidentiality is lost too.

**Root cause.** Incorrect CORS policy (CWE-942 / CWE-639-adjacent, OWASP A01:2021): origin reflection, wildcard + credentials, null-origin allowance, or regex/substring allowlist bypasses (`https://example.com.evil.com`, `https://evil-example.com`).

**Common vulnerable patterns.**
- `Access-Control-Allow-Origin: <reflected request Origin>` + `Access-Control-Allow-Credentials: true`.
- Allowlist regex flaws: `^https://.*\.example\.com` matching `https://x.example.com.evil.com`? (check anchoring), substring `contains('example.com')`.
- `Origin: null` (sandboxed iframe/file) reflected with credentials.
- Preflight caches masking issues — test fresh.

**Where to look for it.** JSON APIs authenticated by cookies (or IP-bound); `/api/*` reflected headers; mobile/web hybrid endpoints. Bearer-token APIs are CORS-impacted mainly for token exfiltration scenarios (attacker needs the token — different bug).

**Reconnaissance indicators.**
- Response echoes arbitrary Origin verbatim with `Allow-Credentials: true`.
- `Vary: Origin` present (reflection intended) with no allowlist validation.

**Detection methodology.**
1. Send requests with test Origins (`https://evil.example.com`, `https://yourtest.example.org`, `null`) to an authenticated endpoint with your cookie; observe reflected ACAO + credentials flag.
2. From a test page on a foreign origin in your browser, `fetch(url, {credentials:'include'})` to your own account's data endpoint; confirm response readable by JS.
3. Test look-alike origins against suspected allowlists with origins you control (subdomain registrable/accessible to you only — never claim an origin you cannot actually host).

**Safe testing methodology.** Read only your own test account's data via the test page. Never read other users' data. Capturing your own profile JSON via foreign-origin JS proves the read primitive; stop there.

**HTTP examples.**

```http
GET /api/me HTTP/1.1
Host: api.example.com
Cookie: session=<own-session>
Origin: https://evil.example.com
```

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://evil.example.com
Access-Control-Allow-Credentials: true
Content-Type: application/json

{"id":1001,"email":"canary@example.com"}
```

**Relevant parameters and endpoints.** `Origin` header; all cookie/IP-auth JSON endpoints; preflight `OPTIONS` handling.

**Authentication and authorization considerations.** Requires ambient auth (cookies / IP). If the API requires `Authorization: Bearer` that JS on evil origin cannot obtain, CORS reflection alone loses most impact — verify which endpoints accept cookies as sufficient.

**Common false positives.**
- Reflection with `Allow-Credentials: false` and public data only.
- Origin echoed only for allowlisted origins; arbitrary origins get no ACAO (browser blocks reads) — test, don't grep.
- Data readable cross-origin is intentionally public.

**Validation procedure.**
1. Foreign Origin reflected + credentials true on authenticated endpoint.
2. Browser proof: foreign-origin JS reads own-account response.
3. Control: no-Origin / garbage-origin request shows intended policy (or its absence).

**Security impact.** Cross-origin read of victim's authenticated API data (PII, tokens in responses, account data) and credentialed state changes with readable results — often account-takeover-enabling when tokens/secrets are in API responses.

**Severity assessment.** High when credentialed reflection exposes authenticated (especially admin/PII/token-bearing) endpoints; Medium for low-sensitivity data; Informational when data is public by design.

**Remediation.** Static allowlist of exact trusted origins (no reflection); never combine wildcard/reflection with credentials; `Vary: Origin`; keep credentialed CORS off endpoints that do not need it. Prefer bearer tokens not ambiently attached where architecture allows.

**Professional report example.**
> **Title:** Credentialed CORS origin reflection exposes authenticated API
> **Severity:** High (CWE-942, OWASP A01:2021) · **Asset:** api.example.com
> **Summary:** `/api/me` reflects any Origin with `Access-Control-Allow-Credentials: true`; JS on any website can read the logged-in user's API responses.
> **Steps:** 1) Request with foreign Origin shows reflection (attached). 2) Researcher test page fetches `/api/me` with credentials in own browser and displays own profile JSON. No other users' data accessed.
> **Impact:** Cross-origin read of authenticated data for any visited site.
> **Remediation:** Exact-origin allowlist; drop reflection; Vary: Origin.

---

### WebSocket Hijacking (CSWSH)

**Technical explanation.** A WebSocket handshake is a GET upgraded to WS; browsers attach cookies. If the server authenticates the handshake by cookie but performs no Origin check (and no token), any website can open a WS to the app *as the victim* and exchange messages — full read/write channel hijack, unlike CSRF's blind write.

**Root cause.** Missing Origin validation / CSRF-equivalent token on WS handshake (CWE-1385 / CWE-352, OWASP A01:2021). CORS does not apply to WebSockets — Origin checking is the server's job.

**Common vulnerable patterns.**

```javascript
// attacker page (any origin)
const ws = new WebSocket('wss://app.example.com/ws');
ws.onmessage = e => exfiltrateToAttacker(e.data); // victim-authenticated channel
ws.send('{"action":"delete","id":123}');
```

**Where to look for it.** `wss://` endpoints: chat, notifications, trading, collab editors, admin live feeds. Check handshake auth method (cookie vs token-in-subprotocol/query).

**Reconnaissance indicators.**
- Handshake accepts cookies from any Origin (101 Switching Protocols with foreign Origin header).
- No `Origin` validation; sometimes no token at all — ticket-in-query patterns done wrong (see false positives).

**Detection methodology.**
1. Handshake from your browser test page at a foreign origin with your session cookie; note 101 + channel usability.
2. curl/ws client with foreign `Origin: https://evil.example.com` and your cookie; check acceptance (browser test is authoritative preflight-wise — WS has no preflight).
3. Send/receive a harmless message on your own account channel (e.g., ping/own presence).

**Safe testing methodology.** Own accounts/sessions. Harmless messages only; do not issue state-changing commands beyond canary actions on your own account. Never connect with another user's credentials. Note: some programs exclude CSWSH when messages contain no sensitive data/actions — demonstrate read/write impact on the actual channel.

**HTTP examples.**

```http
GET /ws HTTP/1.1
Host: app.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
Cookie: session=<own-session>
Origin: https://evil.example.com
```

```http
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
```

**Relevant parameters and endpoints.** `Origin` on handshake; `/ws`, `/socket`, `/realtime`, `/collab`; auth via `Cookie`, `Sec-WebSocket-Protocol`, or `?ticket=` query.

**Authentication and authorization considerations.** Cookie-auth handshake + no Origin check = hijackable. Token-auth (short-lived ticket bound to session/origin, not ambient) is the fix pattern — verify tickets are single-use/bound rather than long-lived bearer-in-URL.

**Common false positives.**
- Server validates Origin against allowlist (foreign-origin handshake rejected).
- Handshake requires a non-ambient token the attacker page cannot obtain (per-connection ticket fetched via CORS-protected API).
- Channel is purely public broadcast with no per-user data/actions.

**Validation procedure.**
1. Foreign-origin browser connection established as own user.
2. Harmless message round-trip shown.
3. Control: request without cookie/token rejected; legit same-origin connection works.

**Security impact.** Full-duplex authenticated channel abuse: read victim's realtime data, issue actions as victim.

**Severity assessment.** Medium–High depending on channel contents/actions; High when admin/financial channels are hijackable.

**Remediation.** Validate `Origin` exactly on handshake; prefer short-lived per-connection tickets bound to the session (fetched via authenticated API) over cookie-only handshake auth; re-authenticate/re-check on sensitive messages; apply authorization per message, not just at connect.

**Professional report example.**
> **Title:** WebSocket handshake accepts any Origin with session cookie (CSWSH)
> **Severity:** High (CWE-1385, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** `wss://app.example.com/ws` authenticates by cookie with no Origin check; any website can open a socket as the victim and exchange messages.
> **Steps:** 1) From researcher test page (foreign origin) open WS in own logged-in browser — 101 established. 2) Harmless ping/own-data message round-trip captured. Control: unauthenticated handshake rejected.
> **Impact:** Cross-origin authenticated read/write channel.
> **Remediation:** Exact Origin allowlist on handshake; per-connection tickets bound to session.
