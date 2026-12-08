# Cross-Site Scripting (XSS)

## Contents

- [Stored XSS](#stored-xss)
- [Reflected XSS](#reflected-xss)
- [DOM-Based XSS](#dom-based-xss)
- [Self-XSS](#self-xss)
- [Mutated XSS (mXSS)](#mutated-xss-mxss)
- [DOM Clobbering](#dom-clobbering)
- [postMessage XSS](#postmessage-xss)
- [XSS via File Upload / SVG](#xss-via-file-upload--svg)

Related: [file-security.md](file-security.md) for upload handling, [../methodologies/web-application-testing.md](../methodologies/web-application-testing.md) for the general procedure, and [../SKILL.md](../SKILL.md) authorization gate before any testing.

Cross-Site Scripting occurs when attacker-controlled input is executed as code in a victim's browser in the origin of the vulnerable application. The script runs with the victim's session and privileges. Proof is always a harmless execution marker on your own account/session — never exfiltrate another user's data, steal tokens, or persist payloads for real users.

---

### Stored XSS

**Technical explanation.** Attacker input is persisted server-side (database, file, profile, comment, ticket, product review) and later rendered to other users without proper output encoding. The payload executes in every victim's browser who views the stored content.

**Root cause.** Unsanitized interpolation into HTML (CWE-79, OWASP A03:2021). Input is stored raw and echoed in a context (HTML body, attribute, script, URL) without context-appropriate encoding, or rich-text sanitization is incomplete (allowlist bypass, re-serialization mutation).

**Common vulnerable patterns.**
- `element.innerHTML = userComment` or template `{{{comment}}}` (unescaped triple-brace).
- Rich-text editors sanitizing on save but re-rendering stored HTML raw in admin views.
- Profile fields (`display_name`, `bio`, `company`) rendered unescaped in dashboards.
- Ticket/comment systems where the *victim is support/admin* — higher impact.
- SVG/HTML file uploads served inline (see XSS via File Upload).

**Where to look for it.** Comments, reviews, forum posts, profile/bio fields, ticket bodies, chat messages, product names/descriptions, forum signatures, notification/email templates that include user content.

**Reconnaissance indicators.**
- Input reflected verbatim (including `<`, `>`, `"`) in the rendered page for another session.
- Content rendered for a *different role* than the author (user → admin support console).
- Sanitizer present on one view (public page) but not another (admin/exports/PDF).

**Detection methodology.**
1. Create the content on your own test account with a benign unique marker (e.g. `XSSTEST12345`).
2. View it as a second test account / different role and check whether markup is encoded (`&lt;`) or interpreted.
3. If interpreted, test a harmless execution proof (see safe testing) — context matters: HTML body, quoted attribute, unquoted attribute, `<script>`, JS string.

**Safe testing methodology.** Test only on self-owned accounts. Use a harmless proof: in HTML context `<svg onload=alert(1)>`-style execution proofs are standard *only if the program permits them* and only against your own session; otherwise use a unique marker + evidence of unencoded reflection in an executable context and stop. Prefer `alert('XSS')` equivalents the program accepts; never fetch cookies/tokens, never `fetch()` victim data, never leave payloads visible to real users — delete the test object after capturing evidence, or use a private/draft object only you can view if the impact claim permits. If the only viewer is yourself, it is Self-XSS — do not report it as stored.

**HTTP examples.**

```http
POST /api/comments HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-low-priv-token>
Content-Type: application/json

{"post_id":42,"body":"<svg onload=alert(1)>"}
```

```http
HTTP/1.1 201 Created
Content-Type: application/json

{"id":9001,"body":"<svg onload=alert(1)>"}
```

Viewing `/post/42` as a second test user executes the handler — capture screenshot/video in your own browser session only.

**Relevant parameters and endpoints.** `comment`, `body`, `review`, `bio`, `display_name`, `title`, `message`, `ticket_body`, `description`; endpoints `/comments`, `/reviews`, `/profile`, `/tickets`, `/posts`.

**Authentication and authorization considerations.** Demonstrate execution in a *different* session or higher-privilege role than the author. Author-only execution is self-XSS. Severity rises sharply when the realistic victim is an admin/support user.

**Common false positives.**
- Payload stored but encoded on render (`&lt;svg...` displayed as text).
- CSP blocks inline handlers *and* payload cannot execute — report only with a working bypass or context escape.
- Payload executes only in the author's own browser (self-XSS).
- Content rendered as plain text in the primary view but raw in an export the victim never opens in a browser — assess carefully.

**Validation procedure.**
1. Store payload on account A.
2. Load the containing page as account B (or admin test role) in a clean session; confirm execution.
3. Control: store encoded/plain text and confirm no execution; store marker-only and confirm normal rendering.
4. Delete test object; record IDs, timestamps, role of victim.

**Security impact.** Session/token theft (if tokens are JS-readable), actions as victim (CSRF-equivalent with victim context), admin compromise via support console, worm-like propagation, defacement, phishing within trusted origin.

**Severity assessment.** Medium–Critical. Critical/High when victim is admin/support or payload persists to many users or leads to account takeover. Lower when victim pool is tiny and CSP/escaping limits execution — but do not downgrade on CSP alone without testing bypasses in scope.

**Remediation.** Encode on output per context (HTML, attribute, JS, URL) using framework auto-escaping; never use raw/`{{{ }}}` rendering for user content. For rich text, sanitize server-side with a maintained allowlist sanitizer (e.g. DOMPurify-class policy server-side equivalent) and re-sanitize on render. Serve uploads with safe `Content-Type` / `Content-Disposition: attachment` (see file-security). Add CSP as defense-in-depth, not as the fix.

**Professional report example.**
> **Title:** Stored XSS in product reviews executes in administrator browser
> **Severity:** High (CWE-79, OWASP A03:2021) · **Asset:** shop.example.com
> **Summary:** A low-privilege user can store script in a review that executes when support staff open the moderation queue.
> **Steps:** 1) As test user A submit review containing the proof payload. 2) As test admin B open moderation queue. 3) Payload executes in B's session (screenshot attached). Control: plain-text review renders without execution.
> **Impact:** Script runs with moderator privileges; combined with available actions this risks account takeover/moderation abuse.
> **Remediation:** Contextual output encoding; sanitize rich text server-side; remove raw rendering in admin views.

---

### Reflected XSS

**Technical explanation.** Attacker-controlled input is immediately echoed in the HTTP response (search term, error message, redirect target) without encoding, executing when a victim visits a crafted link.

**Root cause.** Unsanitized interpolation into HTML/JS/URL response context (CWE-79, OWASP A03:2021), often in error pages, search results, or `?next=`/`?return=` reflections.

**Common vulnerable patterns.**
- `Results for <input>` echoed raw in HTML.
- Input placed inside `<script>var q = "<input>";</script>` without JS-string escaping.
- Input inside a quoted/unquoted attribute (`value="<input>"`, `<a href=<input>>`) enabling attribute breakout.
- JSON responses with `Content-Type: text/html` reflecting input.

**Where to look for it.** Search boxes, error/404 pages echoing path/query, "invalid parameter" messages, preview pages, redirect interstitials, API errors rendered into HTML pages.

**Reconnaissance indicators.**
- Unique marker reflected unencoded in response body.
- Reflection context is script or attribute (breakout easier).
- Reflects in a `text/html` response, not only JSON/`text/plain`.

**Detection methodology.**
1. Send a unique marker (`xssprobe9f3a`) and locate it in the response; note context: body, attribute, script, URL, header.
2. Determine context breakout characters (`"`, `'`, `<`, `` ` ``, `/`) with harmless markers.
3. Confirm execution as a fresh session loading the crafted URL (your own browser).

**Safe testing methodology.** Your own browser/session only. Harmless execution proof only; do not send crafted links to real users or third parties. Do not use payloads that phone home or exfiltrate. Stop at proof of execution in your own session.

**HTTP examples.**

```http
GET /search?q=%3Csvg%20onload%3Dalert(1)%3E HTTP/1.1
Host: app.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: text/html

<h1>Results for <svg onload=alert(1)></h1>
```

**Relevant parameters and endpoints.** `q`, `search`, `term`, `error`, `message`, `next`, `return_url`, `lang`, `name`; endpoints `/search`, `/404`-style error pages, `/redirect`.

**Authentication and authorization considerations.** Reflected XSS typically needs no auth. Note whether it reflects for unauthenticated victims and whether it executes in the app origin (cookies scoped to the domain are in reach).

**Common false positives.**
- Marker reflected but encoded (`&lt;`, `\u003c`, `\"` in JS string).
- Reflection in JSON / `text/plain` not rendered as HTML by browsers.
- WAF blocks execution but also blocks the request — a 403 alone is not a finding; find a context-appropriate bypass in scope or discard.

**Validation procedure.**
1. Control request with benign marker → encoded/normal echo.
2. Crafted URL in clean session → execution proof.
3. Repeat; record full URL (redact any real tokens).

**Security impact.** Victim session actions, phishing from trusted origin, token access where JS-readable, forced actions on link click.

**Severity assessment.** Medium–High typically; High when unauthenticated reflection executes for any visitor and the app uses JS-readable session tokens or sensitive actions lack CSRF tokens.

**Remediation.** Contextual encoding at the reflection point; validate input against an allowlist where the reflected value has a known shape (ids, enums, lang codes). Return JSON APIs as JSON with correct `Content-Type` and `X-Content-Type-Options: nosniff`.

**Professional report example.**
> **Title:** Reflected XSS in search results page
> **Severity:** Medium (CWE-79, OWASP A03:2021) · **Asset:** app.example.com
> **Summary:** The `q` parameter is echoed unencoded in HTML; a crafted link executes script in the victim's browser.
> **Steps:** 1) Visit crafted `/search?q=...` URL in a clean session. 2) Proof executes (screenshot). Control: normal search renders encoded text.
> **Impact:** Script in app origin; victim-session actions/phishing.
> **Remediation:** Encode `q` for HTML context on render; add CSP defense-in-depth.

---

### DOM-Based XSS

**Technical explanation.** Client-side code takes attacker-controlled data from a DOM source (`location.hash`, `location.search`, `document.referrer`, `postMessage` data, storage) and writes it to a markup-executing sink (`innerHTML`, `document.write`, `insertAdjacentHTML`, jQuery `.html()`) without encoding. No server reflection is required.

**Root cause.** Unsafe DOM manipulation (CWE-79 / CWE-116, OWASP A03:2021): tainted source flows to a sink in JavaScript.

**Common vulnerable patterns.**

```javascript
// Vulnerable
nameEl.innerHTML = new URLSearchParams(location.search).get('name');
document.write(location.hash);
$(el).html(decodeURIComponent(location.hash.slice(1)));
```

**Where to look for it.** SPA bundles: grep for `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `.html(`, `location.hash`, `URLSearchParams`, `postMessage` handlers. Hash-routed apps are a classic surface.

**Reconnaissance indicators.**
- Sink present in JS bundle reachable with data from `location`/`postMessage`/`document.referrer`.
- Hash/query values rendered as HTML without `textContent`.

**Detection methodology.**
1. In JS bundle, trace source → sink pairs.
2. Load the page with a harmless marker hash/query in your browser; observe whether it is parsed as HTML (element created) vs text.
3. Confirm execution proof only in your own session.

**Safe testing methodology.** Own browser/session only. For hash-based vectors, the payload never touches the server — test locally. Do not distribute crafted links. Note: some programs exclude DOM XSS that requires a long/fragment URL — check policy.

**HTTP examples.**

```http
GET /app?name=<svg onload=alert(1)> HTTP/1.1
Host: app.example.com
```

Javascript (client-side) applies the sink; the request itself may look benign.

**Relevant parameters and endpoints.** `#fragment`, `?param=` read by JS, `postMessage` payloads, `localStorage` values set from URL; SPA routes `/app`, `/dashboard`.

**Authentication and authorization considerations.** Executes in the origin of the page that contains the sink — authenticated dashboards are higher impact. Check whether the sink runs pre- or post-login.

**Common false positives.**
- Sink uses `textContent` / framework interpolation that escapes ({React} `{value}`).
- Source is sanitized before the sink (DOMPurify with strict policy) — verify actual bypass, do not assume.
- Markup parsed but handlers blocked by CSP and no bypass exists in scope.

**Validation procedure.**
1. Identify source and sink in bundle (cite file/line or bundle snippet).
2. Reproduce in clean session with proof payload.
3. Control with benign marker renders as text.

**Security impact.** Same as other XSS: session actions, phishing, token access in origin. Because vectors can be pure-fragment, they may bypass server WAFs.

**Severity assessment.** Medium–High typically; High when the sink runs in an authenticated dashboard origin and a crafted link executes without further interaction. Lower when the sink is on a rarely-visited pre-auth page or a sanitizer/CSP demonstrably contains execution.

**Remediation.** Use `textContent`/framework escaping; if HTML is required, sanitize with DOMPurify (strict config) before any sink. Never feed `location`/`postMessage` data to `innerHTML`. Validate `postMessage` origin and shape (see postMessage XSS).

**Professional report example.**
> **Title:** DOM XSS via `location.hash` reaching `innerHTML` in dashboard widget
> **Severity:** Medium (CWE-79, OWASP A03:2021) · **Asset:** app.example.com
> **Summary:** The widget assigns `location.hash` content to `innerHTML`; a crafted fragment link executes script in the victim's dashboard session.
> **Steps:** 1) Open app URL with proof fragment in clean session. 2) Proof executes (video). Bundle sink cited.
> **Impact:** Authenticated-session script execution.
> **Remediation:** Render via `textContent`; sanitize any intended HTML with DOMPurify.

---

### Self-XSS

**Technical explanation.** A payload executes only in the attacker's own browser because the victim would have to paste/inject it into their own session (via console, or a field that only ever displays to its author). There is no attacker→victim boundary crossing.

**Root cause.** Not a vulnerability: the "victim" and attacker are the same principal. Some reports require social engineering ("paste this in the console"), which programs almost universally exclude.

**Common vulnerable patterns.**
- `alert()` snippets pasted into the browser console.
- Profile fields shown only to their owner.
- DOM sinks fed only by the user's own input in their own session with no cross-user delivery.

**Where to look for it.** Anywhere you found XSS — but check *who else* sees/executes it.

**Reconnaissance indicators.**
- Payload executes only when you load it in the same session that created it.

**Detection methodology.** Ask: can attacker A cause victim B's browser to execute this without B's voluntary payload entry? If no, stop.

**Safe testing methodology.** Do not report self-XSS as a vulnerability. If a program explicitly asks for self-XSS hardening reports, follow that policy exactly; otherwise discard.

**HTTP examples.**

```http
POST /api/profile HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"bio":"<svg onload=alert(1)>"}
```

Executes only if/when the owner views their own profile preview → self-XSS, discard (unless that preview is shown to admins/others — then it is stored XSS).

**Relevant parameters and endpoints.** Same fields as stored XSS — the distinction is audience.

**Authentication and authorization considerations.** No cross-principal impact = no finding. Re-check admin/support views before discarding.

**Common false positives.** (This category *is* the false positive.) Console-paste vectors and author-only views.

**Validation procedure.** Attempt delivery to a second test account/role. If execution is impossible without victim self-injection, discard.

**Security impact.** None in the threat model (attacker harming only themselves).

**Severity assessment.** Informational / not applicable. Do not inflate.

**Remediation.** If the product wants defense-in-depth, apply the same output encoding — but do not frame self-XSS as exploitable.

**Professional report example.** None — do not submit. If a program tracks self-XSS, label it exactly "Self-XSS (informational, author-only)" with the audience analysis.

---

### Mutated XSS (mXSS)

**Technical explanation.** A sanitizer/browser serialization round-trip mutates a payload so that inert-markup becomes active markup. Classic vectors involve foreign content (`<svg>`/`<math>`), CDATA, `<noscript>` (scripting-dependent parsing), template/form elements, and namespace confusion where what the sanitizer saw differs from what the browser executes.

**Root cause.** Sanitizer and browser disagree on parsing (CWE-79 / CWE-116, OWASP A03:2021). Sanitizing by string/regex, or sanitizing then re-serializing through `innerHTML`, invites mutation.

**Common vulnerable patterns.**
- Regex/string-replace sanitizers instead of a DOM-based allowlist parser.
- Sanitize → assign to `innerHTML` → browser re-parses mutated tree.
- `<noscript>`/`<template>`/foreign-content payloads that survive one parser and activate in another.

**Where to look for it.** Rich-text fields with custom sanitizers; WYSIWYG editors; comment systems with hand-rolled HTML filtering; older DOMPurify versions (check version — many mXSS CVEs are fixed upstream).

**Reconnaissance indicators.**
- Custom sanitizer code visible in bundle/source.
- Benign HTML survives but browser DOM after insertion differs from sanitized string.

**Detection methodology.**
1. Identify sanitizer (library + version, or custom code).
2. Compare sanitized output vs parsed DOM in victims' browsers (foreign content is the fertile ground).
3. Confirm execution in your own session with a known-class payload shape; do not spray payload lists.

**Safe testing methodology.** Own accounts/sessions only. mXSS research is parser-sensitive: test in the exact browser/engine victims use. Stop at execution proof in your own session.

**HTTP examples.**

```http
POST /api/comments HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"body":"<math><mtext><script>alert(1)</script></mtext></math>"}
```

(Illustrative shape only — the working payload depends on the specific sanitizer/parser pair.)

**Relevant parameters and endpoints.** Rich-text `body`, `comment`, `description` fields; editor save/preview endpoints.

**Authentication and authorization considerations.** Same audience analysis as stored XSS: must execute for a different user/role.

**Common false positives.**
- Modern DOMPurify (current version) already handles the classic mutations — verify version before claiming.
- Payload survives sanitizer as inert text in the victim browser (parse in *your* tool ≠ parse in browser). Always confirm in a real browser.

**Validation procedure.**
1. Show sanitized string vs executed DOM difference.
2. Execution proof in clean second session.
3. Control: plain text renders inertly.

**Security impact.** Stored-XSS-equivalent, with the added issue that the "sanitized" label gave false confidence.

**Severity assessment.** High when it executes for other users/admins (same as stored XSS).

**Remediation.** Use a maintained DOM-based sanitizer at current version (DOMPurify), sanitize on render, avoid re-serialization round-trips, keep the sanitizer patched. Never hand-roll HTML sanitization.

**Professional report example.**
> **Title:** mXSS bypass of rich-text sanitizer in comments (foreign-content mutation)
> **Severity:** High (CWE-79, OWASP A03:2021) · **Asset:** app.example.com
> **Summary:** The custom sanitizer leaves a mutated payload that the browser parses as active script when rendered to other users.
> **Steps:** 1) Store proof payload as user A. 2) View as user B — executes (video). Sanitized vs parsed DOM shown.
> **Impact:** Cross-user script execution despite sanitization.
> **Remediation:** Replace custom sanitizer with maintained DOMPurify at current version; sanitize on render.

---

### DOM Clobbering

**Technical explanation.** attacker-controlled HTML elements (ids/names) shadow or overwrite properties/variables the application relies on (`window.config`, form elements, script logic reading `element.value`), turning a markup-injection or HTML-injection primitive into logic bypass or XSS when the app later uses the clobbered value unsafely.

**Root cause.** Client code trusts named DOM properties as configuration/input (CWE-79 / CWE-915-adjacent, OWASP A03:2021). Attacker who can inject an element with a chosen `id`/`name` (via stored HTML, ads, comments) can clobber globals.

**Common vulnerable patterns.**

```html
<!-- attacker-placed element -->
<form id="config"><input name="endpoint" value="https://evil.example.com"></form>
```

```javascript
// app code now reads clobbered endpoint
fetch(window.config.endpoint) // or config.something as script/API base
```

Also: `document.forms`, `window[name]` lookups, and `<a id="x">` shadowing `location`-adjacent logic in legacy jQuery-era code.

**Where to look for it.** Pages that accept HTML from users/third parties (comments, widgets, embed codes); JS that reads globals without `let/const` declarations; legacy code using `window.<name>` config patterns.

**Reconnaissance indicators.**
- HTML injection primitive (tags survive) without direct script execution because of CSP — clobbering may still work.
- App JS reads undeclared globals / `window.*` values that match attacker-settable ids.

**Detection methodology.**
1. Establish an HTML-injection primitive first (element with id/name survives render).
2. From bundle, find globals/properties the app trusts that an element could shadow.
3. Show the clobbered value changes app behavior (redirect, fetch target, script source) in your own session.

**Safe testing methodology.** Own accounts/sessions. Demonstrate changed behavior with a canary value pointing to your own test domain — never to a real third-party endpoint with side effects on victims. Stop at behavior-change proof.

**HTTP examples.**

```html
<form id="settings"><input name="apiBase" value="https://canary.example.com/"></form>
```

Rendered on a page whose JS reads `settings.apiBase` or `window.settings` — captured fetch to canary proves clobber.

**Relevant parameters and endpoints.** Any field allowing limited HTML (comments, bios, embed/widget fields); pages loading third-party HTML/iframes content into same DOM.

**Authentication and authorization considerations.** Clobbering is usually a stepping stone: impact = whatever the clobbered value controls (redirect → phishing/token leak, script src → XSS). Rate the end impact, not just the primitive.

**Common false positives.**
- App uses properly declared variables/modules — element cannot clobber them.
- HTML injection is encoded on render (no element created).
- Clobbered property is never used unsafely.

**Validation procedure.**
1. Show element survives in victim-role view.
2. Show app reads the shadowed property and behavior changes with canary value.
3. Control without element behaves normally.

**Security impact.** Ranges from logic bypass/open-redirect to XSS if clobbered value reaches a sink.

**Severity assessment.** Medium typically; High/Critical only when chained to script execution or credential/data exposure in scope.

**Remediation.** Declare app state in modules (no implicit globals), read config from server-set JSON with fixed keys, sanitize user HTML, and avoid `window.<name>` patterns for security-relevant values.

**Professional report example.**
> **Title:** DOM clobbering of API base via injected form element in comments
> **Severity:** Medium (CWE-79, OWASP A03:2021) · **Asset:** app.example.com
> **Summary:** Comment HTML survives rendering; an element with id `config` shadows the app's config object, redirecting API calls to an attacker-chosen base (canary proof).
> **Steps:** 1) Post comment containing the element as user A. 2) Load page as user B — app fetches canary (capture). Control page without comment behaves normally.
> **Impact:** Request redirection / potential credential exposure depending on what is sent.
> **Remediation:** Namespace/clobber-proof app globals; sanitize comment HTML; take config from trusted JSON.

---

### postMessage XSS

**Technical explanation.** A `window.addEventListener('message', ...)` handler acts on `event.data` (often writing it to `innerHTML` or `eval`-like sinks, or using it as a URL) without validating `event.origin`. Any site the victim visits can post a message to an opener/frame and trigger the handler.

**Root cause.** Missing origin validation on `postMessage` (CWE-79 / CWE-346, OWASP A03:2021). `if (e.origin !== 'https://trusted.example') return;` absent or bypassable (substring/regex checks).

**Common vulnerable patterns.**

```javascript
window.addEventListener('message', (e) => {
  el.innerHTML = e.data; // no origin check
});
```

Substring origin checks (`origin.includes('example.com')`) are bypassable with look-alike origins in scope testing — prove only with your own test origin.

**Where to look for it.** Widget/embed/iframe ecosystems, OAuth popup flows, cross-domain editors, chat widgets; bundle grep for `addEventListener('message'`.

**Reconnaissance indicators.**
- Message handler with no (or substring) origin check.
- Handler data reaches `innerHTML`/`location`/`eval`-adjacent sink.

**Detection methodology.**
1. Identify handler + sink in bundle.
2. From a *separate local test page you control*, send `postMessage` payloads and observe execution/behavior in the target frame (your own session).
3. Check origin validation logic for bypass shapes appropriate to the code (exact-match vs substring vs regex).

**Safe testing methodology.** Your own test origin page posting to your own session only. Never embed payloads in pages real victims visit. Stop at execution proof.

**HTTP examples.**

```javascript
// attacker-controlled test page (your own origin)
window.opener.postMessage('<svg onload=alert(1)>', '*');
```

Target handler with no origin check writes it to `innerHTML`.

**Relevant parameters and endpoints.** Any page embedding/listening for messages: `/widget`, OAuth popups, embed players, editor frames.

**Authentication and authorization considerations.** Impact depends on the listening page's session (embedded widget in a dashboard = higher). Note whether the listener runs authenticated.

**Common false positives.**
- Strict exact-origin check present and correct.
- Handler stores data as text (`textContent`) — no execution.
- Message data used only for benign sizing/resize with allowlisted commands.

**Validation procedure.**
1. Show handler code (no/weak origin check).
2. Reproduce from foreign test origin in your session.
3. Control: message from the *trusted* origin behaves as intended; malformed data ignored by fixed code path (for the report, show current vulnerable behavior only).

**Security impact.** Cross-origin script execution in victim's app origin → same as reflected XSS, deliverable by any website victim visits while app is open.

**Severity assessment.** Medium–High; High when handler runs in authenticated app origin and sink executes script.

**Remediation.** Validate `e.origin` by exact match against an allowlist; validate message shape/schema; render data as text or sanitize before any HTML sink; specify exact `targetOrigin` when sending messages.

**Professional report example.**
> **Title:** postMessage handler without origin validation leads to XSS
> **Severity:** High (CWE-79, OWASP A03:2021) · **Asset:** app.example.com
> **Summary:** The embed widget writes `event.data` to `innerHTML` with no origin check; any site can trigger execution in the victim's app session.
> **Steps:** 1) Open test page (own origin) that posts proof payload to the widget. 2) Payload executes in app origin (video). Handler cited.
> **Impact:** Cross-origin-delivered script execution in authenticated context.
> **Remediation:** Exact-origin allowlist + schema validation; render as text.

---

### XSS via File Upload / SVG

**Technical explanation.** User uploads an SVG/HTML file containing script; the app stores and serves it inline from the app origin (`Content-Type: image/svg+xml` / `text/html` without `Content-Disposition: attachment`), so it executes in the app's origin when viewed.

**Root cause.** Unsafe file serving (CWE-79 / CWE-434, OWASP A03:2021). Upload validation checks extension/MIME but content is served inline from a trusted origin, or SVG script/event handlers survive.

**Common vulnerable patterns.**
- SVG with `<script>` / `onload` served as `image/svg+xml` from app domain.
- HTML uploads served inline.
- Files served from same origin as the app instead of a separate cookieless domain.
- Sniffable types without `X-Content-Type-Options: nosniff`.

**Where to look for it.** Avatar/logo/document uploads, image galleries, "view attachment" endpoints, CDN/origin configuration for uploaded files.

**Reconnaissance indicators.**
- Uploaded SVG renders with script execution when opened directly (not embedded via `<img>`, where scripts are inert).
- Response lacks `Content-Disposition: attachment` and `Content-Security-Policy: sandbox`/default-src restrictions.

**Detection methodology.**
1. Upload harmless SVG proof to your own test account.
2. Open the file URL directly in a clean session; check execution and serving headers.
3. Repeat via any "view/original" route victims would use.

**Safe testing methodology.** Own account, harmless proof, delete after capture. Never upload payloads to shared/public galleries where real users browse. Note many programs require the file be viewed by a victim — author-only viewing downgrades to self-XSS analysis.

**HTTP examples.**

```http
POST /api/upload HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: multipart/form-data; boundary=----

------boundary
Content-Disposition: form-data; name="file"; filename="proof.svg"
Content-Type: image/svg+xml

<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>
------boundary--
```

```http
HTTP/1.1 200 OK
Content-Type: image/svg+xml

<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>
```

**Relevant parameters and endpoints.** `file`/`avatar`/`image` upload fields; `/uploads/`, `/files/`, `/attachments/` serving routes.

**Authentication and authorization considerations.** Determine victim: if only the uploader ever views it, self-XSS. If shared/support/dashboard views exist, cross-user stored XSS. Serving origin matters: script in app origin ≫ script on isolated cookieless CDN domain.

**Common false positives.**
- SVG sanitized on upload (script stripped) or re-encoded.
- Served with `Content-Disposition: attachment` and/or `Content-Security-Policy: sandbox`.
- Served from a separate cookieless domain with `nosniff` — script may still run but without app session access; rate accordingly, do not claim session theft.

**Validation procedure.**
1. Upload proof as user A.
2. Open file URL / victim view as user B — execution in app origin shown.
3. Record serving headers; control with benign SVG.

**Security impact.** Stored XSS in app origin when viewed directly or via victim-facing views.

**Severity assessment.** Medium–High cross-user in app origin; Low/Informational if isolated origin + attachment-only. See [file-security.md](file-security.md).

**Remediation.** Sanitize SVG server-side (strip script/handlers), serve from isolated cookieless domain, send `Content-Disposition: attachment` (or safe preview via `<img>`), `X-Content-Type-Options: nosniff`, and restrictive CSP on file responses.

**Professional report example.**
> **Title:** Stored XSS via SVG upload served inline from app origin
> **Severity:** Medium (CWE-79 / CWE-434, OWASP A03:2021) · **Asset:** app.example.com
> **Summary:** An uploaded SVG containing a proof handler is served inline as `image/svg+xml` from the app origin and executes when opened, including from support views.
> **Steps:** 1) Upload proof SVG as test user. 2) Open file URL as second test user — executes (screenshot, headers attached). Deleted after capture.
> **Impact:** Script in app origin in viewer session.
> **Remediation:** Sanitize SVG; serve uploads from isolated domain with attachment disposition + nosniff + CSP sandbox.
