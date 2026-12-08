# Authentication Vulnerabilities

Authentication proves *who* a principal is. Every flaw here results in an attacker becoming a user they
are not, or holding a credential they should not have. Authentication bugs are usually high severity
because they bypass the first control of the entire application.

## Contents

- [Authentication Bypass](#authentication-bypass)
- [Account Takeover](#account-takeover)
- [OTP Bypass](#otp-bypass)
- [MFA Bypass](#mfa-bypass)
- [Password Reset Vulnerabilities](#password-reset-vulnerabilities)
- [OAuth Misconfiguration](#oauth-misconfiguration)
- [Session Fixation](#session-fixation)
- [Session Hijacking](#session-hijacking)
- [Username Enumeration](#username-enumeration)
- [JWT Authentication Flaws](#jwt-authentication-flaws)
- [SSO Vulnerabilities](#sso-vulnerabilities)

Related: [jwt-security.md](jwt-security.md) for the full JWT treatment,
[../methodologies/authentication-testing.md](../methodologies/authentication-testing.md) for the
procedure, and [authorization.md](authorization.md) once you are authenticated and need to escalate.

---

### Authentication Bypass

**Technical explanation.** Any means of reaching authenticated functionality or data without valid
credentials. Includes missing auth checks on endpoints, client-side-only gates, default or backdoor
accounts, forced browsing to post-login routes, path/verb/version confusion that skips middleware, and
logic that treats a malformed credential as valid.

**Root cause.** Authorization is enforced in the UI or a single layer, not on every server-side handler.
Middleware allow/deny lists are incomplete. Endpoints added after the original auth design were never
wired into the guard.

**Common vulnerable patterns.**
- Newer API versions or internal endpoints (`/api/v2/`, `/internal/`, `/admin/`) missing the auth
  middleware present on older versions.
- Auth enforced only on the HTML route while the underlying JSON/data route is open.
- `X-Forwarded-For: 127.0.0.1`, `X-Original-URL`, `X-Rewrite-URL` or header trust that makes the app
  believe a request is internal.
- Client-side redirects after login; the server returns the protected page regardless.
- Verb tampering: `GET` guarded, `POST`/`PUT` not.
- Optional auth: `if (user) { ... }` without a `return 401` when `user` is null and partial data still
  flows.

**Where to look for it.** Login-adjacent routes, account settings, API versioning, admin panels, mobile
API base URLs, GraphQL endpoints, and any route discovered in the JS bundle but absent from the docs.

**Reconnaissance indicators.**
- Distinct response codes/bodies between `GET` and `POST` to the same path.
- Multiple API versions with different behaviors.
- Client-side route guards in the SPA while API calls succeed unauthenticated.
- `401` on `/api/v1/x` but `200` on `/api/v0/x`.
- Debug or staging hosts referenced in JS.

**Detection methodology.**
1. Collect authenticated and unauthenticated response pairs for every discovered route.
2. Replay each request with no cookie/token; compare body length, status, and sensitive keys.
3. Try verb and path-case variants (`/Admin`, `/admin/`, `//admin`, `/%2e/admin`).
4. Try header-based trust (`X-Forwarded-For: 127.0.0.1`, `X-Original-URL: /admin`).
5. For APIs, test lower versions and shadow paths from JS and mobile traffic.

**Safe testing methodology.** Use only your own accounts and only in-scope hosts. Do not attempt default
credentials against real accounts you do not own; if a program permits credential testing, use the
program's test accounts. Never brute-force production logins — that is a DoS and typically out of scope.

**HTTP examples.**

```http
GET /api/v2/admin/users HTTP/1.1
Host: app.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

[{"id":1,"email":"admin@example.com","role":"admin"}]
```

```http
GET /admin HTTP/1.1
Host: app.example.com
X-Forwarded-For: 127.0.0.1
```

**Relevant parameters and endpoints.** `/api/v{n}/`, `/internal/`, `/admin`, `/actuator/`, `?role=`,
`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-*`, `debug=`, GraphQL root fields.

**Authentication and authorization considerations.** A bypass is demonstrated by reaching data or
actions from an unauthenticated context. If the endpoint returns only public data it is not a bypass.
Confirm the data belongs to a real user and is not otherwise publicly exposed.

**Common false positives.**
- Endpoint returns generic marketing content or a login redirect with `200`.
- Data returned is intended public (e.g. published articles).
- A `401` body contains a login page that *looks* like content but is not protected data.

**Validation procedure.**
1. Confirm unauthenticated request returns protected data/action.
2. Confirm the same data is not reachable via a public path.
3. Show a control: an authenticated request that the app treats as another user.
4. Record the account whose data is exposed (your own test account).

**Security impact.** Full read of user data, admin functionality, account creation, and often a pivot to
account takeover.

**Severity assessment.** Typically High to Critical when it exposes other users' data or admin actions;
Medium when limited to a single low-sensitivity endpoint. Raise if unauthenticated, lower if it needs a
valid session for a low-privilege user.

**Remediation.** Enforce authentication in a single server-side gate that every route passes through
(framework middleware, API gateway). Deny by default. Never trust forwarding headers for auth. Add
contract tests that hit every route unauthenticated and assert `401/403`.

**Professional report example.**
> **Title:** Unauthenticated access to admin user list via `/api/v2/admin/users`
> **Severity:** High · CWE-306 (Missing Authentication for Critical Function) · OWASP A01/A07
> **Asset:** app.example.com
> **Description:** The v2 admin API is deployed without the auth middleware present on v1. Any
> unauthenticated request returns the full user directory.
> **Steps:** `curl https://app.example.com/api/v2/admin/users` → JSON array of users including emails and roles.
> **Impact:** Leaks PII of all customers and the admin roster.
> **Fix:** Mount the same auth middleware on v2; add an unauthenticated-route contract test.

---

### Account Takeover

**Technical explanation.** Gaining control of another user's account. The end state of many auth flaws:
predictable reset tokens, MFA bypass, OAuth account-linking flaws, IDOR on profile updates, or session
theft. The takeover itself is the impact, not a single root cause.

**Root cause.** One of many: tokens generated with weak randomness, account-linking keyed on an
attacker-controlled attribute (email/phone), response-tampering trust, or a password-change path that
does not require the current password.

**Common vulnerable patterns.**
- Reset links containing `user_id` or a sequential token.
- Email-verification or OAuth linking that accepts an unverified email as identity.
- Profile update endpoints that accept `email` without re-authentication, enabling reset hijack.
- Password change without old-password confirmation.
- Account merge/link flows keyed on a request-supplied identifier.
- MFA enrollment that can be replaced without verifying the existing factor.

**Where to look for it.** Registration, email/phone verification, password reset, OAuth callback,
account linking, profile settings, and support/admin impersonation features.

**Reconnaissance indicators.**
- Token values with low entropy or a visible timestamp/user ID.
- Emails from the app containing links with multiple parameters (`?uid=&token=`).
- Profile forms containing `email`/`phone` fields.
- Social login buttons.

**Detection methodology.**
1. Register two accounts you own (A and B).
2. Attempt to make A's identity equal B's (email, phone, OAuth subject) and see if the app accepts it.
3. Inspect reset tokens from both accounts; compare structure and entropy.
4. Test whether a profile email change is honored before verification.
5. Follow the full reset flow with a token from account A while authenticated as B.

**Safe testing methodology.** Only ever with two accounts you created. Never target a real user's
identifier. If a token is predictable, prove the weakness by forecasting *your own* next token; do not
use it against another account.

**HTTP examples.**

```http
POST /api/profile HTTP/1.1
Host: app.example.com
Authorization: Bearer <account-A-token>
Content-Type: application/json

{"email":"victim@example.com"}
```

```http
HTTP/1.1 200 OK
{"email":"victim@example.com","email_verified":false}
```

**Relevant parameters and endpoints.** `email`, `phone`, `token`, `uid`, `user_id`, `redirect_uri`,
`/auth/callback`, `/password/reset`, `/profile`.

**Authentication and authorization considerations.** Takeover requires influence over another identity.
Changing your own email does not count. The proof is that account B's identity can be assumed or its
password changed by an action you can drive.

**Common false positives.**
- Email echoes your submitted value but the server rejects it on verification.
- A "change email" that still requires confirmation at the current address.
- Reset email sent to the *current* address only.

**Validation procedure.**
1. Create A and B.
2. Show the action from A that sets B's identity or credential.
3. Log into B with the new credential and demonstrate it is B's account.
4. Restore B's state; do not lock the real user out longer than needed.

**Security impact.** Complete control of a victim account: data, funds, linked services.

**Severity assessment.** Critical when it gives full account control without user interaction; High when
it needs a second step (e.g. victim clicks a link).

**Remediation.** Require re-authentication for credential/identity changes; verify email changes at both
addresses; bind account linking to a verified, server-side identity; use CSPRNG tokens ≥128 bits.

**Professional report example.**
> **Title:** Account takeover by changing email to an unverified address
> **Severity:** Critical · CWE-287 · OWASP A07
> **Asset:** app.example.com
> **Description:** `/api/profile` accepts a new `email` without re-authentication or verification.
> Because password reset uses the stored email, an attacker with a stolen session can take over the
> account permanently.
> **Impact:** Persistent takeover; victim cannot recover without support.

---

### OTP Bypass

**Technical explanation.** Defeating one-time passwords used for login, registration, or transaction
confirmation. Usually the OTP is validated incorrectly: absent, replayable, brute-forceable, leaked in
the response, or bound to a value the attacker controls.

**Root cause.** The server checks *a* OTP instead of the *right* OTP; missing attempt limits; OTP in the
response; OTP verified against a client-supplied phone/email; code reused across sessions.

**Common vulnerable patterns.**
- OTP returned in the JSON body or an `X-OTP` header (dev/debug leakage).
- No rate limit or lockout; 4-6 digit codes brute-forced.
- `otp` compared loosely (string vs int, `"0000"` accepted).
- OTP not invalidated after use → replay.
- OTP tied to session but session not rotated, or OTP valid for any target identifier.
- Client-side OTP validation only.

**Where to look for it.** Phone/SMS verification, login second step, money transfer, password change,
registration confirmation.

**Reconnaissance indicators.**
- OTP length and format visible in responses.
- Multiple "verify" endpoints differing in strictness.
- Debug headers or fields like `dev_otp`, `test_code`.
- No `429` after repeated wrong codes.

**Detection methodology.**
1. Request an OTP for your own number.
2. Check the response/headers for the code.
3. Send wrong codes; observe attempt counting and lockout.
4. Reuse a consumed code.
5. Submit the code with a different target phone/email to test binding.

**Safe testing methodology.** Use your own phone/email. Do not exhaust OTP attempts on real users; test
brute-force potential with a small number of requests and extrapolate, or use a program-provided test
environment.

**HTTP examples.**

```http
POST /api/otp/verify HTTP/1.1
Host: app.example.com
Content-Type: application/json

{"phone":"+15550000001","otp":"123456","session":"sess_abc"}
```

```http
HTTP/1.1 200 OK
{"verified":true,"dev_otp":"123456"}
```

**Relevant parameters and endpoints.** `otp`, `code`, `token`, `session`, `phone`, `email`, `attempt`,
`/otp/request`, `/otp/verify`, `/mfa/verify`.

**Authentication and authorization considerations.** OTP is usually the second factor or the only factor
for phone login. Bypassing it gives the identity it protects. Confirm the OTP you bypass is for an
identity you own.

**Common false positives.**
- Code appears in the response only because the account is flagged as a test user.
- Wrong code returns `200` but with `verified:false`.
- Rate limiting enforced via a captcha you did not solve.

**Validation procedure.**
1. Show a wrong code being accepted, or the code leaking in the response.
2. Or show >N attempts accepted without lockout, then stop before locking a real account.
3. Log in successfully using the bypass.

**Security impact.** Account login/registration as the OTP holder, or approval of fraudulent financial
transactions.

**Severity assessment.** High when it enables login; Medium/High for transaction confirmation depending
on the limit. Critical if it cascades into full takeover.

**Remediation.** Store OTP server-side bound to the exact session+identity; invalidate on use; enforce
attempt limits and expiry; never return the code; constant-time compare.

**Professional report example.**
> **Title:** OTP verification endpoint leaks code and lacks attempt limiting
> **Severity:** High · CWE-307/CWE-200 · OWASP A07
> **Asset:** api.example.com
> **Description:** `/api/otp/verify` returns the OTP in the `dev_otp` field and allows unlimited wrong
> attempts, allowing an attacker to verify any phone they can request a code for.

---

### MFA Bypass

**Technical explanation.** Circumventing multi-factor authentication. Common variants: the second factor
is only enforced client-side; the "MFA required" state can be skipped by calling the post-MFA endpoint
directly; backup/recovery codes are weak or enumerable; a "remember this device" cookie is forgeable;
push notification fatigue (repeated prompts); MFA compare is bypassable via response tampering.

**Root cause.** The authenticated session is issued *before* MFA completes, or the MFA check is a
separate flag the client sets. Enforcement is not server-side and sequential.

**Common vulnerable patterns.**
- Login returns a full session token plus `mfa_required:true`; endpoints ignore the flag.
- `POST /mfa/verify` returns the real token; but `/dashboard` also accepts the pre-MFA token.
- Recovery codes are sequential or reused.
- "Trust this device" cookie not cryptographically bound.
- MFA can be disabled by an endpoint that only checks password (or nothing).
- Race between MFA and session issuance.

**Where to look for it.** Login response, `/mfa/*`, `/2fa/*`, device-trust cookies, account security
settings, recovery codes, push-auth flows.

**Reconnaissance indicators.**
- Pre-MFA token usable on other endpoints.
- Recovery code format.
- Push notification button repeated automatically.
- Security settings page accepting MFA disable without current factor.

**Detection methodology.**
1. Log in with correct password; capture the returned token/state.
2. Use that token against post-login endpoints.
3. Try disabling MFA with only the password.
4. Inspect device-trust cookie for predictability.
5. Test whether recovery codes are single-use and rate-limited.

**Safe testing methodology.** Your own account. Use a test device. Do not spam real users with push
notifications — that is abusive and out of scope.

**HTTP examples.**

```http
POST /auth/login HTTP/1.1
Host: app.example.com
Content-Type: application/json

{"user":"alice@example.com","pass":"CorrectHorse1"}
```

```http
HTTP/1.1 200 OK
{"token":"eyJ...pre","mfa_required":true}
```

```http
GET /api/account/settings HTTP/1.1
Host: app.example.com
Authorization: Bearer eyJ...pre
```

```http
HTTP/1.1 200 OK
{"email":"alice@example.com","mfa":true}
```

**Relevant parameters and endpoints.** `mfa_required`, `mfa_token`, `otp`, `trusted_device`, `recovery`,
`/mfa/disable`, `/2fa/setup`, `/auth/login`.

**Authentication and authorization considerations.** The bypass must land in the account *after* the
factor. Merely getting a pre-auth token is a lead; show it accesses account data.

**Common false positives.**
- Pre-MFA token has restricted scope (only `/mfa/verify`), by design.
- Endpoint returns your own profile from a public cache.
- Disabling MFA required a fresh login you performed yourself.

**Validation procedure.**
1. Obtain pre-MFA token.
2. Access a protected endpoint with it; confirm data returned is the account's.
3. Or disable MFA with only password and re-login without the factor.

**Security impact.** Defeats the account's strongest protection; credential-stuffing victims lose
accounts.

**Severity assessment.** High to Critical, raised when combined with leaked/weak passwords.

**Remediation.** Issue a restricted pre-MFA token that only the verify endpoint accepts; enforce MFA
server-side before session elevation; require current factor + password to disable MFA; make recovery
codes single-use and rate-limited.

**Professional report example.**
> **Title:** MFA bypass — pre-authentication token grants full account access
> **Severity:** Critical · CWE-287 · OWASP A07
> **Asset:** app.example.com
> **Description:** Login returns a token before the second factor. That token is accepted by all
> `/api/account/*` endpoints, so an attacker with a password alone bypasses MFA.

---

### Password Reset Vulnerabilities

**Technical explanation.** Flaws in the reset flow that let an attacker reset another user's password or
read the token. Includes predictable tokens, tokens not bound to user, token leakage via Referer/host
header, response tampering, reset link host poisoning, and no expiry.

**Root cause.** Token is generated weakly, stored insecurely, validated against the wrong principal, or
sent via a link that trusts a user-controllable host.

**Common vulnerable patterns.**
- Token = `md5(email)` or sequential.
- Token returned in the API response.
- Host header injection: reset link uses `Host:` → attacker domain.
- `token` validated then a `user_id` taken from the request.
- Reset not invalidating existing sessions.
- Link leaks token via `Referer` to third-party scripts.
- No expiry or single-use enforcement.

**Where to look for it.** `/forgot`, `/password/reset`, `/account/recover`, reset emails, mobile deep
links for reset.

**Reconnaissance indicators.**
- Reset link parameters and host.
- Token length/alphabet.
- Multiple resets produce related tokens.
- Third-party assets on the reset page.

**Detection methodology.**
1. Request reset for your account; capture email/link.
2. Request twice; compare token structure and reuse behavior.
3. Change `Host` header on the request; see if the email link host changes.
4. Use the token, then reuse it.
5. Attempt to apply the token with a different email/user id.

**Safe testing methodology.** Your own account. Do not send reset emails to real users. If testing host
injection, use a domain you control (or a reserved test domain) and only inspect the generated link.

**HTTP examples.**

```http
POST /password/forgot HTTP/1.1
Host: app.example.com
Content-Type: application/x-www-form-urlencoded

email=alice%40example.com
```

```http
POST /password/forgot HTTP/1.1
Host: attacker.example
Content-Type: application/x-www-form-urlencoded

email=alice%40example.com
```

(If the email contains `https://attacker.example/reset?token=...`, the host is trusted incorrectly.)

**Relevant parameters and endpoints.** `email`, `token`, `user_id`, `host`, `/forgot`, `/reset`,
`/password/reset`, reset deep-link scheme.

**Authentication and authorization considerations.** Reset is unauthenticated by design; the token is the
auth. The flaw is that the token can be obtained, predicted, or applied to the wrong user.

**Common false positives.**
- Link host changes but an allowlist rejects the email send.
- Token is long and random but you only observed one.
- Old sessions remain valid but that is documented behavior.

**Validation procedure.**
1. Demonstrate token predictability or leakage with your own account.
2. Or demonstrate the poisoned link is emailed and points to a host you control.
3. Reset your own password via the forged token.

**Security impact.** Full account takeover of any user whose email is known.

**Severity assessment.** Critical for predictable/leaked tokens; High for host-header poisoning (needs
victim to click).

**Remediation.** CSPRNG token ≥128 bits, single-use, short expiry, bound to user server-side, never
trust `Host`/`X-Forwarded-Host` in emailed links (use a configured base URL), invalidate sessions on
reset, set `Referrer-Policy: no-referrer`.

**Professional report example.**
> **Title:** Host header injection in password reset enables account takeover
> **Severity:** High · CWE-640 · OWASP A07
> **Asset:** app.example.com
> **Description:** The reset email's link host is taken from the `Host` header, so an attacker can send
> a victim a reset link pointing at `attacker.example` and capture the token.

---

### OAuth Misconfiguration

**Technical explanation.** Flaws in an OAuth 2.0 / OIDC flow that let an attacker steal codes/tokens or
impersonate a user. Core issues: `redirect_uri` validation weak or open, missing/ignored `state` (CSRF),
implicit flow token leakage, scope escalation, account-linking by unverified email, PKCE not enforced.

**Root cause.** The authorization server trusts client-supplied redirect or identity attributes, or the
client fails to validate state/nonce.

**Common vulnerable patterns.**
- `redirect_uri` allowlist bypass: `https://app.example.com.attacker.example`, path traversal
  `https://app.example.com/../evil`, `@` trick, wildcard subdomains, open redirect chained.
- `state` absent or not verified → login CSRF.
- Implicit flow (`response_type=token`) leaking tokens in fragment/Referer.
- `scope` upgradable (`read` → `admin`) without consent.
- Linking by `email` without `email_verified`.
- `id_token` nonce/signature not validated.
- PKCE optional or `plain` method accepted.

**Where to look for it.** `/authorize`, `/oauth/*`, `/callback`, social login buttons, mobile OAuth.

**Reconnaissance indicators.**
- `redirect_uri` behavior differs by encoding/prefix.
- Missing `state` in authorize URL.
- `response_type=token`.
- Social login linked to a local account.

**Detection methodology.**
1. Capture the authorize request.
2. Mutate `redirect_uri` with prefix/suffix, `@`, `..`, subdomain, open redirect.
3. Remove/alter `state`; observe callback acceptance.
4. Try implicit flow if supported.
5. Test scope escalation.
6. With two owned accounts, test linking by email.

**Safe testing methodology.** Use your own OAuth client/accounts. Only redirect to a host you control
for the proof. Do not attempt to steal a real user's code.

**HTTP examples.**

```http
GET /oauth/authorize?client_id=web&redirect_uri=https://app.example.com%40attacker.example/cb&response_type=code&state=x HTTP/1.1
Host: auth.example.com
```

If the server issues a code to `attacker.example`, the redirect validation is flawed.

**Relevant parameters and endpoints.** `client_id`, `redirect_uri`, `response_type`, `scope`, `state`,
`nonce`, `code_challenge`, `code_challenge_method`, `/authorize`, `/token`, `/callback`.

**Authentication and authorization considerations.** The flaw must let you obtain a code/token for a
victim session, or link your identity to theirs. A redirect to your own app after your own login is not
a finding.

**Common false positives.**
- Redirect rejected with `invalid_request` or `mismatched redirect_uri`.
- Prefix match exists but a later exact check runs.
- State missing but the app uses a different CSRF control (same-site + nonce).

**Validation procedure.**
1. Show code/token delivered to a host you control.
2. Exchange it for a token and call `/userinfo` as the victim (your second account).
3. Or show account linking by unverified email yields victim's account.

**Security impact.** Account takeover via code theft or pre-account-takeover via unverified email
linking; token theft enables API access as the user.

**Severity assessment.** Critical for code/token theft with account impact; High for login CSRF;
Medium/Low for scope upgrades without data impact.

**Remediation.** Exact-match `redirect_uri` allowlist (no wildcards, no userinfo), require and validate
`state` and `nonce`, enforce PKCE (S256), use authorization code flow only, verify `email_verified`
before linking, validate token signatures server-side.

**Professional report example.**
> **Title:** OAuth redirect_uri bypass via `@` userinfo trick leads to account takeover
> **Severity:** Critical · CWE-601/CWE-287 · OWASP A07
> **Asset:** auth.example.com
> **Description:** `redirect_uri=https://app.example.com@attacker.example/cb` is accepted, so an
> attacker can receive authorization codes for any user and exchange them for tokens.

---

### Session Fixation

**Technical explanation.** The attacker forces a known session identifier onto the victim, then uses it
after the victim authenticates. The server fails to rotate the session ID at login.

**Root cause.** Session ID assigned before auth and not regenerated on privilege change; or the app
accepts a session ID from a URL/parameter.

**Common vulnerable patterns.**
- `?PHPSESSID=...` or `?jsessionid=...` accepted in URL.
- Login does not call `session_regenerate_id()` / `req.session.regenerate()`.
- Remember-me cookie not rotated after login.
- Session ID accepted from a hidden form field.

**Where to look for it.** Login POST, session cookie handling, URL rewriting, remember-me tokens.

**Reconnaissance indicators.**
- Session IDs in URLs.
- Same `Set-Cookie` value before and after login.
- Cookie set from a client-supplied parameter.

**Detection methodology.**
1. Obtain a pre-auth session ID (cookie or URL param).
2. Log in as your test user.
3. Check whether the session ID changed.
4. From a second browser, set the pre-auth ID and access the account.

**Safe testing methodology.** Your own account. Do not fixate a session on a real user.

**HTTP examples.**

```http
GET /login?jsessionid=ATTACKER_CHOSEN_ID HTTP/1.1
Host: app.example.com
```

After the victim logs in, `Cookie: jsessionid=ATTACKER_CHOSEN_ID` authenticates as them.

**Relevant parameters and endpoints.** `PHPSESSID`, `jsessionid`, `ASPSESSIONID`, `session`, `sid`,
remember-me cookies.

**Authentication and authorization considerations.** Requires a pre-auth session and a victim. The proof
is that the same ID works before and after login.

**Common false positives.**
- The ID in the URL is a CSRF token, not the session.
- The app rotates the cookie but keeps an unrelated tracking cookie.

**Validation procedure.**
1. Show pre-auth ID.
2. Show post-login acceptance of that same ID in a clean browser.
3. Confirm it accesses the authenticated account.

**Security impact.** Account takeover of any user who is tricked into using a fixated link.

**Severity assessment.** High when it needs a click; Medium when only URL-session hosts are affected and
cookies are HttpOnly.

**Remediation.** Regenerate session ID on every privilege change; reject session IDs from URLs; bind
sessions to client fingerprint conservatively; set `HttpOnly`, `Secure`, `SameSite=Lax/Strict`.

**Professional report example.**
> **Title:** Session fixation — session ID not rotated after login
> **Severity:** High · CWE-384 · OWASP A07
> **Asset:** app.example.com
> **Description:** A pre-authentication `PHPSESSID` supplied in the URL continues to authenticate after
> login, allowing an attacker to fixate a victim's session.

---

### Session Hijacking

**Technical explanation.** Stealing or predicting a valid session credential to impersonate a user.
Vector: XSS stealing cookies, insecure transport, session IDs in logs/URLs, weak randomness, or session
side-channel. Often the *impact* of another bug.

**Root cause.** Session token exposure or weakness: missing `HttpOnly`/`Secure`, predictable IDs, tokens
in URLs/Referer, logging.

**Common vulnerable patterns.**
- Cookies without `HttpOnly`/`Secure`/`SameSite`.
- Session ID in URL query or path.
- Token in localStorage (XSS-readable).
- Logs or analytics capturing tokens.
- Long-lived sessions without rotation.
- Predictable session generator.

**Where to look for it.** Login response cookies, SPA localStorage/sessionStorage, URL params, third-party
scripts, access logs.

**Reconnaissance indicators.**
- `Set-Cookie` flags missing.
- `Authorization` header built from localStorage in JS.
- Session tokens in URLs.

**Detection methodology.**
1. Inspect cookie flags and storage.
2. Check whether tokens appear in URLs/Referer.
3. Test XSS reachability of the token (see [xss.md](xss.md)).
4. Assess entropy of session IDs from several logins.

**Safe testing methodology.** Your own accounts. Do not hijack real users. Demonstrate exposure, not
real theft.

**HTTP examples.**

```http
HTTP/1.1 200 OK
Set-Cookie: sid=abc123; Path=/
```

No `HttpOnly`, `Secure`, or `SameSite` → script-readable, sent over HTTP.

**Relevant parameters and endpoints.** `Set-Cookie`, `Authorization`, `localStorage`, `sessionStorage`,
URL query.

**Authentication and authorization considerations.** Hijacking = using another's session. Prove the token
is exposed/stealable using your own session and a benign XSS proof.

**Common false positives.**
- Cookie missing `Secure` but site is HTTPS-only with HSTS (still a finding but lower).
- Token in localStorage but no XSS reachable (still a finding if other exposure exists).
- Short-lived token.

**Validation procedure.**
1. Show token exposure (XSS, URL, log).
2. Show the exposed token authenticates (in a controlled environment, using your account).

**Security impact.** Full impersonation of the victim.

**Severity assessment.** High to Critical depending on reach and whether XSS is required.

**Remediation.** `HttpOnly; Secure; SameSite=Lax/Strict`; server-side session store; tokens never in
URLs; short TTL with rotation; CSP to reduce XSS; avoid localStorage for sensitive tokens.

**Professional report example.**
> **Title:** Session cookie lacks HttpOnly and Secure, readable by XSS
> **Severity:** High · CWE-1004/CWE-614 · OWASP A07
> **Asset:** app.example.com
> **Description:** The `sid` cookie is set without `HttpOnly`, so any XSS can exfiltrate the session.

---

### Username Enumeration

**Technical explanation.** The application reveals whether an account exists, usually via different
responses to login, registration, or reset. It enables targeted password attacks and account discovery.

**Root cause.** Different status codes, messages, or timings for existing vs non-existing accounts.

**Common vulnerable patterns.**
- Login: "invalid password" vs "no such user".
- Registration: "email already taken".
- Reset: "email sent" vs "email not found".
- Timing differences (bcrypt runs only for existing users).
- Different response lengths or headers.

**Where to look for it.** Login, register, forgot-password, invite, MFA setup, API `/users` lookups.

**Reconnaissance indicators.**
- Distinct messages/status codes.
- Timing variance.
- Different `Set-Cookie` or content-length.

**Detection methodology.**
1. Submit a known-existing account (yours) and a non-existent one.
2. Compare status, body, headers, timing across many samples.
3. Test registration and reset similarly.

**Safe testing methodology.** Use your own account plus an obviously non-existent one. Do not enumerate
real users at scale; if the program permits, report a small sample.

**HTTP examples.**

```http
POST /login HTTP/1.1
Host: app.example.com
Content-Type: application/json

{"user":"alice@example.com","pass":"x"}
```

```http
HTTP/1.1 401 Unauthorized
{"error":"Invalid password"}
```

```http
POST /login HTTP/1.1
Host: app.example.com
Content-Type: application/json

{"user":"nobody-12345@example.com","pass":"x"}
```

```http
HTTP/1.1 404 Not Found
{"error":"User not found"}
```

**Relevant parameters and endpoints.** `user`, `email`, `username`, `/login`, `/register`, `/forgot`,
`/invite`, `/users/check`.

**Authentication and authorization considerations.** Unauthenticated. Impact depends on the value of
account discovery; critical when combined with weak password policy or no lockout.

**Common false positives.**
- Identical responses but you only tested once.
- Timing noise mistaken for a signal — measure many samples.

**Validation procedure.**
1. Show a statistically reliable difference for existing vs non-existing.
2. Demonstrate the difference is not rate limiting.

**Security impact.** Enables credential stuffing targeting, privacy leak (who has an account).

**Severity assessment.** Low to Medium alone; Medium/High with no lockout and sensitive accounts.

**Remediation.** Uniform responses and timing (dummy hash for missing users), generic messages,
rate limiting, CAPTCHA.

**Professional report example.**
> **Title:** Username enumeration via login response and timing
> **Severity:** Medium · CWE-204/CWE-208 · OWASP A07
> **Asset:** app.example.com
> **Description:** Existing users return `401 Invalid password`; missing users return `404 User not
> found` after ~40ms less, allowing reliable enumeration.

---

### JWT Authentication Flaws

**Technical explanation.** JWTs used for authentication that are accepted without proper verification:
unsigned (`alg:none`), signature not checked, expiry ignored, or claims trusted from the token without a
server-side lookup.

**Root cause.** The verifier decodes instead of verifies, or trusts `alg` from the header, or maps a
claim directly to a role.

**Common vulnerable patterns.**
- `alg:none` accepted.
- Signature verification disabled in dev and shipped.
- `exp`/`nbf` not enforced.
- `role`/`is_admin` read from token claims.
- Key confusion (see [jwt-security.md](jwt-security.md)).
- Long-lived tokens without revocation.

**Where to look for it.** `Authorization: Bearer`, cookies holding JWTs, mobile tokens, SSO tokens.

**Reconnaissance indicators.**
- JWT structure (`eyJ...`), header `alg`.
- Role/tenant claims.
- Token accepted after tampering.

**Detection methodology.**
1. Decode the JWT; inspect `alg`, claims.
2. Flip `alg` to `none`; re-send.
3. Tamper a claim (`role:admin`); re-send.
4. Change `exp`; re-send after expiry if possible.

**Safe testing methodology.** Your own token. Never forge a token for another user. Demonstrate with your
own account's privilege escalation.

**HTTP examples.**

```http
GET /api/me HTTP/1.1
Host: app.example.com
Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJhZG1pbiJ9.
```

**Relevant parameters and endpoints.** `Authorization`, `access_token`, `id_token`, `alg`, `role`,
`sub`, `exp`.

**Authentication and authorization considerations.** A JWT flaw is exploitable when a tampered/unverified
token authenticates as a user with different privileges. Full treatment in
[jwt-security.md](jwt-security.md).

**Common false positives.**
- Token rejected with `invalid signature` after tampering.
- `none` accepted only by a client-side library, server verifies.

**Validation procedure.**
1. Tamper token; show server accepts.
2. Show access to data/role you should not have.

**Security impact.** Impersonation, privilege escalation, full account takeover if `sub` is forgeable.

**Severity assessment.** Critical for `alg:none`/unsigned acceptance; High for claim tampering with
impact.

**Remediation.** Verify signature with a fixed algorithm allowlist, enforce `exp`/`nbf`/`iss`/`aud`,
never trust role claims without server check, use a maintained library, rotate keys.

**Professional report example.**
> **Title:** JWT `alg:none` accepted — authentication bypass
> **Severity:** Critical · CWE-347 · OWASP A07
> **Asset:** api.example.com
> **Description:** The API accepts an unsigned JWT with `alg:none`, allowing any user to forge arbitrary
> identity and role.

---

### SSO Vulnerabilities

**Technical explanation.** Flaws in SAML 2.0 or OIDC single sign-on: signature wrapping, assertion
replay, ACS URL manipulation, XML signature not verified, IdP-initiated assertion tampering, OIDC nonce
not checked.

**Root cause.** The SP trusts assertions/elements it did not sign, or validates signature over the wrong
element, or does not bind assertion to session/relay state.

**Common vulnerable patterns.**
- SAML XML Signature Wrapping (XSW): signed element is not the one consumed.
- Signature validation optional/skipped for some IdPs.
- Assertion replay (no `InResponseTo`/`NotOnOrAfter` checks).
- `RelayState` open redirect.
- ACS URL accepts cross-tenant assertions.
- OIDC `nonce`/`state` not validated.
- "Sign in with X" linking by email.

**Where to look for it.** `/saml/acs`, `/sso/callback`, IdP metadata endpoints, ACS URL config, SP
initiation endpoints.

**Reconnaissance indicators.**
- SAMLResponse in POST; inspect XML.
- Signature element placement.
- Multiple IdPs/tenants.

**Detection methodology.**
1. Intercept the SAMLResponse.
2. Decode; inspect signature reference and consumed assertion.
3. Attempt XSW: add a duplicate assertion with modified attributes outside the signed element.
4. Replay an assertion.
5. Test `RelayState` for open redirect.

**Safe testing methodology.** Use the program's test IdP/SP or your own accounts. Do not attempt to
impersonate real users. XSW proofs on your own account only.

**HTTP examples.**

```http
POST /saml/acs HTTP/1.1
Host: sp.example.com
Content-Type: application/x-www-form-urlencoded

SAMLResponse=PHNhbWxwOlJlc3BvbnNl...&RelayState=/dashboard
```

**Relevant parameters and endpoints.** `SAMLResponse`, `RelayState`, `SAMLRequest`, `assertion`,
`NameID`, `/saml/acs`, `/sso/callback`, `state`, `nonce`.

**Authentication and authorization considerations.** Demonstrates identity assertion bypass. Requires
control of one account and the ability to alter its assertion to another identity (e.g. admin) within
the test environment.

**Common false positives.**
- Signature covers the consumed element and XSW is rejected.
- Replay rejected via `InResponseTo`.
- `RelayState` sanitized to a relative path.

**Validation procedure.**
1. Show modified assertion accepted (logged in as altered identity).
2. Or show replay of a captured assertion.
3. Confirm the identity reached differs from your credentials.

**Security impact.** Authentication bypass into any account, often tenant-wide.

**Severity assessment.** Critical — SSO usually guards the whole organization.

**Remediation.** Validate signature over the exact consumed assertion (canonicalization-safe),
enforce `InResponseTo`/`NotOnOrAfter`/`Audience`, reject unsigned assertions, validate OIDC
`nonce`/`state`/`at_hash`, sanitize `RelayState` to same-origin paths, use vetted SAML libraries.

**Professional report example.**
> **Title:** SAML signature wrapping allows authentication as arbitrary user
> **Severity:** Critical · CWE-347/CWE-290 · OWASP A07
> **Asset:** sp.example.com
> **Description:** The SP validates the signature on the first `<Assertion>` but consumes the second,
> allowing an attacker to inject a `NameID` of any user while keeping a valid signature.

---

## Authentication review checklist

- [ ] Every route tested with no credentials and with a low-privilege token.
- [ ] Session ID rotation verified on login/logout/privilege change.
- [ ] Cookie flags (`HttpOnly`, `Secure`, `SameSite`) verified.
- [ ] Reset/OAuth/OTP token entropy and reuse tested.
- [ ] MFA enforced server-side, not by client flag.
- [ ] Enumeration tested on login/register/reset with timing.
- [ ] JWT verified: `alg`, signature, `exp`, claims; see [jwt-security.md](jwt-security.md).
- [ ] SSO assertions signature-bound and replay-protected.
- [ ] Logout invalidates server-side; tokens revoked.
