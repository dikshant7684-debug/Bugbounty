# JWT Security

JSON Web Tokens (JWTs) are stateless credentials. Their safety rests on cryptographic verification,
claim validation, and server-side authorization decisions — not on the token's mere presence. This file
covers algorithm confusion, signature-validation failures, header-parameter injection (kid/jku/x5u),
claim-handling flaws, and weak HMAC secrets.

## Contents

- [JWT Authentication Flaws](#jwt-authentication-flaws)
- [JWT Algorithm Confusion](#jwt-algorithm-confusion)
- [JWT Signature Validation Flaws](#jwt-signature-validation-flaws)
- [kid / jku / x5u Header Injection](#kid-jku-x5u-header-injection)
- [Claim Handling Flaws](#claim-handling-flaws)
- [Weak or Guessable HMAC Secrets](#weak-or-guessable-hmac-secrets)

Related: [authentication.md](authentication.md) — JWT entry for auth-level issues,
[../methodologies/authentication-testing.md](../methodologies/authentication-testing.md).

---

### JWT Authentication Flaws

**Technical explanation.** A JWT is accepted because it parses, not because it verifies. Common forms:
`alg:none`, signature verification disabled in code (e.g. library `decode()` called instead of
`verify()`), or a signature check that is present but bypassed by an alternate code path.

**Root cause.** The application treats token contents as authoritative without cryptographic proof, or
trusts `alg` supplied by the attacker (CWE-347, CWE-287, OWASP A07).

**Common vulnerable patterns.**
- `alg: none` accepted.
- JWT decode without signature verification (common in legacy or "compatibility" wrappers).
- Signature verified on one path but skipped on refresh/token-exchange paths.
- Long-lived tokens without revocation or rotation.
- Token transported in a client-readable location (localStorage) — exposure vector, not signature flaw.

**Where to look for it.** `Authorization: Bearer <jwt>`, `id_token`, `access_token`, cookies named
`token`/`auth`/`session`, mobile app auth headers, WebSocket `?token=` query params.

**Reconnaissance indicators.**
- Header payload structure `eyJhbG...`; `alg` field present.
- Same token works after logout or password change.
- Token contains plaintext `sub`, `role`, `tenant`, `email`.

**Detection methodology.**
1. Decode header and payload (base64url).
2. Send a token with `alg:none` and a modified payload to a protected endpoint.
3. Tamper a claim (e.g. `role: user → admin`) while keeping the original signature.
4. Check logout/password-change invalidation: reuse an old token.
5. Confirm which claims control server-side behavior by testing a self-owned second account.

**Safe testing methodology.** Use only tokens issued to your own accounts. Never forge tokens for real
users. Demonstrate escalation on your own privilege boundary.

**HTTP examples.**

```http
GET /api/me HTTP/1.1
Host: api.example.com
Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJyZXNlYXJjaGVyIiwicm9sZSI6ImFkbWluIn0.
```

```http
HTTP/1.1 200 OK
{"sub":"researcher","role":"admin","email":"researcher@example.com"}
```

If a signature-less token with `role: admin` returns admin data, verification is absent.

**Relevant parameters and endpoints.** `alg`, `typ`, `sub`, `role`, `tenant`, `exp`, `iat`, `iss`,
`aud`, `Authorization: Bearer`, `id_token`, `/oauth/token`, `/refresh`, WebSocket `?token=`.

**Authentication and authorization considerations.** The vulnerability is exploitable when a tampered
token authenticates as a different identity or role. If the server only reads `sub` to display your own
name and re-fetches authorization from the database, there is no authz bypass — report as information
disclosure at most.

**Common false positives.**
- Token rejected with `invalid signature` after tampering.
- `alg:none` accepted by the client SDK but rejected server-side.
- `role` claim present but ignored; authorization loaded from the DB.

**Validation procedure.**
1. Obtain a token for your own account.
2. Strip/modify signature or claims.
3. Send to a protected endpoint requiring another role.
4. Confirm access or denial; compare with the valid token.
5. Confirm the reached data/action belongs to a different identity/role.

**Security impact.** Impersonation, privilege escalation, full takeover if `sub` is forgeable.

**Severity assessment.** Critical for `alg:none`/unsigned acceptance enabling arbitrary identity;
High for claim tampering that changes role/tenant access.

**Remediation.** Use a maintained JOSE library; allowlist one expected algorithm; verify signature;
enforce `exp`, `nbf`, `iss`, `aud`; never trust role/tenant claims without server-side lookup; rotate
and revoke.

**Professional report example.**
> **Title:** JWT signature not verified — `alg:none` allows admin impersonation
> **Severity:** Critical · CWE-347 · OWASP A07
> **Asset:** api.example.com
> **Description:** The API accepts unsigned JWTs (`alg:none`) and trusts `role` from the payload.
> **Steps:** Send token with `alg:none`, `role:admin` to `/api/admin/users`.
> **Impact:** Full admin access without credentials.

---

### JWT Algorithm Confusion

**Technical explanation.** The server selects the verification algorithm from the token's `alg` header.
If it supports both RS256 (asymmetric, public key) and HS256 (symmetric, shared secret), an attacker
can change `alg: RS256 → HS256` and sign the token with the RS256 *public key* used as the HMAC secret.
The server then verifies the HS256 signature with the same public key, accepting a forged token.

**Root cause.** The verification routine uses `alg` from the header to choose both algorithm and key
without pinning the expected algorithm per context (CWE-347, OWASP A07).

**Common vulnerable patterns.**
- Library supports both RS256 and HS256 and selects algorithm from `alg`.
- Public key (or JWKS) fetchable and reused as HMAC secret.
- Multiple auth services share a token format but not an algorithm policy.
- `alg` header not validated against an allowlist.

**Where to look for it.** Any JWT-using API that exposes its public key or JWKS endpoint
(`/.well-known/jwks.json`), OAuth providers, service-to-service JWTs.

**Reconnaissance indicators.**
- `alg: RS256` in the header with a `kid` pointing to a public key/JWKS.
- A public key or JWKS endpoint reachable.
- Token verification errors change when `alg` is modified.

**Detection methodology.**
1. Capture a valid RS256 token and its public key/JWKS.
2. Re-encode the header with `alg: HS256`, keeping `kid` and payload.
3. Sign with the public key bytes as the HMAC secret.
4. Send to the API; acceptance indicates algorithm confusion.
5. Confirm the resulting identity differs from your own or grants a new privilege.

**Safe testing methodology.** Use your own token and your own test identity. Public keys are public —
using them as HMAC material in a test against your own token is not sensitive data theft.

**HTTP examples.**

Valid RS256 token header:

```json
{"alg":"RS256","typ":"JWT","kid":"abc123"}
```

Forgery header:

```json
{"alg":"HS256","typ":"JWT","kid":"abc123"}
```

Sign the new header+payload with `HMAC-SHA256(public_key_bytes, header.payload)`. If the server
verifies using the same public key material, it accepts.

**Relevant parameters and endpoints.** `alg`, `kid`, `jku`, RS256/HS256, `/.well-known/jwks.json`,
`/oauth/token`, API bearer endpoints.

**Authentication and authorization considerations.** Requires obtaining the public key (normally public)
and signing with it. The impact is forging any subject/role claim the server trusts.

**Common false positives.**
- Server pins RS256 and rejects HS256 tokens.
- Server uses a separate HMAC secret, not the public key.
- Token rejected at claim validation even though signature passes.

**Validation procedure.**
1. Show a valid RS256 token works.
2. Show the HS256 re-signed token with the public key as secret is accepted.
3. Show the resulting session/identity is attacker-chosen (your second test identity).

**Security impact.** Forgery of any JWT claim the server trusts — arbitrary user/role/tenant
impersonation.

**Severity assessment.** Critical when arbitrary identity/role can be forged.

**Remediation.** Pin the expected algorithm per endpoint/service; never select algorithm from `alg`;
use a dedicated verification key; reject `alg` mismatch; prefer RS256/ES256 only and disable HS256 if
not needed.

**Professional report example.**
> **Title:** JWT algorithm confusion RS256→HS256 allows token forgery
> **Severity:** Critical · CWE-347 · OWASP A07
> **Asset:** api.example.com
> **Description:** Changing `alg` to `HS256` and signing with the RS256 public key yields an accepted
> token, allowing arbitrary claim forgery.

---

### JWT Signature Validation Flaws

**Technical explanation.** The server checks *a* signature but not necessarily the right one: wrong key,
missing key binding, `kid` pointing to an attacker-controlled key, expiry ignored, or signatures
accepted from any key in a JWKS set.

**Root cause.** Signature verification is incomplete: key not bound to issuer/context, expiry not
enforced, or `kid` accepted without pinning (CWE-345, CWE-287, OWASP A07).

**Common vulnerable patterns.**
- `exp` present but never checked (tokens never expire).
- `kid` used to look up a key from JWKS without restricting to the expected issuer.
- Any key in the JWKS set accepted.
- Signature checked but `alg` mismatch allowed (e.g. RS256 token verified with an HS key).
- No signature check on token refresh/exchange endpoints.

**Where to look for it.** Token verification code paths, JWKS endpoints, refresh flows, IdP-initiated
SSO assertions, mobile token validation.

**Reconnaissance indicators.**
- Old tokens still work after long inactivity.
- `kid` values that change or reference external URLs.
- Tokens from a different IdP accepted.

**Detection methodology.**
1. Capture a valid token; note `kid`, `exp`, `iss`.
2. Tamper `exp` to far future; resend.
3. Re-sign with a key you control and set `kid` to your key ID if JWKS is fetchable/updatable.
4. Use a token from a different environment (staging) against production.
5. Replay a token after logout/password change.

**Safe testing methodology.** Your own tokens and keys only. Do not alter production JWKS or real
issuers.

**HTTP examples.**

```http
GET /api/me HTTP/1.1
Authorization: Bearer eyJraWQiOiJhYmMxMjMiLCJhbGciOiJSUzI1NiJ9.eyJleHAiOjE4OTM0NTY3ODksInN1YiOiJyZXNlYXJjaGVyIn0.<sig>
```

A far-future `exp` still accepted → expiry not enforced.

**Relevant parameters and endpoints.** `kid`, `exp`, `iss`, `aud`, `jku`, `x5u`, `jwks_uri`,
`/oauth/token`, `/refresh`, `/sso/callback`.

**Authentication and authorization considerations.** Expiry/key flaws affect all tokens from an issuer;
scope depends on claim trust.

**Common false positives.**
- `exp` tampered but server rejects with `token expired`.
- `kid` unknown → key lookup fails → 401.
- Staging token rejected because issuer differs.

**Validation procedure.**
1. Show tampered `exp` accepted (or old token after logout).
2. Show a self-signed token with a controlled `kid` accepted (if JWKS controllable in test env).
3. Confirm resulting identity.

**Security impact.** Forged or never-expiring tokens → impersonation, persistent access.

**Severity assessment.** Critical for key/subject forgery; High for expiry-only bypass (depends on
session sensitivity).

**Remediation.** Enforce signature with pinned algorithm and key; validate `exp`/`nbf`/`iss`/`aud`;
bind `kid` to a trusted issuer; reject unknown keys; use short lifetimes and rotation.

**Professional report example.**
> **Title:** JWT expiry not enforced — tokens valid indefinitely
> **Severity:** High · CWE-287 · OWASP A07
> **Asset:** api.example.com
> **Description:** Tokens with `exp` in the distant past are still accepted, so a stolen or old token
> never becomes useless.

---

### kid / jku / x5u Header Injection

**Technical explanation.** JWT header parameters tell the verifier which key to use. `kid` (key ID),
`jku` (JWKS URL), and `x5u` (X.509 URL) can be abused: an attacker points the verifier at a key they
control, signs a token, and the server accepts it. `kid` can also be used for path traversal, SQL
injection, or SSRF in key lookup.

**Root cause.** The verifier trusts header-supplied key material or URLs without pinning (CWE-347,
CWE-918, OWASP A07).

**Common vulnerable patterns.**
- `jku` points to an attacker-controlled `jwks.json` containing a public key the attacker holds the
  private half of.
- `x5u` points to an attacker-controlled certificate.
- `kid` interpolated into a filesystem path (`keys/{kid}.pem`) → path traversal to read arbitrary files
  or use unexpected keys.
- `kid` interpolated into a SQL query → SQL injection in key selection.
- `kid` causing an outbound request to an attacker host (SSRF-like key fetch).

**Where to look for it.** Any JWT verification that reads `kid`/`jku`/`x5u`, JWKS endpoints, key
rotation flows, IdP metadata upload.

**Reconnaissance indicators.**
- `kid` present in header.
- `jku`/`x5u` present.
- Key lookup errors vary with `kid` value (file not found vs SQL error).

**Detection methodology.**
1. Capture a token; note `kid`, `jku`, `x5u`.
2. Set `jku` to `https://attacker.example/jwks.json` hosting a key you control; sign with matching
   private key; send.
3. Set `kid` to `../../etc/passwd` or `' UNION SELECT ...` and observe error differences.
4. Confirm only tokens signed by your key are accepted.

**Safe testing methodology.** Host your own JWKS on a domain you control. Only test key lookup with
payloads against your own test service; do not read real server files beyond proving the vector with a
safe sentinel file (e.g. a file you placed for testing).

**HTTP examples.**

```http
GET /api/me HTTP/1.1
Authorization: Bearer eyJraWQiOiJuZXcta2V5IiwiYWxnIjoiSFMyNTYiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJhdHRhY2tlciJ9.<sig>
```
with `jku: https://attacker.example/jwks.json`.

If accepted, the server trusted an attacker-controlled key.

**Relevant parameters and endpoints.** `kid`, `jku`, `x5u`, `jwks_uri`, `/oauth/token`, `/refresh`,
`/.well-known/jwks.json`.

**Authentication and authorization considerations.** Key substitution forges any subject/role claim.
Requires network reachability to your `jku` host if the server fetches it (may be blocked — test
whether fetch happens).

**Common false positives.**
- `jku` fetched but signature still verified against pinned keys.
- `kid` path traversal blocked by the OS/key store.
- `jku` to an external host blocked by egress firewall.

**Validation procedure.**
1. Host a JWKS with your key.
2. Sign a token with your private key, set `jku` to your URL.
3. Show the server verifies and accepts.
4. Confirm identity/role is yours (attacker-chosen).

**Security impact.** Arbitrary token forgery → impersonation, privilege escalation.

**Severity assessment.** Critical.

**Remediation.** Pin `kid`/`jku`/`x5u` to trusted, pre-registered values; never fetch `jku`/`x5u` at
runtime from untrusted sources; use a static allowlist of keys; validate `kid` strictly (alphanumeric
only, no path characters).

**Professional report example.**
> **Title:** JWT `jku` trusted — attacker-controlled key forges tokens
> **Severity:** Critical · CWE-347 · OWASP A07
> **Asset:** api.example.com
> **Description:** The `jku` header is fetched and used to verify the signature. Hosting a JWKS lets an
> attacker sign arbitrary tokens.

---

### Claim Handling Flaws

**Technical explanation.** The server verifies the signature but then trusts claims inside the token
(`role`, `tenant`, `org`, `email`, `sub`) without re-checking them against server-side state. Or it
fails to validate standard claims (`iss`, `aud`, `nonce`, `exp`, `nbf`), allowing cross-service or
replayed tokens.

**Root cause.** Authorization decisions derived from token payload instead of server-side principal
lookup (CWE-287, OWASP A07).

**Common vulnerable patterns.**
- `role: admin` in payload grants admin without DB check.
- `tenant_id` from token switches tenant context.
- `iss`/`aud` not checked → a token from another service/client accepted.
- `nonce` not checked in OIDC → replay.
- `email` from token used to load the account without verifying the issuer.

**Where to look for it.** APIs that decode JWTs and branch on claims, multi-tenant apps, OIDC logins,
service-to-service calls.

**Reconnaissance indicators.**
- Payload contains `role`, `tenant`, `org`, `scope`, `permissions`.
- Same token works across services/audiences.
- Token accepted after the underlying account was deleted/disabled.

**Detection methodology.**
1. Decode your token; list all claims.
2. Tamper `role`/`tenant`/`org`; resend with valid signature if you can, or observe server behavior if
   signature is enforced but claims are trusted.
3. Use a token from a different client/audience against this API.
4. Delete/disable your test account; see if its token still works.
5. OIDC: omit or replay `nonce`.

**Safe testing methodology.** Your own tokens; cross-tenant tests only between tenants you control.

**HTTP examples.**

```json
{"sub":"alice","role":"user","tenant":"t-alice"}
```

Tampered:

```json
{"sub":"alice","role":"admin","tenant":"t-victim"}
```

If accepted → claim trust flaw.

**Relevant parameters and endpoints.** `role`, `tenant`, `org`, `scope`, `permissions`, `iss`, `aud`,
`nonce`, `exp`, `nbf`, `sub`, `email`.

**Authentication and authorization considerations.** Claim trust is only a flaw when it changes server
behavior across identities/tenants you should not reach.

**Common false positives.**
- `role` claim present but server re-queries the DB.
- Token from another audience rejected.
- Claim tamper rejected at signature verification.

**Validation procedure.**
1. Show claim-tampered token accepted (or cross-issuer/audience token accepted).
2. Show the accessed data/action belongs to a different identity/tenant.
3. Confirm with a clean second attempt.

**Security impact.** Privilege escalation, tenant escape, impersonation.

**Severity assessment.** Critical for arbitrary role/tenant; Medium/High for narrower claim abuse.

**Remediation.** Treat claims as hints only; re-load authorization from server-side principal store;
validate `iss`/`aud`/`exp`/`nbf`/`nonce`; short lifetimes; revocation list.

**Professional report example.**
> **Title:** JWT `role` claim trusted server-side — user escalates to admin
> **Severity:** Critical · CWE-287 · OWASP A07
> **Asset:** api.example.com
> **Description:** The API verifies the JWT signature but applies `role` from the payload directly,
> allowing a user token with `role:admin` to access admin endpoints.

---

### Weak or Guessable HMAC Secrets

**Technical explanation.** HS256/HS384/HS512 JWTs rely on a shared secret. If that secret is weak,
short, or leaked, an attacker can offline-brute-force it and forge tokens for any subject/role. The
flaw is cryptographic: the secret does not have enough entropy.

**Root cause.** A weak signing secret (low entropy, default, hardcoded, or derivable) used for symmetric
JWT signing (CWE-347, CWE-521, OWASP A07).

**Common vulnerable patterns.**
- `secret`, `changeit`, `development-secret` in production.
- Secret derived from app name, timestamp, or low-entropy source.
- Same secret across all environments (dev/staging/prod).
- Secret committed to source and extractable.

**Where to look for it.** JWT-signing code/config, environment variables, source repositories (see
[cloud-security.md](cloud-security.md) for exposed secrets), mobile app binaries.

**Reconnaissance indicators.**
- HS256 tokens in use.
- Weak-looking secret in source/config you can read (your own repo/test env).
- Identical tokens across environments for the same payload (suggests static weak secret).

**Detection methodology.**
1. Confirm HS256 tokens and obtain the algorithm.
2. If the secret is discoverable in source/config you control, verify it signs valid tokens.
3. Offline brute force: capture a HS256 token, attempt a small wordlist against your own token only.
   Never brute force a production key space aggressively; that is typically out of scope and may be
   considered abuse.
4. If cracked, forge a token for a test identity and confirm acceptance.

**Safe testing methodology.** Only your own token and wordlist; small attempt count; stop on success.
Do not attempt to crack real users' or production secrets at scale.

**HTTP examples.**

```http
GET /api/admin HTTP/1.1
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhdHRhY2tlciIsInJvbGUiOiJhZG1pbiJ9.<sig>
```

Forged with a cracked `secret=development` → accepted as admin.

**Relevant parameters and endpoints.** `alg: HS256/HS384/HS512`, signing secret, `/oauth/token`,
bearer endpoints.

**Authentication and authorization considerations.** HMAC compromise allows forgery of any subject.
Scope = all tokens signed with that secret.

**Common false positives.**
- HS256 used with a strong, long secret (not crackable in practice).
- Token rejected despite knowing the algorithm (wrong secret).
- Secret found in source but not the one used for signing.

**Validation procedure.**
1. Confirm HS256.
2. Crack/derive secret (small scope, own token).
3. Forge a token for a second self-owned identity.
4. Confirm server accepts and grants that identity.

**Security impact.** Forgery of any JWT signed with the compromised secret → full impersonation of any
user/role.

**Severity assessment.** Critical if the secret is practically crackable and tokens carry authz claims.

**Remediation.** Use RS256/ES256 asymmetric signing where possible; if HS256, use a high-entropy secret
(≥256 bits) from a KMS/secret store, unique per environment, never committed; rotate; short lifetimes.

**Professional report example.**
> **Title:** Weak HS256 JWT secret allows token forgery
> **Severity:** Critical · CWE-347/CWE-521 · OWASP A07
> **Asset:** api.example.com
> **Description:** HS256 tokens are signed with a low-entropy secret; an attacker can offline-crack it
> and forge arbitrary tokens.
> **Impact:** Impersonation of any user including administrators.
