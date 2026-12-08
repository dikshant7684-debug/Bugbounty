# API Security

## Contents

- [Broken Object-Level Authorization (BOLA / IDOR)](#broken-object-level-authorization-bola--idor)
- [Broken Authentication in APIs](#broken-authentication-in-apis)
- [Broken Function-Level Authorization](#broken-function-level-authorization)
- [Excessive Data Exposure](#excessive-data-exposure)
- [Mass Assignment](#mass-assignment)
- [Server-Side Parameter Pollution](#server-side-parameter-pollution)
- [GraphQL Security](#graphql-security)
- [REST Misconfiguration](#rest-misconfiguration)
- [API Rate Limiting / Resource Exhaustion](#api-rate-limiting--resource-exhaustion)
- [Improper Inventory Management](#improper-inventory-management)

Related: [authorization.md](authorization.md) (web IDOR/BFLA foundations), [authentication.md](authentication.md), [jwt-security.md](jwt-security.md), [file-security.md](file-security.md) (presigned URLs), [../methodologies/api-testing.md](../methodologies/api-testing.md).

APIs concentrate risk in predictable places: object references, function-level guards, and field exposure. The core discipline: maintain a request matrix (accounts × roles × objects × methods) and prove each cell with *your own* test accounts/objects. Mapping to OWASP API Security Top 10 (2023) is noted per subtype.

---

### Broken Object-Level Authorization (BOLA / IDOR)

**Technical explanation.** The API returns/mutates an object by ID without verifying the caller owns or may access *that* object. Object-level authorization must run on every handler that takes an identifier — ID being unguessable is not a control.

**Root cause.** Missing per-object ownership/tenant checks (CWE-862 / CWE-639, OWASP API1:2023).

**Common vulnerable patterns.**
- `GET /api/orders/{id}` fetches by ID, auth checks only "logged in".
- Nested resources unchecked at parent or child level (`/users/{a}/orders/{b}` checks a, not b∈a).
- Alternate ID encodings (UUID vs sequential,GraphQL node IDs) skipping checks.
- Tenant parameter trusted from request (`X-Tenant-Id`, body field) instead of token claims.

**Where to look for it.** Every `{id}` route: users, orders, invoices, documents, messages, files, admin-adjacent objects. Include read *and* write verbs, exports, and nested paths.

**Reconnaissance indicators.**
- Second test account's object ID returns data to account A (IDs harvested from own traffic — never guessed at real users').
- Sequential IDs; same handler serves all tenants.

**Detection methodology.**
1. Build matrix: accounts A/B (same role, different tenants where applicable), objects owned by each.
2. Replay A's requests with B's object IDs (and vice versa) across verbs/routes/versions.
3. Test delete/update/export variants in lab-safe canary objects.

**Safe testing methodology.** Only your own test accounts and objects. Never enumerate real users' IDs randomly (sequential probing of real objects is access to real data — prohibited). If you learn another user's ID incidentally (e.g., from your own leaked test data), do not fetch their data; report the *pattern* from your accounts. Destructive variants only on your own canary objects.

**HTTP examples.**

```http
GET /api/orders/7001 HTTP/1.1
Host: api.example.com
Authorization: Bearer <account-B-token>

# 7001 belongs to account A (researcher-owned)
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":7001,"owner":"account-a@example.com","total":42.00}
```

B reads A's own test order → BOLA demonstrated.

**Relevant parameters and endpoints.** Path IDs, query `?id=`, body `resource_id`, GraphQL `node(id:)`; all `/api/*/{id}` routes.

**Authentication and authorization considerations.** Compare three cells: owner (200), other-user (must be 403/404), unauthenticated (401). Uniform 404 vs 403 handling noted but either is acceptable if data is not leaked. Admin-role access is intended — separate finding class (BFLA).

**Common false positives.**
- Object is intentionally public/shared (public profile endpoint) — verify intended visibility from docs/UI behavior.
- ID is a random capability URL by design (unguessable token = access) — assess token entropy/lifetime per program policy; most programs still require authz.
- 200 response with empty/redacted object — confirm actual data exposure in body.

**Validation procedure.**
1. Owner baseline succeeds. 2) Other-account access to same object succeeds with real data (state change: canary field). 3) Unauthenticated control behaves correctly (401/403) or is itself a finding (auth bypass). 4) Repeat on a second object/resource type if claiming systematic BOLA.

**Security impact.** Cross-user/tenant data read and modification — the most common critical API flaw class.

**Severity assessment.** High/Critical scaling with data sensitivity and write access; tenant-crossing admin-adjacent objects raise further. Read-only low-sensitivity public-adjacent objects lower.

**Remediation.** Centralized object-level authorization in handlers (owner/tenant from token claims, never request-supplied); deny by default; use indirect references where feasible as defense-in-depth (not a substitute). Add cross-account regression tests per resource.

**Professional report example.**
> **Title:** BOLA: any authenticated user can read any order by ID
> **Severity:** Critical (CWE-639, OWASP API1:2023) · **Asset:** api.example.com
> **Summary:** `GET /api/orders/{id}` performs no ownership check. Test account B read test account A's order (own data only).
> **Steps:** 1) Create order as A. 2) Request as B with A's order ID → 200 with A's order data. 3) Unauthenticated request → 401 (control). Screenshots attached.
> **Impact:** Cross-account order/payment data disclosure for all users.
> **Remediation:** Enforce ownership from token subject on every object handler; add cross-tenant tests.

---

### Broken Authentication in APIs

**Technical explanation.** API authentication mechanisms are flawed independently of web login: weak token issuance, credential endpoints without protections (rate limiting, lockout), token leakage in responses/logs, password-reset/token flows via API, and mobile-app hardcoded secrets accepted by the API.

**Root cause.** Flawed credential/token lifecycle in API layer (CWE-287 / CWE-798 / CWE-649, OWASP API2:2023).

**Common vulnerable patterns.**
- Login/reset endpoints with no rate limiting or lockout (credential stuffing enabler) — test only per program permission with own accounts.
- Hardcoded/mobile API keys accepted as authentication (extracted from app binary by owner testing — app analysis is in-scope for mobile programs).
- Token returned in body *and* usable indefinitely; no revocation on password change.
- Reset tokens predictable/short, returned via API responses to unauthenticated callers.
- Debug/backdoor auth headers (`X-Debug-User`, test-mode flags) honored in prod.

**Where to look for it.** `/auth/*`, `/login`, `/token`, `/oauth/token`, reset flows, mobile API clients, API keys in JS/mobile bundles.

**Reconnaissance indicators.**
- No throttling on repeated failed logins (own account, slow, per program rules).
- Static key material in client bundles that the API accepts standalone.
- Tokens in GET responses/logs/URLs (token in query string leaks via logs/Referer).

**Detection methodology.**
1. Map auth endpoints/methods (obtain, refresh, revoke, reset).
2. With own accounts: test old-token validity after logout/password change; token entropy/lifetime; reset token properties (length, single-use, expiry — with own account only).
3. Mobile: analyze own-obtained app binary config for embedded credentials; test whether key alone (no user credential) reaches anything sensitive — report exposure class accurately (an embedded key that only identifies the app ≠ user auth bypass).

**Safe testing methodology.** Own accounts only. Never credential-stuff or brute-force real accounts (DoS + unauthorized access). Rate-limit tests: minimal counts, stop at evidence, prefer timing/lockout behavior on own account over volume. Extracted client secrets: report with redaction; do not use against other users' data.

**HTTP examples.**

```http
POST /api/auth/token HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"grant_type":"password","username":"own-test@example.com","password":"<own-password>"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"access_token":"...","refresh_token":"...","expires_in":86400}
```

Then: change password → replay old refresh token (own account) → acceptance proves revocation flaw.

**Relevant parameters and endpoints.** `access_token`, `refresh_token`, `api_key`, `Authorization`, reset `token`; `/auth/*`, `/oauth/*`, `/login`, `/reset`.

**Authentication and authorization considerations.** Distinguish app-identity keys (client credentials) from user credentials. JWT-specific flaws → jwt-security.md. OAuth flow flaws → authentication.md.

**Common false positives.**
- Embedded key is a public client-id-style identifier with no embedded secret authority (cannot alone access user data) — rate as hardening/info unless abused.
- Rate limiting present but generous — demonstrate actual bypass (e.g., per-IP only, resettable headers) or drop.
- Token longevity accepted risk per program docs — cite program posture.

**Validation procedure.**
1. Own-account lifecycle tests (issue/revoke/rotate/reset) documented. 2) Flaw reproduced (e.g., revoked token accepted). 3) Controls: valid flows for other accounts unaffected in testing.

**Security impact.** Account takeover, persistent unauthorized access, credential-stuffing enablement.

**Severity assessment.** High–Critical for takeover-grade flaws (revocation failure, predictable reset, auth-token acceptance); Medium for missing throttling alone; Informational for public client IDs.

**Remediation.** Short-lived access + rotating refresh with reuse detection; revoke on credential change/logout; rate-limit + lockout/anomaly on auth endpoints; secrets server-side only; tokens out of URLs/logs.

**Professional report example.**
> **Title:** Refresh tokens remain valid after password change
> **Severity:** High (CWE-613, OWASP API2:2023) · **Asset:** api.example.com
> **Summary:** After changing the password on a test account, previously issued refresh tokens still obtain access tokens.
> **Steps:** 1) Obtain tokens (own account). 2) Change password. 3) Replay old refresh token → new access token issued (attached). 4) New password login works (control).
> **Impact:** Stolen tokens survive credential rotation; victims cannot evict attackers by password change.
> **Remediation:** Revoke refresh families on password change/logout; rotation with reuse detection.

---

### Broken Function-Level Authorization

**Technical explanation.** Administrative or privileged *functions* (endpoints/actions) are reachable by low-privilege users because function-level checks are missing. Distinct from BOLA (wrong object) — here the *action itself* is forbidden for the caller's role.

**Root cause.** Missing role/privilege checks on privileged endpoints; reliance on UI hiding (CWE-862, OWASP API5:2023).

**Common vulnerable patterns.**
- `DELETE /api/users/{id}`, `POST /api/admin/*` callable by regular users.
- Role field settable via profile update (→ mass assignment subtype) or role check only in web UI while API serves admins.
- Version drift: v1 admin endpoints guarded, v2 not (see authorization.md patterns).
- Method drift: GET guarded, DELETE on same path not.

**Where to look for it.** Admin panels' backing APIs, user/role management, billing/refund ops, feature-flag/config endpoints, internal tooling APIs.

**Reconnaissance indicators.**
- Low-privilege token receives 200 (not 403) on admin-shaped routes discovered in bundles/docs/admin traffic (own admin test account traffic capture).
- UI-only hiding: admin menu absent but API callable.

**Detection methodology.**
1. Capture admin actions as own admin test account (if program provides) or from docs/bundles.
2. Replay as low-privilege own account; compare status/effect (canary objects only).
3. Sweep verbs/versions for the same function.

**Safe testing methodology.** Own accounts/roles and canary objects. Never perform admin actions on real users (no deleting real accounts, no granting yourself real privileges beyond your own test accounts — granting *your test account* admin via the flaw on test accounts you own is the standard proof where program permits; reset after).

**HTTP examples.**

```http
GET /api/admin/users HTTP/1.1
Host: api.example.com
Authorization: Bearer <low-privilege-own-token>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

[{"id":1001,"email":"a@example.com","role":"user"},{"id":1002,"email":"b@example.com","role":"user"}]
```

(Limited to researcher's own test accounts in the returned page — or paginated proof with own accounts only; do not dump full user lists.)

**Relevant parameters and endpoints.** `/admin/*`, `/users` management, role/permission assignments; all privileged verbs.

**Authentication and authorization considerations.** Matrix: unauthenticated 401, low-priv 403 expected, admin 200. BFLA = low-priv cell succeeds. Note whether the data returned is limited to test accounts by construction (test tenant) — state scope honestly.

**Common false positives.**
- Endpoint returns only public/self info to low-priv users (misleading path name) — verify sensitivity/effect.
- 200 with empty/redacted payload.
- Intended delegated admin (support role by design) — verify role model from docs.

**Validation procedure.**
1. Admin baseline works. 2) Low-priv own account performs/reads admin function (canary effect). 3) Unauthenticated control. 4) Revert canary effects (demote test account/deleted canary).

**Security impact.** Full administrative compromise via API: user management, data access, configuration.

**Severity assessment.** Critical when admin functions (user/role/billing) are callable by any authenticated user; High for sensitive reads; scale by function.

**Remediation.** Server-side role checks in a shared guard on every privileged route/verb/version; deny by default; contract tests per role matrix.

**Professional report example.**
> **Title:** Broken function-level authorization: regular users can call admin user-management API
> **Severity:** Critical (CWE-862, OWASP API5:2023) · **Asset:** api.example.com
> **Summary:** `GET/DELETE /api/admin/users/*` accept any authenticated token. The researcher's low-privilege test account listed test-tenant users and deleted a canary test user (restored/recreated note... — canary deleted as intended proof, test tenant only).
> **Steps:** Admin baseline; low-priv replay results; unauthenticated 401 control. Attached.
> **Impact:** Any account can administer all users.
> **Remediation:** Enforce admin role in API guard for all admin routes/verbs; role-matrix tests.

---

### Excessive Data Exposure

**Technical explanation.** APIs return full objects (including fields the UI never shows) because the client is trusted to filter. Sensitive fields — password-reset tokens, internal flags, PII of related users, secrets — ride along in responses.

**Root cause.** Returning ORM entities/full records instead of response DTOs/serializers with field allowlists (CWE-209 / CWE-201, OWASP API3:2023).

**Common vulnerable patterns.**
- `GET /api/users/{id}` returns `password_hash`, `reset_token`, `internal_notes`, `created_by_admin` fields.
- List endpoints return all columns for all rows.
- Error responses with stack/SQL/internal hostnames (see also information-disclosure.md).

**Where to look for it.** Every GET/list response — diff API JSON vs UI rendering (UI shows 4 fields, API returns 14).

**Reconnaissance indicators.**
- Extra fields vs UI (compare network responses to rendered page).
- Field names suggesting secrets (`token`, `secret`, `hash`, `internal_`, `admin_`).

**Detection methodology.**
1. Collect API responses for own objects; inventory fields vs UI/displayed data.
2. Classify fields: public, own-sensitive (own token/hash — still a flaw), others'-data.
3. Check list vs detail endpoints and versions for wider exposure.

**Safe testing methodology.** Own accounts/objects. If a response incidentally contains others' sensitive fields, stop expanding access, redact in report, notify per program rules. Harvesting at scale to prove scope is prohibited — a few own-object samples plus field analysis suffice.

**HTTP examples.**

```http
GET /api/users/1001 HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":1001,"name":"Test User","email":"own@example.com","password_hash":"<redacted>","reset_token":"<redacted>","is_admin":false}
```

Even on *own* object, hash/reset_token exposure is reported (credential material).

**Relevant parameters and endpoints.** All object GETs/lists; fields: `*_token`, `*_hash`, `secret`, `internal_*`, `ssn`, `dob`, payment fields.

**Authentication and authorization considerations.** Exposure to the *owner* still matters for credential material. Exposure of others' fields usually co-occurs with BOLA — separate the claims with separate evidence.

**Common false positives.**
- Fields are public by design (display name, public avatar URL).
- Hash is a deliberately public checksum (non-credential) — verify semantics; password hashes/reset tokens are never public.
- Test/sandbox data only.

**Validation procedure.**
1. Capture own-object response; list excess fields. 2) Confirm fields absent from UI. 3) Classify sensitivity; redact values in report.

**Security impact.** Credentialmaterial leakage (hash cracking, reset hijack), PII overexposure, internal intel for chaining.

**Severity assessment.** High when credential/PII fields exposed; Medium for internal-metadata fields; Low for benign extras. Scale with BOLA combination.

**Remediation.** Response DTOs with explicit field allowlists per endpoint/role; never serialize entities directly; strip secrets at the model layer; review error responses.

**Professional report example.**
> **Title:** User API returns password hash and reset token
> **Severity:** High (CWE-209, OWASP API3:2023) · **Asset:** api.example.com
> **Summary:** `GET /api/users/{own-id}` includes `password_hash` and a live `reset_token` not shown in UI. Fields redacted in this report; values were from the researcher's test account.
> **Steps:** Own-object request/response attached (redacted). UI comparison shown.
> **Impact:** Credential-material exposure enables offline cracking/reset abuse if combined with access flaws.
> **Remediation:** DTO field allowlists; exclude credential fields from serializers.

---

### Mass Assignment

**Technical explanation.** The API binds request JSON directly onto server objects/entities, letting the caller set fields never intended to be client-writable: `role`, `is_admin`, `balance`, `owner_id`, `verified`, tenant IDs. The client supplies what the server should decide.

**Root cause.** Object binding without field allowlists (CWE-915, OWASP API3:2023 adjacent — classed under Broken Object Property Level Authorization in API3:2023).

**Common vulnerable patterns.**
- `PUT /users/{id} {"role":"admin"}` on own profile succeeds.
- Registration accepting `is_admin`, `balance`, `tenant_id`, `email_verified`.
- ORM `update(**request.json)` / `Object.assign(entity, body)` patterns.

**Where to look for it.** Create/update endpoints (registration, profile PATCH/PUT, product/order creation with price/owner fields). Diff UI-submitted fields vs accepted fields (send extra probe fields on own objects).

**Reconnaissance indicators.**
- Response echoes server-side fields that mirror request extras (set `role` in request → `role` changed in response).
- Error messages listing model fields.

**Detection methodology.**
1. Baseline legitimate create/update on own object; record accepted fields.
2. Add probe fields (`is_admin`, `role`, `balance`, `owner_id`, `verified`) targeted at own object; observe persistence in subsequent GET.
3. Vary field names from model hints (docs, errors, JS types).

**Safe testing methodology.** Own accounts/objects only. Privilege-escalation probes on your own test account, reverted immediately if persistent (or left on the dedicated test account per program rules — denormalize after capture and note it). Never set fields on real users' objects.

**HTTP examples.**

```http
PATCH /api/users/1001 HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"display_name":"Test","is_admin":true}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":1001,"display_name":"Test","is_admin":true}
```

(Own test account; demoted/restored after capture.)

**Relevant parameters and endpoints.** Body fields on create/update: `role`, `is_admin`, `balance`, `credits`, `owner_id`, `tenant_id`, `verified`, `status`; registration endpoints especially.

**Authentication and authorization considerations.** Mass assignment *is* an authorization flaw executed through property binding. Prove persistence + effect (e.g., admin-only endpoint now reachable by own test account) where program permits, on own accounts.

**Common false positives.**
- Extra fields ignored (response does not persist them; server-side guard strips) — verify via fresh GET, not just echo.
- Field legitimately client-writable by design (display preferences).
- Type validation rejects booleans/ints for string fields (still note partial bindings of correctly-typed fields).

**Validation procedure.**
1. Baseline own update. 2) Probe field persists (fresh GET). 3) Effect demonstrated on own account (privilege/credit/state). 4) Reverted; controls: unknown fields ignored/rejected as expected elsewhere.

**Security impact.** Privilege escalation, financial manipulation (balance/price), ownership transfer, verification bypass.

**Severity assessment.** Critical/High when role/owner/balance fields settable; Medium for low-impact state fields. Registration-time admin flags are typically Critical.

**Remediation.** Explicit input DTOs with per-endpoint writable-field allowlists; deny unknown fields; set privileged fields server-side only; negative tests per writable surface.

**Professional report example.**
> **Title:** Mass assignment on profile update allows setting `is_admin`
> **Severity:** Critical (CWE-915, OWASP API3:2023) · **Asset:** api.example.com
> **Summary:** `PATCH /api/users/{id}` binds the full request body to the user entity. The researcher's test account set `is_admin:true`, persisted, and could then call an admin endpoint (own test tenant).
> **Steps:** Baseline update; probe update; fresh GET persists flag; admin endpoint succeeds as test account; flag reverted. Attached.
> **Impact:** Any user can self-promote to administrator.
> **Remediation:** Writable-field allowlist DTOs; reject/strip privileged fields from client input.

---

### Server-Side Parameter Pollution

**Technical explanation.** When duplicate parameters appear (`?id=1&id=2` or duplicate JSON keys/body+query mixes), different layers (framework, validation, business logic) may read *different* values — first wins here, last wins there, array vs scalar — letting an attacker smuggle a value past a check that consumed the other copy.

**Root cause.** Inconsistent parameter handling across the stack (CWE-235-adjacent / CWE-1026, OWASP API3:2023 context). Note distinction: HPP defenses exist (reject duplicates); the flaw is *differential* consumption.

**Common vulnerable patterns.**
- `GET /api/transfer?to=attacker&to=victim` — auditor sees one, executor uses other.
- Validation checks query `role=user`; handler reads body `role=admin` (or last duplicate).
- JSON duplicate keys: parsers keep first or last inconsistently vs validators (strict JSON forbids duplicates — test tolerance).
- Header+body or path+query dual sources (e.g., tenant in both `X-Tenant` and `?tenant=` with different precedence in authz vs data layers).

**Where to look for it.** Endpoints where the same parameter is validated/authorized in one place and used in another (gateways, WAFs, BFFs), multi-source APIs, legacy layers.

**Reconnaissance indicators.**
- Duplicate params not rejected; behavior differs by order (swap order → different result).
- Array-shaped values accepted where scalars expected.

**Detection methodology.**
1. Baseline single-value behavior (own objects).
2. Duplicate-value tests in both orders; observe which value the *effect* (state change/response) uses vs which a naive checker would see.
3. JSON duplicate keys; query+body duplicates; header/query duplicates for tenant/role-ish fields — effects on own canary objects only.

**Safe testing methodology.** Own accounts/objects/canary state changes only. Goal: show differential effect (e.g., amount/destination actually executed differs from validated one). Never craft pollution to hit real resources.

**HTTP examples.**

```http
POST /api/payments?account=benign-test HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"account":"canary-test-2","amount":1}
```

If the executed account is the body value while an authorizer/log consumed the query value (or vice versa by order swap), differential handling is proven with canary accounts.

Duplicate query form: `?to=canary-a&to=canary-b` with order-swap effect reversal.

**Relevant parameters and endpoints.** Any security-relevant duplicated parameter: `account`, `to`, `amount`, `role`, `tenant`, `id`, redirect targets.

**Authentication and authorization considerations.** Impact = the check bypassed (authz, validation, logging/audit divergence). Document both layers' observed values (response effect + any echo/log-visible field).

**Common false positives.**
- Framework consistently takes first/last everywhere (no differential — pollution is harmless) — prove effect divergence or drop.
- Duplicates rejected (400).
- JSON parser rejects duplicate keys strictly (many stacks) — test, don't assume tolerance.

**Validation procedure.**
1. Single-value baselines. 2) Duplicated conflicting values → effect follows one source. 3) Order swap reverses effect (or source-swap query/body). 4) Own canaries only; revert.

**Security impact.** Validation/authz bypass, audit-log forgery (logs show benign ), financial redirection in payment-like flows.

**Severity assessment.** Medium–High scaling with bypassed check (payment destination/authz = High+; logging-only = Low–Medium).

**Remediation.** Reject duplicate parameters/keys at edge; single canonical parameter source per handler; strict JSON parsing (fail on duplicate keys); consistent framework config across validator/handler.

**Professional report example.**
> **Title:** Server-side parameter pollution: executed account differs from validated account
> **Severity:** High (CWE-1026, OWASP API3:2023 context) · **Asset:** api.example.com
> **Summary:** Payment creation reads `account` from both query and body with different precedence in validation vs execution. With conflicting canary values the transfer executed to the body account while validation/response referenced the query account; swapping order reversed the effect.
> **Steps:** Baselines + duplicate tests on researcher canary accounts (attached, amounts minimal/test).
> **Impact:** Validators, logs, and reviewers can be shown a different target than executed.
> **Remediation:** Single-source parameters; reject duplicates/conflicts; strict parsers.

---

### GraphQL Security

**Technical explanation.** GraphQL shifts risk from endpoints to schema: field-level authorization (nodes/fields callable by all), introspection exposure, batching (multiple operations per request amplifying brute force/DoS), alias-based rate-limit bypass, deep/cyclic queries (resource exhaustion), and mutation authorization gaps mirror REST BOLA/BFLA at field granularity.

**Root cause.** Missing field/object-level authorization in resolvers, introspection enabled in prod, no query cost/depth limits, no persisted queries where required (OWASP API8:2023 inventory-adjacent + API1/API5 field variants; CWE-863/862).

**Common vulnerable patterns.**
- Introspection query returns full schema in production (recon enabler — severity depends on sensitive schema exposure).
- Node/relay global IDs: `node(id:)` fetches any object type without ownership checks (BOLA at field level).
- Field-level: `user { passwordResetToken }` style sensitive fields resolvable by requesters.
- Batched/aliased login mutations bypassing per-request rate limits (test only with own accounts, minimal counts, per program rules).
- Deep nesting joins (`orders { user { orders { user ... }}}`) with no depth/complexity limit → DoS (test with *mild* depth and stop; never actually DoS).

**Where to look for it.** `/graphql`, `/api/graphql`, `__schema` introspection, mobile-app GraphQL endpoints, persisted-query allowlists (absence = arbitrary queries).

**Reconnaissance indicators.**
- Introspection succeeds; schema reveals admin/internal fields.
- Errors leak resolver/stack details; `extensions` tracing enabled.

**Detection methodology.**
1. Introspection (or schema via own defensively-obtained docs) → inventory types/fields/mutations.
2. Authorization matrix at field level: reuse BOLA/BFLA method — own objects across own accounts via queries/mutations, including `node(id:)` with own cross-account IDs.
3. Batching/aliasing: test whether rate-limit counters apply per-request or per-operation (own accounts, few attempts).
4. Complexity: modest depth probe with timing observation; stop far below DoS. Report missing limits from config evidence (no limit headers/errors) rather than causing load.

**Safe testing methodology.** Own accounts/objects. Introspection itself is read-only recon (still: respect program rules — some programs rate it Info only). No credential brute-force via batching beyond minimal own-account demonstration counts. No heavy queries. Mutations: canary objects only.

**HTTP examples.**

```http
POST /graphql HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"query":"{ node(id:\"<account-A-object-id>\") { ... on Order { id total } } }"}
```

Executed as account B → BOLA via relay node.

Introspection probe:

```json
{"query":"{ __schema { types { name } } }"}
```

**Relevant parameters and endpoints.** `query`, `variables`, `operationName`; `/graphql`; fields: `node`, admin mutations, sensitive type fields.

**Authentication and authorization considerations.** Field-level authz must be per-resolver. Cached/persisted responses across users (CDN caching GraphQL GETs) is a separate catastrophic variant — test own-account cache separation carefully (own data only) if GET/caching detected.

**Common false positives.**
- Introspection disabled in prod (or gateway-only) — verify with the actual endpoint.
- Node resolvers enforce ownership per type.
- Complexity/depth limits enforced (query rejected with cost errors) — record; do not escalate load to "prove" DoS.
- Persisted-query allowlist rejects arbitrary operations (strong control; mobile apps often require it).

**Validation procedure.**
1. Schema inventory (or documented operations). 2) Cross-account field/node access on own objects. 3) Batch/limit behavior with own accounts (minimal). 4) Controls: owner access works; unauthenticated rejected where expected.

**Security impact.** Data-layer BOLA/BFLA, schema recon, auth bypass amplification (batching), resource exhaustion.

**Severity assessment.** Field BOLA/BFLA = as REST equivalents (High/Critical). Introspection alone = Informational–Low (higher when schema exposes admin/internal surfaces that are then shown reachable). Missing complexity limits: Medium (DoS potential, undemonstrated load).

**Remediation.** Per-field authorization in resolvers; disable introspection in prod (or auth-gate it); depth/complexity limits + timeouts; rate-limit per-operation (count aliases/batches); persisted queries for first-party clients; disable GET caching for authenticated GraphQL.

**Professional report example.**
> **Title:** GraphQL `node()` field lacks object authorization (BOLA) + introspection enabled
> **Severity:** High (CWE-863, OWASP API1:2023) · **Asset:** api.example.com
> **Summary:** Relay `node(id:)` returns orders without ownership checks; introspection is enabled, exposing the full schema including admin mutations (listed, not executed against real data).
> **Steps:** 1) Introspection captured. 2) As account B, `node` query for A's test order returns A's data. 3) Owner control works; unauthenticated rejected.
> **Impact:** Cross-account data access via global IDs; schema recon accelerates further field abuse.
> **Remediation:** Object authorization inside node resolvers per type; disable introspection in prod; field-level tests.

---

### REST Misconfiguration

**Technical explanation.** Umbrella for REST-layer flaws not covered above: permissive HTTP methods on resources (PUT/DELETE where only GET intended — function drift), missing content-type enforcement, verbose errors, improper HEAD/OPTIONS leakage, cache misconfiguration, redirect handling, and acceptance of form-encoded bodies against token APIs (re-enabling CSRF-class) — each tied to a concrete effect.

**Root cause.** Framework defaults left insecure / negative testing absent (CWE-693-adjacent, OWASP API7/API9:2023 contexts).

**Common vulnerable patterns.**
- `TRACE`/dangerous verbs enabled; DELETE on read-only resources.
- API accepts `application/x-www-form-urlencoded` on cookie-auth endpoints (CSRF-relevant — cross-link csrf.md) where JSON-only intended.
- No `Cache-Control: private/no-store` on authenticated GETs (shared-cache leakage risk).
- Error bodies with stacks/SQL/hostnames (see information-disclosure.md).
- CORS on top (see csrf.md CORS subtype).

**Where to look for it.** Method matrices per resource; content-type matrix; error induction (malformed IDs/bodies); cache headers on authenticated responses; redirect endpoints.

**Reconnaissance indicators.**
- `Allow:` header listing unexpected verbs; OPTIONS success with broad methods.
- Authenticated responses cacheable by shared proxies (no/no-store absent).
- Verbose 500s.

**Detection methodology.**
1. Method matrix on own objects (GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS per route) — effects on canaries only.
2. Content-type matrix: form-encoded vs JSON vs multipart acceptance on cookie-auth endpoints.
3. Error induction: malformed JSON/IDs/types → collect error bodies (data minimization: own requests).
4. Cache-header review on authenticated responses; test cache separation only with own accounts in program-permitted ways.

**Safe testing methodology.** Own objects/accounts. Verb tests that mutate: canary objects. No TRACE-based XSS probes against victims (own browser only if program permits; usually just report verb exposure + reflection evidence from own session).

**HTTP examples.**

```http
DELETE /api/reports/known-public-id HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-low-priv-token>
```

If a resource intended read-only deletes (own canary object) → method-level authorization gap. Form-encoded probe:

```http
POST /api/settings HTTP/1.1
Host: api.example.com
Cookie: session=<own-session>
Content-Type: application/x-www-form-urlencoded

theme=dark
```

Acceptance here + no CSRF token = CSRF-class (report via csrf.md framing).

**Relevant parameters and endpoints.** HTTP verbs; `Content-Type`; error paths; cache headers; `/api/*` broadly.

**Authentication and authorization considerations.** Map each verb to the role matrix (see authorization). Content-type/CSRF interactions need browser-accurate claims (see csrf.md false-positive discipline).

**Common false positives.**
- Verb listed in `Allow` but rejected at handler authz (test effect, not header).
- Errors generic (no internals).
- Cache headers correctly `private, no-store` on auth responses.
- Form-encoding accepted but CSRF tokens/SameSite/custom-header controls present — rate the combination, not the encoding alone.

**Validation procedure.** Per-variant: baseline intended behavior → misconfigured variant effect on own canary → control (correct verb/content-type behaves as designed).

**Security impact.** Variant-dependent: unauthorized mutation/deletion, CSRF surface, cache leakage, intel disclosure.

**Severity assessment.** Rates with the concrete effect (unauthorized DELETE of others'?? — own-canary proof scales to Critical if handler lacks authz generally; verb-exposure-only = Low; verbose errors = Informational–Low typically).

**Remediation.** Route-level verb+role guards; strict content-type enforcement; generic errors (details server-side); `Cache-Control: private, no-store` on authenticated API responses; disable TRACE; negative-method contract tests.

**Professional report example.**
> **Title:** DELETE verb executes on read-only reports resource for any authenticated user
> **Severity:** High (CWE-862, OWASP API5:2023) · **Asset:** api.example.com
> **Summary:** Reports are intended immutable via UI, but `DELETE /api/reports/{id}` succeeds for low-privilege tokens. Demonstrated on a researcher-created canary report (deleted as proof).
> **Steps:** Baseline GET; low-priv DELETE on canary → 204; unauthenticated → 401. Attached.
> **Impact:** Any user can delete reports.
> **Remediation:** Method+role authorization per route; contract tests for verb matrices.

---

### API Rate Limiting / Resource Exhaustion

**Technical explanation.** Missing or bypassable throttling on sensitive operations (auth, OTP, reset, enumeration-sensitive lookups) and missing resource controls (pagination limits, payload sizes, expensive-query costs) enable credential attacks, SMS/email bombing, scraping, and DoS. The *sensitive-operation* absence is the security finding; generic DoS volume is neither needed nor permitted as proof.

**Root cause.** No per-action/per-account/per-IP throttling with proper identity binding; unlimited list sizes; uncapped uploads/queries (CWE-770, OWASP API4:2023).

**Common vulnerable patterns.**
- OTP/reset endpoints callable unlimited times (own account proof) → SMS pumping/fraud, token guessing space.
- Login throttling by IP only (distributed bypass trivial) — report with care; demonstrate policy shape on own account, minimal volume.
- `?limit=1000000` honored; export endpoints unbounded.
- Batch GraphQL/REST batch endpoints multiplying per-request counters (see GraphQL).

**Where to look for it.** `/auth/*`, OTP/reset/send-code endpoints, search/list/export pagination, upload size limits, webhook resend, invite endpoints.

**Reconnaissance indicators.**
- No `429`/lockout after modest own-account failures (program-permitted minimal counts).
- Limits accepted above documented maxima; huge `page_size` honored.
- Counters keyed by spoofable headers (`X-Forwarded-For` rotation accepted as new identity — test with own requests where program permits; note spoof sources honestly).

**Detection methodology.**
1. Document intended limits (docs/headers). 2) Own-account minimal probes: repeated failed logins/OTP requests (tens, not thousands; stop at policy evidence), oversized pagination on own data, oversized payload to own endpoint (within program size allowances). 3) Identify counter keys (account vs IP vs header) from behavior.

**Safe testing methodology.** NEVER DoS. NEVER SMS/email-bomb real numbers (own test number/account only, small counts). NEVER load-test. Evidence standard: "N attempts in T seconds produced no throttle/lockout; policy/tested counters resettable via X" — counts stay minimal and program-compliant. Scraping-rate claims need pagination evidence, not mass extraction.

**HTTP examples.**

```http
POST /api/auth/otp/request HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"phone":"+1-<own-test-number>"}
```

Repeated (program-permitted minimal series) without `429`/backoff → OTP endpoint unthrottled on own number.

```http
GET /api/orders?limit=100000 HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
```

Response honors extreme limit for own tenant data (cap later in report; own data only).

**Relevant parameters and endpoints.** Auth/OTP/reset endpoints; `limit`/`page_size`/`per_page`; upload sizes; batch counts.

**Authentication and authorization considerations.** Throttling keyed to account+IP+device (friction) vs IP-only (weak). CAPTCHA/step-up presence on sensitive flows mitigates — note accurately.

**Common false positives.**
- Throttling present at edge (gateway) though app-level absent — observed `429`s are ground truth; test through the real path.
- Lockout present but slow-windowed (documented) — rate by residual risk.
- Pagination capped server-side despite large requested limit (response shows cap).

**Validation procedure.**
1. Intended/threshold behavior documented. 2) Minimal own-account series shows absence/bypass (counts/timestamps). 3) Controls: legitimate flow still works; eventual throttle (if any) timed honestly.

**Security impact.** Credential stuffing/brute-force enablement, OTP fraud costs, enumeration, resource exhaustion/scraping.

**Severity assessment.** Medium for auth-flow absence (enabler); High when OTP/reset guessing space is practically open (short codes + no throttle/lockout on own-account math); Low for pagination caps missing alone.

**Remediation.** Per-account + per-IP token-bucket throttles on auth/sensitive endpoints; lockout/backoff + alerts; server-side pagination caps; payload/query cost limits; counters bound to authenticated identity where available.

**Professional report example.**
> **Title:** OTP request endpoint lacks rate limiting (own-number demonstration)
> **Severity:** Medium (CWE-770, OWASP API4:2023) · **Asset:** api.example.com
> **Summary:** `POST /api/auth/otp/request` issued repeated codes to the researcher's own test number with no `429`, backoff, or cap over the minimal test series (12 requests). No real numbers were used.
> **Steps:** Timestamped request log attached; legitimate single request works (control).
> **Impact:** SMS fraud costs and OTP guessing amplification.
> **Remediation:** Per-number/account/IP throttles with exponential backoff and lockout; monitoring.

---

### Improper Inventory Management

**Technical explanation.** Old API versions, shadow/deprecated endpoints, staging/mobile-only APIs reachable in production, and undocumented parameters persist without the guards applied to the current API. The attack surface is what inventory forgot.

**Root cause.** No lifecycle/inventory control (OWASP API9:2023, CWE-200-adjacent).

**Common vulnerable patterns.**
- `/api/v1/` live alongside v2 with weaker authz (the v1 handler lacks fixes shipped in v2).
- Internal endpoints (`/internal/`, `/debug/`) reachable publicly.
- Staging hosts with prod data/auth accepted.
- Undocumented query params (`?debug=1`, `?internal=true`, `all_tenants=`) honored.

**Where to look for it.** Version enumeration from JS/mobile bundles (own-obtained clients), docs/changelogs, subdomain/host discovery per program scope, error messages, `Link`/version headers.

**Reconnaissance indicators.**
- Multiple versions responding; divergent auth behavior (v1 200 unauthenticated where v2 401 — then see authentication.md).
- Deprecated endpoints missing in current docs but functional.

**Detection methodology.**
1. Inventory from in-scope sources (bundles, docs, own traffic captures, program-provided hosts).
2. Differential-test versions/hosts with own accounts: auth requirements, object checks, field exposure per version.
3. Undocumented-parameter probes on own objects (`debug`, `internal`, `include`) watching for expanded data/behavior.

**Safe testing methodology.** Only enumerated in-scope hosts/versions. Staging with prod data: access only own test objects; if real data exposure is found incidentally, stop, redact, notify. Version-differential proofs use own accounts/objects as usual.

**HTTP examples.**

```http
GET /api/v1/orders/7001 HTTP/1.1
Host: api.example.com
Authorization: Bearer <account-B-token>
```

```http
HTTP/1.1 200 OK

{"id":7001,"owner":"account-a@example.com", ...}
# v2 equivalent correctly returns 403 for B — v1 lacks the fix
```

**Relevant parameters and endpoints.** `/api/v{n}/`, `/internal/`, `/debug`, staging hosts, `debug=`, `internal=`, `include=` params.

**Authentication and authorization considerations.** The finding is the *differential*: same resource, weaker old guard. Evidence = paired version requests with own accounts (plus BOLA/BFLA framing from above subtypes).

**Common false positives.**
- Old version redirects/410s or enforces identical guards (test, don't assume).
- Staging rejects prod credentials/is properly firewalled (connection/auth failures documented).
- Undocumented param ignored by handler.

**Validation procedure.**
1. Version/host inventory listed. 2) Paired differential proof on own objects. 3) Current version control behaves correctly (shows intended guard).

**Security impact.** Resurrected fixed vulnerabilities; unauthenticated/internal exposure.

**Severity assessment.** Rates with the worst differential effect (unauthenticated v1 admin = Critical; field-exposure-only drift = Medium).

**Remediation.** Inventory + decommission/migrate old versions; single guard implementation across versions; retire staging data separation; reject unknown params on sensitive handlers; continuous external surface monitoring.

**Professional report example.**
> **Title:** Deprecated v1 orders API lacks ownership check fixed in v2
> **Severity:** High (CWE-862, OWASP API9:2023 / API1:2023) · **Asset:** api.example.com
> **Summary:** `/api/v1/orders/{id}` remains live without the ownership check present in v2. Account B read account A's test order via v1 (own data) while v2 returned 403.
> **Steps:** Paired version requests attached; unauthenticated controls included.
> **Impact:** Fixed vulnerabilities remain exploitable on the legacy surface.
> **Remediation:** Decommission v1 or backport guards; inventory review process.