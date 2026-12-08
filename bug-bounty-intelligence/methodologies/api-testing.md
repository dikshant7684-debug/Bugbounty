# API Testing Methodology

Matrix-driven procedure for REST (and GraphQL where noted). The discipline: every claim comes from a controlled cell in an accounts × roles × objects × methods matrix built on *your own* test accounts.

Pair with: [../references/api-security.md](../references/api-security.md) (OWASP API Top 10 subtypes), [authorization-testing.md](authorization-testing.md) (identity matrix foundations), [../checklists/api-security-checklist.md](../checklists/api-security-checklist.md).

## Stage 1 — API Inventory

- Collect endpoints from: in-scope OpenAPI/Postman artifacts, JS/mobile bundles (own copies), proxied app traffic (web/mobile clients), gateway/docs pages. Include versions (v1/v2/…), GraphQL endpoint(s), websocket handshake paths, deprecated routes still responding.
- For each endpoint record: method(s), auth required (observed), object IDs/params, content types, response fields (diff vs UI rendering — excessive-data signals).
- Harvest schema errors: malformed requests often enumerate fields/types — useful mapping, still only on own requests.

## Stage 2 — Build the Test Matrix

- Accounts: A and B (same role, separate tenants where applicable), low-privilege C, admin D only if program provides, plus unauthenticated.
- Objects: one own canary object per resource type per account (orders, docs, profiles…), created via legitimate flows.
- Matrix axes: caller (A/B/C/D/none) × object owner (A/B/C) × method (GET/POST/PUT/PATCH/DELETE) × version. You won't fill every cell — fill the security-relevant diagonals: cross-account reads/writes, low-privilege on admin verbs, unauthenticated on everything.

## Stage 3 — Authentication Baseline

- How tokens are obtained/refreshed/revoked; cookie vs bearer acceptance (does the API *ignore* cookies when bearer present — CSRF-relevance); token lifetime/rotation on password change/logout (own accounts).
- Auth-endpoint throttling shape (minimal own-account series, program rules) — feeds api-security rate-limit subtype.
- JWT specifics → ../references/jwt-security.md once the token format is confirmed.

## Stage 4 — Authorization Sweeps (the core)

Per resource family, in order:
1. **BOLA:** B reads/writes A's canary objects (all verbs, nested paths, ID encodings — UUID/sequential/GraphQL node).
2. **BFLA:** low-privilege C invokes admin functions (user/role/billing verbs) captured from admin test traffic or docs/bundles.
3. **Method/version drift:** same function across verbs and `/v1` vs `/v2` (improper inventory + REST misconfig).
4. **Property-level:** excessive fields in responses (own objects); mass-assignment probes on own objects (`is_admin`, `role`, `balance`, `owner_id` — revert after).
5. **Tenant confusion:** tenant identifiers from tokens vs request-supplied (`X-Tenant-Id`, body fields) on own two tenants.

Each failure: conditions (which cell), persisted-effect read (fresh GET) for writes, negative control (owner works, unauthenticated 401s where expected).

## Stage 5 — Input & Parser Behavior

- Content-type matrix (JSON/form/multipart acceptance) and duplicate-parameter/JSON-key handling (server-side parameter pollution — order-swap tests on canary effects).
- Type confusion: strings where ints expected, arrays vs scalars, negative/huge numbers on own objects (business-logic boundaries).
- Pagination/export limits (`limit` extremes on *own* tenant data).
- Error verbosity capture (own malformed requests) → information-disclosure classing.

## Stage 6 — GraphQL Branch (if present)

- Introspection posture; persisted-query enforcement; field-level matrix (node IDs, sensitive fields, admin mutations) reusing Stage 4 on own objects.
- Batching/alias amplification: minimal own-account counts only; complexity/depth limits by observation (no heavy queries).
- GET caching of authenticated operations (own accounts only) — see advanced-vulnerabilities cache discipline.

## Stage 7 — Rate & Resource Posture

- Sensitive endpoints (auth/OTP/reset/invite): minimal series to characterize throttling/lockout; counter-key identification (account/IP/header) from behavior — program volume rules govern counts.
- Resource caps: pagination maxima, payload sizes, batch sizes — own-data probes at modest extremes.

## Stage 8 — Evidence & Reporting

Per finding: matrix cell(s), request/response pairs, persisted-state reads for writes, control cells. Rate via ../references/vulnerability-severity.md + program scale; draft via ../templates/.

## Anti-Patterns

- ID enumeration across real users to "find" a victim object (use your seeded IDs only).
- Mass extraction to prove list exposure (own-tenant samples suffice).
- Admin actions on real users (canary objects + test tenants only).
- Treating a Swagger UI's existence as a finding without demonstrating reachable sensitive operations.
- Bypassing rate limits with header rotation to continue testing after a 429 (that's the finding's evidence — stop and report the posture).
