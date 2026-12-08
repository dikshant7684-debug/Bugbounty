# Authorization Vulnerabilities

Authorization decides *what* an authenticated principal may do. The flaws here break boundaries between
users, roles, tenants, and functions — IDOR, BOLA, BFLA, privilege escalation, tenant isolation, and
insecure direct API access. These are among the most commonly rewarded findings because they directly
expose other people's data.

## Contents

- [IDOR](#idor-insecure-direct-object-reference)
- [BOLA](#bola-broken-object-level-authorization)
- [BFLA](#bfla-broken-function-level-authorization)
- [Broken Access Control](#broken-access-control)
- [Horizontal Privilege Escalation](#horizontal-privilege-escalation)
- [Vertical Privilege Escalation](#vertical-privilege-escalation)
- [Tenant Isolation Failure](#tenant-isolation-failure)
- [Insecure Direct API Access](#insecure-direct-api-access)

Related: [authentication.md](authentication.md) — fix auth before authz,
[../methodologies/authorization-testing.md](../methodologies/authorization-testing.md),
[../checklists/final-validation-checklist.md](../checklists/final-validation-checklist.md).

---

### IDOR (Insecure Direct Object Reference)

**Technical explanation.** An application exposes a reference to an internal object (file, database
record, order, invoice) and does not verify that the requesting user owns or may access it. The attacker
replaces the object identifier with another user's ID and gains access.

**Root cause.** The server trusts the identifier supplied by the client and does not perform an
ownership or access check against the server-side principal (CWE-639, OWASP API1:2023 / A01:2021).

**Common vulnerable patterns.**
- URL path parameter: `/api/invoices/{invoice_id}`, `/api/users/{user_id}`.
- Query parameter: `?order_id=`, `?document_id=`, `?user_id=`.
- JSON body field on POST/PUT: `{"account_id": ...}`.
- Hidden form field echoed back by the server.
- GraphQL node IDs: `node(id: "QWRtaW4x")`, list fields without pagination/owner filtering.
- Mobile deep links carrying `file_id` or `record_id`.
- File download endpoints taking `filename=` or `file=`.

**Where to look for it.** Any endpoint where an ID from one account could resolve another account's
resource: invoices, orders, tickets, documents, user profiles, support cases, export/download endpoints,
settings pages.

**Reconnaissance indicators.**
- Numeric or opaque IDs in URLs and JSON bodies.
- Two UI features showing "your" vs "another" resource with different URLs.
- `id`, `uid`, `account_id`, `order_id`, `file_id` parameters.
- Responses echoing back supplied identifiers.
- GUIDs that look sequential (time-ordered UUIDs are enumerable).

**Detection methodology.**
1. Capture a normal request accessing your own resource with account A; note the ID field and value.
2. Replace that ID with a resource belonging to account B (a second self-owned account).
3. Compare responses: `200` + B's data = IDOR; `403`/`404` = controlled.
4. Test all representations of the same resource (JSON, XML, CSV/export, mobile API, GraphQL).
5. Test alternate HTTP verbs and path variants on the same ID parameter.
6. For opaque/UUID IDs, attempt enumeration only within program rules and on test data.

**Safe testing methodology.** Use two accounts you own. Access only your own test records in both
contexts. Never request other users' real data. If you must show impact, use synthetic data you created,
and redact everything else.

**HTTP examples.**

```http
GET /api/v1/invoices/INV-1001 HTTP/1.1
Host: api.example.com
Authorization: Bearer <token-A>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":"INV-1001","amount":499.00,"customer_email":"alice@example.com","status":"paid"}
```

Attacker replaces the ID with account B's invoice:

```http
GET /api/v1/invoices/INV-1002 HTTP/1.1
Host: api.example.com
Authorization: Bearer <token-A>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":"INV-1002","amount":1999.00,"customer_email":"bob@example.com","status":"paid"}
```

**Relevant parameters and endpoints.** `id`, `user_id`, `account_id`, `order_id`, `invoice_id`,
`document_id`, `file_id`, `ticket_id`, `record_id`, `resource_id`; `/api/*/{id}`, `/download`, `/view`,
GraphQL `node(id:)`.

**Authentication and authorization considerations.** Requires two accounts; you must prove account A
cannot legitimately see account B's data. If B's record is public or shared, there is no finding. Check
whether the program considers cross-tenant IDOR separate from same-tenant IDOR.

**Common false positives.**
- The second ID is public or shared data.
- The server ignores the tampered ID and returns your own record.
- `404` on tampering but `200` on valid — that is controlled, not vulnerable.
- Rate-limit `429` mistaken for access denial.

**Validation procedure.**
1. Access your own record INV-1001 as account A (control).
2. Access B's record INV-1002 as account A; capture full request/response.
3. Confirm the returned data belongs to B and is not public elsewhere.
4. Repeat with a third self-owned record to rule out coincidence.
5. Restore/cleanup any state changed.

**Security impact.** Unauthorized read, modification, or deletion of other users' records; often leads
to mass data exposure via enumeration.

**Severity assessment.** High to Critical depending on data sensitivity (PII, payments, health records)
and whether it is read-only or write-capable. Read-only PII is typically High; write/delete is Critical.
See [vulnerability-severity.md](vulnerability-severity.md).

**Remediation.** Enforce ownership server-side on every request: look up the object by ID, compare its
owner to the authenticated principal, and reject with 403 if mismatched. Use indirect references
(hashes, opaque tokens) instead of sequential IDs. Apply authorization in the data access layer, not
only in controllers.

```python
# Good: server-side ownership check
invoice = db.query(Invoice).filter_by(id=invoice_id).first()
if not invoice or invoice.owner_id != current_user.id:
    abort(403)
```

**Professional report example.**
> **Title:** IDOR — unauthenticated cross-account access to invoices via `id` parameter
> **Severity:** High · CWE-639 · OWASP API1:2023
> **Asset:** api.example.com
> **Description:** `/api/v1/invoices/{id}` returns any invoice regardless of the authenticated account.
> **Steps:** (1) Log in as account A. (2) Request `INV-1001` (own) → 200 with own data. (3) Request
> `INV-1002` (account B's) → 200 with B's amount and email.
> **Impact:** Cross-account reading of customer invoices; sensitive financial data exposed.
> **Fix:** Verify `invoice.owner_id == current_user.id` server-side on every request.

---

### BOLA (Broken Object Level Authorization)

**Technical explanation.** API-specific name for IDOR: an API endpoint exposes object-level operations
without verifying the caller owns the object. The distinction is mostly framing; the mechanics are
IDOR on REST/GraphQL/mobile APIs.

**Root cause.** API design exposes resource identifiers and relies on client-side filtering, or the
object access check happens after data is fetched/returned (CWE-639, OWASP API1:2023).

**Common vulnerable patterns.**
- REST: `GET /api/users/{id}/orders`, `PUT /api/orders/{id}`.
- GraphQL: `order(id: "…") { total customer }` returns fields for any ID.
- Mobile API: `api/v1/orders/{id}` used by both app and web.
- Batch endpoints: `POST /api/orders/batch` with an array of IDs, none ownership-checked.
- Pagination cursors that leak other tenants' IDs.

**Where to look for it.** Mobile APIs, REST endpoints, GraphQL schemas, batch/bulk operations, any API
documented in Swagger/OpenAPI.

**Reconnaissance indicators.**
- API responses containing IDs of related objects.
- Swagger/OpenAPI with `{id}` path parameters.
- Mobile traffic with clear resource IDs.
- GraphQL introspection exposing object fields.

**Detection methodology.**
1. Map every object-fetching endpoint and its ID parameter.
2. Test each with a second account's object ID.
3. Test batch/bulk variants.
4. GraphQL: query an object by ID directly; query related objects through connections.
5. Compare response sizes/status between own and other IDs.

**Safe testing methodology.** Same as IDOR: two self-owned accounts, synthetic data, redact output.

**HTTP examples.**

```http
GET /api/v3/orders/ORD-9001 HTTP/1.1
Host: api.example.com
Authorization: Bearer <token-A>
```

```http
HTTP/1.1 200 OK
{"id":"ORD-9001","total":89.99,"buyer":"bob@example.com","address":"..."}
```

**Relevant parameters and endpoints.** Same as IDOR plus GraphQL field arguments (`id`, `nodeId`),
batch arrays (`ids[]`, `orderIds`).

**Authentication and authorization considerations.** API tokens are usually bearer tokens; the check is
whether token A authorizes object B. Verify token scope if scopes exist.

**Common false positives.**
- Endpoint returns only the caller's object even when a different ID is supplied (server ignores client ID).
- Object is public by design (published product catalog).
- `404`/`403` correctly returned.

**Validation procedure.** Same five-step IDOR validation, applied per endpoint.

**Security impact.** Same as IDOR; APIs often carry richer data and are easier to automate at scale.

**Severity assessment.** Same scale as IDOR; raise if the API exposes financial or health data, or if
batch enumeration is possible.

**Remediation.** Same ownership check, enforced in the API controller/middleware and GraphQL field
resolvers. Add object-level authorization unit tests.

**Professional report example.**
> **Title:** BOLA on mobile API order endpoint
> **Severity:** High · CWE-639 · OWASP API1:2023
> **Asset:** api.mobile.example.com
> **Description:** `GET /api/v3/orders/{id}` returns orders belonging to any user.
> **Steps:** Authenticate as account A; request ORD-9001 → own order. Request ORD-9002 → account B's order.
> **Impact:** Any customer's order details and address exposed.
> **Fix:** Enforce `order.user_id == request.user.id` in the resolver.

---

### BFLA (Broken Function Level Authorization)

**Technical explanation.** Access to a function or endpoint is not restricted by role/privilege; a
low-privileged user can call administrative or another role's functions. Similar to IDOR but targets
actions rather than objects.

**Root cause.** Authorization checks are missing on server-side handlers, or UI-only role gating lets
clients call back-end admin functions directly (CWE-285, OWASP API5:2023 / A01:2021).

**Common vulnerable patterns.**
- `/api/admin/*`, `/api/moderator/*`, `/api/support/*` reachable with a user token.
- Verb tampering: `GET /admin/users` blocked, `POST /admin/users` allowed.
- Role header/client-side flag trusted: `X-Role: admin`.
- API version drift: v1 admin guarded, v2 admin not.
- Role escalation via PUT/PATCH on `/users/{id}/role`.

**Where to look for it.** Admin panels, moderation tools, support impersonation, billing settings,
feature-flag toggles, user management, role assignment.

**Reconnaissance indicators.**
- Admin UI calls JSON endpoints; inspect those URLs.
- Multiple API versions with different guards.
- Requests containing `role=`, `isAdmin`, `userType`.
- JavaScript bundles referencing admin route constants.

**Detection methodology.**
1. Identify an admin-only function in the UI; capture its underlying API call.
2. Replay that call with a standard-user token.
3. Try all HTTP verbs on admin paths.
4. Try path/version variants (`/api/v2/admin/`, `/admin/json`).
5. Check role-setting endpoints.

**Safe testing methodology.** Use your own low-privilege account and your own test resources. Do not
modify real users' roles or data.

**HTTP examples.**

```http
POST /api/v2/admin/users/USR-444/role HTTP/1.1
Host: api.example.com
Authorization: Bearer <token-user>
Content-Type: application/json

{"role":"admin"}
```

```http
HTTP/1.1 200 OK
{"role":"admin"}
```

**Relevant parameters and endpoints.** `role`, `isAdmin`, `isStaff`, `action`, `/api/admin/*`,
`/api/moderator/*`, `/users/{id}/role`, `/billing`, `/feature-flags`.

**Authentication and authorization considerations.** Need a low-privilege token and knowledge of the
admin function. Show that the low-privilege principal actually gains the privileged capability.

**Common false positives.**
- Endpoint returns `403` for the user token.
- Role change accepted but not applied server-side.
- Admin function requires a separate admin session/cookie not held by the user.

**Validation procedure.**
1. Confirm the same call with an admin token succeeds (control).
2. Confirm the user-token call succeeds and the effect is visible (e.g. role change reflected).
3. Do not leave real users modified.

**Security impact.** Privilege escalation, data modification/deletion, account management, service
disruption.

**Severity assessment.** High to Critical; raise when arbitrary users can become admins or modify
billing/other tenants.

**Remediation.** Server-side role check on every privileged handler; deny-by-default route table; never
trust client-supplied role; test admin routes with non-admin tokens in CI.

**Professional report example.**
> **Title:** BFLA — standard user can assign admin roles via `/api/v2/admin/users/{id}/role`
> **Severity:** Critical · CWE-285 · OWASP API5:2023
> **Asset:** api.example.com
> **Description:** The role-update admin endpoint accepts a standard user token and applies any role.
> **Impact:** Complete platform compromise via self-assigned admin.

---

### Broken Access Control

**Technical explanation.** A broad class covering missing or inconsistent enforcement of who may access
what resource or function. IDOR/BOLA/BFLA are specific instances; "broken access control" describes the
systemic failure: authorization is absent, incomplete, or inconsistently applied.

**Root cause.** Decentralized, duplicated, or UI-only authorization logic; no central policy decision
point; new features skip the access-control framework.

**Common vulnerable patterns.**
- Forced browsing to post-auth URLs without login.
- Role checks in frontend only.
- API endpoints missing middleware.
- Inconsistent checks across create/read/update/delete for the same resource.
- Guest vs authenticated divergence.

**Where to look for it.** Whole applications after reconnaissance; every new route discovered.

**Reconnaissance indicators.**
- Same resource with different access behavior by URL shape.
- Admin links in HTML but JSON endpoints open.
- No `401/403` pattern across endpoints.

**Detection methodology.** Same as IDOR/BFLA but applied holistically: enumerate routes, compare
authenticated vs unauthenticated, compare roles.

**Safe testing methodology.** Your own accounts and resources only.

**Security impact.** Varies with what is exposed; often compounding.

**Severity assessment.** Treat as the most specific applicable finding (IDOR/BFLA/etc.) rather than a
generic label.

**Remediation.** Centralize authorization (one middleware/policy engine), deny by default, contract
testing for unauthenticated access to every route.

**Professional report example.**
> **Title:** Broken access control across v2 API — unauthenticated data access
> **Severity:** High · CWE-284 · OWASP A01:2021
> **Asset:** api.example.com
> **Description:** v2 endpoints lack the auth middleware present on v1, exposing customer records without credentials.

---

### Horizontal Privilege Escalation

**Technical explanation.** A user accesses another user's resources or functions at the *same*
privilege level. Same-tenant IDOR is the typical mechanism.

**Root cause.** Ownership not checked between peers (CWE-639, OWASP API1).

**Common vulnerable patterns.** Same as IDOR: another user's invoice, order, profile, message.

**Detection methodology.** Two accounts at the same role; swap object IDs.

**Security impact.** Cross-user data exposure within the same tier.

**Severity assessment.** High for sensitive cross-user data.

---

### Vertical Privilege Escalation

**Technical explanation.** A low-privileged user gains a higher-privileged role or function: user →
admin, user → moderator, guest → user. BFLA and role-tampering are typical mechanisms.

**Root cause.** Role assignment or function access not server-side enforced.

**Common vulnerable patterns.** `PUT /users/{id}/role`, admin endpoints with user tokens, client-side
role flags.

**Detection methodology.** Low-privilege token against admin function; role-change tampering.

**Security impact.** Administrative control over the platform or other tenants.

**Severity assessment.** Critical for full admin; High for limited moderator functions.

---

### Tenant Isolation Failure

**Technical explanation.** In multi-tenant applications, one tenant can access another tenant's data or
resources. The tenant boundary is enforced by a `tenant_id`/`org_id` that the client can tamper with or
that is not checked server-side.

**Root cause.** Tenant scoping missing from queries, or tenant ID accepted from the request (CWE-668,
OWASP API1/API3).

**Common vulnerable patterns.**
- `?org_id=` or `?tenant_id=` accepted from client.
- Query filters by `tenant_id` from URL/header instead of session context.
- Shared resource IDs collide across tenants.
- Import/export endpoints not tenant-scoped.

**Where to look for it.** SaaS multi-tenant apps, organization switching, team workspaces, shared
dashboards.

**Reconnaissance indicators.**
- `org_id`, `tenant_id`, `workspace_id` parameters.
- Organization switcher in UI driving different data.
- Multi-tenant URLs: `/{org}/app/...`.

**Detection methodology.** Two accounts in different tenants you control; swap tenant IDs and object IDs.

**Safe testing methodology.** Your own tenants only; do not touch other customers' data.

**Security impact.** Cross-tenant data exposure; often Critical in SaaS.

**Severity assessment.** High to Critical.

**Remediation.** Derive `tenant_id` from the authenticated session, never from the request; scope every
query by tenant; test cross-tenant access in CI.

---

### Insecure Direct API Access

**Technical explanation.** An API intended to be called only by a trusted backend or mobile client is
reachable directly, often without authentication or with weak authentication, because the public
gateway mediates auth but direct infrastructure paths do not.

**Root cause.** Backend-for-frontend or private API endpoints exposed on public hostnames; internal
service-to-service APIs reachable; reverse proxy misconfiguration skipping auth on some paths.

**Common vulnerable patterns.**
- `api-internal.example.com` reachable from the internet.
- `/api/internal/*`, `/api/private/*` paths bypassing the auth gateway.
- Mobile app API keys hardcoded and the endpoints reachable directly.
- GraphQL or gRPC endpoints open while REST is guarded.

**Where to look for it.** Subdomains (`internal`, `private`, `api-v2`), mobile app traffic, JS-discovered
endpoints, certificate transparency logs, DNS.

**Reconnaissance indicators.**
- Internal hostnames in certificates, JS, or mobile strings.
- Endpoints returning data without the public gateway's auth headers.
- Different auth behavior by hostname.

**Detection methodology.** Enumerate hostnames and paths; test direct calls without auth; compare with
gateway calls.

**Safe testing methodology.** Read-only probes on your own accounts; no internal pivoting beyond proving
reachability of a public-ish endpoint.

**Security impact.** Bypasses the public auth/rate-limit layer; may expose data or admin functions.

**Severity assessment.** High if data or privileged functions reachable; Medium if only metadata.

**Remediation.** Authenticate every API at the edge; place internal services behind VPN/zero-trust; no
auth bypass by hostname; remove or guard internal paths.

---

## Authorization testing quick checklist

- [ ] Two self-owned accounts created with different roles/tenants.
- [ ] Every ID-bearing endpoint tested with the second account's object ID.
- [ ] Admin/moderator functions tested with a user token (all verbs, path variants).
- [ ] Role changes attempted from a low-privilege token.
- [ ] Tenant/org IDs tested across accounts.
- [ ] Internal/private API hostnames probed for direct reach.
- [ ] GraphQL object fields tested by ID.
- [ ] Exports/downloads tested for IDOR.
- [ ] Control request confirms the second account's data is not public.
- [ ] All evidence redacted before reporting.
