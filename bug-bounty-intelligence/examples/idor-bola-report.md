# Example Report — IDOR / BOLA (Cross-Account Object Access)

A complete, submission-shaped report using fictional assets and researcher-owned test accounts/objects only. Structure follows templates/vulnerability-report.md; matrix discipline per templates/testing-matrix.md.

---

**Title:** Broken object-level authorization on orders API — any user can read/modify any tenant's orders

**Severity:** Critical (per program definition "demonstrated cross-account read/write of sensitive data") — CVSS v3.1 `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` (write variant demonstrated on canary fields)

**CWE / OWASP:** CWE-639 · OWASP API1:2023

**Asset:** api.example.com — `/api/orders/*`, `/api/invoices/*`

## Summary

Order and invoice endpoints authenticate callers but never verify object ownership. Test account B (researcher-owned, different tenant) sent requests bearing test account A's object IDs and received full order/invoice data, and was able to modify a canary field on A's test order. Ownership is checked nowhere in the handler chain — possession of an ID is sufficient.

## Affected Components

- `GET /api/orders/{id}`, `PATCH /api/orders/{id}`, `GET /api/orders/{id}/invoice`
- `GET /api/invoices/{id}` (same handler pattern; tested read-only)
- Roles: any authenticated user (tested as ordinary user accounts)
- Test environment: accounts A (tenant TA) and B (tenant TB), both researcher-owned; objects A1 (order `7001`), I1 (invoice `3101`) created by A via legitimate flows.

## Steps to Reproduce

1. As A, create order (`7001`) and invoice (`3101`) via the UI; note normal `200` responses.
2. As B, request `GET /api/orders/7001` → `200` with A's order (full JSON below).
3. As B, `PATCH /api/orders/7001` with `{"note":"cross-account-canary"}` → `200`; re-reading as A shows B's note persisted.
4. As B, request `GET /api/invoices/3101` → `200` with A's invoice summary.
5. Unauthenticated request to the same paths → `401` (authentication itself works — authorization is the gap).

## Evidence

```http
GET /api/orders/7001 HTTP/1.1
Host: api.example.com
Authorization: Bearer <test-account-B-token-redacted>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":7001,"tenant":"TA","owner":"a@example.invalid","items":1,"total":42.00,"note":""}
```

```http
PATCH /api/orders/7001 HTTP/1.1
Host: api.example.com
Authorization: Bearer <test-account-B-token-redacted>
Content-Type: application/json

{"note":"cross-account-canary"}
```

```http
HTTP/1.1 200 OK
{"id":7001,"note":"cross-account-canary", ...}
```

Fresh `GET` as A confirms the note persisted (write primitive proven on own test objects).

**Control test:** B requesting B's own order (`7002`) works normally; B requesting a synthetic nonexistent ID (`99999999`) receives the standard `404` — showing the endpoint resolves real objects without ownership checks rather than leaking via errors. Matrix summary (read):

| Caller \ Object | A1 (7001) | B1 (7002) | Synthetic |
|---|---|---|---|
| A | 200 | 200 ★ (read) | 404 |
| B | 200 ★ | 200 | 404 |
| Anon | 401 | 401 | 401 |

## Impact

**Demonstrated:** Cross-tenant read of complete order data (including totals/line items) and write to a canary field, using only ordinary authenticated accounts and known object IDs.

**Assessed:** Object IDs are sequential in this API, so IDs for real orders are predictable; combined with the missing checks, any account can enumerate/read/modify all tenants' orders and invoices. (Enumeration itself was not performed against real objects.)

**Severity factors:** Authenticated any-user (PR:L) · no victim interaction · financial-adjacent data, cross-tenant · read + write demonstrated · no compensating control observed.

## Root Cause

Handlers fetch by primary key (`db.orders.get(id)`) after only an authentication check; no predicate ties the object to the token's subject/tenant. Sequential IDs make targets discoverable.

## Remediation

- Enforce ownership/tenant predicates server-side on every object handler (derive tenant/owner from token claims, never from request-supplied fields), including nested and export routes.
- Prefer deny-by-default scoping in the data layer (`WHERE owner = token.subject`).
- Add cross-account regression tests per resource (A/B matrix) to CI.

## Cleanup / Notes for Triage

All objects belong to researcher test accounts. The canary `note` written by B to A's test order remains visible for verification and can be removed on request; test accounts/orders can be deleted entirely. No real users' objects were accessed — only IDs the researcher created.
