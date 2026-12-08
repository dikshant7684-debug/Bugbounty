# Example Report — Blind SQL Injection (Time/Boolean-Based)

A complete, submission-shaped report using fictional assets/data (own test accounts only). Structure follows templates/vulnerability-report.md. Severity language demonstrates conditional handling: extraction capability is *inferred from the proven primitive*, not exercised against real data.

---

**Title:** Blind SQL injection in order lookup allows boolean/time-based data inference

**Severity:** High (per program definition "injection with demonstrated data-access primitive") — CVSS v3.1 `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` base, uplifted for demonstrated inference channel and unauthenticated-adjacent reach [adjust to your program]

**CWE / OWASP:** CWE-89 · OWASP A03:2021

**Asset:** shop.example.com — `GET /api/orders/{id}`

## Summary

The order-lookup endpoint concatenates the `id` parameter into a SQL query. Responses return neither rows nor errors for invalid IDs, but boolean (`AND '1'='1` vs `AND '1'='0`) and time (`AND SLEEP(2)`) differentials distinguish true/false conditions repeatably, giving an attacker a blind inference channel over the underlying query — the same primitive used to extract data character-by-character.

## Affected Components

- `GET /api/orders/{id}` (authenticated, any user role)
- Parameter: path segment `{id}`
- Test environment: researcher's own accounts; own order IDs only. No other users' orders were queried; inference tests used boolean constants and `SLEEP` on the researcher's own order context.

## Steps to Reproduce

1. As test account A, note own order `id=7001` returns `200` with order JSON; a synthetic nonexistent ID returns the standard empty `404` body (baseline).
2. Request `GET /api/orders/7001' AND '1'='1` → response identical to baseline `200` (condition true).
3. Request `GET /api/orders/7001' AND '1'='0` → response becomes the empty/not-found shape (condition false) — server evaluates attacker SQL.
4. Request `GET /api/orders/7001' AND SLEEP(2)-- ` → response delayed ~2s vs baseline (requests timed ×3 each; table below). No `SLEEP` longer than 2 seconds was used.

## Evidence

```http
GET /api/orders/7001' AND '1'='1 HTTP/1.1
Host: shop.example.com
Authorization: Bearer <test-account-A-redacted>
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":7001,"status":"test-order","total":1.00}
```

```http
GET /api/orders/7001' AND '1'='0 HTTP/1.1
Host: shop.example.com
Authorization: Bearer <test-account-A-redacted>
```

```http
HTTP/1.1 404 Not Found
Content-Type: application/json

{"error":"not_found"}
```

Timing (3 samples each, own requests): baseline ≈180ms · `AND '1'='1` ≈190ms · `AND SLEEP(2)` ≈2,180ms.

**Control test:** A properly encoded request (`id=7001%27`, single quote without SQL syntax) returns the standard not-found handling without differential — the differential requires valid SQL syntax, confirming interpretation rather than reflection artifacts. A sibling endpoint (`/api/products/{id}`, integer-parsed) shows no differential under identical probes.

## Impact

**Demonstrated:** The server executes attacker-supplied SQL predicates; true/false and timing oracles distinguish conditions on the backend query.

**Assessed (not demonstrated):** With this primitive, an attacker can infer query-visible data (e.g., string contents via `SUBSTRING` comparisons) without enumerating it here. Actual extraction against production data was not performed and is unnecessary to establish the flaw; the boolean/time channel is the extraction mechanism.

**Severity factors:** Authenticated (PR:L) · no victim interaction · data access via inference channel (C:H by primitive) · read-oriented proof (no writes attempted) · no compensating control observed on this endpoint.

## Root Cause

The `id` path parameter is interpolated into SQL text rather than bound as a parameter, so quotes break out into query syntax. Vulnerable shape (inferred):

```sql
SELECT * FROM orders WHERE id = '<input>' AND ...
```

## Remediation

- Use parameterized queries/prepared statements for the lookup (bind `id` as a typed parameter; reject non-integer IDs at the edge as defense-in-depth).
- Apply the same audit to sibling lookups; add boolean-differential regression tests.
- Least-privilege DB account for the app (no data-modifying grants it doesn't need).

## Cleanup / Notes for Triage

Test orders `7001` (researcher's own) were used; no data was modified or extracted. Timing requests were few (≤2s delays, <20 total). Researcher can re-run the boolean/time pair on request. Happy to purge/void test artifacts as instructed.
