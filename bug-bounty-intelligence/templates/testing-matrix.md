# Testing Matrix Template

The accounts × objects × methods grid behind every authorization/API claim. One matrix per resource family (or per program for small APIs). Pair with [../methodologies/authorization-testing.md](../methodologies/authorization-testing.md) and [api-security.md](../references/api-security.md).

## Header

```text
RESOURCE FAMILY:   <e.g., /api/orders>
ACCOUNTS:          A=user@tenant1 (owner) · B=user@tenant1 (other) · C=user@tenant2 · D=admin · Anon
OBJECTS:           A1=<id> (A's canary) · B1=<id> (B's canary) · C1=<id> (C's canary)
VERSIONS:          <v1, v2, GraphQL …>
DATE / BUILD:      <session date; app/API version if relevant>
```

## Legend

`200✓` allowed with data/effect · `403` denied · `404` denied-as-absent · `401` unauthenticated · `R` redacted/partial (note fields) · `—` not tested · `★` finding cell (link FINDING ID)

## Grid (one per verb-group)

### GET (read)

| Caller \ Object | A1 (A) | B1 (B) | C1 (C) | Nonexistent-synthetic |
|---|---|---|---|---|
| A (owner of A1) | 200✓ | 403 | 403 | 404 |
| B | 403 | 200✓ | 403 | 404 |
| C (other tenant) | 403 | 403 | 200✓ | 404 |
| Anon | 401 | 401 | 401 | 401 |

### Mutations (POST/PUT/PATCH/DELETE — canary effects only)

| Caller \ Object | A1 | B1 | C1 | Notes (persisted-effect read?) |
|---|---|---|---|---|
| A | … | … | … | fresh GET as owner: … |
| B | … | … | … | |
| C | … | … | … | |
| Anon | … | … | … | |

### Admin functions (if any)

| Function | A | B | C (low-priv) | D (admin) | Anon |
|---|---|---|---|---|---|
| GET /admin/users | 403 | 403 | 403 | 200✓ | 401 |
| DELETE /admin/users/{canary} | … | … | … | … | … |

## Property-Level Section (per resource)

| Field | In UI? | In GET response? | Writable via create/update? (own obj) | Classification |
|---|---|---|---|---|
| email | yes | yes | yes (own) | normal |
| password_hash | no | **yes ★** | n/a | credential material |

## Session Notes

- Uniform 404 vs 403 handling: <observed>
- ID formats accepted: <int / UUID / base64 / GraphQL node>
- Throttling observed during sweeps: <429s? lockouts? counts>
- Cells intentionally untested + why: <e.g., destructive verbs on B1 pending canary recreation>

## Rules

- Seed *only* IDs you created; "Nonexistent-synthetic" uses a clearly fake ID — real-user ID space is never entered.
- A `200✓` in a should-deny cell is a candidate, not a finding: confirm data/effect + controls, then open a FINDING evidence block.
- Keep passing cells — the completed grid bounds your claim and is exhibit-grade rigor for triage.
