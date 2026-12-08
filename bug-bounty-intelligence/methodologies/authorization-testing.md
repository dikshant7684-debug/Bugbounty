# Authorization Testing Methodology

The account-matrix procedure. Authorization bugs are proven with *owned* identities only: your accounts, your objects, your tenants. Pair with [../references/authorization.md](../references/authorization.md) and [api-testing.md](api-testing.md).

## Stage 1 — Model the Identity Space

- List roles the product defines (from UI/docs/APIs): anonymous, user, premium variants, moderator/support, admin, owner/member within orgs, API-key scopes.
- Create accounts per relevant role per program rules (commonly: two same-role users A/B; one low-priv C; admin D if provided). Record which tenants/orgs each belongs to.
- Seed canary objects per owner (profile fields, documents, orders, files…). Never use discovered real IDs — incidental exposure of another's ID means *stop*, note the leak class, do not fetch.

## Stage 2 — Build the Matrix

Rows: endpoints/actions. Columns: A (owner), B (other same-role), C (lower role), D (admin if any), anonymous. Cells: allowed (200/effect), denied (401/403/404), redacted-partial.

Prioritize rows readers forget: exports, search/list (filter bypasses?), nested resources (`/orgs/{a}/docs/{b}`), bulk endpoints, websocket subscriptions, GraphQL fields/nodes, file download routes, admin-adjacent utilities (impersonation/support tools).

## Stage 3 — Run the Diagonals

1. **Horizontal (BOLA):** B acts on A's objects across verbs. Writes verified by fresh GET as A.
2. **Vertical (BFLA):** C invokes D-only functions. Capture admin traffic as D (if provided) or from docs/bundles; replay as C against canary objects.
3. **Role-transition games:** can C edit role/owner fields on *own* account (mass assignment overlap — api-security.md)? Can membership invites self-promote (own orgs only)?
4. **Tenant boundary:** A in tenant-1 vs B in tenant-2, including tenant asserted via params/headers vs token claims.
5. **Anonymous column:** every row unauthenticated (cookies stripped, no token) — session-auth APIs sometimes accept cookie-only or nothing at all.

## Stage 4 — Encoding & Path Variants (targeted, not sprayed)

Where a guard exists but looks string-based: ID format variants (int/UUID/base64/GraphQL global), case/Unicode normalization of tenant/username keys, nested-path parent-check gaps, trailing-slash/semicolon variants that routing treats differently. Each variant is a *hypothesis about the guard implementation* — test the few the evidence suggests, on own objects.

## Stage 5 — Property-Level Authorization

- Response overexposure on own objects (fields beyond UI): classify (credential material = serious even on own record).
- Request overreach: extra fields on create/update (role/owner/balance/verified) persisted? Fresh GET decides; revert privileges on own account after capture.
- Server-side vs client-side enforcement split: anything hidden only in UI is a Stage-3 candidate by definition.

## Stage 6 — Lifecycle/State Authorization

- Deactivated/suspended own account: do tokens still work? (Use a throwaway own account; restore or abandon per program.)
- Removed-from-org own membership: object access retained?
- Password-changed own account: other sessions revoked? (overlaps authentication-testing lifecycle.)

## Stage 7 — Scoring the Matrix

A finding = a matrix cell that *should* deny and doesn't, with: owner-control (200 for owner), cross-cell proof (data or persisted canary effect), unauthenticated/low-priv controls as applicable. "Endpoint returns 200" without data/effect is not yet a finding (empty/redacted shells happen).

Record the full matrix (including passing cells) in your notes — programs credit rigor, and the passing cells bound your claim ("systematic across resource types X/Y" vs "isolated to endpoint Z").

## Anti-Patterns

- Guessing/enumerating real object IDs (IDs from your seeded objects only).
- Privilege-escalating real accounts (your test accounts; reset after).
- Bulk-dumping list endpoints to prove scope (own-tenant samples + field analysis).
- Confusing intentional sharing/public objects with BOLA (verify intended visibility in product behavior/docs first).
- Forgetting the anonymous column (the most common miss).
