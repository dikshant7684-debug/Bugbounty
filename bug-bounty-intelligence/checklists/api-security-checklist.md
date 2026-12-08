# API Security Checklist

Matrix-driven coverage for REST/GraphQL/WS APIs. All cells use researcher-owned accounts/objects. Pair with [../methodologies/api-testing.md](../methodologies/api-testing.md) and [../references/api-security.md](../references/api-security.md).

## Inventory
- [ ] Endpoints harvested (specs, bundles, proxied traffic); versions v1/v2/… mapped; GraphQL + WS endpoints noted
- [ ] Per-endpoint record: methods, auth observed, ID params, content types, response fields vs UI
- [ ] Deprecated/shadow routes probed for guard differentials (own objects)

## Authentication
- [ ] Token lifecycle: issue/refresh/revoke; old refresh after password change & logout (own accounts)
- [ ] Cookie-vs-bearer acceptance matrix (CSRF relevance: are cookies honored alone?)
- [ ] Auth endpoint throttling/lockout shape (minimal own-account series)
- [ ] JWT branch routed to jwt-security.md once format confirmed
- [ ] Embedded client keys inventoried & classified by authority (public ID vs secret)

## Authorization Matrix (accounts A/B same-role, C low-priv, D admin if provided, anon)
- [ ] BOLA: cross-account reads on every `{id}` resource (nested paths, GraphQL `node()`)
- [ ] BOLA writes: canary-field changes verified by fresh GET as owner
- [ ] BFLA: C calls admin functions (captured from D traffic/docs); anon column 401s verified
- [ ] Tenant boundary: token-claim tenant vs request-supplied tenant (own 2 tenants)
- [ ] Method drift: DELETE/PUT on read-intended resources (canary objects)
- [ ] Version drift: v1 vs v2 guard parity

## Property-Level
- [ ] Response overexposure on own objects (hashes/tokens/internal flags inventoried, values redacted)
- [ ] Mass assignment: privileged fields (`role`, `is_admin`, `balance`, `owner_id`, `verified`) on own-object create/update — persistence via fresh GET, reverted
- [ ] Registration-time field injection (own test account)

## Input Handling
- [ ] Content-type matrix (JSON/form/multipart) vs intended
- [ ] Duplicate params / duplicate JSON keys: order-swap effect tests (canary effects)
- [ ] Type confusion (string↔int↔array), negative/huge numerics on own objects
- [ ] Pagination caps (`limit` extremes, own-tenant data only)
- [ ] Error verbosity on own malformed requests (no internals harvesting beyond class proof)

## GraphQL (if present)
- [ ] Introspection posture in prod (enabled/auth-gated/disabled)
- [ ] Field-level BOLA/BFLA incl. relay `node(id:)` (own cross-account objects)
- [ ] Batching/aliasing rate-limit accounting (minimal own-account counts)
- [ ] Depth/complexity limits by observation (no heavy queries)
- [ ] GET-cache separation for authenticated operations (own accounts)

## Rate & Resource
- [ ] OTP/reset/invite throttling on own accounts/numbers (small series; stop at evidence)
- [ ] Counter keys identified (account/IP/header) from behavior
- [ ] Export/list bounds server-enforced vs client-asserted

## CORS / Browser Surface
- [ ] Credentialed CORS reflection (foreign-Origin probes; own-data read proof via test page)
- [ ] Cookie `SameSite` on API session cookies recorded

## Close-Out
- [ ] Each candidate has matrix cell + control cells (owner OK, anon denied where expected)
- [ ] Writes verified in persisted state; canaries reset
- [ ] severity via vulnerability-severity.md + program definitions
