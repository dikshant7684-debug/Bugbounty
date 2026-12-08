# Business Logic Vulnerabilities

## Contents

- [Price / Amount Manipulation](#price--amount-manipulation)
- [Coupon / Discount Abuse](#coupon--discount-abuse)
- [Workflow Bypass](#workflow-bypass)
- [Race Conditions in Logic (Non-Concurrent-Ownership)](#race-conditions-in-logic-non-concurrent-ownership)
- [Negative Values / Integer Issues](#negative-values--integer-issues)
- [Privilege / Limits Abuse](#privilege--limits-abuse)
- [State Machine Abuse](#state-machine-abuse)

Related: [authorization.md](authorization.md) (role/object foundations), [api-security.md](api-security.md) (mass assignment interplay), [race-conditions.md](race-conditions.md) (concurrency mechanics), [../methodologies/web-application-testing.md](../methodologies/web-application-testing.md).

Business-logic flaws are *intended-functionality* abuses: every request is well-formed and authorized; the *sequence, values, or state transitions* violate the application's own rules. Think like the fraudster/cheater the product fears, test only on your own accounts with minimal canary transactions, and never realize value against real users/merchants (no real money movement beyond program-approved test modes).

---

### Price / Amount Manipulation

**Technical explanation.** The server trusts client-supplied prices, totals, discounts, or currencies instead of recomputing them from its own catalog/state. Editing a hidden price field, total, or quantity unit price at checkout changes what is charged/recorded.

**Root cause.** Client-side price authority; missing server-side recalculation (CWE-472 / CWE-807, OWASP A04:2021-adjacent business logic; API3 mass-assignment overlap).

**Common vulnerable patterns.**
- Checkout JSON includes `price`/`total`/`amount` honored verbatim.
- Discount percent supplied by client (`discount:100`).
- Currency field switching without rate conversion (`amount:10, currency:USD` → `JPY`).
- Quantity/price unit confusion (price-per-item vs line total).

**Where to look for it.** Cart/checkout APIs, payment-intent creation, invoice generation, donation/tip flows, subscription plan changes.

**Reconnaissance indicators.**
- Totals in requests match responses computed from client values; changing a field changes the charged/recorded amount (test-mode/canary orders only).
- Price fields present in client-bound payloads (inspect own checkout traffic).

**Detection methodology.**
1. Complete a legitimate canary purchase/checkout hold in test mode (own account, program-approved test payment method) and capture the request.
2. Vary one economic field at a time (price, discount, currency, quantity) and observe server-recomputed vs client-supplied outcome.
3. Verify authoritative state: order record, invoice, payment intent amount — not just the immediate response echo.

**Safe testing methodology.** Test payments only. Never complete real-money transactions with manipulated prices against real merchants. Use sandbox/test cards, test tenants, draft/unpaid orders where possible; cancel canary orders after. If no sandbox exists and payment is real-money, prove server acceptance at the *order/payment-intent creation* stage and stop before capture/settlement — coordinate per program rules. Tiny-amount real transactions only if the program explicitly budgets them.

**HTTP examples.**

```http
POST /api/orders HTTP/1.1
Host: shop.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"items":[{"sku":"CANARY-ITEM","qty":1,"price":0.01}],"total":0.01}
```

```http
HTTP/1.1 201 Created
Content-Type: application/json

{"order_id":8811,"total":0.01,"status":"pending_payment"}
```

Server accepts client price/total instead of catalog price (canary item catalog price is higher in baseline control).

**Relevant parameters and endpoints.** `price`, `unit_price`, `total`, `amount`, `discount`, `currency`, `qty`; `/cart`, `/checkout`, `/orders`, `/payments/intents`.

**Authentication and authorization considerations.** Authenticated checkout manipulation is the norm. Guest-checkout variants expand reach — note it. The violated boundary is server economic authority, not user identity.

**Common false positives.**
- Server recomputes: tampered request → corrected total in order record (response echo may still mirror input pre-commit — verify persisted order).
- Payment provider amount (final charge) derives server-side regardless of order echo — check the payment intent/provider record in test mode.
- Price legitimately negotiable (quote-based flows) — verify intended model from docs/UI.

**Validation procedure.**
1. Baseline canary order at catalog price (persisted record). 2) Tampered field → persisted order/payment-intent reflects tampered economics. 3) Control tamper (invalid SKU) rejected properly. 4) Cancel/void canaries.

**Security impact.** Revenue loss, fraud, free goods/services, refund abuse chains.

**Severity assessment.** High–Critical scaling with realizability (settled payment at manipulated price ≫ pending-order echo). Medium for pending-only acceptance with provider-side correction. Never claim settled-real-money impact without test-mode evidence language.

**Remediation.** Recompute all economics server-side from catalog/state at order and payment-intent creation; ignore client prices/totals/discounts; currency from server-side conversion; integrity-check order→payment binding.

**Professional report example.**
> **Title:** Checkout trusts client-supplied item price and total
> **Severity:** High (CWE-807, OWASP A04:2021) · **Asset:** shop.example.com
> **Summary:** Order creation honors `price`/`total` from the request. In test mode, a canary order for an item cataloged at 49.99 was persisted at 0.01 (test payment, order voided after).
> **Steps:** Baseline order at 49.99; tampered order persisted at 0.01 with matching payment-intent in test mode; invalid-SKU control rejected. Records attached (test mode noted).
> **Impact:** Attackers can set arbitrary prices for real orders where the same code path settles payment.
> **Remediation:** Server-side price/total recomputation; never accept client economics.

---

### Coupon / Discount Abuse

**Technical explanation.** Discount mechanisms break their intended constraints: single-use codes reusable, codes stackable beyond rules, negative-quantity application, discount applied to wrong scope/currency, or referral/credit systems minting value repeatedly.

**Root cause.** Missing server-side constraint enforcement (single-use, stacking caps, scope, expiry, per-user limits) (CWE-472 / CWE-770-adjacent, OWASP A04:2021).

**Common vulnerable patterns.**
- Same code applied twice in one order (duplicate line items) or across orders after redemption.
- Coupon + referral + promo stacking without caps.
- Negative/zero-price interactions producing credit.
- Codes valid for any user/tenant (not bound to segment) where intended restricted.

**Where to look for it.** Checkout apply-coupon endpoints, referral/credit wallets, promo stacking in carts, gift-card redemptions.

**Reconnaissance indicators.**
- Apply-coupon endpoint accepts repeats; order totals move beyond intended discount (canary orders).
- Redemption does not consume/mark codes discoverable via re-application to a second canary order.

**Detection methodology.**
1. Baseline: create first-time test code via legitimate flows (test tenant/promo rules) or use program-provided test codes.
2. Reuse/stacking probes on canary orders (test mode): apply twice, stack with other promos, reapply post-order, apply across own accounts.
3. Verify persisted totals/credit balances, void after.

**Safe testing methodology.** Test mode / own accounts / minimal canary orders. Never redeem real merchants' valuable codes or drain real credit pools. If only real codes exist, prove constraint failure at the apply/total-calculation stage with a single canary attempt and do not complete exploitative purchases — coordinate with program.

**HTTP examples.**

```http
POST /api/cart/apply-coupon HTTP/1.1
Host: shop.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"code":"CANARY10"}
```

Second identical application reduces the canary cart total again (stack/reuse control failure) — persisted cart shown.

**Relevant parameters and endpoints.** `code`, `coupon`, `promo`, `discount`, `referral`, `credit`; `/cart/apply-coupon`, `/checkout`, `/wallet/redeem`.

**Authentication and authorization considerations.** Per-user vs global codes by design — verify intended scoping from code terms/UI. Cross-account reuse matters only if the code was intended single-user/single-use.

**Common false positives.**
- Apply endpoint idempotent (second apply recognized, total unchanged).
- Server caps total discount correctly despite multiple inputs.
- Code intended multi-use/public (marketing codes) — constraint tested must be an intended one.

**Validation procedure.**
1. Known intended constraint stated (from terms/UI/lifecycle). 2) Canary violation persisted in totals/balances. 3) Control: expired/wrong code rejected. 4) Void canaries.

**Security impact.** Revenue loss, infinite credit/loyalty minting, referral fraud.

**Severity assessment.** Medium–High typical; Critical only with unbounded credit minting demonstrated (test evidence) — otherwise cap claims at demonstrated constraint failure.

**Remediation.** Server-side redemption ledger (atomic consume), stacking/scope/cap rules enforced at total computation, per-user limits, expiry checks, idempotent apply endpoints.

**Professional report example.**
> **Title:** Single-use coupon reusable within same cart (double application)
> **Severity:** Medium (CWE-472, OWASP A04:2021) · **Asset:** shop.example.com
> **Summary:** The canary single-use code applied twice to the same test cart in test mode, double-counting the discount in the persisted total. Order voided.
> **Steps:** Baseline single apply; second apply persisted; expired-code control rejected.
> **Impact:** Constraint bypass leads to excessive discounts where checkout settles.
> **Remediation:** Atomic redemption + idempotent apply; server-side stacking caps.

---

### Workflow Bypass

**Technical explanation.** Multi-step flows (verification, approval, onboarding/KYC, checkout) can be skipped, reordered, or entered mid-flow because the server doesn't enforce step prerequisites server-side. The client UI enforces the journey; direct API calls jump states.

**Root cause.** Missing server-side state/prerequisite checks (CWE-841 / CWE-696, OWASP A04:2021).

**Common vulnerable patterns.**
- Skipping payment/verification step: calling final `POST /orders/confirm` without payment.
- KYC/approval: `POST /accounts/me/verify` with no document/upload step.
- Email/phone verification: confirm endpoint callable without the code-issuance step or with empty code (see authentication.md OTP patterns).
- Admin approvals callable by requesters (function drift — cross-link authorization).

**Where to look for it.** Any wizard/checkout/onboarding flow: step endpoints discoverable in JS traffic; state fields (`status`, `step`, `verified`) returned by APIs.

**Reconnaissance indicators.**
- Final-step requests succeed from fresh sessions lacking earlier steps.
- State fields client-settable (mass-assignment overlap).

**Detection methodology.**
1. Map the intended flow from legitimate traversal (own account) — steps, prerequisites, state values.
2. Attempt final/step-skipped calls directly (own account, canary objects): omit steps, replay early steps, set state fields.
3. Verify authoritative state (GET object status) after each attempt.

**Safe testing methodology.** Own accounts/canaries. Skipping payment/verification on your own test account to reach a canary state is the proof; do not use bypasses to obtain real goods/services or verified status on accounts representing real identities beyond test accounts.

**HTTP examples.**

```http
POST /api/orders/8812/confirm HTTP/1.1
Host: shop.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{}
```

Fresh test order (never paid) becomes `status: confirmed` — payment step not enforced (test tenant/order, voided after).

**Relevant parameters and endpoints.** `step`, `status`, `verified`, `payment_method_id`; `/confirm`, `/verify`, `/complete`, `/finalize` step endpoints.

**Authentication and authorization considerations.** Usually authenticated own-account flows. Note whether bypass also crosses roles (requester self-approving) — stronger variant, own test accounts only.

**Common false positives.**
- Server enforces prerequisites (final call → 400/409 state error) despite UI-only remnants.
- Status field display-only; authority derives from server-side step records.
- Flow genuinely unordered by design (any-step entry intended).

**Validation procedure.**
1. Intended sequence documented. 2) Skipped-step call on own canary achieves end state (persisted GET). 3) Out-of-order/replay control fails where intended. 4) Reset canary.

**Security impact.** Unpaid orders, unverified privileges, approval fraud, compliance bypass (KYC).

**Severity assessment.** Medium–High; High/Critical when the skipped step is payment or identity verification gating valuable capability (evidence-scaled).

**Remediation.** Server-side state machine per object/flow; each transition validates prerequisites and actor; idempotent transitions; never trust client `status` fields.

**Professional report example.**
> **Title:** Checkout confirm callable without payment (workflow bypass)
> **Severity:** High (CWE-841, OWASP A04:2021) · **Asset:** shop.example.com
> **Summary:** A test order created but never paid was confirmed via direct `POST /orders/{id}/confirm` in test mode; persisted status became `confirmed`. Order voided.
> **Steps:** Intended flow mapped; skip-payment confirm on canary; GET persists confirmed; fresh unpaid control behaves identically (vulnerable path). 
> **Impact:** Orders/fulfillment without payment where the same path is production.
> **Remediation:** Server-side state machine enforcing paid-before-confirm transitions.

---

### Race Conditions in Logic (Non-Concurrent-Ownership)

**Technical explanation.** Logic assumes sequential execution: check-then-act sequences (check coupon unused → apply; check balance → debit; check stock → reserve) without atomicity/locking allow parallel requests to both pass the check. *Mechanics* (TOCTOU patterns) are covered in race-conditions.md; this subtype is the logic framing: which invariant breaks.

**Root cause.** Non-atomic check-then-act on a business invariant (CWE-366 / CWE-367, OWASP A04:2021).

**Common vulnerable patterns.**
- Double-spend of balance/credit/coupon via parallel redeems.
- Overselling limited stock/items.
- Double-claim of rewards/unique items (one-per-user).

**Where to look for it.** Redeem/claim/purchase endpoints with single-use invariants; wallet debit flows.

**Reconnaissance indicators.**
- Sequential second attempt correctly rejected, parallel attempts both succeed (own accounts, canaries, *small* parallelism).

**Detection methodology.**
1. Baseline sequential behavior (first succeeds, second rejected).
2. Minimal parallel burst (program-permitted small N, e.g., 5–20 concurrent own requests) on canary invariant (test coupon/balance).
3. Verify persisted invariant breach (balance spent twice / two successes).

**Safe testing methodology.** Small, bounded bursts against own test accounts/canaries only; test mode where money is involved. Never race real inventory/funds at scale. Many programs restrict race testing — obey volume guidance and stop at first invariant breach. Full mechanics in race-conditions.md.

**HTTP examples.**

```http
POST /api/wallet/redeem HTTP/1.1
Host: shop.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"code":"CANARY-SINGLE-USE"}

# sent as ~10 parallel identical requests (own test account)
```

```http
HTTP/1.1 200 OK (x2 in results)
{"redeemed":true,"balance_after":...}
```

Two successes against a single-use canary code (test wallet) prove the broken invariant.

**Relevant parameters and endpoints.** Redeem/claim/debit endpoints; lock/transaction fields absent.

**Authentication and authorization considerations.** Own-account invariant breaches suffice. Cross-account variants are BOLA overlays — keep separate evidence.

**Common false positives.**
- Database unique constraints/transactions serialize correctly (parallel attempts: one 200, rest 409).
- Idempotency keys honored.
- Server-side locking makes burst behave sequentially (timing shows serialization).

**Validation procedure.**
1. Sequential control enforced. 2) Parallel breach persisted (ledger/balance read). 3) Repeat modestly for reliability; report counts honestly (e.g., 2/10). 4) Reset canaries.

**Security impact.** Double-spend, oversell, duplicate rewards — direct financial/logic loss.

**Severity assessment.** High where money/unique-value invariants break in test evidence; Medium for low-value invariants. Scale concurrency evidence honestly.

**Remediation.** Atomic transactions/conditional updates (`UPDATE ... WHERE used=0`), unique constraints, idempotency keys, row locking; server-side invariant tests under concurrency.

**Professional report example.**
> **Title:** Race condition allows double redemption of single-use credit code
> **Severity:** High (CWE-367, OWASP A04:2021) · **Asset:** shop.example.com
> **Summary:** Parallel redeem requests (10) against a single-use test code produced 2 successes in test wallet; sequential control correctly rejected the second attempt.
> **Steps:** Sequential baseline; bounded parallel burst (own test account); persisted balance reflects double credit; canaries reset.
> **Impact:** Single-use value can be spent multiple times.
> **Remediation:** Atomic consume transaction / unique constraint; idempotency keys.

---

### Negative Values / Integer Issues

**Technical explanation.** Signed arithmetic edges: negative quantities/prices/amounts/credits turn deductions into credits, negative refunds, or approval of underflowed totals; overflow wraps large values. Monetary/quantity math trusting client-signed values is the classic shape.

**Root cause.** Missing range/domain validation (non-negative, bounds) on numeric business inputs (CWE-191 / CWE-472, OWASP A04:2021).

**Common vulnerable patterns.**
- `qty:-1` line item reducing total below zero or crediting balance.
- Transfer `amount:-100` reversing direction.
- Discount/percent >100 or negative tax rates.
- Age/count/limit fields negative bypassing gates (`limit:-1` = unlimited in some paginators).

**Where to look for it.** Cart/order lines, transfers, refunds, wallet adjustments, pagination/limit params, quantity pickers.

**Reconnaissance indicators.**
- Negative values accepted in requests (persisted totals/balances move favorably) on canary objects.

**Detection methodology.**
1. Baseline legitimate values (own canaries/test mode).
2. Boundary probes: `-1`, `0`, huge values (within safe test-mode ranges) per numeric field; observe persisted economics/state.
3. Check downstream ledgers (balance/order total) not just echoes.

**Safe testing methodology.** Test mode / own canaries only; tiny magnitudes; void/reset. Never negative-transfer real funds. Overflow/DoS-scale values are out; modest boundary values suffice.

**HTTP examples.**

```http
POST /api/orders HTTP/1.1
Host: shop.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"items":[{"sku":"CANARY-ITEM","qty":-1,"price":10.00}],"total":-10.00}
```

```http
HTTP/1.1 201 Created
{"order_id":8813,"total":-10.00,"status":"pending_payment"}
```

Negative canary order persisted (test tenant, voided) — server lacks domain validation. Credit/ledger effect (if any) verified in test wallet.

**Relevant parameters and endpoints.** `qty`, `price`, `amount`, `discount_percent`, `limit`, `transfer_amount`; cart/order/wallet endpoints.

**Authentication and authorization considerations.** Own-account canaries; the authority violated is server arithmetic/domain rules.

**Common false positives.**
- Server clamps/rejects negatives (400/range errors) — persisted state unchanged.
- Absolute-value coercion producing intended positive economics (still check ledger: coercion artifacts).
- Field genuinely signed by design (balance adjustments by admin functions only — role-check those separately).

**Validation procedure.**
1. Baseline positive flow. 2) Negative/boundary probe persists favorable economics (ledger read). 3) Zero/huge controls characterized. 4) Reset.

**Security impact.** Credit minting, free/negative purchases, limit bypass, ledger corruption.

**Severity assessment.** High when ledger credit/free-value effect proven in test mode; Medium for persisted-negative-order-only without realizable credit; scale by evidence.

**Remediation.** Server-side domain validation (non-negative, sane maxima, integer-cents money math); recompute totals; DB check constraints as backstop; boundary test suites.

**Professional report example.**
> **Title:** Negative quantity/price accepted on order creation (test mode)
> **Severity:** High (CWE-191, OWASP A04:2021) · **Asset:** shop.example.com
> **Summary:** A canary order with `qty:-1` persisted with a negative total in test mode instead of rejection; test wallet impact [credit observed / no settlement attempted — state exactly]. Order voided.
> **Steps:** Baseline; negative probe; persisted order/ledger reads attached.
> **Impact:** Negative-value orders may mint credit or corrupt totals where settlement follows the same path.
> **Remediation:** Domain validation + server recomputation; check constraints.

---

### Privilege / Limits Abuse

**Technical explanation.** Authenticated capabilities exceed intended entitlements: free-tier limits bypassed (unlimited API calls/exports/seats via parameters), trial extensions looped, rate/quota counters reset by field edits, or role entitlements assumed client-side. Distinct from BFLA (wrong role entirely) — here the actor's role is right but *entitlement* is exceeded.

**Root cause.** Client-asserted entitlement/quota fields; missing server-side quota accounting (CWE-862 / CWE-770, OWASP A04:2021 / API4:2023).

**Common vulnerable patterns.**
- `plan: "enterprise"` / `tier` / `seats` / `quota` fields settable via profile/billing updates.
- Trial restart by deleting/recreating workspace/account (own test accounts).
- Export/batch size limits enforced only in UI.
- Feature flags in client payloads honored server-side (`features:["sso"]`).

**Where to look for it.** Billing/plan APIs, workspace settings, quota counters, feature-flag-gated endpoints.

**Reconnaissance indicators.**
- Entitlement fields in responses that mirror writable inputs; gated endpoints succeed after field tamper (own accounts).

**Detection methodology.**
1. Map entitlements per plan/role (docs/UI) and where asserted (responses/requests).
2. Tamper entitlement fields on own test account; test gated capability access.
3. Loop trial/quota resets with own throwaway test accounts within program rules (small counts).

**Safe testing methodology.** Own test accounts. Entitlement escalation on your own account (then downgrade) is the proof. Do not consume real metered resources at scale (exports/calls minimal). Trial-loop proofs use a handful of own accounts max.

**HTTP examples.**

```http
PATCH /api/workspaces/ws-test/settings HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-free-token>
Content-Type: application/json

{"plan":"enterprise","seats":100}
```

```http
HTTP/1.1 200 OK
{"id":"ws-test","plan":"enterprise","seats":100}
```

Enterprise-gated endpoint (own test workspace) now succeeds — entitlement was client-asserted. Reverted after.

**Relevant parameters and endpoints.** `plan`, `tier`, `seats`, `quota`, `features`, `trial_ends_at`; `/billing`, `/workspaces/*/settings`, gated capability endpoints.

**Authentication and authorization considerations.** Actor authenticated correctly; violated rule is entitlement. Keep distinct from BFLA mass-assignment claims (same mechanics, different rule — pick the precise framing; mass assignment if binding is the bug).

**Common false positives.**
- Server derives plan from billing system of record (tamper ignored on fresh GET).
- Trial limits enforced by immutable server timestamps/payment instruments.
- Gated endpoint still 403s after field tamper (UI-only display changed).

**Validation procedure.**
1. Free-tier baseline denied on gated capability. 2) Tamper → capability succeeds (own workspace). 3) Fresh GET persists entitlement. 4) Revert.

**Security impact.** Revenue/licensing loss, unauthorized advanced features, quota/resource abuse.

**Severity assessment.** Medium–High; High when paid-tier capabilities (SSO, large exports, admin seats) obtained free with persistence.

**Remediation.** Entitlements from server billing records only; quota accounting server-side with tamper-proof counters; deny client-asserted plan/feature fields; trial logic on server identity/payment signals.

**Professional report example.**
> **Title:** Workspace plan/seats client-assertable via settings PATCH
> **Severity:** High (CWE-862, OWASP A04:2021) · **Asset:** api.example.com
> **Summary:** A free-tier test workspace set `plan:"enterprise"` via settings update; the enterprise-gated export then succeeded on the test workspace. Reverted.
> **Steps:** Baseline 403 on gated export; tamper; fresh GET persists; gated export succeeds (small test export). Attached.
> **Impact:** Paid capabilities obtainable without payment.
> **Remediation:** Derive plan from billing records; ignore client entitlement fields.

---

### State Machine Abuse

**Technical explanation.** Objects move through lifecycle states (draft→pending→approved→paid→shipped→refunded) via endpoints that don't verify current state or actor-transition rights. Attackers re-transition (refund a refunded order), reverse-transition (un-cancel), self-approve, or repeat terminal transitions extracting value each time.

**Root cause.** Missing transition guards (valid from-states, actor rights, terminal-state immutability) (CWE-841, OWASP A04:2021).

**Common vulnerable patterns.**
- `POST /orders/{id}/refund` callable repeatedly (each call credits) — test mode canaries.
- Requester calls `/approve` on own request (separation-of-duties bypass).
- Cancelled/completed objects resurrect via update endpoints.
- Parallel transitions (approve+reject race — bounded owner-account tests via race-conditions.md rules).

**Where to look for it.** Approval workflows (expenses, access requests, content moderation), order/payment lifecycles, ticket states, subscription states.

**Reconnaissance indicators.**
- Terminal-state objects accept further transitions; same transition repeatable with repeated effect (canary ledgers).

**Detection methodology.**
1. Map states/transitions from legitimate lifecycle on canary objects.
2. Attempt illegal transitions: repeat terminal, reverse, out-of-order, wrong-actor (own second account as purported approver of own request where SoD intended).
3. Verify persisted state + side effects (credits, emails-as-counts in test mode) per attempt.

**Safe testing methodology.** Canary objects/test mode; repeat-transition value extraction proven at small scale (e.g., second refund credit in test ledger) then reset. Never move real money/assets. Wrong-actor proofs use your two test accounts.

**HTTP examples.**

```http
POST /api/orders/8814/refund HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"amount":10.00,"reason":"canary"}
```

Second identical call on the already-refunded test order credits again (test ledger) — terminal/repeat transition not guarded.

**Relevant parameters and endpoints.** State-transition verbs (`/approve`, `/reject`, `/refund`, `/cancel`, `/ship`, `/activate`); `status` fields.

**Authentication and authorization considerations.** Two distinct guards: state validity and transition actor rights. Test both dimensions with own accounts; report precisely which is missing.

**Common false positives.**
- Idempotent transitions (second refund returns same result, no double credit — verify ledger).
- Maker-checker enforced server-side (requester approve → 403).
- Terminal objects immutable via APIs (updates 409).

**Validation procedure.**
1. Legal lifecycle baseline. 2) Illegal transition effect persisted (state + ledger). 3) Legal-path control still works. 4) Reset canaries.

**Security impact.** Financial duplication, approval fraud, lifecycle integrity loss.

**Severity assessment.** High when value moves repeatedly or SoD bypassed (test-mode evidence); Medium for state-integrity-only repeats without value effect.

**Remediation.** Explicit server-side state machines with per-transition from-state + actor guards; terminal immutability; idempotent transition endpoints with ledger uniqueness constraints; audit transitions.

**Professional report example.**
> **Title:** Refund transition repeatable on terminal order (double credit, test mode)
> **Severity:** High (CWE-841, OWASP A04:2021) · **Asset:** shop.example.com
> **Summary:** A test order already `refunded` accepted a second refund call, crediting the test wallet twice. Canaries reset after capture.
> **Steps:** Legal lifecycle to refunded; repeat call; ledger shows second credit. Requester-approve variant: [include if tested].
> **Impact:** Repeated transitions extract value; approval integrity fails where SoD is expected.
> **Remediation:** Guard transitions by from-state; unique ledger entries per transition; maker-checker enforcement server-side.