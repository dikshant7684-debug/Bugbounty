# Business Logic Testing Methodology

Procedure for intended-functionality abuse: prices, coupons, workflows, quotas, races, state machines. Pair with [../references/business-logic.md](../references/business-logic.md) and, for concurrency mechanics, [../references/race-conditions.md](../references/race-conditions.md).

## Stage 1 — Learn the Intended Rules First

Logic bugs are defined against *intended* invariants, so document them before attacking:
- Terms/docs/UI copy for coupons, refunds, trials, limits, approvals.
- Observed legitimate flows (test mode): cart→checkout→pay→fulfill→refund; coupon lifecycle; subscription states; approval chains (maker-checker?).
- Price/amount authorities: catalog of record, who computes totals, currency handling.
Write the invariant list down ("single-use per user", "paid before confirmed", "discount ≤30% non-stackable") — each becomes a testable claim.

## Stage 2 — Canary Economy Setup

- Test payment methods/test mode only; program-provided test tenants/codes where available.
- Canary entities: test products, test coupons (self-issued via legit flows or program-provided), test wallets, throwaway orders. Budget small/none real money; never settle manipulated real transactions.
- Baseline ledger: record balances/totals before each experiment; void/reset after.

## Stage 3 — Value Manipulation Probes

One variable at a time vs baseline (see business-logic.md Price/Amount, Negative Values):
- Client-supplied price/total/discount/currency honored? Verify in *persisted* order/payment-intent, not echoes.
- Boundaries: 0, negative, fractional cents, huge, >100% discounts, currency-switch without conversion.
- Quantity/unit confusion (per-item vs line total).

## Stage 4 — Constraint Probes (Coupons/Limits)

- Reuse, stacking, cross-scope application, expiry ignored, per-user caps — on canary codes/totals.
- Quota/trial edges: counter resets via field edits; trial looping with a few own accounts (program limits).
- Entitlement fields (plan/seats/features) asserted by client on own workspace.

## Stage 5 — Workflow & State Probes

- Step-skips/replays/reorders on own flows (confirm-without-pay, verify-without-proof, approve-own-request with owned second account).
- Illegal transitions (repeat terminal, reverse, wrong-actor) on canary objects; ledger effects read.
- Client-set state fields (`status`, `verified`) persistence.

## Stage 6 — Concurrency Probes (bounded)

- Only where program permits race testing: small bursts (tens), own canary invariants, stop-at-first-breach, persisted-state corroboration, distribution counts reported (see race-conditions.md Finding & Proving Safely).
- Prefer sequential-replay proofs (missing idempotency) when they demonstrate the same effect more gently.

## Stage 7 — Evidence & Close-Out

Per finding: invariant (Stage 1) → violated request(s) → persisted effect (order/ledger/state reads) → control (legitimate/invalid variants behave) → cleanup performed (voided orders, reset balances, demoted test accounts). Rate via vulnerability-severity.md; never claim settled-money impact from test-mode-only evidence without exact conditional language.

## Anti-Patterns

- Completing real-money manipulated transactions.
- Draining real coupon/credit pools or competitor inventory.
- Volume racing (bursts beyond program limits or to force unreliable results).
- Reporting intended generosity (marketing stacking rules, negotiable prices) as bugs without an invariant document trail.
- Leaving canary value un-voided/un-reset (pollutes the target's test data and your credibility).
