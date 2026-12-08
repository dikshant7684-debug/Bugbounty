# Race Conditions & TOCTOU

## Contents

- [Classic TOCTOU (Check-Then-Act)](#classic-toctou-check-then-act)
- [Limit Overrun (Coupons, Credits, Stock)](#limit-overrun-coupons-credits-stock)
- [Double-Spend / Double-Claim](#double-spend--double-claim)
- [One-Time Token / OTP Races](#one-time-token--otp-races)
- [Registration & Username Races](#registration--username-races)
- [File & Upload Races](#file--upload-races)
- [Multi-Step Workflow Races](#multi-step-workflow-races)
- [Finding & Proving Races Safely](#finding--proving-races-safely)

Related: [business-logic.md](business-logic.md) (Race Conditions in Logic subtype — invariant framing), [authentication.md](authentication.md) (token/OTP lifecycles), [api-security.md](api-security.md) (rate-limit interactions), [../methodologies/web-application-testing.md](../methodologies/web-application-testing.md).

A race exists when correctness depends on *ordering* but the server doesn't enforce it. The researcher proves a broken invariant with a small, bounded burst against their own accounts/objects — never at volumes that burden the service, never against real funds/inventory. Many programs restrict or exclude race testing (volume, banned testers' tools); the program's rules override everything here. When in doubt: prove the non-atomic pattern statically (check-then-act in code) plus a minimal dynamic confirmation.

---

### Classic TOCTOU (Check-Then-Act)

**Technical explanation.** Code reads state, decides, then acts in separate non-atomic steps (`if balance >= amt: debit`). Concurrent requests all read the pre-state and all act — the check is effectively evaluated N times against the same snapshot. The same shape appears with filesystem checks (`exists()` then write), quota checks, and permission re-checks (check role → act later, role revoked mid-window).

**Root cause.** Non-atomic check-then-act without transactions/locks/unique constraints (CWE-367 / CWE-366, OWASP A04:2021).

**Common vulnerable patterns.**
```python
# vulnerable sketch
bal = get_balance(user)
if bal >= amount:
    charge(user, amount)   # concurrent requests all pass the first check
```
- `SELECT` then `INSERT` without unique constraint (duplicate rows).
- File `exists` → create sequences.
- Authorization cached at request start, action executed after slow downstream call (revocation window — niche, evidence-hard).

**Where to look for it.** Money/stock/quota mutations, unique-name creation, single-use consumption — anywhere a guard reads then writes. Code review (if available) spots it fastest; black-box: endpoints whose sequential repeats correctly fail.

**Reconnaissance indicators.**
- Sequential second attempt → clean rejection (409/400). This is the *necessary precondition* signal: the invariant is intended; parallelism tests whether it's enforced atomically.

**Detection methodology.**
1. Baseline sequential behavior on canary objects (1st succeeds, 2nd rejected).
2. Bounded parallel burst (small N; see Finding & Proving Safely) of identical requests; count successes.
3. Read persisted state (ledger/balance/rows) — responses alone can lie (async processing).

**Safe testing methodology.** Program-permitted volume only; own accounts/objects/canary invariants (test credit, test coupon, self-created unique names). Stop at the first duplicated success with persisted-state corroboration. No bursts against shared production resources (real stock, real funds) — canaries/test modes exist for this.

**HTTP examples.**

```http
POST /api/wallet/debit HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"amount":10}
```

Sent as a small parallel burst (own test wallet holding exactly 10): two+ `200`s and a negative persisted balance prove check-then-act.

**Relevant parameters and endpoints.** Debit/redeem/reserve/create-unique endpoints; idempotency-key absence is a supporting signal.

**Authentication and authorization considerations.** Own-account invariant breaches suffice. Rate limiting per-request can mask races (serialized by throttling) — note if throttling confounds results honestly.

**Common false positives.**
- DB transactions/unique constraints serialize correctly (burst yields exactly one success + clean rejects).
- Idempotency keys collapse duplicates.
- Queue-based processing serializes mutations (async but ordered — check persisted state before claiming).

**Validation procedure.**
1. Sequential control enforced. 2) Parallel breach with persisted state. 3) Repeat modestly; report success counts (e.g., 3/20) honestly. 4) Reset canaries.

**Security impact.** Invariant-dependent: overspend, duplicates, quota bypass.

**Severity assessment.** Medium–High scaling with invariant value (money/unique entitlements ≫ cosmetic counters). Evidence = burst counts + persisted state.

**Remediation.** Atomic transactions: conditional updates (`UPDATE … WHERE balance>=amt`, `WHERE used=0`), unique constraints, row locks for read-decide-write; idempotency keys for retryable clients; concurrency tests in CI.

**Professional report example.**
> **Title:** TOCTOU in wallet debit allows overspend by parallel requests
> **Severity:** High (CWE-367, OWASP A04:2021) · **Asset:** api.example.com
> **Summary:** Debit checks balance then charges non-atomically. Against the researcher's test wallet (balance 10), a 10-request parallel burst produced 3 successful debits and a persisted balance of −20; sequential repeats correctly reject.
> **Steps:** Sequential baseline; bounded burst (counts attached); persisted ledger read; canaries reset.
> **Impact:** Balances can be overspent beyond funds.
> **Remediation:** Atomic conditional debit transaction; unique/idempotency handling; concurrency tests.

---

### Limit Overrun (Coupons, Credits, Stock)

**Technical explanation.** The business-logic race framing: per-user/per-global caps (one coupon per user, N credits, last-item stock, trial-once) checked under concurrency collapse so the cap is exceeded. Distinct from generic TOCTOU only in emphasis — the invariant is a *limit*, and the proof reads the counter/resource state.

**Root cause.** Non-atomic limit check + increment/consume (CWE-770 / CWE-367, OWASP A04:2021/API4).

**Common vulnerable patterns.**
- Apply-coupon race: N parallel applies all pass "not yet used by user".
- Stock reservation: parallel orders oversell final units.
- Free-tier action counters incremented after action execution.

**Where to look for it.** Coupon/credit redemption, inventory purchase, quota-gated actions, "claim once" offers.

**Reconnaissance indicators.** Sequential cap enforced; parallel cap exceeded on canary counters (test coupon/stock in test tenant).

**Detection methodology.** As classic TOCTOU, with the counter read as ground truth (`GET` cart/wallet/inventory for own test tenant before/after).

**Safe testing methodology.** Test-mode coupons/stock/canary tenants; bounded bursts; void/reset after. Never race real inventory at scale.

**HTTP examples.** Parallel `POST /api/cart/apply-coupon {"code":"CANARY-ONCE"}` ×10 (own test cart): multiple successes with persisted double discount.

**Relevant parameters and endpoints.** `code`, `item_id`/`sku`, quota actions; `/apply-coupon`, `/reserve`, `/claim`.

**Authentication and authorization considerations.** Own accounts; per-user cap breaches on own account are clean proofs. Global-cap breaches need test-tenant resources.

**Common false positives.** Unique constraints per (user, code); serialized cart mutations; counters incremented in the same transaction as the check.

**Validation procedure.** Sequential cap control → parallel overrun persisted in counter/total → reset.

**Security impact.** Discount/credit multiplication, overselling, quota evasion.

**Severity assessment.** Medium–High by value of the capped resource (test-mode evidence scales claims).

**Remediation.** Atomic consume with unique constraints on (user, code)/reservation keys; transactional counters; idempotency.

**Professional report example.**
> **Title:** Parallel coupon application exceeds one-per-user limit (test tenant)
> **Severity:** Medium (CWE-367, OWASP A04:2021) · **Asset:** shop.example.com
> **Summary:** A 10-request parallel apply of a single-use-per-user test code produced 3 successes and a tripled discount in the test cart; sequential second application correctly rejected.
> **Steps:** Baseline; burst counts; persisted cart; voided.
> **Impact:** Per-user discount limits bypassable under concurrency.
> **Remediation:** Atomic redemption with unique (user, code) constraint.

---

### Double-Spend / Double-Claim

**Technical explanation.** Single-use value (gift cards, credits, vouchers, claimable rewards, unique items) consumed twice because consumption isn't atomic. The financial framing of TOCTOU: money-like invariants where duplication = theft.

**Root cause.** Read-status-then-mark-used without atomic transition (CWE-367 / CWE-841, OWASP A04:2021).

**Common vulnerable patterns.**
- Redeem: `if not used: credit; mark used` in separate statements.
- Claim-reward endpoints returning the prize per successful parallel call.
- Transfer flows debiting in two steps (credit before debit settles — overlapping windows).

**Where to look for it.** `/redeem`, `/claim`, `/giftcard`, wallet credit endpoints; reward/claim centers.

**Reconnaissance indicators.** Sequential reuse rejected; parallel reuse credited repeatedly (canary codes/wallets, test mode).

**Detection methodology.** Canary single-use codes on own test wallet; sequential control; small parallel burst; ledger reads per success. For two-step transfers, observe intermediate double-availability windows with own accounts only (small, test mode).

**Safe testing methodology.** Test codes/wallets/mode only; bounded bursts; stop at second credit; reset/void. Real-money double-spend attempts are out — test-mode evidence + code-path analysis carries the report.

**HTTP examples.**

```http
POST /api/giftcards/redeem HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"code":"CANARY-GC-001"}
```

Burst ×10 → multiple `200`s; test ledger shows repeated credits for one code.

**Relevant parameters and endpoints.** `code`, `voucher`, `claim_id`; redeem/claim endpoints; ledger reads.

**Authentication and authorization considerations.** Own accounts/wallets. Cross-account redemption of one code (someone else's code) is a different bug (authz) — don't conflate; codes used are your test codes.

**Common false positives.** Atomic `UPDATE … WHERE redeemed=0`; unique ledger entries per code; queue-serialized redemption (verify ledger, not just responses).

**Validation procedure.** Sequential control → parallel double-credit in ledger → reset; counts reported.

**Security impact.** Direct financial loss (minted credit), reward duplication.

**Severity assessment.** High with ledger-proof in test mode; Critical claims need realizability argument tied to the same code path in prod (state precisely).

**Remediation.** Single atomic consume transaction + unique constraint on code/token in ledger; idempotent redemption responses; reconciliation alarms on duplicate-credit patterns.

**Professional report example.**
> **Title:** Single-use gift card redeemable multiple times under parallel requests (test mode)
> **Severity:** High (CWE-367, OWASP A04:2021) · **Asset:** api.example.com
> **Summary:** Parallel redemption of a test gift-card code credited the test wallet 3 times (ledger attached); sequential reuse correctly rejected. Test tenant; values voided.
> **Steps:** Baseline; bounded burst; ledger before/after; controls.
> **Impact:** Single-use monetary value can be spent repeatedly.
> **Remediation:** Atomic redemption transaction; unique constraint per code in ledger.

---

### One-Time Token / OTP Races

**Technical explanation.** One-time secrets (OTP codes, reset tokens, verification links, SSO one-time codes) invalidated *after* use rather than atomically with use — parallel submissions all verify before invalidation lands, multiplying guesses (OTP brute-force amplification) or allowing token reuse within the window.

**Root cause.** Verify-then-invalidate sequencing; attempt counters incremented non-atomically (or after verification) (CWE-367 / CWE-307, OWASP A01/auth).

**Common vulnerable patterns.**
- OTP endpoint accepting N parallel guesses against a 5-attempt limit (counter increments race).
- Reset token usable twice in parallel sessions before invalidation writes.
- Email-verification links: link-click handlers checking `verified=false` non-atomically (low impact alone — note it).

**Where to look for it.** `/otp/verify`, `/reset/confirm`, verification callbacks, attempt-limit counters.

**Reconnaissance indicators.**
- Sequential wrong guesses lock/expire the code; parallel wrong guesses each get independent evaluations (own code/account; wrong guesses only, minimal counts).

**Detection methodology.**
1. Own account/code: sequential wrong guesses to find the intended limit (stay within program-permitted counts; stop at lockout behavior characterization).
2. Parallel wrong-guess burst (small N, own code): count evaluations accepted before lockout vs sequential limit.
3. Reuse: parallel correct-code submissions (own code) → multiple successes?

**Safe testing methodology.** Own accounts/codes only. Wrong-guess counts stay minimal and program-compliant (this borders brute-force prohibitions — the program must permit OTP race testing; otherwise static analysis + sequential behavior only). Never attack others' codes. Correct-code parallel reuse on own code is safe and preferred when permitted.

**HTTP examples.**

```http
POST /api/auth/otp/verify HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"phone":"+1-<own-test>","code":"000000"}
```

Burst of distinct wrong guesses in parallel: evaluations continue past the sequential lockout threshold (counts + lockout timing attached); no real code was brute-forced beyond the small own-account series.

**Relevant parameters and endpoints.** `code`, `token`; `/otp/verify`, `/password-reset/confirm`, `/verify-email`.

**Authentication and authorization considerations.** Own accounts/codes exclusively. Impact framing: guessing-space amplification / token reuse, not "we guessed a real OTP."

**Common false positives.**
- Attempt counters atomic (parallel burst locks at same limit).
- Token store uses compare-and-delete (`GETDEL`/single-use pop semantics) — parallel reuse collapses to one success.
- Rate limiting serializes effectively (measure and report honestly).

**Validation procedure.**
1. Sequential limit characterized (own). 2) Parallel deviation counted. 3) Lockout/expiry controls read. 4) Own code consumed/reset after.

**Security impact.** OTP brute-force amplification, reset-token reuse → takeover chains.

**Severity assessment.** Medium–High: depends on code space + lockout bypass factor demonstrated; token-reuse parallel success on own account is strong proof.

**Remediation.** Atomic consume (delete-on-verify), atomic attempt counters with lockout in the same transaction/Redis Lua-class operation; strict rate limits; short TTLs.

**Professional report example.**
> **Title:** OTP attempt limit bypassable via parallel submissions (own account)
> **Severity:** High (CWE-367, OWASP A01:2021) · **Asset:** api.example.com
> **Summary:** Sequential wrong guesses lock the code after 5 attempts on the researcher's test account. A parallel burst of 20 distinct guesses received 20 evaluations before lockout engaged, amplifying guessing space ~4×. Only the researcher's own code/account was used, counts minimal per program rules.
> **Steps:** Sequential characterization; parallel counts/timing; lockout state reads.
> **Impact:** OTP brute-force limits can be multiplied under concurrency.
> **Remediation:** Atomic attempt counting + lockout; consume-on-verify; rate limiting.

---

### Registration & Username Races

**Technical explanation.** Uniqueness of usernames/emails/workspace names checked then inserted non-atomically → duplicate accounts with the same identifier, breaking later auth/routing assumptions (login ambiguity, notifications to wrong account, admin-name squatting races — e.g., registering `admin`/`support` names the app reserves case-insensitively but checks case-sensitively under race).

**Root cause.** Check-then-insert without DB unique constraints (case/normalization variants matter) (CWE-367 / CWE-652, OWASP A04:2021).

**Common vulnerable patterns.**
- `if not exists(username): insert` with no UNIQUE index.
- Case/Unicode normalization differences between check and storage (`Admin` vs `admin`, trailing dots/spaces).
- Parallel registration of the same team/workspace slug.

**Where to look for it.** Signup endpoints, workspace/team creation, profile username changes.

**Reconnaissance indicators.** Parallel identical registrations (own test emails/usernames) all succeed; case-variant duplicates persist.

**Detection methodology.**
1. Sequential duplicate registration control (rejected).
2. Parallel identical registrations (own emails) — count created accounts with the same identifier.
3. Case/whitespace/Unicode-fold variants sequentially (these are normalization bugs as much as races — report precisely).

**Safe testing methodology.** Own emails/accounts; small bursts; duplicated test accounts deleted after (or left in test tenant per program). Never squat on another real user's name — use canary identifiers (e.g., `race-canary-001`).

**HTTP examples.**

```http
POST /api/auth/register HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"email":"race-canary-001@example.com","password":"<own-test-password>","username":"racecanary001"}
```

Burst ×10 → multiple `201`s; account list/login behavior for the duplicated identifier examined on own accounts.

**Relevant parameters and endpoints.** `username`, `email`, `slug`; `/register`, `/workspaces`, `/profile/username`.

**Authentication and authorization considerations.** Duplicates undermine identity assumptions downstream (reset/login resolution). Document which account login/reset resolves to (own accounts only).

**Common false positives.** DB UNIQUE constraints (parallel burst → one 201, rest 409 — the correct pattern). Normalization applied consistently at both check and store.

**Validation procedure.** Sequential control → parallel duplicates created (IDs listed) → downstream ambiguity shown on own accounts → cleanup.

**Security impact.** Account confusion, impersonation-adjacent risks (reserved-name squatting), notification/reset misdelivery.

**Severity assessment.** Medium typical; higher with reserved-name (admin/support) variants or login-ambiguity demonstrated on own accounts.

**Remediation.** DB unique constraints on normalized identifiers; insert-first/handle-conflict (no pre-check reliance); consistent normalization (casefold/Unicode NFC-class) shared by check and storage.

**Professional report example.**
> **Title:** Parallel registration creates duplicate usernames (no unique constraint enforcement)
> **Severity:** Medium (CWE-367, OWASP A04:2021) · **Asset:** api.example.com
> **Summary:** Sequential duplicate registration is rejected, but a 10-request parallel burst created 3 accounts with username `racecanary001` (own emails). Login resolution behavior documented on own accounts; test accounts removed.
> **Impact:** Identifier ambiguity undermines authentication/notification routing.
> **Remediation:** Unique constraints on normalized usernames; conflict-handled inserts.

---

### File & Upload Races

**Technical explanation.** Timers and processing windows: files uploaded then scanned/converted/deleted by workers — requesting the file *during* the window (before AV scan completes, before rename to safe storage, while a temp path is web-accessible) reaches unscanned content. Related: temp-file predictability races, export-file availability before authz is stamped, virus-scan bypass windows.

**Root cause.** Web-accessible staging paths; authorization/stamping after availability; predictable temp names (CWE-367 / CWE-552, OWASP A05:2021; file-security.md linkage).

**Common vulnerable patterns.**
- Upload lands at predictable URL immediately; AV verdict lands minutes later; file served meanwhile.
- Temp exports/downloads written to webroot before completion with guessable names.
- Conversion workers reading attacker-influenced paths mid-write (partial-file processing classes).

**Where to look for it.** Upload flows with async scanning/processing; download/export generators with staged files; predictable URL patterns from own uploads.

**Reconnaissance indicators.**
- Own upload retrievable *before* processing completes (status/timing); staging URLs predictable from own upload IDs.

**Detection methodology.**
1. Upload harmless canary files (inert content) on own account; poll retrieval immediately vs post-processing.
2. Note staging URL patterns and whether access control/scanning applies during the window.
3. Export flows: trigger own export; probe staged-file availability/guessability with own artifacts only.

**Safe testing methodology.** Inert canary content only (marker text files) — never malware-simulant payloads beyond a program-approved EICAR-class test if explicitly permitted (usually not needed: the finding is the window, proven with inert content + timing). Own accounts/objects. No racing workers at volume.

**HTTP examples.**

```http
POST /api/upload HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: multipart/form-data; boundary=----b

------b
Content-Disposition: form-data; name="file"; filename="canary.txt"
Content-Type: text/plain

RACE-CANARY-CONTENT
------b--
```

```http
GET /uploads/staging/<own-upload-id>/canary.txt HTTP/1.1
# 200 immediately (pre-scan) vs quarantined after processing — timing table attached
```

**Relevant parameters and endpoints.** Upload endpoints, staging URL patterns, export/download staging paths.

**Authentication and authorization considerations.** The window matters when content is active-capable (HTML/SVG — see xss.md) or when staged files bypass the authz applied later. Inert-canary timing proof + architecture (scan-after-serve) carries the claim.

**Common false positives.**
- Staging outside webroot / unauthenticated requests denied during window (test unauthenticated + other-account reads on own artifacts during window — other-account here means your second test account).
- Files served only post-verdict (poll shows 403/404 until processed).
- Randomized unguessable staging names with auth checks (window exists but unreachable — rate accordingly).

**Validation procedure.**
1. Upload timing series with statuses. 2) Pre-verdict retrievability shown (own canary). 3) Post-verdict state read. 4) Cleanup.

**Security impact.** Pre-scan active-content delivery, unauthenticated staged-file access windows.

**Severity assessment.** Low–Medium for inert-window + auth intact; Medium–High when active content is reachable pre-scan or staged files are unauthenticated-accessible. Program-dependent.

**Remediation.** Private staging (no web route), scan-then-publish atomically, randomized names + authz from first byte, publish via short-lived signed URLs only post-verdict.

**Professional report example.**
> **Title:** Uploads retrievable before malware-scan verdict (staging window)
> **Severity:** Medium (CWE-367, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** Inert canary uploads were retrievable from their staging URLs seconds after upload, minutes before `scan_status` completed; the same URLs returned 403 after processing in this test. Timing table attached (own account, inert content).
> **Impact:** Active content could be delivered before scanning completes where staging is web-accessible.
> **Remediation:** Non-webroot staging; publish only after verdict; authz on staging paths.

---

### Multi-Step Workflow Races

**Technical explanation.** Stateful flows (checkout, approval, transfer) executed as multiple requests where interleaving two flows (or two actors) breaks invariants: pay-with-now-invalid-method, double-submit of confirm steps, approve-and-cancel collisions, transfer debit/credit interleavings. The unit of atomicy should be the workflow; per-request checks miss cross-request windows.

**Root cause.** Missing optimistic locking/version checks (`ETag`/`If-Match`, version fields), non-idempotent step endpoints (CWE-366 / CWE-841, OWASP A04).

**Common vulnerable patterns.**
- Double-click/double-submit on confirm-payment creating two orders (no idempotency key) — the classic training example.
- Two admins' conflicting transitions both succeeding (approve + reject).
- Balance displayed at step 1, charged at step 3 — balance drained between (own accounts).

**Where to look for it.** Checkout confirms, approval actions, transfer wizards — any multi-request mutation chain.

**Reconnaissance indicators.** Step endpoints accepting replays (same confirm twice → two effects) sequentially may already prove missing idempotency; parallel replay widens it.

**Detection methodology.**
1. Map workflow states/effects per step (own canaries).
2. Replay tests: sequential replay of confirm; parallel duplicate confirms (small burst); interleaved conflicting transitions (own two accounts, canary objects).
3. Read final persisted state/effects (orders created, ledger entries).

**Safe testing methodology.** Own accounts/canaries/test mode; bounded bursts; void duplicates. Sequential replay proof (missing idempotency) is often enough and gentler — prefer it when it demonstrates the effect.

**HTTP examples.**

```http
POST /api/checkout/confirm HTTP/1.1
Host: shop.example.com
Authorization: Bearer <own-token>
Content-Type: application/json

{"cart_id":"<own-test-cart>","payment_method":"<test-method>"}
```

Two parallel confirms → two test orders from one cart (order IDs attached; voided).

**Relevant parameters and endpoints.** Step endpoints (`/confirm`, `/approve`, `/complete`); version/`If-Match` headers absent; idempotency keys absent.

**Authentication and authorization considerations.** Own accounts; two-actor variants use your two test accounts (e.g., requester + approver roles you own).

**Common false positives.** Idempotency keys honored (replay returns original result); version checks reject stale transitions (409); state machine rejects second terminal transition (cross-link business-logic state machine).

**Validation procedure.** Single-effect baseline → replay/parallel duplicates persisted → version/idempotency controls checked → cleanup.

**Security impact.** Duplicate orders/charges (test-mode proof), conflicting approvals, workflow integrity loss.

**Severity assessment.** Medium–High scaling with effect (duplicate charges/orders ≫ duplicate emails).

**Remediation.** Idempotency keys on step endpoints; optimistic locking with version fields; terminal-state transition guards; transactional workflows/outbox patterns.

**Professional report example.**
> **Title:** Checkout confirm lacks idempotency — parallel confirms create duplicate test orders
> **Severity:** Medium (CWE-367, OWASP A04:2021) · **Asset:** shop.example.com (test mode)
> **Summary:** Two parallel confirms of one test cart created two orders (IDs attached, voided). Sequential replay also duplicates; no idempotency-key support observed.
> **Steps:** Baseline single confirm; sequential replay; parallel burst (counts); persisted orders; controls (invalid cart rejected).
> **Impact:** Duplicate orders/charges from retries or malicious double-submits.
> **Remediation:** Idempotency keys; cart consumed atomically on confirm; version checks.

---

### Finding & Proving Races Safely

**Technical/process subtype — how the above are hunted without causing harm.**

**Technical explanation.** Race hunting = invariant identification + ordering probes. Value comes from choosing *canary invariants you own* (test codes, test wallets, self-created unique names, test-mode stock) and the smallest burst that statistically separates atomic from non-atomic implementations.

**Root cause.** (Process) unbounded parallelism, production resources, and response-only evidence are the three failure modes of race reports.

**Common vulnerable patterns.** (Targets) redeem/claim/debit/create-unique/confirm endpoints with sequential-reject behavior; absent idempotency keys; check-then-act visible in code/errors.

**Where to look for it.** Endpoints passing the sequential-control test (2nd attempt rejected); code paths with read-decide-write shapes; counters without obvious transactional protection.

**Reconnaissance indicators.** Clean sequential enforcement + non-atomic hints (no idempotency support, eventual-consistency counters, multi-service workflows).

**Detection methodology.**
1. State the invariant in one sentence ("code X redeemable once per user").
2. Sequential control (prove intent). 3) Escalating small bursts (e.g., 5 → 10 → 20) only as needed; stop at first breach. 4) Persisted-state reads (ledger/counter/rows) as ground truth. 5) Repeat 2–3 times; report distribution honestly. 6) Negative control: a sibling endpoint/operation that *is* atomic (if found) strengthens the contrast.

**Safe testing methodology.** Hard rules: program permission for race testing (some ban tooling/bursts); own accounts/canaries/test modes; bounded counts (tens, not thousands); stop-at-breach; no shared-resource races; cleanup. Timing note: server-side processing speed determines window width — retries across a few bursts are normal; never escalate volume to force results. Coordinate test windows with the program where required.

**HTTP examples.** Burst shape (own canary): N identical requests fired concurrently; evidence = request log with timestamps, per-request statuses, and before/after state reads.

**Relevant parameters and endpoints.** All invariant-bearing mutation endpoints above.

**Authentication and authorization considerations.** Own accounts only; multi-actor variants use owned test accounts per role.

**Common false positives.** Atomic implementations (the majority for money paths in mature apps) — a well-documented negative is still useful recon; do not exaggerate marginal timing anomalies without persisted-state breaches.

**Validation procedure.** Invariant sentence → sequential control → bounded parallel breach (persisted) → repetition stats → cleanup. If any link is missing, the claim is "suspected non-atomic pattern (static evidence)", rated and worded as such.

**Security impact.** Per invariant breached.

**Severity assessment.** Follows the invariant's value and the proof strength (persisted breach ≫ timing suspicion).

**Remediation (reporting guidance).** Recommend the specific atomic primitive fitting the stack (conditional UPDATE, unique constraint, REDIS Lua/CAS, idempotency keys, serializable transactions) — triagers credit precise fixes.

**Professional report example.**
> **Title:** Race condition in [endpoint] breaks [invariant] — bounded proof summary
> **Severity:** High (CWE-367, OWASP A04:2021) · **Asset:** api.example.com
> **Summary:** Invariant: [one-sentence]. Sequential control rejects duplicates. Parallel bursts (10 requests × 3 trials, own test account/canary) produced duplicate successes in 2/3 trials with persisted [ledger] effects. Burst logs + before/after state attached; canaries reset.
> **Impact:** [Invariant-specific].
> **Remediation:** [Atomic primitive].

*Template note:* race reports live or die on counts, controls, and persisted state. A report claiming "race condition" from one lucky double-200 without state reads will be bounced — bring the table.