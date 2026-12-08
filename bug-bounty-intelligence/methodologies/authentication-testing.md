# Authentication Testing Methodology

Procedure for login, session, MFA, recovery, SSO/OAuth, and token-handling assessment. Pair with [../references/authentication.md](../references/authentication.md). Everything here runs on your own accounts; credential-attack-shaped tests are bounded to minimal own-account series and only where the program permits.

## Stage 1 — Map the Auth Surface

- Entry points: login (web/API/mobile), registration, password reset, email/phone verification, MFA enroll/challenge, remember-me, social/SSO buttons, OAuth/OIDC/SAML initiations and callbacks, API-key issuance, mobile token refresh.
- Capture each flow end-to-end with test accounts (proxy): parameters, token formats, cookie attributes (`HttpOnly`/`Secure`/`SameSite`/rotation), redirect handling, error messages.
- Note enumeration oracles early (distinct errors for unknown vs known — on *your* account vs synthetic nonexistent identifiers, never real-user probing — see information-disclosure Error-Based Enumeration).

## Stage 2 — Credential & Session Lifecycle (own accounts)

- Login: success/failure shapes, lockout/throttling behavior (small own-account series), session rotation across login boundary (pre/post cookie compare).
- Logout: server-side invalidation (replay old token/cookie against own account API — acceptance = revocation flaw).
- Password change/reset: old sessions/refresh tokens revoked?; reset token properties (length/entropy class, single-use, expiry — own tokens only); reset completes on own account; token reuse attempt after use (own token).
- Remember-me: token rotation/single-use on own account; theft-model notes (cookie-only auth without device binding).
- Session fixation: set pre-auth cookie value, log in, check whether the same value persists post-auth (own browser).

## Stage 3 — MFA / OTP / Verification

- Enrollment/verification bypass shapes (own accounts): step-skip calls (verify endpoint without challenge), `mfa_verified` field tampering server-side acceptance, fallback-method strength.
- OTP: code length/TTL/attempt limits via own minimal series; counter behavior; resend throttling (own number).
- Backup/recovery codes: single-use + regeneration invalidation (own account).
- Biometric/device factors: see mobile-security (client-asserted flags) — server verification is the question.

## Stage 4 — SSO / OAuth / OIDC / SAML

- `redirect_uri` strictness: exact-match vs prefix/subdomain (variants to *your* canary domain; codes observed only on own test accounts/flow).
- `state`/nonce validation: omit/mismatch state in own flow (CSRF-on-login class), nonce replay in ID tokens (own tokens).
- PKCE enforcement for public clients (own test app/client flow where feasible).
- Account-linking confusion: link social identity to own second account; check merge logic affects only own accounts; email-verified assumptions (unverified-email social accounts merging into password accounts — own accounts, program rules).
- SAML: signature/response validation is typically lab/code review territory in bounty programs; black-box response tampering on *your own* IdP flows only, per program standards.

## Stage 5 — Token Format Branch

- JWT-shaped tokens issued to you → load ../references/jwt-security.md (alg confusion, kid, claim tampering on own tokens, key disclosure endpoints on in-scope hosts).
- Opaque tokens: entropy/lifetime/revocation rows from Stage 2; token-in-URL leakage points (logs/Referer/redirects — own tokens).

## Stage 6 — Enumeration & Oracle Discipline

- Paired existence tests: own existent identifier vs clearly synthetic nonexistent (fake domain). Compare status/body/length/timing over repeated samples.
- Never enumerate real address space; a pair of controlled samples proves the oracle.

## Stage 7 — Evidence

Per candidate: flow capture (own accounts, secrets redacted in report but full in your retained evidence), lifecycle table (issue→revoke→replay results), control cells (valid flow works; jitter-aware timing notes). Rate via vulnerability-severity.md; most auth findings are High+ only with demonstrated bypass on own accounts — present the bypass, not the suspicion.

## Anti-Patterns

- Password spraying / stuffing against any account (yours included beyond minimal characterization series — and never real users at all).
- Brute-forcing OTPs/resets beyond the smallest series that characterizes limits (and only where permitted).
- Reusing harvested tokens of others (there should be none in your lab).
- Claiming MFA bypass from UI hiding without calling the protected action server-side on your own account.
