# Authentication Checklist

Lifecycle coverage for credential, session, MFA, recovery, and SSO flows — own accounts only, minimal series where limits are characterized. Pair with [../methodologies/authentication-testing.md](../methodologies/authentication-testing.md) and [../references/authentication.md](../references/authentication.md).

## Surface Map
- [ ] Entry points inventoried: login/register/reset/verify/MFA/remember-me/SSO/OAuth/API keys (web + API + mobile)
- [ ] Cookie attributes recorded (`HttpOnly`/`Secure`/`SameSite`), token formats identified (opaque vs JWT → jwt-security.md)
- [ ] Error-shape baseline per flow (enumeration oracles noted via own vs synthetic identifiers)

## Sessions & Tokens (own accounts)
- [ ] Rotation across login boundary (pre/post session value compare)
- [ ] Logout invalidates server-side (replay old token/cookie → own API)
- [ ] Password change revokes other sessions/refresh tokens (own second session)
- [ ] Session fixation resistance (planted pre-auth value rejected/rotated)

## Password Recovery & Verification
- [ ] Reset token: length/entropy class, single-use, expiry (own tokens)
- [ ] Reset token reuse after successful reset (own token, expect rejection)
- [ ] Requesting reset for nonexistent vs existent (own/synthetic pair only) — uniformity checked
- [ ] Email/phone verification gates sensitive actions server-side (step-skip attempts on own account)

## Credential Endpoints
- [ ] Throttling/lockout characterization (small own-account series; stop at evidence)
- [ ] Username-enumeration differentials across login/register/reset (paired samples, timing noted honestly)
- [ ] Default/seeded credentials: presence-class only unless program permits a defined check

## MFA / OTP
- [ ] OTP length/TTL/attempt limits (own minimal series); resend throttling on own number
- [ ] Challenge step-skip server-side (call protected action with unverified state, own account)
- [ ] Client-asserted MFA flags (`mfa_verified`) acceptance tested (own account)
- [ ] Backup codes single-use + regeneration invalidation (own account)
- [ ] Fallback factors weaker than primary? (own-account observation)
- [ ] Biometrics: cryptographic proof demanded server-side or UI-only? (mobile cross-link)

## SSO / OAuth / OIDC / SAML
- [ ] `redirect_uri` exactness (variants to own canary domain; code destination on own flows)
- [ ] `state`/nonce validation (omit/mismatch in own flow)
- [ ] PKCE enforced for public clients (own client flow where feasible)
- [ ] Account linking/merging: unverified-email social merge behavior (own accounts)
- [ ] Login CSRF + post-login account-switch warnings (own second account)

## Remember-Me & Persistent Tokens
- [ ] Rotation/single-use on own account; replay of superseded token rejected
- [ ] Token binding (device/IP) expectations vs observed behavior (own observations)

## Close-Out
- [ ] Lifecycle table complete (issue → rotate → revoke → replay results per token type, own accounts)
- [ ] Every bypass claim demonstrated on own account, or worded as assessed posture
- [ ] Secrets redacted in reports; full captures retained privately
