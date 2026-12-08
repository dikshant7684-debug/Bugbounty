# Mobile Testing Methodology

Lab procedure for in-scope Android/iOS apps. Pair with [../references/mobile-security.md](../references/mobile-security.md), [api-testing.md](api-testing.md) (the backend is most of the test), and [../references/information-disclosure.md](../references/information-disclosure.md) (client secrets).

## Stage 0 — Lab & Scope Setup

- Own test device(s)/emulators (rooted only where the program contemplates it; record OS/API levels), own test accounts (≥2 for cross-account backend tests), intercepting proxy with lab CA installed, own-obtained release builds from the store/listing the program designates.
- Boundaries: in-scope package/bundle IDs and backend hosts only. Third-party SDK backends (analytics, crash, ads) are usually out of scope as assets — flaws in the *app's use* of them may be in scope; when unsure, ask.

## Stage 1 — Static Inventory (own copy)

- Manifest/Info.plist attack surface: exported components, deep-link schemes/universal links, permissions, cleartext/backup flags, network security config.
- Strings/resources/configs: API bases, keys/secrets candidates (classify by authority — see mobile-security Hardcoded Secrets), internal/debugged endpoints, feature flags.
- Code/handle review (decompile own copy): storage choices, WebView configs/bridges, TLS validation code, biometric flows (boolean vs CryptoObject), integrity checks (what they gate), intent forwarding.
- Record everything as *candidates* — static presence rates nothing until a server consequence or device-behavior proof exists.

## Stage 2 — Dynamic Baseline (own device/accounts)

- Install, enroll test accounts, proxy all traffic; map backend APIs (feed into api-testing matrix — mobile clients often reveal endpoints web hides, and vice versa).
- High-value screens logged: auth, payments, uploads, WebView-hosted flows, deep-link landings.
- TLS posture observed (proxy acceptance/pinning errors) — bypassing pinning on your rooted lab device is recon tooling, not a finding (see mobile-security).

## Stage 3 — Device-Local Tests

- Storage inspection (own install): tokens/PII plaintext vs Keystore/Keychain; backup inclusion (own backup); logs leaking secrets; clipboard habits.
- IPC/deep links: own harness app invokes exported components/links at own install — pre-fill/navigation/action screens captured; destructive completions avoided (observation ceiling).
- WebViews: canary pages loaded through the app's own URL/deep-link paths probe bridges/file access with harmless markers.
- Root/jailbreak posture: what the app refuses/upgrades — and crucially whether *server* trust ever keys on client-asserted device state (junk-attestation test on own account).

## Stage 4 — Client-Trust Tests (modified own copy, lab only)

Where the program permits lab instrumentation/patching of your own install:
- Biometric-gate skips → does the *server* accept the resulting action (client-asserted flags) or demand cryptographic proof?
- Integrity/root-check bypass → any extra server trust vs baseline?
- License/feature patches → does the backend serve paid capabilities without entitlement checks? (Server consequence is the finding; patchability alone is not.)
Keep all such work on owned devices/accounts; never distribute modified builds.

## Stage 5 — Backend Re-Tests via API Matrix

Mobile findings usually cash out server-side: run api-testing.md matrix against the app's APIs (BOLA/BFLA/mass-assignment/token lifecycle) with the mobile-issued tokens. Embedded-key authority, if any, is proven only against own test resources or by documented scope — never wielded on prod data.

## Stage 6 — Evidence & Reporting

Per finding: build identifiers (version/build, device/OS), static citations (redacted), dynamic captures (own accounts), server consequences, controls (correct behavior on sibling flows). Redact tokens/keys in reports; retain full artifacts privately for triage questions. Rate device-position honestly (root-only extraction claims usually collapse severity — say so first).

## Anti-Patterns

- Testing store builds of out-of-scope apps sharing a developer name.
- Extracting/using other users' data from a shared lab device (wipe between testers/accounts; your device, your accounts only).
- Publishing modified binaries or live keys.
- Reporting "no pinning" alone where the program's threat model accepts system-trust TLS (check policy first).
- Completing IPC/deep-link actions (payments, deletes) beyond pre-fill observation on test accounts.
