# Mobile Security Checklist

Lab coverage for in-scope Android/iOS builds on owned devices/accounts. Pair with [../methodologies/mobile-testing.md](../methodologies/mobile-testing.md) and [../references/mobile-security.md](../references/mobile-security.md).

## Setup
- [ ] In-scope package/bundle IDs + backend hosts confirmed; designated store build obtained (own copy)
- [ ] Own test device/emulator + own accounts (≥2 for backend cross-account tests); proxy + lab CA
- [ ] Build/version/device recorded for every capture

## Static Inventory (own binary)
- [ ] Manifest/plist: exported components, schemes/universal links, permissions, backup/cleartext flags, network config
- [ ] Secrets hunt: keys/signing material/certs in code, resources, assets — classified by authority (public ID vs credential)
- [ ] API bases (incl. staging/internal), hidden endpoints, debug flags/headers in release build
- [ ] WebView configs + JS bridges; TLS validation code (trust managers/verifiers)
- [ ] Biometric flows: CryptoObject-bound vs boolean gate; integrity checks and what they unlock

## Storage & Privacy
- [ ] Tokens/PII at rest: Keystore/Keychain vs plaintext prefs/files (own install inspection, redacted captures)
- [ ] Backup inclusion of secrets (own-device backup); log leakage (own logcat/console)
- [ ] Passwords never stored client-side (verify); clipboard handling of secrets

## Platform Surface
- [ ] Deep/universal links: scheme inventory; crafted-link tests via own harness (loads/pre-fills observed, actions not completed)
- [ ] Exported components: harness invocations on own install (permission presence checked)
- [ ] Intent redirection/confused-deputy paths; PendingIntent mutability
- [ ] Providers/receivers: permission checks; broadcast spoofability on own install

## WebView
- [ ] JS enabled only where needed; file/universal access flags reviewed
- [ ] Bridge methods inventoried (token/file/action reach) + origin restrictions evaluated
- [ ] Loaded-URL control: fixed allowlist vs deep-link/remote-influenced loads (canary page markers)

## Network & Auth
- [ ] TLS validation behavior on own device (proxy acceptance vs pinning errors) — pinning bypass on own rooted device treated as recon, not finding
- [ ] Cleartext sensitive traffic check (own captures)
- [ ] Token lifecycle via API: refresh rotation, logout/password-change revocation (own accounts)
- [ ] Biometric: server demands cryptographic proof or trusts client flags? (own-account lab proof)

## Integrity / Client Trust
- [ ] Root/jailbreak/integrity checks: what they gate (local refusal vs server trust)
- [ ] Junk/missing attestation acceptance test on own account (server verification?)
- [ ] License/entitlement enforcement: client-only patches vs server-served capabilities (own lab copy)

## Backend Follow-Through
- [ ] Mobile APIs run through api-security matrix (BOLA/BFLA/mass assignment with mobile tokens, own objects)
- [ ] Embedded-key authority proven only within permitted ceiling (own test resources / documented scope)

## Close-Out
- [ ] Device-position honesty (root-only extraction downgrade stated plainly)
- [ ] Secrets redacted; rotation requested for live material; no modified builds distributed
- [ ] Build IDs + captures filed per evidence template
