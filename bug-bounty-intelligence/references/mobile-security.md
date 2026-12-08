# Mobile Security (Android & iOS)

## Contents

- [Insecure Storage](#insecure-storage)
- [Hardcoded Secrets / API Keys](#hardcoded-secrets--api-keys)
- [Deep Link / Universal Link Attacks](#deep-link--universal-link-attacks)
- [WebView Vulnerabilities](#webview-vulnerabilities)
- [Certificate Pinning Bypass & MITM](#certificate-pinning-bypass--mitm)
- [Insecure Inter-Process Communication (IPC)](#insecure-inter-process-communication-ipc)
- [Exported Components & Intent Redirection](#exported-components--intent-redirection)
- [Biometric Authentication Bypass](#biometric-authentication-bypass)
- [Jailbreak / Root Detection Bypass](#jailbreak--root-detection-bypass)
- [Reverse Engineering & Binary Analysis](#reverse-engineering--binary-analysis)

Related: [api-security.md](api-security.md) (mobile APIs use the same BOLA/BFLA/authz rules), [jwt-security.md](jwt-security.md) (mobile token handling), [authentication.md](authentication.md) (MFA/biometrics), [information-disclosure.md](information-disclosure.md) (secrets in clients), [../methodologies/mobile-testing.md](../methodologies/mobile-testing.md).

Mobile flaws fall into three groups: (1) data the app puts on the device unsafely, (2) trust the app places in other apps/deep links/WebViews on the device, and (3) client-side secrets and enforcement that should have been server-side. Almost every mobile finding is really a server finding in disguise — if the server never trusted the client, most of these collapse to informational. Test only apps/devices/accounts you own, on in-scope builds, with self-owned test accounts.

---

### Insecure Storage

**Technical explanation.** Sensitive data (tokens, passwords, PII, keys) is written to storage readable by other apps or anyone with device/file access: Android `SharedPreferences` in plaintext, world-readable files, external storage, logs; iOS `UserDefaults`, plist files, unprotected Keychain items, backups. Root/jailbreak access trivializes this, but the finding is storing secrets *at all* in plaintext, non-Keychain places — extractable via backup, ADB (debuggable builds), other-app flaws, or shared-device access.

**Root cause.** Absence of platform secure storage (Android Keystore / iOS Keychain) for secrets; developer convenience storage (CWE-312 / CWE-359, MASVS-STORAGE).

**Common vulnerable patterns.**
- Auth tokens/passwords in `SharedPreferences`/`UserDefaults` plaintext (vs encrypted prefs/Keychain).
- Session tokens in files on external storage or world-readable modes.
- Sensitive data in logs (`Log.d`, `NSLog`, crash reporters) — also visible in logcat.
- Data included in cloud/device backups without exclusion flags (`allowBackup=true` with tokens; iOS backup-included Keychain items).

**Where to look for it.** App sandbox file system on a test device/emulator you own: `shared_prefs/`, `databases/`, files/, `Library/Preferences/`, Keychain dump (own device), app logs, backup archives of your own test install.

**Reconnaissance indicators.**
- Plaintext tokens/PII when inspecting your own app's data directory.
- Verbose logging of requests/tokens in logcat/console.

**Detection methodology.**
1. Install in-scope build on own test device/emulator; log in with own test account.
2. Inspect app-private storage and logs for token/PII plaintext.
3. Check backup inclusion: back up your own install and inspect whether secrets travel.
4. On Android, check whether the build is debuggable and whether `run-as`/backup extraction is trivial on *your* device — classify root-presence separately (see false positives).

**Safe testing methodology.** Your device, your accounts, your app data only. Never extract other users' data (impossible on a device you own — that is the point of the ground rule). Redact tokens in reports; never publish live sessions. Physical-access threats: state the required attacker position honestly (unlocked device/own backup vs any-app-readable — very different severities).

**HTTP examples.** N/A (device-local) — evidence is redacted file/log excerpts, e.g.:

```xml
<!-- shared_prefs/session.xml (own test install, redacted) -->
<map>
  <string name="auth_token">eyJ…&lt;redacted&gt;</string>
  <string name="refresh_token">…&lt;redacted&gt;</string>
</map>
```

**Relevant parameters and endpoints.** N/A device-local; relevant server linkage: whether stored tokens are long-lived, full-scope credentials (passwords stored = worse).

**Authentication and authorization considerations.** Passwords/biometric-fallback secrets stored client-side are credential-theft class. Short-lived access tokens in secure-enclave storage are the expected pattern.

**Common false positives.**
- Data in platform secure storage (Keystore/Keychain with proper ACLs) — correctly handled; verify by inspection, don't assume from code names.
- Only non-sensitive preferences (theme, locale) in plaintext.
- "Extractable only with root/jailbreak" — many programs rate root-only extraction Informational/Low; the stronger claims are plaintext + backup-included, or readable by other apps (world-readable/shared storage), or logged.

**Validation procedure.**
1. Fresh install + own login. 2) Locate/identify stored secret (redacted). 3) Show access path (backup/other-app/log) without root if claiming above-Low. 4) Control: secure-storage item not extractable when inspected properly.

**Security impact.** Token/credential theft on device compromise, shared-device leakage, backup theft.

**Severity assessment.** Low–Medium typically (device-position dependent); higher when passwords/long-lived refresh tokens are plaintext *and* backup-included or other-app-readable. Root-only extraction alone is often Informational per program policy.

**Remediation.** Android Keystore-backed encrypted storage (EncryptedSharedPreferences-class), iOS Keychain with appropriate accessibility (not backup-included for secrets); never store passwords; strip sensitive logs in release; exclude secrets from backups.

**Professional report example.**
> **Title:** Refresh token stored in plaintext SharedPreferences and included in app backup
> **Severity:** Medium (CWE-312, MASVS-STORAGE) · **Asset:** com.example.app (build …)
> **Summary:** On a test device with the researcher's own account, `shared_prefs/session.xml` contains the long-lived refresh token in plaintext (redacted), and `adb backup` of the researcher's own install includes it. No root was required.
> **Steps:** Install/login on own device; inspect storage/backup (redacted excerpts); token still valid (own account control).
> **Impact:** Backup/device access yields persistent session theft bypassing password+MFA.
> **Remediation:** Keystore-backed encrypted storage; exclude tokens from backup; short-lived tokens with rotation.

---

### Hardcoded Secrets / API Keys

**Technical explanation.** Signing keys, API secrets, cloud credentials, or admin credentials are embedded in the APK/IPA/binary or its resources/strings. Anyone can extract them (strings/decompile) and impersonate the app or call privileged APIs. Public client IDs/publishable keys are fine; secrets with authority are not.

**Root cause.** Secrets shipped in client binaries; symmetric trust in the client (CWE-798, MASVS-CRYPTO / MASVS-AUTH; see also information-disclosure.md).

**Common vulnerable patterns.**
- `signingSecret`, HMAC keys, JWT secrets in code/resources.
- Cloud keys (AWS/Firebase/GCP) with write scope in the binary.
- Basic-auth credentials or static bypass headers the server honors.
- Keys in `strings.xml`, `Info.plist`, `.env`-bundled assets, or obfuscated-but-trivially-recoverable blobs.

**Where to look for it.** Own-obtained APK/IPA: resource files, strings, decompiled classes (jadx-class tooling on your own copy), network config, asset bundles, JS assets in hybrid apps (cross-link XSS/WebView notes).

**Reconnaissance indicators.**
- Key-shaped high-entropy strings with secret-like names; endpoints/headers that imply embedded credentials.

**Detection methodology.**
1. Extract/inspect your own copy of the in-scope build (this is program-permitted binary analysis — confirm scope covers the app artifact).
2. Inventory candidate secrets; classify by authority (public ID vs signing vs cloud vs admin).
3. Safe authority verification only as the program permits: typically presence + documented scope, or a probe against *your own test resource* (own test bucket object/list, own test account endpoint). Never wield found keys against production data/users.

**Safe testing methodology.** Own-obtained binaries only. Redact values in reports. Do not use embedded credentials to access other users' data or write to production storage. If a key grants broad cloud access by its documented scope, presence proof + notification-for-rotation is the correct stopping point.

**HTTP examples.**

```javascript
// illustrative (own-obtained build, values redacted)
const API_CONFIG = {
  baseUrl: "https://api.example.com",
  signingSecret: "<redacted>",
  storageKey: "<redacted>"
};
```

**Relevant parameters and endpoints.** API base URLs, signing headers, cloud storage endpoints; keys: `*_secret`, `*_key`, `signing`, `private`.

**Authentication and authorization considerations.** Embedded keys the server honors as *app authentication* let anyone impersonate the app; if they also authenticate *users*, impact jumps to auth bypass. Keep the two claims separate.

**Common false positives.**
- Publishable keys / client IDs designed public with no standalone authority.
- Dev/test keys pointing at non-prod backends (verify endpoints).
- Rotated/dead keys (safe liveness check only as permitted, own resources).

**Validation procedure.**
1. Artifact + location cited (redacted). 2) Authority class established (what possession grants). 3) Minimal permitted scope proof or documented-scope analysis. 4) Rotation recommendation.

**Security impact.** App impersonation, API abuse, cloud data access — per key authority.

**Severity assessment.** Critical for live signing/admin/cloud-write keys; High for privileged internal-API keys honored in prod; Informational for genuinely public identifiers.

**Remediation.** No secrets in clients: per-user short-lived tokens, server-side signing, scoped/prefixed cloud credentials (per-user prefixes, no delete/list-all), CI secret scanning of builds, rotation of exposed material.

**Professional report example.**
> **Title:** Production signing secret embedded in Android APK
> **Severity:** Critical (CWE-798, MASVS-CRYPTO) · **Asset:** com.example.app 4.2.1
> **Summary:** The release APK (researcher's copy) contains `signingSecret` in `assets/config.json` (redacted), used to sign API requests. No production data was accessed with it; rotation is requested.
> **Steps:** Artifact inventory + decompiled usage showing signature verification role; authority class documented.
> **Impact:** Anyone can forge validly-signed requests, defeating client-authentication controls.
> **Remediation:** Remove secret from client; server-side/per-user signing; rotate; scan builds.

---

### Deep Link / Universal Link Attacks

**Technical explanation.** Custom-scheme (`myapp://…`) or universal/app links trigger sensitive actions or load attacker-controlled content without verification. Any other app/website can invoke custom schemes; universal links are safer (domain-bound) but still need parameter validation. Classic impacts: forced navigation to attacker pages within the app (WebView phishing), action triggers (transfer/delete), token leakage via redirect params, and intent-style argument injection.

**Root cause.** Unvalidated deep-link parameters reaching WebViews, action dispatchers, or token handlers (CWE-939 / CWE-669, MASVS-PLATFORM).

**Common vulnerable patterns.**
- `myapp://webview?url=<attacker>` loads arbitrary URL in-app with session/JS bridges.
- `myapp://transfer?to=…&amount=…` pre-fills/executes payments on tap approval confusion.
- OAuth/reset deep links accepting attacker tokens (`myapp://reset?token=…` sets attacker-known token).
- Universal links where `https://app.example.com/<path>` directly drives privileged in-app screens with unvalidated params.

**Where to look for it.** AndroidManifest intent-filters (own copy), iOS entitlements/URL schemes, `onNewIntent`/link-parsing code, SDK-generated schemes (auth callbacks).

**Reconnaissance indicators.**
- Exported deep-link filters for sensitive paths; parsing code that forwards `url` params to WebViews/dispatchers.

**Detection methodology.**
1. Inventory schemes/links from the binary/manifest (own copy) + docs.
2. From your own test harness (your own app/browser on your test device), fire crafted links at your own install and observe: what loads, what pre-fills, what executes without confirmation.
3. Check token-handling: does a link-supplied token overwrite the session?

**Safe testing methodology.** Your device/install/accounts. Crafted links target your own app instance only. Payment/action links: observe pre-fill/confirmation screens; do not complete real transactions (test accounts/mode). Never distribute malicious links to real users.

**HTTP examples.** N/A (local invocation):

```bash
# own device test harness
adb shell am start -a android.intent.action.VIEW \
  -d "myapp://webview?url=https://canary.yourdomain.example/phish-test"
```

Evidence: canary page loads *inside* the app WebView (screenshot), with app session context.

**Relevant parameters and endpoints.** Link params: `url`, `redirect`, `token`, `to`, `amount`, `id`; schemes: app-specific `://`, universal-link paths.

**Authentication and authorization considerations.** Links firing pre-auth screens matter less than authenticated-session actions. Note whether confirmation/re-auth is required for the action the link triggers.

**Common false positives.**
- Link only navigates (no parameter reaches WebView/action), or parameters allowlisted.
- Universal links with domain verification + strict param validation (test the params, not the prefix).
- OS/browser permission prompts meaningfully gate the action (still assess confusion risk honestly).

**Validation procedure.**
1. Benign link control behaves normally. 2) Crafted link (own harness) achieves load/pre-fill/execution on own install. 3) Screenshots/video with own test data.

**Security impact.** In-app phishing under trusted UI, unintended actions, session/token fixation.

**Severity assessment.** Medium–High when links drive payments/actions or load attacker content with bridges; Low–Medium for navigation-only confusion; Informational for benign validated links.

**Remediation.** Validate/allowlist link params (hosts for WebView loads, strict schemas); require explicit user confirmation for any action link; never accept session/reset tokens from arbitrary links without server verification; prefer verified universal links over custom schemes for anything sensitive.

**Professional report example.**
> **Title:** Custom-scheme deep link loads arbitrary URL in authenticated WebView
> **Severity:** High (CWE-939, MASVS-PLATFORM) · **Asset:** com.example.app 4.2.1
> **Summary:** `myapp://webview?url=…` loads any URL in the app's authenticated WebView. Invoking it from a researcher test app on the researcher's device displayed a canary phishing page inside the app origin (screenshot, own test account).
> **Steps:** Manifest inventory; harness invocation; control benign link; no real credentials entered.
> **Impact:** Any app/site can present phishing indistinguishable from in-app flows.
> **Remediation:** Allowlist WebView hosts in deep links; confirmation for external loads; verify universal links.

---

### WebView Vulnerabilities

**Technical explanation.** Embedded WebViews bridge native and web content. Flaws: JavaScript enabled on attacker-loaded pages, exposed JS interfaces (`addJavascriptInterface` on Android / `WKScriptMessageHandler` on iOS) callable by any loaded page, file-access settings (`setAllowFileAccess`, `allowFileAccessFromFileURLs`) enabling local-file reads, universal-access flags, and cleartext loads. Impact = web content reaching native capabilities (files, tokens, native actions).

**Root cause.** Over-privileged WebView configuration + unvalidated loaded content (CWE-749 / CWE-200, MASVS-PLATFORM).

**Common vulnerable patterns.**
- `setJavaScriptEnabled(true)` + bridge on pages that can load remote/attacker content (deep links, redirects, user URLs).
- Android `addJavascriptInterface` objects exposing file/network/token methods to any page in the WebView.
- `setAllowUniversalAccessFromFileURLs(true)`, file URL access from remote content.
- Custom WebViewClient treating all hosts as trusted; cleartext (`usesCleartextTraffic`) for sensitive flows.

**Where to look for it.** WebView setup code in decompiled own-copy; hybrid screens (help, policy, chat, embedded third-party portals); bridge object definitions.

**Reconnaissance indicators.**
- Bridges present; WebViews load remote/deep-linkable URLs; file-access flags set.

**Detection methodology.**
1. Inventory WebView configs/bridges from own binary analysis.
2. On own device/install, load a canary page *you control* into the WebView (via the app's own URL parameter/deep link where present, else document the reachable path) and probe bridge reachability with harmless markers (bridge returns canary string).
3. File-access probes: canary page attempting to read a canary local file you placed — only on own install.

**Safe testing methodology.** Own install/device/accounts; canary pages/files only. Bridge probes use harmless markers (return values), never destructive native actions. If the WebView only ever loads first-party fixed URLs with no attacker reachability, the bridge is lower-risk — state reachability precisely.

**HTTP examples.**

```javascript
// canary page loaded in app WebView (own test page)
window.AndroidBridge.getTokenStatus(); // harmless marker probe → returns "canary-ok"
```

Evidence is the bridge response in your test harness / screenshot of canary executing in WebView.

**Relevant parameters and endpoints.** WebView URL params/deep links; bridge method names; file-access settings.

**Authentication and authorization considerations.** Bridges callable from authenticated WebViews can wield the user's session. Note whether bridge methods require confirmation for sensitive actions.

**Common false positives.**
- Bridges only on fixed first-party pages with origin checks (verify approach — Android bridges historically lack origin checks; new messaging APIs can restrict).
- JS disabled; file access off; loads allowlisted.
- Bridge methods are benign (e.g., resize/scroll) with no data/action reach.

**Validation procedure.**
1. Config inventory (flags/bridges). 2) Canary page (own) reaches bridge/file in WebView on own install. 3) Control: non-allowlisted/first-party-only behavior as designed.

**Security impact.** Native-capability abuse from web content: token/file access, actions as user, deep-link chain amplification.

**Severity assessment.** Medium–High when attacker pages can reach powerful bridges/file access; Low when reachability requires first-party content compromise already. Scale by bridgemethod sensitivity.

**Remediation.** Disable JS/file/universal access unless required; origin-restrict bridges (modern message-handler APIs, allowlist loaded hosts); never expose token/session bridges to remote content; confirm sensitive native actions; disable cleartext for sensitive flows.

**Professional report example.**
> **Title:** Authenticated WebView bridge exposed to arbitrary loaded URLs
> **Severity:** High (CWE-749, MASVS-PLATFORM) · **Asset:** com.example.app 4.2.1
> **Summary:** The help-screen WebView enables JS and registers a bridge exposing session-status/file-read methods, and loads URLs supplied via deep link. A researcher canary page invoked the bridge harmless marker on the researcher's device (video, own account).
> **Steps:** Config inventory from own APK; canary load + marker call; control with JS-disabled path n/a.
> **Impact:** Any site opened via the link can call native bridges with the victim's app context.
> **Remediation:** Restrict WebView hosts; origin-checked bridges; remove token/file methods from web reachability; disable file access.

---

### Certificate Pinning Bypass & MITM

**Technical explanation.** Apps that pin certificates resist proxy MITM during testing — bypassing pinning on *your own device/install* is a testing technique, not a vulnerability. The finding classes are: (a) no pinning/TLS where sensitive mobile traffic goes over cleartext-verifiable connections (network attacker reads/modifies), (b) broken custom TrustManager/HostnameVerifier accepting all certificates, (c) pinning present but bypassable via app-controlled config (debug flags honored in prod). Proxying your own app traffic to inspect APIs is legitimate recon; wielding MITM against others is not testing.

**Root cause.** Missing/incorrect TLS validation (CWE-295, MASVS-RESILIENCE/NETWORK). Note: MASVS treats pinning as defense-in-depth; many programs accept system-trust TLS without pinning — check program expectations before reporting "no pinning" alone.

**Common vulnerable patterns.**
- Custom `TrustManager` that trusts all certs / `HostnameVerifier` returning true.
- Cleartext HTTP for auth/API traffic (`usesCleartextTraffic`, ATS exceptions).
- Pinning bypass flags shipped in release (`debug=true` disables pinning server-honored).
- Accepting user-CA certs for sensitive APIs where program/threat model requires pinning.

**Where to look for it.** Network security config, TrustManager code, ATS plist exceptions, `networkSecurityConfig` XML (own bundle).

**Reconnaissance indicators.**
- Traffic validates with a test CA on own device without pinning errors (own install) — indicates no pinning.
- Always-trust validators visible in code.

**Detection methodology.**
1. Inspect own copy's TLS configuration code/config.
2. On own device, route own app traffic through own proxy; observe whether validation passes with test CA (no pinning) or fails (pinning present).
3. Cleartext check: observe any auth/API over `http://` in own traffic.

**Safe testing methodology.** Own device/install/accounts/traffic only. The "attack" is a proxy you operate against your own app. Never MITM third parties. Report pinning absence per program's threat model (often Informational without broken-validation or cleartext).

**HTTP examples.**

```http
# via own test proxy (own install): request decrypts with test CA
POST /api/login HTTP/1.1
Host: api.example.com
Content-Type: application/json
{"username":"own-test@example.com","password":"<own>"}
```

Presence of an always-true validator in code is stronger evidence than proxy success alone.

**Relevant parameters and endpoints.** Auth/API hosts; network config resources.

**Authentication and authorization considerations.** Broken validation on auth endpoints = credential MITM. Pinning absence with correct system validation = hardening note in most programs.

**Common false positives.**
- Pinning present and enforced (proxy fails with pinning errors on own device) — bypassing it with instrumentation on *your* rooted test device is expected capability, not a finding.
- Custom validator exists but correctly verifies chains/hostnames (read the code).
- Cleartext only for public asset CDN with no sensitive data.

**Validation procedure.**
1. Config/code evidence. 2) Own-device proxy behavior. 3) Control: system-trust-only hosts behave as expected.

**Security impact.** Network MITM credential/data compromise (broken validation/cleartext); pinning absence alone = reduced defense-in-depth.

**Severity assessment.** High for trust-all validators / cleartext auth; Low–Informational for pinning absence with sound system TLS (per program policy).

**Remediation.** Fix validators (platform defaults); HTTPS everywhere for sensitive APIs; pinning where threat model requires; no debug bypasses in release.

**Professional report example.**
> **Title:** `X509TrustManager` trusts all certificates on authentication API
> **Severity:** High (CWE-295, MASVS-NETWORK) · **Asset:** com.example.app 4.2.1
> **Summary:** The auth networking layer installs a trust-all manager (decompiled own copy cited). On the researcher's device, own login traffic presented a test-CA certificate was accepted.
> **Steps:** Code inventory; own-proxy validation test (own credentials only).
> **Impact:** Any network MITM can harvest/modify credentials and tokens.
> **Remediation:** Use platform validation (or correct pinning); remove trust-all manager.

---

### Insecure Inter-Process Communication (IPC)

**Technical explanation.** Apps expose IPC surfaces — Android exported activities/services/receivers/providers, iOS URL schemes/custom protocols, file-based IPC in shared locations, pasteboard/clipboard, shared preferences providers — that other apps can call. Unguarded IPC lets any installed app trigger privileged actions, read data, or inject parameters into the target app (cross-link deep links, but IPC is broader than links-only).

**Root cause.** Exported components without permission checks; sensitive data via world-readable IPC channels (CWE-926 / CWE-862, MASVS-PLATFORM).

**Common vulnerable patterns.**
- Exported activity performing actions from intent extras without caller verification.
- Exported `ContentProvider` with `pathPermission`s missing / SQL injection via provider queries (classic `provider.read` classes).
- Broadcast receivers acting on spoofable implicit broadcasts (fake SMS/config pushes).
- Clipboard/pasteboard carrying tokens (any app can read on older OS behaviors; modern OSes restrict — check target versions).
- Shared files in world-readable locations used as IPC.

**Where to look for it.** `AndroidManifest.xml` exported flags/components (own copy), iOS scheme/inter-app handlers, provider URIs, receiver actions.

**Reconnaissance indicators.**
- `android:exported="true"` (or implicit-export defaults on older targetSdk) on sensitive components.

**Detection methodology.**
1. Inventory exported components/permissions from manifest (own copy).
2. From a researcher-owned test harness app on your device, invoke components with harmless extras and observe behavior (screen/action canary).
3. Providers: query own-install test data only; check permission enforcement.

**Safe testing methodology.** Your device/install/harness app. Extra-heavy actions (payments/deletes) observed at pre-fill/confirmation level with canary test accounts; do not execute destructive IPC against production accounts beyond own test objects.

**HTTP examples.** N/A (local) — harness invocation:

```bash
# own device, own install
adb shell am start -n com.example.app/.TransferActivity \
  --es to canary-account --ei amount 1
```

Evidence: transfer screen pre-filled without caller authentication on own test account.

**Relevant parameters and endpoints.** Intent extras, provider URIs/queries, broadcast actions, pasteboard contents.

**Authentication and authorization considerations.** IPC caller is unauthenticated by design (any app) — the component must verify or require signature permissions for sensitive work. Note OS-version clipboard realities honestly.

**Common false positives.**
- Exported components guarded by signature-level permissions or caller checks.
- Exported launcher/deep-link entry points whose targets re-validate (see deep-link false positives).
- Provider read-only public data by design (verify data sensitivity myself on own install).

**Validation procedure.**
1. Manifest inventory. 2) Harness invocation effect on own install/account. 3) Control: permission-guarded component rejects harness caller.

**Security impact.** Cross-app action/data access: payments pre-fill, data reads, settings changes.

**Severity assessment.** Medium–High scaling with action sensitivity and whether confirmation exists; Low for navigation-only exported screens.

**Remediation.** `exported=false` by default; signature permissions for app-family IPC; caller/parameter validation + user confirmation for actions; provider path permissions + parameterized queries; avoid clipboard/secrets IPC.

**Professional report example.**
> **Title:** Exported transfer activity accepts parameters from any app
> **Severity:** Medium (CWE-926, MASVS-PLATFORM) · **Asset:** com.example.app 4.2.1
> **Summary:** `TransferActivity` is exported with no permission; a researcher harness app pre-filled a transfer to a canary test account on the researcher's device (confirmation screen shown, not submitted).
> **Steps:** Manifest citation; harness invocation; control guarded activity rejects.
> **Impact:** Any installed app/site-via-link can prime payment flows with attacker parameters.
> **Remediation:** Unexport or signature-guard; validate caller; require fresh user confirmation of payee/amount.

---

### Exported Components & Intent Redirection

**Technical explanation.** Two related Android classes: (1) exported components reachable by other apps (above IPC, component-specific hunt), and (2) *intent redirection/confused deputy*: the app takes an intent/component from an attacker, then launches it with its own privileges via `startActivity(intent_from_extra)` / `getParcelableExtra("next")`, reaching non-exported components. Also `PendingIntent` mutability abuses (mutable pending intents other apps can fill in).

**Root cause.** Launching attacker-supplied intents/components with app privileges; mutable/exported PendingIntents (CWE-926 / CWE-862, MASVS-PLATFORM).

**Common vulnerable patterns.**
```java
// vulnerable: attacker extra names any component
Intent next = i.getParcelableExtra("next_intent");
startActivity(next); // runs with app privileges, reaches internal activities
```
- Deep-link routers forwarding `component`/`activity` params internally.
- Mutable `PendingIntent`s whose fill-in fields other apps control.

**Where to look for it.** Intent-forwarding code, plugin/router modules, notification PendingIntent creation (own binary).

**Reconnaissance indicators.**
- `getParcelableExtra` + `startActivity` chains; exported entry activities designed as routers.

**Detection methodology.**
1. Trace intent-forwarding in decompiled own copy.
2. From own harness, supply a nested intent targeting a non-exported internal screen (e.g., settings/payment) and observe whether it opens with app privileges.
3. PendingIntent: check mutability flags; harness fill-in observation on own install.

**Safe testing methodology.** Own device/harness/accounts; observe screen arrival (internal screens opening is the proof). Do not complete sensitive actions in reached screens beyond canary pre-fill observation.

**HTTP examples.** N/A (local):

```bash
adb shell am start -n com.example.app/.RouterActivity \
  --es next_component com.example.app/.InternalSettingsActivity
```

Evidence: internal (non-exported) settings screen opens via redirection on own install.

**Relevant parameters and endpoints.** Intent extras (`next_intent`, `component`), PendingIntent fill-ins, router deep-link params.

**Authentication and authorization considerations.** Redirection defeats `exported=false` intent-of-developer. The reached component's own authorization still matters — reaching a login-walled internal screen pre-auth is weaker than reaching post-auth action screens.

**Common false positives.**
- Forwarding allowlists target components (only safe destinations forwarded).
- Reached components independently verify caller/session (defense holds).
- PendingIntents immutable (`FLAG_IMMUTABLE`) — modern default requirements.

**Validation procedure.**
1. Code path cited. 2) Harness reaches non-exported canary/internal screen. 3) Direct launch of same component from harness fails (proves deputy effect).

**Security impact.** Internal screen/action reach for any app — phishing surfaces, action pre-fill, settings tampering (per reached component).

**Severity assessment.** Medium typical; High when redirection reaches payment/auth-action screens with pre-filled attacker parameters.

**Remediation.** Never forward untrusted intents; allowlist destinations; strip extras when forwarding; immutable PendingIntents; re-check authz in destination components.

**Professional report example.**
> **Title:** Router activity forwards attacker intents to internal components (confused deputy)
> **Severity:** Medium (CWE-926, MASVS-PLATFORM) · **Asset:** com.example.app 4.2.1
> **Summary:** The exported router launches the component named in an intent extra with app privileges. From a researcher harness, a non-exported internal settings screen opened (own device); direct launch was denied.
> **Impact:** Any app can reach internal UI flows bypassing export restrictions.
> **Remediation:** Destination allowlist; don't parcel-forward untrusted intents; enforce checks in destinations.

---

### Biometric Authentication Bypass

**Technical explanation.** Biometric prompts gate sensitive actions, but enforcement lives client-side: the app checks `BiometricPrompt` result locally and never obtains a server-verified proof (e.g., CryptoObject-bound key use recorded server-side) — so a modified client (used with *your own* account/device lab) can skip the prompt. Strong pattern: biometric unlocks a Keystore/Keychain key; server issues session only on cryptographic proof. Weak pattern: boolean flag flipped in patched client. The server-side consequence (session issuance without proof) is the finding.

**Root cause.** Client-side-only authentication enforcement (CWE-287 / CWE-807, MASVS-AUTH).

**Common vulnerable patterns.**
- `onAuthenticationSucceeded` sets local "unlocked" state arming privileged local actions/APIs with the *already-stored* session — patched client arms without biometrics, calls APIs as the user (your own account).
- Fallback PINs with trivial limits (no throttling — cross-link authentication.md OTP/MFA guidance; test own account minimally).
- Biometric-for-payment where the server accepts a client-asserted `biometric_verified:true`.

**Where to look for it.** Login/unlock flows, payment authorizations, Keystore `CryptoObject` usage (absence is the signal), server endpoints accepting biometric-attestation fields.

**Reconnaissance indicators.**
- No CryptoObject-bound keys; local boolean gating; server fields like `auth_method:"biometric"` asserted by client.

**Detection methodology.**
1. Static: trace biometric success → what authority it unlocks (key use vs boolean).
2. Dynamic (own device/account): with instrumentation/patch on *your* test copy (program-permitted lab setup), skip prompt and observe whether privileged action/session proceeds against your own account.
3. Server check: does any server-verifiable artifact accompany biometric success?

**Safe testing methodology.** Own device, own accounts, lab instrumentation of your own install. This is the legitimate "modified client" research model — confine to own accounts; never bypass biometrics on others' devices/accounts (impossible by setup). Report the *server-trust* flaw, with static evidence primary and dynamic own-account proof supporting.

**HTTP examples.**

```http
POST /api/payments/authorize HTTP/1.1
Authorization: Bearer <own-token>
Content-Type: application/json

{"biometric_verified":true,"amount":1}
```

Server accepts client-asserted biometric flag (own test account, test payment) without cryptographic proof.

**Relevant parameters and endpoints.** `biometric_verified`, `auth_method`, CryptoObject signatures; login/unlock/payment-confirm endpoints.

**Authentication and authorization considerations.** Model: attacker with victim's unlocked-device session/token gains payment/unlock without victim biometrics. Note token possession prerequisites honestly — the flaw removes the biometric factor, not the token factor.

**Common false positives.**
- CryptoObject key-use produces server-verifiable signature (correct pattern): patching UI prompt does nothing without the key operation (which requires biometric) — verify, don't assume from prompt presence.
- Biometrics gate only local UI convenience while server independently requires password/step-up for sensitive ops.
- Simulator/lab-only artifacts.

**Validation procedure.**
1. Static trace (boolean vs crypto proof). 2) Own-account dynamic skip proof (lab). 3) Control: unmodified flow requires biometric on same device/account.

**Security impact.** Removal of biometric factor for payments/unlocks — fraud/account actions with stolen session/device.

**Severity assessment.** Medium–High when payments/sensitive ops accept asserted flags; Low–Medium for local-unlock-only with server step-up intact. Programs vary — some require the crypto-object analysis as the core evidence.

**Remediation.** Bind biometrics to cryptographic key use (Keystore/Keychain CryptoObject) with server-verifiable signatures; server step-up for sensitive ops; throttle fallback PINs; never trust client-asserted auth-method flags.

**Professional report example.**
> **Title:** Payment authorization trusts client-asserted `biometric_verified` flag
> **Severity:** High (CWE-807, MASVS-AUTH) · **Asset:** com.example.app 4.2.1
> **Summary:** Confirm-payment sends `biometric_verified:true` from the client; the server accepts it without cryptographic proof. Demonstrated with the researcher's own test account/payment (test mode) using a locally modified test build that skipped the prompt.
> **Steps:** Static trace (no CryptoObject); lab skip on own device/account; server acceptance log (test mode).
> **Impact:** Stolen session/device can authorize payments without the victim's biometric.
> **Remediation:** Cryptographic biometric binding (CryptoObject) verified server-side; step-up auth for payments.

---

### Jailbreak / Root Detection Bypass

**Technical explanation.** Apps attempt to detect rooted/jailbroken devices (file checks, su binaries, SafetyNet/Play Integrity, App Attest signals) and refuse to run or downgrade trust. Bypasses (hooking checks on your own rooted test device) are a standard *testing capability*, not findings per se. Findable flaws: detection relied upon for *server* trust decisions (attestation results spoofable/ignored server-side), debug/backdoor builds in prod, or sensitive operations allowed specifically when "not rooted" is asserted client-side.

**Root cause.** Client-asserted device-integrity trust (CWE-489 / CWE-807, MASVS-RESILIENCE).

**Common vulnerable patterns.**
- Server grants elevated trust/scope based on client-sent `isRooted:false`/`deviceIntegrity` fields.
- Integrity APIs (Play Integrity/App Attest) verdicts never verified server-side (token sent but any value accepted).
- Root-detection bundled libraries whose bypass is trivial *and* is the only barrier to a server-trusted action.

**Where to look for it.** Login/attestation endpoints, device-trust fields, sensitive-feature gates keyed on integrity signals.

**Reconnaissance indicators.**
- Client-computed integrity fields in auth requests; attestation tokens sent but endpoints behave identically with junk tokens (test on own accounts).

**Detection methodology.**
1. Static: find integrity checks + what they gate; check server verification (replay own attestation token to own account endpoint — junk-token acceptance shows non-verification).
2. Dynamic lab: bypass client checks on own rooted device (instrumentation) and observe whether *server* grants anything extra vs baseline.
3. Classify: client-only refusal bypass = hardening/eval issue; server-trust-on-client-assertion = real authz flaw.

**Safe testing methodology.** Own devices/accounts/builds; instrumentation of your own lab install is the method. Never submit spoofed attestations against production trust decisions beyond own test accounts in program-permitted ways.

**HTTP examples.**

```http
POST /api/device/trust HTTP/1.1
Authorization: Bearer <own-token>
Content-Type: application/json

{"integrity_token":"junk-or-missing-attempt-on-own-account","rooted":false}
```

```http
HTTP/1.1 200 OK
{"device_trusted":true}
```

Any-value acceptance on own account proves server non-verification.

**Relevant parameters and endpoints.** `integrity_token`, `attestation`, `rooted`/`jailbroken` fields; `/device/*`, login/device-enrollment endpoints.

**Authentication and authorization considerations.** The boundary crossed is server trust in client-asserted device state. Root-detection theater alone (client refuses to run) rarely rates — tie to server decisions.

**Common false positives.**
- Verdicts verified server-side (junk tokens rejected) — client bypass then only defeats local refusal (expected on own rooted device; usually Informational).
- Detection downgrades features locally only; server scopes unchanged.
- Program threat model excludes rooted-device attackers (common) — then severity collapses; check policy.

**Validation procedure.**
1. Static gate trace (what does integrity unlock?). 2) Junk/modified attestation behavior on own account. 3) Control: valid attestation flow works; invalid server-verified flow (if any) rejects.

**Security impact.** Server trust granted to compromised/modified clients — fraud/abuse enablement where device trust was the control.

**Severity assessment.** Informational–Low for client-only detection bypass; Medium–High when server honors spoofed integrity for elevated trust (own-account proof).

**Remediation.** Verify Play Integrity / App Attest verdicts server-side with nonce binding; never trust client integrity/ rooted flags; keep device checks as risk signals (step-up), not binary trust.

**Professional report example.**
> **Title:** Server accepts any integrity token for device trust enrollment
> **Severity:** Medium (CWE-807, MASVS-RESILIENCE) · **Asset:** api.example.com
> **Summary:** `POST /api/device/trust` marks devices trusted for the researcher's own test account with junk/missing integrity tokens (200 `device_trusted:true`); a valid-token control behaves identically. Client root checks were bypassed in lab on own device only to map the flow.
> **Impact:** Device-trust controls are ineffective against modified clients.
> **Remediation:** Verify integrity verdicts server-side (nonce-bound); treat client flags as signals only.

---

### Reverse Engineering & Binary Analysis

**Technical explanation.** This subtype is methodology-as-finding-surface: everything extractable from the binary — endpoints, keys, hidden features, debug switches, logic — defines the app's real attack surface. Findings arise when binaries contain production secrets (previous subtype), debug endpoints/backdoors (`X-Debug` honored, test users, verbose modes), license/verification logic enforced client-side only, or internal URLs. Pure "app can be decompiled" is **not** a finding (expected on attacker-controlled devices); the reportable items are what the binary *contains or trusts*.

**Root cause.** Shipping sensitive material/logic trust in client artifacts (CWE-200 / CWE-798 / CWE-807 class, MASVS-RESILIENCE informs; severities come from contained flaws).

**Common vulnerable patterns.**
- Debug endpoints/flags in release builds honored by prod servers (`?debug=1` expanding data, test-mode bypass headers).
- Internal/staging base URLs with prod-accepted credentials.
- License/feature checks enforced only in binary (patched client unlocks paid features the server then serves — server must check entitlements; cross-link business-logic.md).
- Hardcoded test accounts/backdoor credentials (rare, critical when live).

**Where to look for it.** Own-obtained binaries: strings, resources, decompiled logic, embedded JS (hybrid), configs, certificates/pins, feature-flag defaults.

**Reconnaissance indicators.**
- Debug/test strings, internal hostnames, flag defaults (e.g., `DEBUG=false` toggles), unused admin screens present in code.

**Detection methodology.**
1. Static inventory of own-obtained build: endpoints, keys, flags, hidden screens.
2. For each candidate: test the *server-side* consequence with own test accounts (does the debug flag/key/endpoint actually do anything in prod?).
3. Patching experiments (own lab copy) only to map client-vs-server enforcement — report server consequences, not patchability.

**Safe testing methodology.** Own copies/devices/accounts. Binary analysis of in-scope apps is typically explicitly in scope — confirm. Redact secrets; notify on live material. Never distribute modified binaries.

**HTTP examples.**

```http
GET /api/orders?debug=1 HTTP/1.1
Host: api.example.com
Authorization: Bearer <own-token>
```

```http
HTTP/1.1 200 OK
# expanded internal fields vs normal response (own object)
```

(Hidden-flag surface shown; impact rated by what the expansion exposes on own data.)

**Relevant parameters and endpoints.** Debug flags/headers (`X-Debug`, `?debug`), test endpoints, hidden admin routes found in binary, staging hosts.

**Authentication and authorization considerations.** Binary-revealed surfaces still need server tests with the account matrix (see api-security). Presence in binary ≠ vulnerability; server honoring is the line.

**Common false positives.**
- Decompilability itself, obfuscation absence/presence debates (hardening opinions — Informational at best, usually excluded).
- Dead code/debug paths compiled out or server-rejected (test server consequence).
- Internal hostnames that resolve nowhere / reject prod credentials.

**Validation procedure.**
1. Artifact evidence (what binary contains). 2) Server consequence on own accounts (or documented non-effect → discard). 3) Controls per endpoint as usual.

**Security impact.** Whatever the contained flaw grants; binary analysis is the recon multiplier.

**Severity assessment.** Rates with the contained issue: live backdoor/debug honored in prod = High/Critical; secrets = as Hardcoded Secrets; mere decompilability = Informational/not a finding.

**Remediation.** Remove debug/test surfaces from release; server-side enforcement of licenses/entitlements/debug features; secrets out of clients; flag-gated features verified server-side.

**Professional report example.**
> **Title:** Production honors bundle-revealed `X-Debug` header exposing internal fields
> **Severity:** Medium (CWE-479-adjacent / CWE-200, MASVS-RESILIENCE) · **Asset:** api.example.com (app 4.2.1)
> **Summary:** The release bundle contains a debug-header check which production honors: own-object responses with the header include internal fields (redacted sample) absent normally; without it, responses are standard. No other users' data accessed.
> **Steps:** Binary inventory; paired own-account requests with/without header.
> **Impact:** Internal data exposure aids targeted attacks; debug surface in prod indicates missing release gating.
> **Remediation:** Strip debug paths from release; server-reject debug headers in prod; release-build checklist.