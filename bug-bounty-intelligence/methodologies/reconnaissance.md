# Reconnaissance Methodology

End-to-end procedure for mapping an in-scope target before hypothesis testing. Scope discipline governs every step: only assets the program lists, only techniques the program permits. Recon is where most "out of scope" accidents happen — when in doubt, stop and read the policy again.

Pair with: [../references/information-disclosure.md](../references/information-disclosure.md) (what recon artifacts mean), [web-application-testing.md](web-application-testing.md) (turning inventory into tests).

## 1. Scope Intake (before touching anything)

- [ ] Record exact in-scope assets: domains, subdomains/wildcards, IP ranges, apps (package names/bundle IDs), cloud accounts/buckets if listed, staging/test inclusion.
- [ ] Record explicit exclusions (third-party services, specific hosts, mobile stores policies).
- [ ] Record rules of engagement: permitted techniques, banned classes (DoS, flooding, credential stuffing, social engineering), rate limits, automated-scanner policy, proof standards for sensitive classes (SSRF metadata, takeovers), disclosure channel for urgent issues (cache poisoning, exposed secrets).
- [ ] Record severity definitions and any "will not fix"/informational categories — they eliminate whole recon branches (e.g., header-only findings informational → deprioritize banner hunts).
- [ ] Set up researcher infrastructure: own test accounts (per platform/program allowance), listener/canary domain, test devices/emulators, intercepting proxy.

**Gate:** no asset is "probably in scope" — wildcards must be read literally (e.g., `*.example.com` usually includes subdomains but not the apex registrable parts of other properties; `example.com` alone may exclude subdomains).

## 2. Passive Inventory (no packets to target beyond normal browsing)

Sources ranked by reliability:

1. **Program-provided artifacts:** scope lists, docs, API references/OpenAPI specs, Postman collections, mobile apps, source repos intentionally published.
2. **Your own traffic:** browse the app as a test user through a proxy; harvest hosts, paths, JS bundles, API base URLs, storage hostnames, websocket endpoints, third-party integrations (analytics, payment, support widgets — note which are *processor* surfaces vs target surfaces).
3. **Certificate Transparency:** CT logs for in-scope domains reveal subdomains (including forgotten/staging). Passive and powerful; still scope-filter every result.
4. **Public DNS records:** A/AAAA/CNAME/MX/TXT for in-scope names (CNAME chains feed takeover assessment — see cloud-security.md).
5. **Search indexes / public code:** search engines scoped to in-scope domains; public repos of the org (code may reveal internal hostnames — treat as hints, verify scope before touching).
6. **App store listings:** mobile app identifiers, linked domains, privacy policies naming sub-processors.

Output: an inventory table — asset, type (web/API/mobile/storage/mail), linkage evidence (why in-scope), auth model observed, notes. Every row needs the linkage sentence; unlinkable assets are dropped, not probed.

## 3. Technology Fingerprinting (light-touch)

- Response headers (`Server`, `X-Powered-By`, CDN/cache headers, security headers), error-page shapes, cookie names/attributes, TLS certificates, asset paths/version strings in bundles.
- Identify: CDN/WAF presence (cache behavior, challenge pages), framework hints, API style (REST/GraphQL/SOAP), auth mechanisms (cookie/JWT/OAuth/OIDC/SAML — well-known endpoints like `/.well-known/openid-configuration` on in-scope hosts).
- Record security-header posture as *context* (CSP, HSTS, frame-ancestors), not findings.
- Version banners → assessment context only (see information-disclosure.md Metadata); never equate banner with exploitable version.

Keep it to normal requests from browsing/testing your own accounts. No vulnerability scanning unless the program explicitly permits automated scanning (many ban it for noise/DoS reasons).

## 4. Application Mapping (your own authenticated sessions)

- Register/login test accounts per role (user, and second account for cross-account testing; admin only if program provides).
- Map with the proxy: routes, methods, parameters, object IDs, file flows, websocket channels, GraphQL endpoints, uploads, exports, admin-adjacent paths visible in JS.
- Build the **account × role × object matrix** skeleton: which IDs exist, which are yours, which endpoints take IDs (feeds authorization-testing.md).
- Harvest client artifacts for later static review: JS bundles(+maps), mobile binaries (own downloads), OpenAPI specs — store for hypothesis work (secrets, hidden endpoints, debug flags).
- Note state machines/flows: signup, verification, checkout, approval — step sequences feed business-logic testing.

## 5. Infrastructure Mapping (within scope only)

- Subdomain inventory from CT/DNS (step 2) → classify: production web, API, staging (in/out of scope?), storage, mail, third-party CNAMEs (takeover candidates), forgotten hosts.
- For each in-scope host: minimal classification (HTTP behavior, auth wall or open). No port sweeps beyond program-permitted checks; cloud-service exposure testing follows cloud-security.md single-probe discipline.
- Third-party integrations: identify processors (payment, auth-as-a-service, support) — usually out of scope *as assets* even when reachable through the app; flaws in the target's *use* of them are in scope. This distinction matters constantly (OAuth redirect handling, webhook verification, SDK data flows).

## 6. Prioritization

Rank surfaces by expected value: authenticated multi-user features (BOLA), money/state-changing flows, admin/support-adjacent rendering (XSS victims), file handling, SSO/OAuth, newly shipped features (changelogs, bundle diffs), legacy versions (v1 APIs, old subdomains), and anything the program's severity table rewards. Recon output is a *target list with hypotheses*, not a scan dump.

## 7. Handoff

Turn inventory into test plans:
- web → web-application-testing.md
- API-heavy → api-testing.md (+ one reference file per hypothesis)
- auth flows → authentication-testing.md
- multi-account surfaces → authorization-testing.md
- money/workflows → business-logic-testing.md
- mobile → mobile-testing.md

Record negative recon too ("staging is out of scope", "GraphQL introspection disabled") — it prevents re-testing dead ends in later sessions.

## Anti-Patterns

- Enumerating subdomains/IPs beyond the written scope "to see what exists" (the existence itself can be unauthorized access).
- Aggressive automated scanning when the program bans it (account bans and legal exposure both real).
- Touching third-party processor assets because they appeared in traffic.
- Credential testing during recon (recon maps; it does not authenticate-guess).
- Treating CT-log results as scope: CT lists certificates, not permission.
