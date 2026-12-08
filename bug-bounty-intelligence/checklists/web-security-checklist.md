# Web Security Checklist

Pre-test coverage sweep for web apps. Check = considered with a baseline capture, not necessarily proven vulnerable. Pair findings with their reference files before reporting anything.

## Scope & Baseline
- [ ] Authorization gate passed (SKILL.md); program rules recorded (banned techniques, proof standards, rate limits)
- [ ] Test accounts per role created (≥2 same-role for cross-account tests); canary objects seeded
- [ ] Baseline requests captured per feature (auth, CSRF tokens/SameSite, content types, cache/security headers, error shapes)
- [ ] Inventory from reconnaissance.md complete (hosts, routes, integrations, versions)

## Injection & Code Execution (injection.md)
- [ ] SQL/NoSQL boolean-differential probes on ID/search/login inputs (own objects)
- [ ] Blind (boolean/time ≤2s) variants where results hidden
- [ ] Command-exec sinks (lookup/ping/convert features) with harmless `id`-class canaries only
- [ ] LDAP/XPath filters if directory/XML stores present
- [ ] Template/EL evaluation probes (`{{7*7}}` class) on preview/render features
- [ ] CRLF/header reflection points (`next`, `return_url`) checked

## XSS (xss.md)
- [ ] Stored fields rendered cross-user (comments, profiles, tickets, reviews) — audience verified
- [ ] Reflected search/error/`next` contexts encoded per context (body/attr/script/URL)
- [ ] DOM sources→sinks traced (`innerHTML`, `location.hash`, `postMessage` origin checks)
- [ ] Uploaded SVG/HTML serving headers checked
- [ ] Self-only execution paths classified and discarded

## CSRF / Browser Headers (csrf.md)
- [ ] Cookie-auth mutations: token/custom-header/Origin enforcement + `SameSite` attributes recorded
- [ ] Login CSRF (cross-origin submit with own second account)
- [ ] Token enforcement (not just presence): omit/empty/foreign/agency variants on own account
- [ ] Clickjacking headers on sensitive action pages (framing + action proof, own account)
- [ ] CORS: credentialed reflection tests with foreign origins (own data reads only)
- [ ] WebSocket handshake Origin validation (own-session channel proof)

## Files & Parsers (file-security.md)
- [ ] Upload type/content controls + storage/serving headers (inert canaries)
- [ ] Download/path params containment (canary placements only)
- [ ] Page/template/include params allowlist check (own canaries)
- [ ] XML parsers (bulk import/SVG/SOAP): internal-entity + listener external-entity tests
- [ ] Serialized blobs (cookies/params): format ID + integrity tamper on own data only

## SSRF Surface (ssrf.md)
- [ ] URL-fetch features inventoried (preview/import/webhook/ping); listener callbacks correlated
- [ ] Full-read vs blind classified; redirect-hop validation checked (own hosts only)
- [ ] Parser-confusion variants tested against own canary domains

## Authorization & Data (authorization.md, api-security.md)
- [ ] Cross-account object reads/writes (own A/B objects, all verbs)
- [ ] Low-privilege on admin functions; anonymous column complete
- [ ] Response fields vs UI diff (credential/PII extras on own objects)
- [ ] Mass-assignment probes on own objects (reverted after)

## Logic & Concurrency (business-logic.md, race-conditions.md)
- [ ] Price/total/discount authority in test mode (canary orders voided)
- [ ] Coupon/constraint reuse-stacking on test codes
- [ ] Workflow step-skip/replay on own flows
- [ ] Race invariants only within program limits (bounded, canary, persisted-state proof)

## Disclosure & Headers (information-disclosure.md)
- [ ] Error verbosity (own malformed requests), debug paths, directory/backup artifacts (presence/class only)
- [ ] Config/source-map exposure (redacted minimal proof)
- [ ] Enumeration oracles (own vs synthetic identifiers only)

## Advanced (advanced-vulnerabilities.md)
- [ ] Open-redirect variants to own canary domain (OAuth `redirect_uri` handled per authentication.md)
- [ ] Cache behavior on authenticated pages (own-account deception tests, purge paths noted)
- [ ] Prototype-pollution merge sinks (inert canary properties only; immediate disclosure note)
- [ ] Email-header fields through own inbox only

## Close-Out
- [ ] Every candidate: positive proof + negative control + repetition, or discarded with reason logged
- [ ] Canary objects cleaned up / changes reverted
- [ ] Severity per program scale (vulnerability-severity.md); final-validation-checklist.md run before submit
