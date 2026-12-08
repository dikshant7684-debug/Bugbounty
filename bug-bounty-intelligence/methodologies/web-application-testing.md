# Web Application Testing Methodology

The general procedure for testing a web application hypothesis-by-hypothesis, pairing this file with exactly one reference file per hypothesis (see SKILL.md loading map). Every stage assumes the authorization gate in SKILL.md has passed.

Pair with: [reconnaissance.md](reconnaissance.md) (inventory), the specific reference (xss.md, csrf.md, injection.md, …), [../checklists/web-security-checklist.md](../checklists/web-security-checklist.md).

## Stage 0 — Baseline Every Endpoint Before Probing

For each in-scope feature under test:
- [ ] Capture legitimate requests/responses as each test role (proxy history).
- [ ] Note: auth mechanism, CSRF posture (tokens/SameSite/custom headers), content types accepted, error shapes, cache headers, security headers.
- [ ] Note object IDs and ownership (yours vs system) for later cross-account tests.

Most "findings" die here: controls visible in baseline (tokens enforced, encoding applied, authz returning 403) prune the hypothesis list fast.

## Stage 1 — Form Hypotheses From the Reference Files

Pick the class by surface signals (SKILL.md decision table): reflected input → XSS check; IDs in URLs → BOLA; state changes on cookies → CSRF; URL fetchers → SSRF; uploads → file-security; XML parsers → XXE. Load that *single* reference file and follow its detection methodology. One hypothesis at a time; note the CWE on your scratch log as you go.

## Stage 2 — Minimal Safe Probes

Rules that apply across all classes:
- **Own accounts, own objects, canary values.** Second test account for cross-user claims. Never other users' data.
- **Inert-first:** markers, boolean pairs (1=1/1=0), arithmetic canaries (7*7), sleep 1–2s maximums, harmless file contents. Escalate only within the reference file's stated ceiling and the program's proof standard.
- **One variable at a time** vs baseline; keep request/response pairs (full headers) for evidence.
- **Slow down on errors:** WAF 403s, rate-limit 429s, and lockouts are data — record, adapt (context-appropriate variants where permitted), never hammer through them.
- **No destructive verbs on shared objects:** deletes/updates only on your canary objects; revert changes.

## Stage 3 — Context Determination

Before payload-crafting, determine *where* your input lands: HTML body, attribute (quoted/unquoted), script string, URL/href, header, JSON body, file path, SQL/LDAP/XPath/template context, email header, cache key. Context chooses payloads and encoding breaks; guessing payloads without context wastes requests and produces false "not vulnerable" reads. The reference files' "Where to look" + "Reconnaissance indicators" sections operationalize this per class.

## Stage 4 — Confirmation & Controls

A candidate becomes a finding only with:
- **Positive proof:** effect reproduced (execution, differential state, read of own cross-account object, callback to your listener).
- **Negative control:** same request without the flaw-inducing element behaves correctly (encoded variant, other account's proper 403, token-required sibling endpoint).
- **Repetition:** at least twice (timing/race claims: distribution counts).
- **Impact statement bounded by evidence:** demonstrated vs assessed, explicitly separated.

Capture evidence per templates/evidence-collection.md as you confirm — reconstructing raw requests later is error-prone.

## Stage 5 — False-Positive Sweep

Before writing up, run the reference file's false-positives list against your candidate:
- Client-side-only reflection/fetch (browser JS) misread as server behavior.
- Encoded-on-render inputs (markers that look alarming but execute nowhere).
- Self-only impact (author-only views = self-XSS class).
- WAF-block-equals-vulnerability fallacy (403 ≠ exploitable).
- Public-by-design data misread as exposure.
- Scanner flags without manual confirmation.

Discarded candidates get a one-line log entry (why discarded) — future-you needs the negative results.

## Stage 6 — Severity & Report

- Rate with references/vulnerability-severity.md + the program's published scale.
- Draft with templates/vulnerability-report.md (or platform template).
- Pre-submit gate: checklists/final-validation-checklist.md.

## Class Routing Summary

| Signal | Reference to load |
|---|---|
| Input reflected/stored into pages | xss.md |
| Cookie-auth state change, CORS, framing | csrf.md |
| SQL/NoSQL/command/LDAP/XPath/template/EL syntax behavior | injection.md |
| Server fetches a URL | ssrf.md |
| Uploads, downloads, paths, XML docs, serialized blobs | file-security.md |
| IDs + roles + fields in APIs | api-security.md (+ authorization.md) |
| Headers/errors/artifacts leaking internals | information-disclosure.md |
| Money, coupons, flows, limits | business-logic.md |
| Parallel-sensitive operations | race-conditions.md |
| Redirects, caches, headers, `postMessage` | advanced-vulnerabilities.md / xss.md |

## Anti-Patterns

- Spraying payload lists without context analysis (noise, WAF bans, burned accounts).
- Testing production admin actions on real users to "prove" impact.
- Claiming severity from the bug-class ceiling.
- Skipping the negative control (uncontrolled positives dominate false submissions).
- Continuing to probe after a lockout/rate-limit says stop.
