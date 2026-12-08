---
name: bug-bounty-intelligence
description: >
  Use this skill whenever the task involves finding, investigating, validating, or reporting web
  application, API, mobile, or cloud security vulnerabilities — including bug bounty hunting, authorized
  penetration testing, security code review, vulnerability reproduction, triage of scanner output,
  impact assessment, and writing HackerOne/Bugcrowd/Intigriti reports. Trigger on phrases like
  "test this endpoint", "is this exploitable", "find IDOR/SSRF/XSS/SQLi", "analyze this JavaScript",
  "review this API", "check authz", "write up a vulnerability", "validate this finding", or any request
  to reason about an application's attack surface. This skill teaches an AI agent to think like an
  experienced application security researcher — form hypotheses, test them safely, prove impact with
  evidence, reject false positives, and report cleanly. Do not use it to attack systems without
  authorization.
license: MIT
---

# Bug Bounty Intelligence

A research methodology and vulnerability knowledge base for authorized security testing of web
applications, APIs, mobile apps, and cloud infrastructure. It is designed to be loaded progressively:
read this file first, then open only the reference or methodology file for the category you are
investigating.

This skill contains **knowledge and methodology, not exploit automation**. It does not scan, launch
attacks, or run an engine. You use your existing tools (Burp, curl, browser, source checkout, etc.) and
apply the reasoning below.

## Contents

- [Non-negotiable authorization gate](#non-negotiable-authorization-gate)
- [How to use this skill](#how-to-use-this-skill)
- [The research loop](#the-research-loop)
- [Evidence and validation discipline](#evidence-and-validation-discipline)
- [Scope discipline](#scope-discipline)
- [Progressive loading map](#progressive-loading-map)
- [Quick triage: is this a real finding?](#quick-triage-is-this-a-real-finding)
- [Reporting](#reporting)
- [File index](#file-index)

## Non-negotiable authorization gate

Before sending a single request to a target, establish and record:

1. **Which program** authorizes this testing (HackerOne, Bugcrowd, Intigriti, YesWeHack, internal
   engagement, or a written company authorization).
2. **The exact in-scope assets** — hostnames, API base URLs, mobile app packages, cloud accounts.
   Copy them from the program policy; do not infer scope from a domain's DNS zone alone.
3. **The exclusions** — out-of-scope hosts, third-party services, testing techniques that are banned
   (e.g. automated scanners, DoS, social engineering), and any data-handling rules.
4. **The safe harbor / rules of engagement** terms and any rate limits.

If any of these are missing or ambiguous, stop and ask the user to supply the program policy or
authorization. Never test a target because it "looks like" it is in scope. Never test a third-party
service embedded in a scoped asset without explicit confirmation. Never access other users' real data,
persist access, pivot to internal networks, or run destructive or denial-of-service techniques.

When a proof would require a privileged or risky action (RCE, dumping a table, SSRF to cloud metadata,
deleting a record), stop at the **minimal safe proof**: a boolean/blind signal, a single self-owned row,
an out-of-band callback to a researcher-controlled domain, or a harmless marker value. Read
[../methodologies/web-application-testing.md](methodologies/web-application-testing.md) for the full
safe-testing protocol.

## How to use this skill

1. Read the authorization gate above.
2. Identify the category of the thing you are investigating (auth, access control, injection, client
   side, server side, API, business logic, disclosure, mobile, cloud, advanced).
3. Open the matching reference file from the [progressive loading map](#progressive-loading-map).
4. Use the matching methodology file to structure the investigation.
5. Work the [research loop](#the-research-loop), keeping evidence as you go.
6. Validate with the [quick triage](#quick-triage-is-this-a-real-finding) checklist before reporting.
7. Write the report with a template from `templates/`.

Do not load every reference file. Load the two or three that match the current hypothesis. The files are
written to be independently useful.

## The research loop

Experienced researchers do not run a scanner and read the output. They iterate:

1. **Map** the application: architecture, tech stack, roles, data flows, and state-changing actions.
   Read [../methodologies/reconnaissance.md](methodologies/reconnaissance.md).
2. **Hypothesize** a specific weakness from an observed behavior — a parameter that accepts an ID, a
   redirect_uri that is not validated, a JS bundle that references a hidden admin route.
3. **Test minimally** with a payload or request that distinguishes "vulnerable" from "not vulnerable"
   without causing harm.
4. **Observe** the response, side effect, or timing, and compare against a control request.
5. **Validate** that the behavior is reproducible, security-relevant, and impacts data or functionality
   the attacker should not reach.
6. **Escalate impact** only as far as needed to demonstrate the real risk — then stop.
7. **Record** request/response pairs, account states, and timestamps as you go.

If a step fails, diagnose why before trying a different payload. A 403 may mean "blocked" or "wrong
endpoint"; a 200 may mean "success" or "silently ignored". Read the body, headers, and side effects.

## Evidence and validation discipline

A finding is not real until you can show all four:

- **Reproduction** — exact steps and requests, from a clean state, that reliably trigger it.
- **Control** — the same request as a different (correct) user or with a benign value that does not
  trigger it, proving the behavior is due to the flaw, not normal function.
- **Boundary** — the specific data or action the attacker gains that they should not have, crossing a
  tenant, role, or ownership boundary.
- **Non-destructiveness** — you proved it without harming users or data (self-owned records, canary
  values, OOB callbacks).

Capture evidence continuously: save raw requests/responses, screenshot user-visible effects, log
timestamps and account identifiers. Never fabricate responses. Never include real user PII in a report;
redact with placeholder values and describe the real data shape instead.

## Scope discipline

Before every test ask: *Is this asset, this parameter, and this technique within the program's scope?*
Report only findings on in-scope assets using in-scope techniques. Understand that many programs exclude
self-XSS, missing security headers, rate limiting, and informational disclosures without demonstrated
impact — do not spend effort on excluded classes. Check the program's **duplicate** and **known issues**
before deep-diving a common bug. See
[../checklists/final-validation-checklist.md](checklists/final-validation-checklist.md).

## Progressive loading map

| If you are investigating… | Read |
|---|---|
| Login, sessions, MFA, OTP, password reset, OAuth, SSO | [references/authentication.md](references/authentication.md) |
| IDOR, BOLA/BFLA, privilege escalation, tenant isolation | [references/authorization.md](references/authorization.md) |
| SQLi, NoSQLi, command injection, SSTI, LDAP/XPath | [references/injection.md](references/injection.md) |
| Stored/reflected/DOM XSS, DOM clobbering, postMessage | [references/xss.md](references/xss.md) |
| CSRF, clickjacking, CORS, WebSocket hijacking | [references/csrf.md](references/csrf.md) |
| SSRF, blind SSRF | [references/ssrf.md](references/ssrf.md) |
| LFI/RFI, traversal, XXE, deserialization, file upload | [references/file-security.md](references/file-security.md) |
| BOLA, mass assignment, GraphQL, API keys, rate limits | [references/api-security.md](references/api-security.md) |
| Payments, coupons, refunds, wallets, trials, races | [references/business-logic.md](references/business-logic.md) |
| Source/secret/debug/PII exposure, backups, listings | [references/information-disclosure.md](references/information-disclosure.md) |
| Mobile storage, deep links, WebView, cert pinning, IPC | [references/mobile-security.md](references/mobile-security.md) |
| Buckets, IAM, Docker/K8s, Firebase, takeover, Redis | [references/cloud-security.md](references/cloud-security.md) |
| JWT alg confusion, signature flaws, claims | [references/jwt-security.md](references/jwt-security.md) |
| Race conditions, TOCTOU, limit-overrun | [references/race-conditions.md](references/race-conditions.md) |
| Cache poisoning/deception, prototype pollution, desync, ReDoS | [references/advanced-vulnerabilities.md](references/advanced-vulnerabilities.md) |
| How severe is this? CVSS, program multipliers, dupes | [references/vulnerability-severity.md](references/vulnerability-severity.md) |
| How do I run a whole engagement? | [methodologies/web-application-testing.md](methodologies/web-application-testing.md) |
| Pre-test coverage sweep (web) | [checklists/web-security-checklist.md](checklists/web-security-checklist.md) |
| API matrix coverage sweep | [checklists/api-security-checklist.md](checklists/api-security-checklist.md) |
| Mobile lab coverage sweep | [checklists/mobile-security-checklist.md](checklists/mobile-security-checklist.md) |
| Cloud posture coverage sweep | [checklists/cloud-security-checklist.md](checklists/cloud-security-checklist.md) |
| Auth lifecycle coverage sweep | [checklists/authentication-checklist.md](checklists/authentication-checklist.md) |
| Before submitting any report | [checklists/final-validation-checklist.md](checklists/final-validation-checklist.md) |

## Quick triage: is this a real finding?

Run every candidate through this before writing it up. If any answer is "no" or "not sure", investigate
further or discard.

1. **Is it in scope** — asset, technique, and data category?
2. **Is it reproducible** from a clean state, with a control request that does not trigger it?
3. **Does it cross a boundary** the attacker should not cross (user, tenant, role, server, network)?
4. **Does it have security impact** beyond what the app willfully exposes? (A public profile is not IDOR.)
5. **Is it not on the program's exclusion or duplicate list?**
6. **Can I prove impact without harming anyone** — no real PII, no destructive action, no persistence?

A response difference, an error message, or a missing header is a *lead*, not a finding. See the
worked examples in [examples/idor-bola-report.md](examples/idor-bola-report.md),
[examples/blind-sql-injection-report.md](examples/blind-sql-injection-report.md), and
[examples/ssrf-report.md](examples/ssrf-report.md) for properly evidenced findings — and each
reference file's false-positives section for leads that are not findings.

## Reporting

Use the vendor-neutral template and map its fields onto the platform form (HackerOne, Bugcrowd,
Intigriti, YesWeHack):

- [templates/vulnerability-report.md](templates/vulnerability-report.md)
- [templates/evidence-collection.md](templates/evidence-collection.md)

A good report lets a triager reproduce the issue in under five minutes and understand the business risk
without a call. Lead with impact, show the minimal PoC, attach redacted evidence, and propose a fix.

## File index

```
bug-bounty-intelligence/
├── SKILL.md                          # this file — entry point
├── README.md                         # installation and usage
├── references/                       # per-category vulnerability knowledge (16 files)
├── methodologies/                    # end-to-end investigation procedures (7 files)
├── checklists/                       # pre-flight and final validation (6 files)
├── templates/                        # report + evidence formats (4 files)
└── examples/                         # worked good/bad findings (3 files)
```

Start with this file. Load one reference and one methodology per investigation. Only open the reporting
templates when you have a validated finding.
