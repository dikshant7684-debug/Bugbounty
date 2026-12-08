# Bug Bounty Intelligence

An Agent Skill that gives an AI coding agent the knowledge and working method of an experienced application security researcher — for **authorized** bug bounty programs, penetration tests, and security research on web applications, APIs, mobile apps, and cloud infrastructure.

It teaches the agent to form hypotheses, test them safely, prove impact with minimal evidence, reject false positives, and write clean, triage-ready reports. This is a **skill, not a scanner or exploit engine**: it ships no background process and no network capability of its own. You bring your own tools (Burp Suite, curl, a browser, a source checkout, MobSF, …); the skill supplies the reasoning.

> ⚠️ **Authorized use only.** The skill starts every engagement with an explicit authorization gate — program, in-scope assets, permitted techniques, rules of engagement — and refuses to test outside it. Proofs use your own accounts, canary values, and harmless payloads. Never other users' data.

## Table of contents

- [Features](#features)
- [What's inside](#whats-inside)
- [Install](#install)
- [Usage](#usage)
- [How it works](#how-it-works)
- [Safety and scope](#safety-and-scope)
- [Repository structure](#repository-structure)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Authorization gate first** — scope, rules of engagement, and banned techniques established before a single request is sent.
- **Hypothesis-driven research loop** — map → hypothesize → test minimally → confirm with controls → validate → escalate impact safely → report.
- **Progressive disclosure** — `SKILL.md` holds the gate, loop, and loading map; each investigation loads only the one reference and one methodology that match the hypothesis, so context stays lean.
- **Safe proof standards** — own-account canaries, boolean/timing differentials, out-of-band callbacks to researcher-controlled listeners, and persisted-state read-backs instead of destructive exploitation.
- **False-positive discipline** — every category lists its classic traps (self-XSS, encoded-on-render, WAF-block fallacies, public-by-design data), plus a pre-submit validation gate.
- **Severity calibration** — CVSS literacy, HackerOne/Bugcrowd/custom-program scale translation, and chain-uplift rules grounded in demonstrated evidence.
- **Report-ready output** — a vendor-neutral report template (mappable to HackerOne, Bugcrowd, Intigriti, YesWeHack) plus three fully worked example reports.

## What's inside

### Vulnerability references (`references/`)

Each file follows the same 16-field format per subtype — explanation, root cause (CWE/OWASP), vulnerable patterns, where to look, recon indicators, detection, safe testing, HTTP examples, auth considerations, false positives, validation, impact, severity, remediation, and a professional report example.

| Reference | Coverage |
|---|---|
| [authentication.md](references/authentication.md) | Login, sessions, password reset, MFA/OTP, OAuth/OIDC/SAML, enumeration |
| [authorization.md](references/authorization.md) | IDOR/BOLA, privilege escalation, tenant isolation |
| [injection.md](references/injection.md) | SQLi, blind SQLi, NoSQLi, command injection, LDAP, XPath, SSTI, CRLF/header, EL injection |
| [xss.md](references/xss.md) | Stored, reflected, DOM, self, mutated XSS, DOM clobbering, `postMessage`, SVG upload |
| [csrf.md](references/csrf.md) | CSRF, login CSRF, token bypass, clickjacking, CORS, WebSocket hijacking |
| [ssrf.md](references/ssrf.md) | Basic/blind SSRF, cloud metadata (safe proof standards), filter bypasses, chaining |
| [file-security.md](references/file-security.md) | File upload, path traversal, LFI/RFI, XXE, deserialization |
| [api-security.md](references/api-security.md) | OWASP API Top 10: BOLA, mass assignment, excessive data exposure, GraphQL, rate limiting |
| [business-logic.md](references/business-logic.md) | Price manipulation, coupon abuse, workflow bypass, negative values, state-machine abuse |
| [information-disclosure.md](references/information-disclosure.md) | Verbose errors, debug endpoints, backups, config/secret exposure, enumeration oracles |
| [mobile-security.md](references/mobile-security.md) | Insecure storage, hardcoded secrets, deep links, WebViews, IPC, pinning, biometrics |
| [cloud-security.md](references/cloud-security.md) | Public buckets, IAM escalation, exposed services, containers/K8s, serverless, Firebase, takeover |
| [jwt-security.md](references/jwt-security.md) | Algorithm confusion, signature flaws, claim tampering |
| [race-conditions.md](references/race-conditions.md) | TOCTOU, limit overrun, double-spend, OTP races, bounded proof method |
| [advanced-vulnerabilities.md](references/advanced-vulnerabilities.md) | Cache poisoning/deception, prototype pollution, request smuggling, ReDoS, open redirect |
| [vulnerability-severity.md](references/vulnerability-severity.md) | CVSS v4.0/v3.1, program severity scales, impact factors, calibration examples |

### Methodologies (`methodologies/`)

End-to-end procedures that pair with the references: [reconnaissance](methodologies/reconnaissance.md), [web application testing](methodologies/web-application-testing.md), [API testing](methodologies/api-testing.md), [authentication testing](methodologies/authentication-testing.md), [authorization testing](methodologies/authorization-testing.md), [business logic testing](methodologies/business-logic-testing.md), and [mobile testing](methodologies/mobile-testing.md).

### Checklists (`checklists/`)

Pre-test coverage sweeps for web, API, mobile, cloud, and authentication — plus a [final validation gate](checklists/final-validation-checklist.md) to run before any submission.

### Templates & examples

- [templates/vulnerability-report.md](templates/vulnerability-report.md) — vendor-neutral report skeleton
- [templates/evidence-collection.md](templates/evidence-collection.md) — per-finding evidence block & capture rules
- [templates/recon-notes.md](templates/recon-notes.md) — per-program working notes
- [templates/testing-matrix.md](templates/testing-matrix.md) — accounts × objects × methods grid
- [examples/blind-sql-injection-report.md](examples/blind-sql-injection-report.md) · [examples/idor-bola-report.md](examples/idor-bola-report.md) · [examples/ssrf-report.md](examples/ssrf-report.md) — complete, submission-shaped reports

## Install

### Option 1 — Plugin marketplace (Claude Code / OpenClaude)

This repository is its own plugin marketplace (`.claude-plugin/marketplace.json`):

```text
/plugin marketplace add <owner>/<repo>
/plugin install bug-bounty-intelligence@bug-bounty-intelligence
```

Using a local clone instead of GitHub:

```bash
git clone <repo-url> bug-bounty-intelligence
```

```text
/plugin marketplace add ./bug-bounty-intelligence
/plugin install bug-bounty-intelligence@bug-bounty-intelligence
```

### Option 2 — Manual skill install

An Agent Skill is a directory containing a `SKILL.md` with YAML frontmatter (`name`, `description`). Copy this directory into your host's skills location:

```bash
# Claude Code (personal)
mkdir -p ~/.claude/skills
cp -R bug-bounty-intelligence ~/.claude/skills/

# OpenClaude (personal)
mkdir -p ~/.openclaude/skills
cp -R bug-bounty-intelligence ~/.openclaude/skills/
```

Project-scoped installs work too (e.g. `<repo>/.claude/skills/`). Any host implementing the Agent Skills convention (a folder with `SKILL.md` whose frontmatter contains `name` and `description`) can use this unchanged; check your host's docs for its exact skills path.

## Usage

Once installed, give the agent an authorized security task:

> I'm authorized to test `api.example.com` under this HackerOne program (policy attached). The `/v1/invoices/{id}` endpoint returns another tenant's invoice when I change the ID. Help me validate this as IDOR and write it up.

The agent will:

1. Check the [authorization gate](SKILL.md) against the supplied scope.
2. Load only the matching reference + methodology (e.g. `references/authorization.md` + authorization testing).
3. Work the research loop: map, hypothesize, test minimally with controls, validate, assess impact.
4. Run the final validation checklist.
5. Draft the report from [templates/vulnerability-report.md](templates/vulnerability-report.md) with redacted evidence.

Prompts that should trigger the skill:

- "Is this endpoint vulnerable to IDOR? Two accounts, one invoice ID."
- "Here's a JavaScript bundle — what API routes does it reveal?"
- "Triage this scanner output and tell me which findings are real."
- "Write a HackerOne report for this stored XSS."
- "Review this Express route for SSRF before I test it."
- "Map the attack surface of this mobile app from its manifest."

Prompts that should **not** trigger it: general coding tasks ("implement CSRF protection in Django"), general education ("explain how TLS works"), and anything targeting systems you are not authorized to test.

## How it works

The skill is loaded in layers, so it never floods the context window:

1. **Metadata** — the `name` and `description` in `SKILL.md` frontmatter decide when the skill activates.
2. **`SKILL.md`** — always read when active: authorization gate, research loop, validation discipline, loading map.
3. **One reference + one methodology** — opened only for the current hypothesis.
4. **Checklists & templates** — consulted when validating and writing up.

Never load all reference files at once.

## Safety and scope

- Every testing instruction is scoped to **authorized** programs and **in-scope** assets.
- Proofs use self-owned accounts, canary values, out-of-band callbacks, and minimal requests — never other users' real data, destructive actions, persistence, or denial of service.
- Reports must redact PII and secrets; payloads are illustrative test payloads, not weaponized exploits aimed at specific third-party systems.
- High-risk classes (SSRF-to-metadata, request smuggling, race volume, takeover claims) default to the conservative proof standard unless the program explicitly defines more.

## Repository structure

```text
bug-bounty-intelligence/
├── SKILL.md                     # entry point: authorization gate, research loop, loading map
├── README.md                    # this file
├── .claude-plugin/
│   ├── marketplace.json         # marketplace manifest (source: "./")
│   └── plugin.json              # plugin manifest
├── references/                  # 16 vulnerability knowledge files
├── methodologies/               # 7 end-to-end investigation procedures
├── checklists/                  # 6 coverage sweeps + final validation gate
├── templates/                   # 4 report/evidence/matrix templates
└── examples/                    # 3 worked example reports
```

## Contributing

- Keep `SKILL.md` lean (target: under ~500 lines); push detail into reference files.
- Add a category by creating `references/<name>.md` in the 16-field format used by existing references, then add a row to the loading map in `SKILL.md`.
- Update [references/vulnerability-severity.md](references/vulnerability-severity.md) when program severity models change.
- Keep every proof framed for self-owned test accounts and canary data.

## License

MIT — see `SKILL.md` frontmatter / plugin manifests. Use responsibly and only within authorized scope.
