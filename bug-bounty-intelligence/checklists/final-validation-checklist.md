# Final Validation Checklist (Pre-Submit Gate)

Run every item before submitting any report. A single unchecked box is a reason to test more, rewrite, or discard. Pair with [../templates/vulnerability-report.md](../templates/vulnerability-report.md).

## Authorization & Scope
- [ ] The target asset (host/app/account) is explicitly in the program's written scope
- [ ] Every technique used is permitted by the program (no banned classes, scanners, or volume)
- [ ] All testing used my own accounts/objects/data; no other users' data was accessed, retained, or reproduced
- [ ] Incidental findings (real data/secrets seen): stopped, redacted, and handled per program notification rules

## Reproducibility
- [ ] Steps reproduce the issue from a clean state on my own test accounts (someone else could follow them)
- [ ] The effect was observed at least twice (timing/race claims: counts/distributions recorded)
- [ ] Negative control included (same request without the flaw element behaves correctly; owner/other-account/unauthenticated cells as applicable)
- [ ] Preconditions stated (auth level, role, victim interaction, configuration) — nothing material left implicit

## Evidence
- [ ] Raw request/response pairs captured (full headers where they matter) and referenced in the report
- [ ] Persisted-state reads for write/state-change claims (fresh GET / ledger / account view), not echoes alone
- [ ] Screenshots/video show *my own* test data only; tokens/secrets/real identifiers redacted
- [ ] Timestamps, account roles, object IDs (mine), and build/version (mobile) recorded
- [ ] Cleanup status documented (canaries voided/deleted, privileges reverted, caches/poisoned paths flagged for purge)

## Classification & Severity
- [ ] CWE and OWASP mapping match the actual flaw (checked against the reference file)
- [ ] Severity claimed per *this program's* scale (definition quoted/paraphrased), with CVSS vector if the platform uses it
- [ ] Every severity factor (auth, victim, data class, write/read, victim privilege, preconditions, compensating controls) is artifact-backed or worded as assessed
- [ ] Chain claims: each link marked demonstrated/assessed; rating rests on the last demonstrated link
- [ ] False-positive sweep done for this class (reference file's list) — self-impact, encoding, public-by-design, and WAF-block traps ruled out explicitly

## Report Quality
- [ ] Title states asset + flaw + impact in one line
- [ ] Summary explains the bug without jargon walls; steps are numbered and followable
- [ ] Impact section separates demonstrated impact from assessed potential, in that order
- [ ] Remediation is specific (control to add/fix), not generic advice
- [ ] No exaggerated language ("complete takeover" only if demonstrated); no copy-paste grader-bait
- [ ] Platform fields complete (asset, CWE, severity inputs, attachments named clearly)

## Safety Re-Check (the last look)
- [ ] Nothing in the report asks the triager to repeat a dangerous step against real users/data
- [ ] Canary domains/accounts referenced are mine and identified as such
- [ ] If anything touched shared state (cache entries, polluted prototypes, cloned test objects): program notified / purge path named in the report
- [ ] Legal/ethical gut-check: would I defend every action in this report to the program owner? If any action needs hiding, the report isn't ready — or the test wasn't permitted
