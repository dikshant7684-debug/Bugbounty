# Evidence Collection Template

What to capture during testing so reports are reproducible, triage-proof, and defensible. Fill one block per candidate finding; keep raw artifacts private (full tokens/data) and redact only the *submitted copies*.

## Per-Finding Evidence Block

```text
FINDING ID:        [short label, e.g., FIND-03]
DATE/TIME (UTC):   [start–end window]
ASSET:             [host / API base / app package + version/build]
CLASS/CWE:         [e.g., BOLA · CWE-639 · OWASP API1:2023]
HYPOTHESIS:        [one sentence: the invariant expected to hold]
ACCOUNTS:          A=<own acct, role, tenant>  B=<own acct, role, tenant>  C=<…>  anon
OBJECTS:           [canary IDs owned by A/B/C; how created]
BASELINE:          [legitimate request/response refs (proxy IDs/files) + observed correct behavior]
PROBE REQUESTS:    [full raw requests: method, URL, headers, body — attach files]
RESPONSES:         [full raw responses incl. status + relevant headers]
EFFECT READ-BACK:  [fresh GET / ledger / UI state proving persistence; timestamps]
CONTROL:           [negative control request + result]
REPETITIONS:       [n trials; success counts for race/timing; jitter notes]
SCREEN CAPTURES:   [filenames; whose browser/data is shown (must be own test data)]
DEVICE (mobile):   [device/OS, build, lab modifications if any]
CLEANUP:           [voided/deleted/reverted + when; leftovers triage should know]
PII/SECRETS:       [what was redacted in submitted copies; where full artifacts retained]
```

## Capture Rules by Evidence Type

- **HTTP:** save raw request/response (proxy export) — headers matter (cache status, `Set-Cookie` attrs, CORS reflection). Screenshots alone lose headers; include both.
- **Browser effects (XSS/CSRF/clickjacking):** video from a clean session showing the *victim-role* (own second account) context, with the address bar/URL visible where safe. Narrate account switches.
- **State changes:** before/after reads (owner account view). Echoes in the mutating response are not persistence proof.
- **Callbacks (SSRF/blind):** listener logs with timestamps, unique tokens per trial, source IP/UA. Correlate to action times.
- **Timing/race:** request logs with parallel-send timestamps, per-request results, trial table (successes/trials), counter/ledger before-after. Report distributions, not best cases.
- **Mobile/device:** build hash/version, device+OS, redacted storage/log excerpts, harness invocation commands, photos of screens in own test account context.
- **Static/policy (cloud/IAM/manifests):** artifact provenance (where obtained), redacted excerpts, linkage evidence tying artifact to production asset.

## Redaction Standard

- Submitted copies: tokens, passwords, keys, reset links, emails of test accounts may stay or be masked per platform norms — but *live secrets of the target* (found keys, real users' data) are always redacted to class/structure, never reproduced.
- State "[redacted]" at the exact spot so triagers know what was withheld and why; offer unredacted-to-triage channels if the platform provides them.

## Retention & Sharing

- Keep unredacted raw artifacts in your private evidence store (program contact only, encrypted at rest where feasible).
- Never commit evidence to public repos, pastebins, or screenshots with account dashboards of others. Delete incidental third-party data immediately; note the deletion.
- When triage asks verifier questions, answer from artifacts — exact timestamps/object IDs beat reconstructions.
