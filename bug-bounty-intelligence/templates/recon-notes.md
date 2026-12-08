# Recon Notes Template

One file per program/target. Kept current across sessions — negative results recorded here prevent re-testing dead ends.

```markdown
# Recon Notes — <Program / Target>

## Scope snapshot (verbatim-critical facts)
- In-scope assets: <domains / wildcards / apps / ranges — copy exactly>
- Out-of-scope: <exclusions>
- Banned/limited techniques: <scanners? DoS? credential testing? race volumes? proof standards?>
- Severity definitions source: <link/quote summary>
- Disclosure channel (urgent): <security contact / platform feature>

## Accounts & Lab
- Test accounts: A=<… role/tenant> B=<…> C=<…> D(admin?)=<…>
- Canary domains/listeners: <yours; token conventions>
- Devices (mobile): <device/OS/builds>
- Created objects registry: <IDs I own, per account — for matrix work>

## Inventory (asset → why in-scope → notes)
| Asset | Type | Linkage evidence | Auth model | Notes |
|---|---|---|---|---|
| api.example.com | REST API | listed in scope | Bearer JWT | v1+v2; GraphQL at /graphql |
| storage… | Bucket/CDN | URLs in app traffic | signed URLs | public assets; list denied (probe date) |

## Fingerprints
- CDN/WAF: <…>  Headers/posture: <…>  Frameworks: <…>
- Versions observed (assessment context only): <…>

## Surfaces & Hypotheses Queue
- [ ] <surface> → <class to test> (reference file: …) — priority/why
- [x] <done — outcome one-liner>

## Negative Recon (ruled out — do not retest without new evidence)
- <e.g., GraphQL introspection disabled (date/method)>
- <e.g., staging host out of scope per policy line>

## Findings Log
| ID | Class/CWE | Status (candidate/confirmed/discarded/report) | Evidence block ref | Report link |
|---|---|---|---|---|
| FIND-01 | BOLA CWE-639 | confirmed | evidence/FIND-01/ | <url> |

## Open Questions for Program
- <ambiguities: scanner policy? race testing? takeover claim standard?>
```

## Usage Rules

- The scope snapshot is copied from the program page at session start; if the program updates scope, diff and update before resuming.
- Every inventory row needs its linkage sentence — rows without one get deleted, not probed.
- Cart hypotheses into the queue with the *single* reference file to load (avoid context bloat); check them off with outcome + date.
- Negative recon is gold: record disabled introspection, denied listings, out-of-scope staging, uniform error handling — with the method/date so future sessions trust it.
