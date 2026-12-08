# Cloud Security Checklist

Configuration-posture coverage under strict scope discipline: in-scope accounts/hosts only, minimal classification probes, policy analysis over credential exercise. Pair with [../references/cloud-security.md](../references/cloud-security.md).

## Scope & Linkage
- [ ] Every candidate asset linked to program scope (listed domain/account/bucket, or traffic from in-scope app) — linkage sentence recorded
- [ ] Program proof ceilings noted (metadata-touching tests? takeover claims? credential-use proofs?) — defaults are the conservative ones
- [ ] Urgent-disclosure channel identified (exposed secrets, poisoned caches)

## Storage
- [ ] Buckets/containers linked from app traffic: unauthenticated list-probe (single request, structure only)
- [ ] Public-read classification per content class (metadata/filenames only — no private downloads)
- [ ] Presigned URL scope/expiry reviewed (own-object URLs)
- [ ] Write/delete posture: assessed from policy unless program explicitly permits a canary-object write on test-owned buckets

## IAM (policy review, not exercise)
- [ ] Policies collected from in-scope artifacts (IaC, repos, leaked-config presence) — wildcards & escalation paths (`iam:PassRole`, `CreateAccessKey`, trusts) mapped statically
- [ ] Long-lived keys in repos/bundles/images: presence + scope class (values redacted; rotation requested)
- [ ] No credential exercise beyond program-permitted identity proof; default = none

## Exposed Services (in-scope hosts only)
- [ ] Single-connection classification per candidate service/admin UI (banner/login posture)
- [ ] Auth posture classified without credential testing (open vs gated)
- [ ] No data queries (`INFO`, search, auth attempts) against real instances

## Containers / Kubernetes
- [ ] Manifests/charts from in-scope artifacts: privileged flags, socket/host mounts, automounted SA tokens, RBAC bindings
- [ ] Public registries (in-scope org): metadata-only review; image-layer secrets class presence on legitimately pulled images
- [ ] K8s API/dashboard reachability: classification probes only (401 vs data); no namespace/secret enumeration

## Serverless / BaaS
- [ ] Trigger inventory from traffic/artifacts; authorizer posture per trigger (canary-object probes, own tenant)
- [ ] Execution-role scope from IaC/policy artifacts
- [ ] Firebase/BaaS: project linkage from bundles; rules review + own-two-account document tests; no collection dumps

## DNS & Takeover Candidates
- [ ] In-scope zone CNAMEs fingerprinted (provider unclaimed-page evidence)
- [ ] Claim only where program permits, harmless canary, prompt release/coordination
- [ ] Inherited trust assessed (cookie scope, CSP/SSO references)

## Metadata Posture
- [ ] IMDS settings from IaC (tokens optional/required, hop limit) recorded
- [ ] SSRF primitives proven by listener only (ssrf.md ceilings); metadata impact worded conditionally absent program-defined proof

## Close-Out
- [ ] Incidental exposures (secrets appearing in probes): stopped, redacted, notified; purge paths reported (caches/buckets)
- [ ] Every claim separated: demonstrated posture vs assessed impact
- [ ] severity via vulnerability-severity.md + program scale
