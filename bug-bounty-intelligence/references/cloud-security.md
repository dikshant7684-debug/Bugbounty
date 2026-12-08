# Cloud Security

## Contents

- [Public Storage Buckets](#public-storage-buckets)
- [IAM Privilege Escalation / Overprivileged Roles](#iam-privilege-escalation--overprivileged-roles)
- [Exposed Cloud Services (Databases, Cache, Admin)](#exposed-cloud-services-databases-cache-admin)
- [Container & Kubernetes Exposure](#container--kubernetes-exposure)
- [Serverless & Function Misconfiguration](#serverless--function-misconfiguration)
- [Firebase & Mobile Backend Misconfiguration](#firebase--mobile-backend-misconfiguration)
- [Subdomain / Service Takeover](#subdomain--service-takeover)
- [Cloud Metadata & Credential Exposure](#cloud-metadata--credential-exposure)

Related: [ssrf.md](ssrf.md) (metadata service via SSRF), [api-security.md](api-security.md) (presigned URLs, cloud-backed APIs), [information-disclosure.md](information-disclosure.md) (secrets in clients/repos), [authentication.md](authentication.md) (cloud IdP/OAuth), [../methodologies/reconnaissance.md](../methodologies/reconnaissance.md).

Cloud findings live in configuration, not code paths: bucket policies, IAM grants, security groups, exposed ports, and forgotten resources. The evidence discipline is identical — minimal proof on *your own* resources/accounts and in-scope assets only. **Never access, download, or modify other tenants' cloud data.** A single `List`/metadata header proof on a resource you can prove is in-scope (and ideally test-owned) is the ceiling; mass enumeration of someone else's storage is unauthorized access, bounty or not.

---

### Public Storage Buckets

**Technical explanation.** S3/GCS/Azure Blob buckets (or containers) allow public list/read/write due to policy/ACL misconfiguration or intentional-public settings that drifted. Public-read of *intended-public* assets (static site files) is by design; public list/write/delete, or read of private-intended buckets, is the flaw.

**Root cause.** Missing Block Public Access, permissive bucket policies/ACLs ("AllUsers read", `Principal: *`), signed-URL issuance without scoping (CWE-732 / CWE-200, OWASP A05:2021).

**Common vulnerable patterns.**
- `ListBucket` public → full inventory (filenames often PII-bearing).
- Public `PutObject`/`DeleteObject` → storage abuse/defacement/ransomware staging.
- Website-hosted buckets with directory listing enabled.
- Presigned URLs with overly long expiry/scope (cross-link api-security).

**Where to look for it.** Bucket names discovered from in-scope app traffic/docs/JS (storage hostnames), subdomain/bucket enumeration *within program scope* (DNS records of in-scope domains), mobile app configs. Program scope must explicitly include the bucket/account — a bucket resolving from an in-scope app's traffic is the usual linkage; confirm before probing beyond one minimal check.

**Reconnaissance indicators.**
- Storage URLs in app responses (`storage.googleapis.com/<bucket>/…`, `s3…amazonaws.com/<bucket>/…`).
- Public static hosting serving app assets from a bucket.

**Detection methodology.**
1. Identify candidate buckets from in-scope artifacts only (your captured traffic, docs, app bundles).
2. Minimal unauthenticated probes: `List` (single request, assess listing without downloading content), `HEAD`/GET of a *known public object* you already have a URL for.
3. Write tests ONLY in-scope and only as the program explicitly permits (typically: single canary object into a bucket you can prove is test-owned, then delete — often prohibited entirely; default to read-classification only).
4. Classify bucket contents *class* from listing metadata (filenames) — do not download private files to "prove" sensitivity.

**Safe testing methodology.** Unauthenticated list/read-classification probes only, minimal counts. Never download other users' files, never write/delete in production buckets without explicit authorization and provable test ownership. If listing reveals sensitive filenames (PII patterns), stop, redact, notify. Bucket *existence* via error differences needs care to stay within scope rules.

**HTTP examples.**

```http
GET / HTTP/1.1
Host: example-bucket.s3.amazonaws.com
```

```http
HTTP/1.1 200 OK
Content-Type: application/xml

<ListBucketResult><Name>example-bucket</Name><KeyCount>3</KeyCount>...<Key>canary-test.txt</Key>...</ListBucketResult>
```

(Listing proof; keys redacted to own canary in a real report where possible — if the bucket is real-prod, show structure/counts redacted, not private keys.)

**Relevant parameters and endpoints.** Bucket hostnames/URLs from app traffic; object keys; presigned URL parameters (`X-Amz-Expires`, signature scope).

**Authentication and authorization considerations.** The "authorization" is the bucket policy — public means the world. Distinguish intended-public static buckets (rate by content) from private-intended data buckets.

**Common false positives.**
- Public-read static-asset bucket by design with only public assets (verify content class from listing metadata — still flag list-permission if it maps private paths).
- Bucket blocks listing; known-object GET works only for public objects.
- CDN-fronted bucket requiring signed URLs (direct origin denied) — test origin bypass only within scope.

**Validation procedure.**
1. Minimal unauthenticated probe result (status + redacted structure). 2) Content-class assessment without downloading private objects. 3) Controls: Block-Public-Access-denied sibling bucket/expected-403 behavior if available.

**Security impact.** Mass data disclosure, storage abuse, defacement, malware hosting, ransomware staging.

**Severity assessment.** Critical for public read/list of private data classes or public write on prod buckets; High for list-only private mapping; Low–Informational for intended-public static read. Scope all claims to observed policy behavior.

**Remediation.** Block Public Access at account level; least-privilege bucket policies (scoped principals/actions/prefixes); no public list; signed URLs short-lived and prefix-scoped; continuous public-access monitoring (Access Analyzer-class tooling).

**Professional report example.**
> **Title:** Production data bucket allows unauthenticated listing
> **Severity:** Critical (CWE-200, OWASP A05:2021) · **Asset:** s3://example-prod-data (linked from app.example.com traffic)
> **Summary:** `GET /` on the bucket returned a listing unauthenticated (structure redacted; no private objects downloaded). Filenames indicate [document class] for customer uploads (per listing metadata only).
> **Steps:** Single list probe; known-public object HEAD; sibling bucket denies listing (control).
> **Impact:** Full inventory disclosure and starting point for unauthenticated reads of private objects.
> **Remediation:** Remove public list/read; Block Public Access; rotate/audit access logs; scope presigned URLs.

---

### IAM Privilege Escalation / Overprivileged Roles

**Technical explanation.** Cloud identities (users, roles, instance/container/task roles, workload identities) hold excessive permissions — `iam:PassRole` + `lambda:CreateFunction`, wildcard actions/resources, long-lived access keys in code/repos, or trust policies allowing broad principals. Escalation paths chain small grants into account takeover. **Assessment is largely policy-review**: programs rarely grant you an IAM principal to test with, so findings are usually "credential X (exposed via in-scope artifact) carries permissions Y (by policy analysis)" — proven without wielding the credential broadly.

**Root cause.** Wildcard policies, missing permission boundaries, long-lived keys, overly broad trust (CWE-275 / CWE-862, OWASP A05:2021 cloud).

**Common vulnerable patterns.**
- `Action: *, Resource: *` instance/app roles; `iam:*` on app keys.
- Access keys committed to public repos/client bundles (see information-disclosure / mobile secrets).
- Role trust `Principal: "*"` (any principal in account/org can assume).
- Application roles with `s3:*`/`dynamodb:*` scoped `Resource: *` across all tenants' data.

**Where to look for it.** Policy documents disclosed in docs/repos/CSPM-style artifacts; keys leaked in-scope (report access, don't use broadly); terraform/CloudFormation in public repos belonging to the org; error messages revealing role names; SSRF-reachable role names (context only — see metadata subtype).

**Reconnaissance indicators.**
- Role ARNs/principal names in errors/logs/configs; wildcard-looking policy fragments in leaked material.

**Detection methodology.**
1. Collect policy/key artifacts strictly from in-scope sources (program-provided, public repos of the target org, artifacts embedded in in-scope apps).
2. Analyze effective permissions (action/resource/trust) statically.
3. If a credential is in hand: the program-permitted ceiling is usually *identity proof only* (`sts get-caller-identity`-equivalent minimal call showing principal + ARN) — never list real resources, never exercise grants. Many programs forbid even that; presence + policy analysis (keys in public repos show their own scopes via attached policies if included) suffices.

**Safe testing methodology.** Policy review, not privilege exercise. Never use leaked credentials to access data, enumerate accounts, or escalate — even "just to prove." One identity-only call, if the program explicitly permits credential-use proofs at all, on the leaked principal, with full redaction in the report, is the typical maximum. Default: don't call anything; report artifact + scope.

**HTTP examples.** N/A (policy analysis) — evidence is redacted policy excerpts:

```json
// illustrative leaked policy fragment (redacted ARN)
{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
```

**Relevant parameters and endpoints.** IAM actions (`iam:PassRole`, `iam:CreateAccessKey`, `sts:AssumeRole`), trust policies, access-key IDs (redacted).

**Authentication and authorization considerations.** The finding *is* broken authorization at the cloud control plane. Distinguish theoretical paths (requires additional grants) from direct wildcards.

**Common false positives.**
- Wildcard-looking policy attached to a role that nothing can assume (dead role) — still hardening, rate lower.
- Scoped wildcards within a single owned resource (`s3:*` on one prefix) — assess blast radius honestly.
- Test/dev account policies (scope by account in report).

**Validation procedure.**
1. Artifact provenance + redacted scope. 2) Escalation path narrated step-by-step from policy text. 3) No credential exercise beyond permitted identity proof.

**Security impact.** Account takeover, cross-tenant data access, persistence via new keys/roles.

**Severity assessment.** Critical for wildcards/assumable-by-anyone admin paths in prod; High for broad data-plane wildcards; Medium for narrow-but-real escalation steps. Evidence-scaled: policy text is strong evidence here.

**Remediation.** Least-privilege policies (action+resource scoped), permission boundaries, short-lived role credentials (no long-lived keys), scoped trust principals, continuous IAM analysis (Access Analyzer/IAM Access Analyzer-class), rotate exposed keys.

**Professional report example.**
> **Title:** Application role policy grants `iam:PassRole` + `lambda:*` on all resources (policy review)
> **Severity:** High (CWE-275, OWASP A05:2021) · **Asset:** AWS account (role used by app.example.com; policy via [in-scope artifact])
> **Summary:** The app role's policy (redacted excerpt) permits passing any role to new Lambda functions with wildcard actions — a direct privilege-escalation path from app-role compromise to account admin. No credentials were exercised.
> **Steps:** Artifact citation; policy analysis path (PassRole → CreateFunction with admin role → invoke); blast-radius notes.
> **Impact:** App-tier compromise escalates to full cloud account control.
> **Remediation:** Scope PassRole to specific roles, deny lambda creation for app role, permission boundaries, short-lived credentials.

---

### Exposed Cloud Services (Databases, Cache, Admin)

**Technical explanation.** Data services bind publicly: MongoDB/Elasticsearch/Redis/MySQL/PostgreSQL reachable from the internet (often without auth or with default creds), admin consoles (phpMyAdmin, Kibana, RabbitMQ mgmt, Docker Remote API, etcd/ZooKeeper), and Jupyter/debug services. In cloud terms this is usually a security-group/firewall mistake amplified by default-open images.

**Root cause.** Public ingress rules / 0.0.0.0 binds; default/no auth (CWE-200 / CWE-306, OWASP A05:2021).

**Common vulnerable patterns.**
- `27017/tcp` MongoDB accepting connections; `9200` Elasticsearch with data APIs responding unauthenticated.
- Redis `6379` bound publicly (data + persistence-file write classes — do not exercise writes).
- Admin UIs on public IPs (`:15672`, `:5601`, `:2375` Docker, `:8080` manager consoles) with default creds.

**Where to look for it.** In-scope hostnames/IPs from program scope + DNS (scope-defined enumeration only — internet-wide scanning is out of scope and often illegal). Banner/response classification with single-connection probes.

**Reconnaissance indicators.**
- Service banners on expected ports (within scope); HTTP admin UIs responding with login/product pages.

**Detection methodology.**
1. Constrain to explicitly in-scope hosts/IP ranges from the program.
2. Single-connection classification per service (banner/HTTP headers/login page) — one probe, no auth attempts against real services beyond the program-permitted default-cred *presence check* standard (many programs ban credential testing; default to "auth required vs open" classification).
3. For HTTP admin UIs: capture login page/product/version headers only.

**Safe testing methodology.** Port *classification* on in-scope assets with minimal connections — not scanning campaigns. No authentication attempts with default/any credentials unless the program explicitly permits a defined check. No data queries (`INFO`, `show dbs`, scroll/search) against real instances: a banner + open-port classification proves exposure; data access is unauthorized excess. Never write/persist anything.

**HTTP examples.**

```http
GET / HTTP/1.1
Host: <in-scope-host>:5601
```

```http
HTTP/1.1 200 OK
Content-Type: text/html
# Kibana login page — unauthenticated reachability proven; no login attempted
```

Native-protocol banner example (conceptual): connection receives MongoDB/Redis greeting; report records service + open + unauthenticated-listener classification without issuing data commands.

**Relevant parameters and endpoints.** Ports: 2375/2376 (Docker), 5432, 3306, 6379, 9200/9300, 27017, 15672, 5601, 8888 (Jupyter), 8500 (Consul), 2379 (etcd).

**Authentication and authorization considerations.** Exposure bypasses app-layer auth. Distinguish "open port, auth required" (lower) from "pre-auth data/console" (higher) — by classification only, safely.

**Common false positives.**
- Honeypot/canary services by design (some programs plant them — presence still usually reportable as exposure if creds/data follow; note uncertainty).
- Banner-only listeners fronted by auth proxies that block actual data APIs (test minimally per program).
- Scope-adjacent third-party services (shared hosting neighbors) — scope discipline is paramount.

**Validation procedure.**
1. In-scope target + single classification probe captured. 2) Auth posture classified (open vs auth-gated) without credential testing. 3) Controls: correctly-closed sibling host/port if available.

**Security impact.** Direct data-store access, console takeover, crypto-mining/ransomware (Redis-class), full infra compromise (Docker API class).

**Severity assessment.** Critical for unauthenticated data/console reachability class (by posture); High for open-but-auth-required admin surfaces on sensitive services; scale by service class, stated as posture evidence.

**Remediation.** Private subnets/security groups (no public ingress), auth+TLS on all data services, bind loopback/sidecars, admin consoles via VPN/bastion only, continuous external surface monitoring.

**Professional report example.**
> **Title:** Elasticsearch reachable unauthenticated on in-scope host (classification only)
> **Severity:** Critical (CWE-306, OWASP A05:2021) · **Asset:** <in-scope-host>:9200
> **Summary:** A single classification connection received an unauthenticated Elasticsearch response. No indices were listed and no documents were queried. Posture: service internet-reachable without authentication.
> **Steps:** In-scope host identification; one probe captured (headers/banner); no data commands issued.
> **Impact:** Unauthenticated data-store access class — full dataset exposure/compromise potential.
> **Remediation:** Remove public ingress; enable auth/TLS; private networking; audit access logs for prior unauthenticated connections.

---

### Container & Kubernetes Exposure

**Technical explanation.** Container/K8s flaws: privileged containers, hostPath/socket mounts (Docker socket = host root), automounted service-account tokens with broad RBAC, public K8s APIs/dashboards, exposed kubelets, secrets in env/image layers, and registries with public pull of private images. Assessment is normally configuration review (manifests/images via in-scope artifacts) plus minimal external classification of exposed APIs.

**Root cause.** Over-privileged workload specs; public control planes (CWE-250 / CWE-200, OWASP A05:2021).

**Common vulnerable patterns.**
- `privileged: true`, `hostPID/hostNetwork`, `hostPath: /` mounts.
- ServiceAccount token automounted with `cluster-admin` binding.
- Public Kubernetes API (`6443`) / dashboard without auth.
- Docker socket mounted into app containers (code-exec-in-container = host root).
- Secrets baked into image layers/env visible in `docker history`/inspect artifacts.

**Where to look for it.** Public container registries of the org (in-scope names), exposed API endpoints (single classification), public repos with manifests/Helm charts, error leaks of pod/service names.

**Reconnaissance indicators.**
- Registry org names in app traffic/docs; K8s API banners on in-scope hosts.

**Detection methodology.**
1. Manifest/image review from in-scope artifacts (repos, registries metadata only).
2. External classification: single GET to exposed API/dashboard paths recording auth posture (401 vs data) — do not enumerate namespaces/pods/secrets.
3. Image-layer analysis on images you legitimately pulled (public-by-design pulls): secret presence classes only.

**Safe testing methodology.** No cluster access attempts beyond single unauthenticated classification probes on in-scope endpoints. Never read Secrets objects, exec into pods, or pull private images with guessed creds. Policy/manifest analysis is the primary evidence.

**HTTP examples.**

```http
GET /version HTTP/1.1
Host: <in-scope-host>:6443
```

```http
HTTP/1.1 401 Unauthorized
# control plane reachable but authenticated — classify reachability vs data exposure precisely
```

Manifest evidence example:

```yaml
securityContext:
  privileged: true
volumes:
  - name: docker-sock
    hostPath:
      path: /var/run/docker.sock
```

**Relevant parameters and endpoints.** `:6443` API, dashboard paths, `:10250` kubelet, registry catalog endpoints (metadata class only).

**Authentication and authorization considerations.** K8s RBAC is the authorization layer — broad bindings/automounted tokens are the BFLA equivalents. State the confused-deputy path from workload compromise to cluster admin.

**Common false positives.**
- API reachable but properly authenticated with no anonymous data (reachability alone rates low; note exposure).
- Manifests from test/dev charts not deployed to prod (verify linkage before claiming).
- Public images containing only public code (secrets = the finding, not the pull).

**Validation procedure.**
1. Artifact citations (manifest/image metadata, redacted). 2) External posture classification if applicable. 3) Privilege path narrated (workload → node/cluster).

**Security impact.** Node/cluster takeover, secret theft, lateral movement to cloud APIs via workload identity.

**Severity assessment.** Critical for privileged/socket-mount/automount-admin in prod paths; High for public control-plane data exposure; Medium for public-API reachability with auth intact. Artifact-scaled.

**Remediation.** Non-privileged restricted Pod Security Standards; no socket/hostPath mounts for app workloads; scoped RBAC + token automount off by default; private control planes; secrets via external stores (not baked in); registry scanning.

**Professional report example.**
> **Title:** Production app pods run privileged with Docker socket mounted (manifest review)
> **Severity:** Critical (CWE-250, OWASP A05:2021) · **Asset:** Kubernetes workloads for app.example.com (chart via [in-scope repo])
> **Summary:** The production Helm chart sets `privileged: true` and mounts `/var/run/docker.sock` into app containers. Any app-container code execution yields host root/cluster compromise paths. No cluster access was attempted.
> **Steps:** Artifact citations; privilege-path analysis; prod linkage evidence.
> **Impact:** Container compromise escalates to node and cluster control.
> **Remediation:** Restricted security contexts; remove socket mounts; scoped RBAC; PSS enforcement.

---

### Serverless & Function Misconfiguration

**Technical explanation.** Functions/APIs fronting them: over-privileged execution roles (shared with broad data access), publicly invokable functions performing privileged work, event injection (attacker-controlled events reaching handlers — the serverless SSRF/BFLA hybrid), verbose errors leaking env/config, and missing auth on HTTP-triggered functions.

**Root cause.** Wildcard execution roles; missing caller authentication/authorisation on triggers (CWE-862 / CWE-200, OWASP A05:2021/API).

**Common vulnerable patterns.**
- HTTP/API-Gateway-triggered function with no authorizer performing admin/data ops.
- Function role = broad data-plane wildcard (one bug → all data).
- Long-lived env secrets in function config readable via error/debug exposure.
- Event fields (queue/S3-event metadata) trusted as authorization (bucket-name-as-tenant bugs).

**Where to look for it.** API Gateway/custom-domain routes in app traffic, function URLs in bundles, error messages naming function roles, IaC artifacts.

**Reconnaissance indicators.**
- Function endpoints callable without auth tokens (401 expected vs 200 canary-response on own test data).

**Detection methodology.**
1. Map triggers from app traffic/docs.
2. Unauthenticated/low-privilege invocation probes against *your own test objects* (create/read canary records only).
3. Role-scope analysis from IaC/policy artifacts (per IAM subtype discipline — analysis, not exercise).

**Safe testing methodology.** Own test accounts/objects. Invoking a public internals endpoint to read a canary record you created is the ceiling. Never trigger functions that operate on real users' data/flows (emails, payments, deletions) beyond canary objects.

**HTTP examples.**

```http
POST /prod/functions/admin-export HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"tenant":"<own-test-tenant>","dry_run_test_only":true}
```

Behavior note: if the endpoint requires no/any auth and returns/actions on own-test-tenant objects, the trigger-authz gap is proven minimally.

**Relevant parameters and endpoints.** Function URLs, gateway routes, event fields (`tenant`, `bucket`, `user_id` in payloads).

**Authentication and authorization considerations.** Per-trigger authorizers are the control; execution-role breadth is the blast radius. Keep both claims distinct.

**Common false positives.**
- Public endpoint is an intentional public webhook with signature verification (verify signature enforcement with own unsigned probe to the *test* endpoint only where program permits).
- Function returns static/public data only.
- Authorizer present at gateway (401 observed) — record control.

**Validation procedure.**
1. Trigger inventory (in-scope artifacts). 2) Auth-posture probe on canary objects. 3) Controls: authenticated expected-flow works; unauthenticated to sibling protected routes 401s.

**Security impact.** Unauthenticated privileged operations; role-breadth data exposure on any function flaw.

**Severity assessment.** High–Critical for unauthenticated privileged triggers or wildcard roles on data planes; Medium for error/env leakage classes. Evidence-scaled.

**Remediation.** Authorizers on every trigger (signature/token verification); per-function least-privilege roles; validate event fields server-side (never trust event-carried tenant/id); generic errors; secrets in managed stores.

**Professional report example.**
> **Title:** HTTP-triggered export function lacks authorizer; execution role is wildcard (IaC review)
> **Severity:** High (CWE-862, OWASP A05:2021) · **Asset:** api.example.com gateway / export function
> **Summary:** The export trigger returns 401s nowhere: an unauthenticated probe against the researcher's own test tenant returned the canary export shape (test tenant only). IaC shows the function role with wildcard data-plane actions (redacted).
> **Steps:** Trigger mapping; canary-tenant probe; sibling protected route control (401).
> **Impact:** Anyone can invoke privileged exports; role breadth exposes all tenants' data on compromise.
> **Remediation:** Gateway authorizer; per-function scoped roles; tenant from verified claims only.

---

### Firebase & Mobile Backend Misconfiguration

**Technical explanation.** Firebase (Realtime Database, Firestore, Storage, Auth) and similar BaaS: security rules defaulting to allow-all in test mode, missing per-user rules (`auth.uid` vs document owner), public storage buckets, enumerable user lists via Auth APIs with leaked web API keys, and functions mirroring the serverless issues above. The web API key itself is an identifier — the *rules* are the authorization.

**Root cause.** Permissive/missing security rules; test-mode left in prod (CWE-862, OWASP A05:2021/API1).

**Common vulnerable patterns.**
```javascript
// realtime database rules (vulnerable shape)
{ "rules": { ".read": true, ".write": true } }

// user data readable by any authenticated user
{ "users": { "$uid": { ".read": "auth != null" } } }  // should be auth.uid === $uid (+ admin claims)
```
- Firestore collections without owner-scoped rules; Storage rules allowing any read/write.
- `/.json` REST endpoints accepting unauthenticated queries on open projects.

**Where to look for it.** firebaseio.com/firestore hostnames and apiKeys in in-scope mobile/web bundles (own copies), rules files in public repos, `.firebaserc`/config artifacts.

**Reconnaissance indicators.**
- `firebaseio.com` / `firestore.googleapis.com` hosts in bundles; projects responding to unauthenticated REST probes (classification).

**Detection methodology.**
1. Identify project(s) strictly from in-scope artifacts (own bundle/repo).
2. Single classification probes: unauthenticated REST GET on root/`/.json` recording status/shape — **do not read/dump collections**. Authenticated probes (own test account tokens) against own test documents only, cross-account own-object tests (2 test accounts → BOLA checks per api-security).
3. Rules-file review where repos are in-scope artifacts.

**Safe testing methodology.** This is where discipline matters most: open Firebase projects hold real user data at one GET. Ceiling: status/structure classification + own-account own-document access tests. Never list child nodes beyond the minimal node needed to classify (and avoid even that against prod projects holding real data — prefer rules analysis + own-document tests). If a probe returns real data: stop, redact, notify immediately.

**HTTP examples.**

```http
GET /.json HTTP/1.1
Host: <project>.firebaseio.com
```

```http
HTTP/1.1 200 OK
# classification only in a real report: status + redacted shape, no data reproduced
```

Own-account rule test: account B attempts read of account A's test document path → allowed indicates missing owner rules.

**Relevant parameters and endpoints.** Database roots/collection paths, Storage object paths, Auth REST endpoints (lookup/signup).

**Authentication and authorization considerations.** Rules are the authz layer; test-mode (`true` rules) often expires — verify current enforcement. Custom-claims admin paths need the same matrix.

**Common false positives.**
- Rules correctly owner-scoped (cross-account own-doc tests denied).
- Public read paths intentionally public (verify data class from path/structure without downloading private content).
- Project in bundle is a demo/dev project (linkage check).

**Validation procedure.**
1. Project linkage to in-scope app. 2) Classification + own two-account rule tests. 3) Controls: properly-denied sibling paths.

**Security impact.** Full backend read/write compromise for anyone — PII, auth flows, storage.

**Severity assessment.** Critical for allow-all rules confirmed by own-document tests; High for owner-rule gaps on sensitive collections. Panel-shape/status-only evidence: rate by rules analysis + test-doc results, never by dumped data.

**Remediation.** Deny-by-default rules with `auth.uid` owner checks + role claims; emulator tests per collection; Storage rules mirroring data model; rotate any exposed service-account material (separate from public web keys); rules CI checks.

**Professional report example.**
> **Title:** Firestore rules allow any authenticated user to read all users' documents
> **Severity:** Critical (CWE-862, OWASP API1:2023) · **Asset:** Firebase project linked from com.example.app (bundle hostname)
> **Summary:** Rules (via [in-scope repo]) grant read to any authenticated user on `/users/{uid}`. Test account B read test account A's canary document; no real data was accessed. Unauthenticated root probe denied (structure only).
> **Steps:** Linkage; rules excerpt (redacted); two-account canary tests; controls.
> **Impact:** Every user's documents readable by any account.
> **Remediation:** Owner-scoped rules (`request.auth.uid == uid` equivalents); emulator test suite; deploy deny-by-default rules.

---

### Subdomain / Service Takeover

**Technical explanation.** A DNS CNAME/hosting record points to a deprovisioned third-party service (SaaS site, cloud bucket/site, helpdesk/chat widget, CDN). Whoever claims the dangling resource serves content on the victim's trusted subdomain — phishing, cookie theft (subdomain cookies), CSP/allowlist bypass. Proof is *claiming the resource in a test tenant* (or, where claiming is impossible/irreversible, strong fingerprint evidence per program standards) — never defacing the real takeover surface beyond a harmless canary the program authorizes.

**Root cause.** Dangling DNS after service deprovisioning; lifecycle gaps (CWE-404-adjacent / CWE-441, OWASP A05:2021).

**Common vulnerable patterns.**
- CNAME → `*.github.io`, `*.s3-website-*`, `*.herokuapp.com`, `*.wordpress.com`, unclaimed SaaS subdomains, cloud site buckets.
- Wildcard DNS masking dangling records.
- Third-party widgets (support/chat/status) removed but DNS left.

**Where to look for it.** In-scope domains' DNS (program scope defines which zones) — CNAME chains, certificate transparency logs of in-scope domains, docs referencing removed services.

**Reconnaissance indicators.**
- CNAME to a hosting/marketing service whose fingerprint page says unclaimed/not found ("No such app", "Site doesn't exist", NXDOMAIN-ish service errors).

**Detection methodology.**
1. Enumerate in-scope DNS records (zone files via passive DNS/CT logs per scope).
2. Fingerprint dangling candidates by the *provider's unclaimed-resource response* (single GET).
3. Takeover proof: claim in your own account per provider flow and serve a harmless canary page (program-permitted standard; some programs accept fingerprint-only). Verify the canary resolves on the in-scope subdomain.
4. Assess cookie scope (Domain=.example.com session cookies readable by subdomain content) and CSP/HSTS context from headers.

**Safe testing methodology.** Claiming creates effects on a real subdomain — only where the program explicitly permits takeover claims, using harmless canary content, with immediate release/disclosure coordination. Where claiming is disallowed or irreversible, fingerprint evidence + provider-matching errors is the ceiling. Never use a taken subdomain to phish/harvest — canary page only, removed promptly.

**HTTP examples.**

```http
GET / HTTP/1.1
Host: blog.example.com
```

```http
HTTP/1.1 404 Not Found
# provider fingerprint: "repository not found / no such site" style unclaimed page for the CNAME target
```

DNS evidence:

```text
blog.example.com. 300 IN CNAME researcher-check.s3-website.example.com.
```

**Relevant parameters and endpoints.** DNS records of in-scope zones; candidate hostnames; session-cookie `Domain` attributes.

**Authentication and authorization considerations.** Takeover inherits trust: SSO callbacks, cookie scope, `frame-ancestors`/CSP allowlists referencing the subdomain. Rate by inherited trust, proven from headers/configs — not by exercising real SSO flows.

**Common false positives.**
- CNAME target exists and is owned/active (provider serves real content).
- Fingerprint page is a soft-404 for a legitimately-parked-but-owned resource (verify ownership signals).
- Dead record on out-of-scope zone (scope discipline).

**Validation procedure.**
1. DNS chain captured. 2) Provider unclaimed fingerprint and/or authorized canary claim. 3) Inherited-trust assessment (cookies/CSP/SSO refs). 4) Canary removed/coordination noted.

**Security impact.** Trusted-subdomain phishing/content control, session-cookie access on broadly-scoped cookies, allowlist bypass.

**Severity assessment.** High–Critical with broad cookie scope/SSO trust + claimed proof; Medium for fingerprint-only or narrow trust. Programs commonly require claim-or-fingerprint standards — follow theirs.

**Remediation.** Remove dangling records immediately; lifecycle process tying DNS to resource provisioning/deprovisioning; inventory CNAMEs; `__Host`-prefix/host-only cookies; monitor CT/DNS continuously.

**Professional report example.**
> **Title:** Dangling CNAME for blog.example.com points to unclaimed hosting bucket
> **Severity:** High (CWE-441, OWASP A05:2021) · **Asset:** blog.example.com (in-scope zone)
> **Summary:** `blog.example.com` CNAMEs to an S3 website endpoint returning the provider's no-such-site fingerprint. Per program rules the resource was [claimed with a harmless canary and released / not claimed; fingerprint evidence attached]. Session cookies at `Domain=.example.com` would be readable by subdomain content.
> **Steps:** DNS capture; fingerprint GET; cookie-scope analysis.
> **Impact:** Anyone can serve content under a trusted subdomain.
> **Remediation:** Delete the record (or reclaim the resource); host-only cookies; DNS lifecycle checks.

---

### Cloud Metadata & Credential Exposure

**Technical explanation.** Instance/workload metadata services (IMDSv1/v2, GCP/Azure equivalents, K8s projected tokens) and credential files (cloud CLIs, service-account JSON, `.aws/credentials`, ECS task metadata `169.254.170.2`) leak to attackers via SSRF, XXE, exposed files, or overly-broad workload identities. This subtype covers *exposure surfaces and posture* — the acquisition discipline is defined in ssrf.md and is strict: programs define acceptable proof; real credentials are never exfiltrated/used.

**Root cause.** IMDSv1 enabled / hop-limit >1; metadata reachable from app workloads; credential files deployed to images/hosts (CWE-441 / CWE-359, OWASP A10:2021-adjacent cloud).

**Common vulnerable patterns.**
- SSRF/XML features able to issue metadata-path requests in cloud deployments (see ssrf.md for proof standards).
- Hop limit ≥2 letting containerized workloads reach host IMDS.
- Service-account JSON keys committed/deployed in images/repos (scope analysis per IAM subtype).
- Task/container metadata endpoints reachable with pod-role credentials overgiven.

**Where to look for it.** In-scope apps with SSRF primitives on cloud infra; repos/images containing credential files (presence/class only); IaC showing IMDS settings/hop limits.

**Reconnaissance indicators.**
- Cloud deployment signals (headers/IP ranges/program architecture disclosures) + SSRF primitive (listener proof per ssrf.md).
- IaC artifacts showing `http_tokens: optional` (IMDSv1) or hop limits >1.

**Detection methodology.**
1. Posture from artifacts: IaC settings, architecture disclosures, exposed-file classifications (redacted presence).
2. SSRF primitive proof via listener only (ssrf.md), unless the program explicitly defines a metadata-touching proof standard — then follow it exactly and stop at its ceiling.
3. Credential-file exposure: presence + scope class (per IAM subtype), never use.

**Safe testing methodology.** The ssrf.md rules govern absolutely: no credential retrieval/use/retention in real environments; listener proofs; program-standard ceiling. If credentials are incidentally obtained: stop, don't use, redact, notify, delete copies.

**HTTP examples.** Conceptual only — do not execute against real targets without explicit program permission:

```http
GET http://169.254.169.254/latest/meta-data/iam/security-credentials/ HTTP/1.1
Host: 169.254.169.254
```

Accepted evidence is program-defined (see ssrf.md). IaC evidence example:

```hcl
# metadata_options { http_tokens = "optional" }  # IMDSv1 permitted
```

**Relevant parameters and endpoints.** SSRF-capable parameters; `169.254.169.254`, `metadata.google.internal`, `169.254.170.2` (ECS); IaC `metadata_options`.

**Authentication and authorization considerations.** Metadata credentials are ambient machine authority. Hop-limit/token requirements (IMDSv2 PUT+TTL, GCP header) are real posture differences — assess from artifacts precisely.

**Common false positives.**
- IMDSv2 required + hop-limit 1 + fetcher cannot PUT/headers (cred access blocked despite SSRF primitive — state conditionally).
- Fetcher outside cloud/no metadata route.
- Credential files are expired/test fixtures (classify; still report hygiene).

**Validation procedure.** Per program proof standard (usually: SSRF primitive listener proof + posture artifacts). Conditional impact language mandatory absent authorized demonstration.

**Security impact.** Cloud credential theft → account compromise; workload-identity abuse.

**Severity assessment.** Critical only with program-authorized demonstration of credential reachability; High assessed for SSRF-in-cloud with IMDSv1-capable posture. Program standards override this file's mapping.

**Remediation.** IMDSv2 required, hop-limit 1; block metadata routes from app/fetcher workloads; least-privilege workload roles; no credential files in images (workload identity); SSRF fixes per ssrf.md.

**Professional report example.**
> **Title:** IMDSv1-capable posture + cloud SSRF primitive (credential reach assessed, not demonstrated)
> **Severity:** High (CWE-441, OWASP A10:2021) · **Asset:** app.example.com (cloud deployment)
> **Summary:** URL import fetches arbitrary URLs server-side (listener proof per ssrf.md). IaC artifacts for the deployment show `http_tokens=optional` and hop limit 2. Per program rules, metadata endpoints were not requested; credential exposure is conditional on fetcher session behavior and is assessed, not demonstrated.
> **Steps:** Listener proof; IaC excerpts (redacted); fetcher network context from [disclosure].
> **Impact:** If the fetcher can complete IMDSv1-style requests, instance credentials may be obtainable.
> **Remediation:** Fix SSRF; require IMDSv2 with hop-limit 1; block metadata from app workloads; least-privilege instance role.