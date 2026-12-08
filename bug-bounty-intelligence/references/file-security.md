# File Security: Upload, Path Traversal, LFI/RFI, XXE, Deserialization

## Contents

- [Unrestricted File Upload](#unrestricted-file-upload)
- [Path Traversal](#path-traversal)
- [LFI / RFI](#lfi--rfi)
- [XXE (XML External Entity)](#xxe-xml-external-entity)
- [Insecure Deserialization](#insecure-deserialization)
- [File Inclusion via Parameter/Upload Naming](#file-inclusion-via-parameterupload-naming)

Related: [xss.md](xss.md) (SVG/HTML upload XSS), [api-security.md](api-security.md) (upload APIs), [injection.md](injection.md) (command execution via uploads), [ssrf.md](ssrf.md) (XXE as SSRF), [../methodologies/web-application-testing.md](../methodologies/web-application-testing.md).

File flaws share a shape: the application trusts a filename, path, content type, or serialized object from the user. Proofs are canary files you create, harmless marker reads of your own test files, and arithmetic/object markers — never reading real config/secrets, never uploading web shells to shared spaces, never deserializing destructive gadgets.

---

### Unrestricted File Upload

**Technical explanation.** The app accepts uploads without effectively validating type/content, stores them in web-accessible locations, and either executes them (web shell class) or serves them unsafely (XSS/content-type class — see subtypes). Impact depends on storage/execution/serving: code execution ≫ XSS ≫ storage abuse.

**Root cause.** Blacklist-based extension checks, trusting client `Content-Type`/filename, storing under user-controlled names in executable paths, no content validation (CWE-434, OWASP A01:2021 / A03:2021 for execution variants).

**Common vulnerable patterns.**
- Extension blacklist (`php` blocked, `phtml`/`phar`/double-extension/case variants allowed) — legacy PHP stacks.
- `Content-Type` header trusted; magic bytes unchecked.
- Uploads stored in webroot with predictable/executable names; no re-encoding.
- ZIP extraction (Zip Slip — traversal on extract; see Path Traversal).
- SVG/HTML served inline (XSS — see xss.md).

**Where to look for it.** Avatar/logo/document/product-image uploads, import features, attachment APIs (`multipart/form-data`), CDN upload flows with direct-to-storage alternatives.

**Reconnaissance indicators.**
- Direct URL returned for uploaded file on app origin; execution depends on server stack.
- Restrictions apparent (extension error messages) — enumerate accepted types with harmless files first.
- Filenames preserved verbatim (overwrite/traversal questions — see traversal).

**Detection methodology.**
1. Upload harmless files (txt/png) to map: storage location, returned URL/headers, renaming, re-encoding.
2. Test type controls with *inert* files: mismatch extension vs content (a text file named `.png`, etc.), case/double-extension *names* — observe acceptance/storage, not execution.
3. Execution proof ONLY in an authorized lab/program explicitly permitting it, on your own test file, minimal harmless output (e.g., a file that echoes a fixed canary string) — in production bug bounty, most programs ban web-shell uploads; prove storage + serving + (where permitted) execution via harmless marker, or report the control failure with storage evidence and stop.

**Safe testing methodology.** Never upload shells to third-party/shared spaces; never uploaded files that harm other users. Use private test objects, delete after capture. If the app executes uploaded code by design (code playgrounds), that is not a finding — check intended functionality. When in doubt, prove: unrestricted type accepted + stored at predictable web-accessible URL + served with executable/inline headers; mark execution impact as assessed unless program authorizes a harmless execution proof.

**HTTP examples.**

```http
POST /api/upload HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: multipart/form-data; boundary=----boundary

------boundary
Content-Disposition: form-data; name="file"; filename="canary.txt"
Content-Type: text/plain

CANARY-CONTENT-1234
------boundary--
```

```http
HTTP/1.1 201 Created
Content-Type: application/json

{"url":"https://app.example.com/uploads/canary.txt","id":5551}
```

Type-control probe: same body with `filename="canary.png"` / mismatched `Content-Type` — acceptance vs rejection recorded.

**Relevant parameters and endpoints.** `file`, `avatar`, `image`, `document`, `attachment` multipart fields; `/upload`, `/api/files`, presigned-URL issuance endpoints (check PUT policy scope — see api-security).

**Authentication and authorization considerations.** Note role needed to upload and who can view/execute/retrieve. Public executable storage is worst-case; private processing pipeline with re-encoding is mitigated — establish facts before severity.

**Common false positives.**
- Content re-encoded/converted (images transcoded, metadata stripped) and stored non-executable with safe headers — type confusion neutralized.
- Stored outside webroot, served via authenticated download with attachment disposition.
- Presigned PUT URL properly scoped to one object/prefix (test scope — see api-security) — unrestricted *endpoint* may still be correctly constrained.

**Validation procedure.**
1. Harmless upload accepted and retrievable at returned URL/route.
2. Control failure shown (type/extension/content mismatch accepted, or executable name/content-type served inline).
3. Serving headers + storage path recorded; object deleted (or left only in private test area per program rules).

**Security impact.** Ranges: stored XSS (inline HTML/SVG), storage/overwrite abuse, to RCE (execution paths).

**Severity assessment.** Critical only with demonstrated execution (program-authorized) or clearly executable storage on a stack that executes it, with evidence. High for inline-served active content trusted-origin. Medium/Low for storage-only with mitigations. Do not claim RCE from extension acceptance alone.

**Remediation.** Allowlist extensions *and* verify content (magic bytes, re-encode images, strip metadata); randomize stored filenames; store outside webroot; serve via download controller with safe `Content-Type`/attachment disposition/`nosniff`; scan; presigned URLs scoped per-object.

**Professional report example.**
> **Title:** Unrestricted upload: active-content files stored and served inline from app origin
> **Severity:** High (CWE-434, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** Upload accepts arbitrary extensions/content; files are stored under predictable names on the app origin and served inline without `nosniff`/attachment disposition.
> **Steps:** 1) Upload harmless canary files with mismatched type as test user. 2) Retrieve at returned URLs; headers show inline serving (attached). 3) Test objects deleted. Execution paths were not tested (program rules); impact assessed for active-content serving.
> **Impact:** Stored active content in app origin (XSS class); potential execution depending on stack configuration.
> **Remediation:** Content validation + re-encoding; randomized names; non-webroot storage; safe serving headers/disposition.

---

### Path Traversal

**Technical explanation.** User input containing `../` sequences (or absolute paths, encoded variants) escapes an intended base directory, letting the attacker read/write files outside it. Read traversal exposes files; write traversal (uploads/extracts with crafted names) can overwrite or drop files.

**Root cause.** Unsanitized path interpolation into filesystem APIs (CWE-22, OWASP A01:2021).

**Common vulnerable patterns.**
- `GET /download?file=report.pdf` → `open('/var/files/' + file)`.
- Zip/tar extraction with entry names containing `../` (Zip Slip).
- Upload filename preserved (`../../app/...`).
- Base64/URL-encoded path parameters decoded once (double encoding variants against filters).

**Where to look for it.** Download/export endpoints, report generators, file-manager APIs, archive import, template/theme loaders, `?file=`, `?path=`, `?doc=` parameters, REST path segments used as filenames.

**Reconnaissance indicators.**
- Errors revealing resolved paths ("No such file ... /var/.../x").
- Filename acknowledged in responses; downloads parameterized by name.
- Archive extraction features (import zip, extract attachments).

**Detection methodology.**
1. Baseline: legitimate own file download works; note base directory behavior from errors/headers.
2. Traversal probes with *canary files you placed* in adjacent test directories (only where you can place them legitimately) — or read-your-own-file outside the intended dir via `../` from the served folder (e.g., own upload in sibling dir reachable by traversal from the download root) where architecture permits.
3. Encoding variants (URL encoding, double encoding, backslashes, `..;/`, absolute/nul where stack-relevant) against the *filter*, observing your canary fetch only.

**Safe testing methodology.** Read only files you created as canaries. Reading `/etc/passwd` or app config to "prove" traversal is common in CTFs but in production programs it is usually prohibited data access — prove with canary placement or, where the program explicitly permits a benign known file read as proof, follow its exact standard and stop at the minimum (e.g., never secrets/config, never other users' files). Zip Slip: extract a canary zip whose entry name escapes your own test extraction dir to drop your own canary file — only in your own account space.

**HTTP examples.**

```http
GET /download?file=../canary-outside.txt HTTP/1.1
Host: app.example.com
Cookie: session=<own-session>
```

```http
HTTP/1.1 200 OK
Content-Type: application/octet-stream

CANARY-OUTSIDE-CONTENT
```

(Where `canary-outside.txt` is a file the researcher legitimately placed in the parent test directory.)

Zip-slip canary zip: entry named `../canary-dropped.txt` extracted by the import feature; canary appears outside the import dir.

**Relevant parameters and endpoints.** `file`, `filename`, `path`, `doc`, `template`, `page`; `/download`, `/export`, `/files/*`, archive-entry names, upload `filename`.

**Authentication and authorization considerations.** Traversal crosses filesystem boundaries regardless of authz on the endpoint — but note whether endpoint auth restricts who can attempt it. Read of other users' files via traversal (when names predictable) chains to authorization issues — prove only on your own files.

**Common false positives.**
- Path canonicalized and confined (resolved path must stay under base) — traversal attempts serve the base-dir default/404.
- Parameter mapped through an allowlisted ID→path lookup (no raw path reaches filesystem).
- `../` stripped *recursively* and segments validated — test variants before claiming; naive single-pass strip (`....//`) is the classic bypass shape against `replace('../','')`.

**Validation procedure.**
1. Baseline own-file access inside base.
2. Canary outside base retrieved via traversal formulation.
3. Control: nonexistent/outside path without traversal is denied/404 similarly to inside-miss (distinguish denial cause).

**Security impact.** Unauthorized file read (config, other users' files, source) or write/overwrite (if names flow to writes) → disclosure/auth bypass/RCE chains.

**Severity assessment.** High–Critical for read of sensitive classes demonstrated by canary reach (scale by what the reachable tree plausibly holds — stated as assessed); write-traversal potentially Critical.

**Remediation.** Canonicalize and enforce containment under base dir (realpath prefix check); use ID→path lookups instead of raw names; randomize stored names; on archive extraction, validate every entry path and reject escaping entries; least-privilege FS permissions.

**Professional report example.**
> **Title:** Path traversal in report download allows reading outside intended directory
> **Severity:** High (CWE-22, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** `/download?file=` joins user input to a base path without containment checks. A canary file placed in the parent directory (researcher-created, test space) was retrieved via `../` formulation; no application files were accessed.
> **Steps:** 1) Baseline own report download works. 2) `file=../canary-outside.txt` returns canary content (attached). 3) Control inside path 404s appropriately.
> **Impact:** Files outside the intended directory may be readable by authenticated users.
> **Remediation:** Canonicalize + containment check; ID-based file lookup.

---

### LFI / RFI

**Technical explanation.** A parameter controlling *which file/template/page to include* (often a page loader `?page=about`, theme/template switcher, or `include()`-style server code) can be directed to local files (LFI) or remote URLs (RFI). LFI reads local files as content (and, in PHP-style stacks, can escalate if the included file is attacker-influenced). RFI fetches remote code/content — largely legacy (modern stacks disable `allow_url_include`), but inclusion-by-URL in any stack is an SSRF-class primitive.

**Root cause.** User-controlled include path without allowlist (CWE-22 / CWE-98, OWASP A01:2021).

**Common vulnerable patterns.**
- `include($_GET['page'] . '.php')` style loaders (legacy PHP), template name parameters in any stack.
- `?lang=`, `?theme=`, `?view=`, `?template=` switchers resolving to filesystem paths.
- Remote inclusion via `http://` values reaching include/fetch-render paths.

**Where to look for it.** Page/template/language switchers, report/view renderers, legacy PHP endpoints, "view page source/template" features.

**Reconnaissance indicators.**
- Content changes wholesale with the parameter (different templates/files render).
- Errors revealing include paths; traversal sensitivity (see Path Traversal — LFI is usually traversal + include).

**Detection methodology.**
1. Baseline: legitimate values render expected templates.
2. Canary inclusion: point the parameter at your own test file/template (placed legitimately) via relative/traversal formulation; confirm content renders.
3. Remote inclusion: point at your listener-hosted harmless page; confirm server fetched/rendered it. (RFI code-execution variants only in labs/programs permitting harmless marker execution.)

**Safe testing methodology.** Own canary files/pages only. Do not include real config/system files as proof in production (same rule as traversal). Execution of included canary code only where program explicitly permits with harmless marker.

**HTTP examples.**

```http
GET /page?view=../canary-include.txt HTTP/1.1
Host: app.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: text/html

<html>... CANARY-INCLUDE-CONTENT ...</html>
```

Remote variant: `?view=https://canary.yourdomain.example/page` → server fetches (listener hit) and renders.

**Relevant parameters and endpoints.** `page`, `view`, `template`, `lang`, `theme`, `include`, `file`; `/page`, `/view`, `/render` endpoints.

**Authentication and authorization considerations.** Note auth required. Inclusion of files the server can read = read primitive even if the HTTP layer would deny direct access.

**Common false positives.**
- Parameter mapped through allowlisted template IDs (traversal/remote values rejected).
- Include confined to a template dir with canonicalization.
- "LFI" that only switches among intended public templates (no escape) — test escape, not switching.

**Validation procedure.**
1. Baseline template switch works. 2) Canary file outside intended set renders. 3) Remote URL (your host) fetched/rendered if claiming RFI. 4) Controls with nonexistent names error cleanly.

**Security impact.** Local file disclosure; remote content/code inclusion; potential RCE chains (log poisoning/upload+include in legacy stacks — demonstrated only under program permission).

**Severity assessment.** High for demonstrated arbitrary local inclusion; Critical only with demonstrated code execution under authorized proof. RFI external-fetch-only rates like blind/full-read SSRF accordingly.

**Remediation.** Allowlist template/page IDs mapped server-side; never pass raw user paths to include APIs; canonicalize + confine; disable remote inclusion (`allow_url_include=off` class settings); least-privilege read access.

**Professional report example.**
> **Title:** Local file inclusion via `view` parameter renders files outside template directory
> **Severity:** High (CWE-98, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** The `view` parameter is used as an include path. A researcher canary file outside the template directory rendered in page content; no application files were accessed.
> **Steps:** Baseline view switch; traversal formulation to canary-include (content shown); remote canary fetch test if applicable.
> **Impact:** Arbitrary local file inclusion/disclosure potential.
> **Remediation:** Server-side ID→template allowlist; confine includes; disable remote include.

---

### XXE (XML External Entity)

**Technical explanation.** An XML parser resolves external entities (`<!ENTITY xxe SYSTEM "file:///..."` or `http://...`) when processing attacker XML (SOAP, SVG upload, DOCX/XLSX internals, RSS import, SAML/XML APIs). Consequences: local file read (blind — via error/OOB), SSRF (parser fetches URLs), and in heavy cases billion-laughs DoS (out of scope to trigger). Parsers must be configured to forbid DTDs/external entities; defaults vary dangerously by library/era.

**Root cause.** XML parser with DTD processing/external entity resolution enabled on untrusted input (CWE-611, OWASP A05:2021).

**Common vulnerable patterns.**
- SOAP/XML APIs, SVG uploads parsed server-side, document-format imports (OOXML has its own parsers), SAML/XPath-adjacent XML handling.
- Java DocumentBuilder/XMLReader without `disallow-doctype-decl`/external-access restrictions; .NET `XmlDocument` with resolver set; Python `lxml` with resolve_entities; PHP `simplexml` + `LIBXML_NOENT` misuse.

**Where to look for it.** `Content-Type: application/xml`/`text/xml` endpoints, SOAP services, SVG/avatar imports, feed/document importers, any endpoint accepting XML bodies or XML-bearing files.

**Reconnaissance indicators.**
- XML accepted and parsed (valid doc renders/processes; malformed gives parser errors).
- Error messages naming parser/library.

**Detection methodology.**
1. Baseline valid harmless XML processes normally.
2. Internal-entity test: define an entity with a harmless marker value; if expanded in output, DTD processing is on (step 1).
3. External-entity test to *your listener*: `SYSTEM "https://canary.yourdomain.example/xxe-token"` — listener hit proves parser-side fetch (blind SSRF). OOB exfiltration variants (encoding file content into the URL) are **not** used in production testing; if the program permits only a benign-file canary read, use your own placed canary file path as the entity target.
4. Error-based: entity referencing your canary file vs nonexistent path → distinguishable errors (with canaries only).

**Safe testing methodology.** Listener callbacks and own canary files only. Never read `/etc/passwd`, config, or cloud metadata via XXE in production (same hardening as traversal). Billion-laughs/DoS payloads are never sent in production. SVG XXE: upload SVG whose XML references your listener; server-side rasterizers/previewers are the fetchers.

**HTTP examples.**

```http
POST /api/import HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: application/xml

<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "https://canary.yourdomain.example/xxe-001">]>
<root><data>&xxe;</data></root>
```

Listener receives `GET /xxe-001` from the server (User-Agent = parser/fetcher). Internal-entity variant: `<!ENTITY xxe "CANARY-MARKER">` expanded in echoed output proves DTD processing even without network.

**Relevant parameters and endpoints.** Whole XML body; `file` uploads of SVG/XML/DOCX; SOAP actions; `/import`, `/api/xml`, `/saml/*` callbacks (note: SAML parser issues may be authz — see authentication.md).

**Authentication and authorization considerations.** Parser runs server-side with server privileges. Note auth needed to submit XML. Blind (no reflection) still proves SSRF-class fetch.

**Common false positives.**
- Parser hardened (DTD forbidden / external entities disabled) — entity test errors or stays literal; listener silent.
- XML validated against schema *and* parsed with entities disabled (schema alone does not stop XXE pre-parse in many stacks).
- Fetch originates from your browser (client-side XML preview) — verify listener source is the server.

**Validation procedure.**
1. Baseline valid XML works. 2) Internal entity expansion (if reflected) OR listener hit from server (external entity) with unique token. 3) Control: same document with DTD removed → no hit/expansion.

**Security impact.** Blind/full-read local file disclosure, SSRF, (DoS noted but untested).

**Severity assessment.** High when external entity resolves (file/SSRF); Medium blind-only SSRF without file read demonstrated. Critical only with demonstrated sensitive-file read under authorized canary standards — scale claims to evidence.

**Remediation.** Disable DTDs entirely where possible (`disallow-doctype-decl` class features); otherwise disable external entities/general entities/XInclude and external access in the parser factory — per-library secure settings; validate after hardened parse; update parsers.

**Professional report example.**
> **Title:** XXE in XML import endpoint allows server-side external entity resolution
> **Severity:** High (CWE-611, OWASP A05:2021) · **Asset:** app.example.com
> **Summary:** The import endpoint parses XML with external entities enabled. A document referencing a researcher listener URL caused a server-side fetch (unique token, server UA).
> **Steps:** 1) Baseline valid XML imports. 2) XXE document submitted as test user. 3) Listener logs fetch from application server (attached). No local files were accessed.
> **Impact:** Server-side entity resolution → SSRF/file-read potential depending on parser capabilities.
> **Remediation:** Forbid DTDs/external entities in parser configuration; re-test with canary documents.

---

### Insecure Deserialization

**Technical explanation.** The app deserializes attacker-controlled serialized data (Java serialized objects, Python pickle, PHP `unserialize`, .NET BinaryFormatter, Ruby Marshal, Node `node-serialize`, JWT-adjacent `pickle` cookies) with object types/behaviors the attacker chooses. Depending on stack, this ranges from logic abuse (choosing any object type/state) to gadget-chain RCE. Modern frameworks increasingly use signed/typed serialization (JSON with schemas) — unsafe formats are the finding.

**Root cause.** Deserialization of untrusted data with powerful formats and no integrity protection (authentication/signature) or type restrictions (CWE-502, OWASP A08:2021).

**Common vulnerable patterns.**
- `pickle.loads(cookie)` / `unserialize(base64_cookie)` / Java `ObjectInputStream.readObject()` on request data (cookies, hidden fields, API bodies).
- Signed-looking blobs whose signature is absent/validatable-offline (see JWT file conventions).
- Gadget-rich classpaths (Java commons-collections era, .NET ysoserial — mentioned as classes, not run here).

**Where to look for it.** Cookies/session blobs, `data`/`state`/`payload` parameters, cache/object parameters, message queues fed by web input, mobile API bodies, `remember-me` style tokens (Java RME classics).

**Reconnaissance indicators.**
- Opaque base64/hex blobs in cookies/fields that change deterministically with inputs.
- Magic bytes when decoded (Java `AC ED`, pickle `\x80`, PHP `O:` patterns, .NET `AAEAAAD...` base64).
- Server errors mentioning deserialization/class names.

**Detection methodology.**
1. Decode blobs (your own session data only) and identify format by magic/schema. Re-encode tampered *benign* variants (e.g., change a string field you own) to test integrity: if the server accepts unsigned modifications to your own session/state fields, integrity is absent.
2. Type-confusion probes with harmless marker objects only in lab/authorized contexts: e.g., for pickle-class formats, *observation-only* identification via structure; executing proof objects (even `echo marker` gadgets) only in programs that explicitly permit deserialization RCE proof with harmless canary commands — otherwise prove untrusted deserialization + integrity absence and stop.
3. Error differential: malformed blob → parser errors vs application errors (format confirmation on your own data).

**Safe testing methodology.** This class has the widest proof-safety spread. Production default: identify format, prove missing integrity/type restriction on *your own* data (tamper own harmless field), cite dangerous format + reachable sink. Do NOT fire gadget chains at production (even "harmless" ones execute code server-side and are commonly banned/out-of-scope; they are also unreliable). RCE claims require program-authorized lab/sandbox proof. Never deserialize blobs you harvested from other users.

**HTTP examples.**

```http
GET /api/me HTTP/1.1
Host: app.example.com
Cookie: session=<own-base64-blob>
```

Decoded own blob (illustrative pickle shape — your data only):

```text
\x80\x04\x95... user_id=1001, role="user" ...  (tamper role field → server rejects if signed; accepts-if-unsigned proves integrity flaw on own session)
```

Safe production proof: modify own copy's harmless field, observe acceptance/rejection.

**Relevant parameters and endpoints.** Session/remember cookies, `data`/`state`/`payload`/`token` fields, API bodies accepting serialized objects, MQ-backed features.

**Authentication and authorization considerations.** Integrity-absent blobs often *are* the auth mechanism (role/user_id inside) → authentication bypass class. But prove tamper on own account only and state impact conditionally unless program permits escalation proof on own accounts (role flip on own account is a clean, likely-permitted proof where the tampered field is yours to observe — still confirm program rules).

**Common false positives.**
- Blob is signed (HMAC) and verified before deserialize — tamper rejected.
- JSON+schema with strict types (no polymorphic object instantiation).
- Format identified wrongly (encrypted opaque blob — no deserialization sink).

**Validation procedure.**
1. Identify format from own sample (magic bytes/structure). 2. Tamper own harmless field → acceptance shows missing integrity. 3) Dangerous sink cited (code if available, else format+framework evidence). No gadget execution in production default.

**Security impact.** Ranges from authz bypass (attacker-chosen state) to RCE (gadget chains on vulnerable classpaths).

**Severity assessment.** Critical when RCE demonstrated in authorized lab or integrity-absent auth blobs proven on own account (auth bypass). High for untrusted dangerous-format deserialization reachable, impact assessed. Do not claim RCE from format alone in production reports.

**Remediation.** Never deserialize untrusted data with native object formats; use JSON/data-only schemas; if serialization is unavoidable, HMAC-sign and verify *before* parsing, allowlist types, patch gadget classpaths, isolate parsers.

**Professional report example.**
> **Title:** Untrusted Python pickle deserialization of session cookie without integrity check
> **Severity:** High (CWE-502, OWASP A08:2021) — Critical impact assessed · **Asset:** app.example.com
> **Summary:** The session cookie decodes as a Python pickle (magic `\x80\x04`) containing user_id/role. Modifying the researcher's own copy (role field) was accepted without integrity errors, showing the server deserializes client-supplied pickles.
> **Steps:** 1) Decode own session blob (structure attached, secrets redacted). 2) Tamper own harmless field, re-encode → server accepts session (own account only). 3) No gadget payloads were sent (production rules); pickle sink + missing integrity demonstrated.
> **Impact:** Attacker-controlled object deserialization; RCE potential with gadget chains on the server classpath.
> **Remediation:** Replace pickle with signed JSON (verify HMAC before parse) or server-side sessions; allowlist types.

---

### File Inclusion via Parameter/Upload Naming

**Technical explanation.** Inclusion risk flows not from an `include()` call the user controls directly, but from naming: upload filenames, extracted archive entries, template/theme names, or document titles that later become paths in include/render/open operations. The attacker controls a *name* that becomes a *path*.

**Root cause.** Unsanitized filenames flowing into filesystem/include APIs later (CWE-22 / CWE-434 / CWE-98, OWASP A01:2021). The sink is downstream — stored traversal.

**Common vulnerable patterns.**
- Upload `filename="../../x"` preserved to disk then included/rendered.
- Archive member names extracted then served/included (Zip Slip, above).
- "Template name"/"theme name" from uploads used in include/render paths.
- Export filenames (user-controlled report names) written then fetched by another endpoint.

**Where to look for it.** Upload+preview pipelines, theme/plugin installers, document converters, report/exports with custom names, avatar processing chains.

**Reconnaissance indicators.**
- Filenames preserved in stored URLs/paths; processing pipelines (thumbnail/preview) fetch by stored name.
- Errors revealing stored paths.

**Detection methodology.**
1. Map the pipeline: upload → storage name → processing/serving path (from URLs/errors).
2. Submit canary uploads whose names carry traversal segments aimed at *your own test locations* (e.g., drop/read own canary in sibling test dir), plus encoding/case/backslash variants per stack.
3. Observe where content lands/is readable (own account views).

**Safe testing methodology.** Canary names/files in your own account space only. Same read/write limits as Path Traversal. Overwrite proofs only against your own canary files (never app files).

**HTTP examples.**

```http
POST /api/import-zip HTTP/1.1
Host: app.example.com
Authorization: Bearer <own-token>
Content-Type: multipart/form-data; boundary=----boundary

------boundary
Content-Disposition: form-data; name="file"; filename="canary.zip"
Content-Type: application/zip

<zip bytes: entry "../canary-dropped.txt" with CANARY content>
------boundary--
```

Result: canary file appears outside the extraction directory in the researcher's test space (own-account listing/screenshot).

Upload-name variant: `filename="notes/../../canary-name.txt"` observed at escaped location.

**Relevant parameters and endpoints.** Multipart `filename`, archive member names, custom report/template names; import/extract/preview endpoints.

**Authentication and authorization considerations.** Downstream sinks may run under a different role/service (worker) — note the privilege of the processing step.

**Common false positives.**
- Stored names randomized on ingest (original name kept only as display metadata) — name attacks neutralized.
- Extraction/serving validates containment per entry (safe archivers).
- Names displayed but never used as paths (ID-based storage).

**Validation procedure.**
1. Baseline normal upload/extraction places files inside intended dir.
2. Crafted name places canary outside (own space) / content rendered from escaped location.
3. Control: normal name behaves normally; invalid names rejected after fix-pattern (for current report, show vulnerable behavior).

**Security impact.** File write/read outside intended dirs → disclosure, overwrite, include/RCE chains (assessed unless demonstrated by canary).

**Severity assessment.** High when canary escape demonstrated; scale stated impact to evidence (read vs write vs include).

**Remediation.** Randomize stored filenames (IDs + mapped extensions); decode-then-canonicalize and containment-check *every* name at write/include time; safe archive extraction; never reuse client names as paths.

**Professional report example.**
> **Title:** Zip-slip in archive import writes files outside extraction directory
> **Severity:** High (CWE-22, OWASP A01:2021) · **Asset:** app.example.com
> **Summary:** Archive import extracts member names without containment validation. A canary zip (entry `../canary-dropped.txt`) placed the canary file outside the import directory in the researcher's test space.
> **Steps:** 1) Baseline zip extracts normally. 2) Crafted zip imported as test user. 3) Canary observed outside extraction dir (own listing attached); cleaned up.
> **Impact:** Attacker-named files written outside intended directory; overwrite/include chains possible where paths are sensitive.
> **Remediation:** Validate/canonicalize each entry; reject escaping names; extract to isolated dir with per-entry containment check.