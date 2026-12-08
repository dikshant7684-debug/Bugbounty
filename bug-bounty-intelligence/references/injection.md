# Injection Vulnerabilities

Injection occurs when untrusted data is sent to an interpreter as part of a command or query. The
interpreter executes unintended commands or accesses unauthorized data. This file covers SQLi, NoSQLi,
command injection, LDAP, XPath, SSTI, CRLF/header injection, and expression language injection.

## Contents

- [SQL Injection](#sql-injection)
- [Blind SQL Injection](#blind-sql-injection)
- [NoSQL Injection](#nosql-injection)
- [Command Injection](#command-injection)
- [LDAP Injection](#ldap-injection)
- [XPath Injection](#xpath-injection)
- [SSTI](#ssti-server-side-template-injection)
- [CRLF Injection](#crlf-injection)
- [HTTP Header Injection](#http-header-injection)
- [Expression Language Injection](#expression-language-injection)

Related: [file-security.md](file-security.md) for XXE/path traversal/deserialization,
[api-security.md](api-security.md) for server-side parameter pollution,
[../methodologies/web-application-testing.md](../methodologies/web-application-testing.md).

---

### SQL Injection

**Technical explanation.** User-controlled data reaches a SQL query without proper separation of code
and data, letting the attacker alter the query's structure. Results: unauthorized data read, bypass of
authentication, data modification/deletion, and in some cases command execution on the database server.

**Root cause.** String concatenation or interpolation builds SQL from request data instead of using
parameterized queries / prepared statements (CWE-89, OWASP A03:2021).

**Common vulnerable patterns.**
- Login: `SELECT * FROM users WHERE username = '"+user+"' AND password = '"+pass+"'`
- Search: `... WHERE name LIKE '%"+q+"%'`
- Integer ID not cast: `WHERE id = ` + id
- ORDER BY / LIMIT with user input
- Second-order: stored input later executed in a query
- Error-based, union-based, stacked queries (where supported)

**Where to look for it.** Login, search, filter, sort, export, any endpoint reflecting user input in a
database query, and endpoints whose responses change based on database contents.

**Reconnaissance indicators.**
- Database errors (SQL syntax errors) reflected in responses.
- Responses differ when a single quote `'` is injected.
- Numeric parameters behave differently with `1` vs `1=1` / `1 AND 1=1`.
- Time delays with `sleep` payloads (blind).

**Detection methodology.**
1. Submit `'` and `"`, then `1' OR '1'='1` and `1' AND '1'='0` (or numeric equivalents).
2. Compare response status, body, and errors between true/false conditions.
3. For union-based, probe column count with `ORDER BY N` and `UNION SELECT`.
4. For blind, use boolean conditions and minimal time delays.
5. Confirm the database is actually interpreting (not just echoing) by observing logic changes.

**Safe testing methodology.** Use boolean logic (`1=1` vs `1=0`) and small, controlled delays
(`SLEEP(1)`/`WAITFOR DELAY '0:0:1'`). Never dump real tables, never `DROP`, never `UPDATE` production
data. Test on your own records only. Payloads below are illustrative test payloads.

**HTTP examples.**

```http
GET /api/products?id=10 HTTP/1.1
Host: shop.example.com
```

True condition:

```http
GET /api/products?id=10' OR '1'='1
```

```http
HTTP/1.1 200 OK
[...all products...]  # more rows than id=10 alone
```

False condition:

```http
GET /api/products?id=10' AND '1'='0
```

```http
HTTP/1.1 200 OK
[]  # empty
```

Different results prove the input changes query logic.

**Relevant parameters and endpoints.** `id`, `q`, `search`, `filter`, `sort`, `order`, `username`,
`password`, `product_id`, `order_id`; `/search`, `/product/{id}`, `/login`, `/filter`.

**Authentication and authorization considerations.** Often exploitable pre-authentication (login,
search). Auth does not prevent SQLi — the flaw is in query construction. Chain with auth bypass for
bigger impact, but SQLi alone reading other users' data is already severe.

**Common false positives.**
- WAF blocks `'` and returns a generic 403/406 (not SQLi — a block).
- Application sanitizes by removing quotes but logic unchanged.
- Error page from the framework, not the database.
- `1=1` and `1=0` both return the same because results are cached or paginated identically.

**Validation procedure.**
1. Show `1' AND '1'='1` returns data and `1' AND '1'='0` returns none (or differs).
2. Show a harmless data read limited to your own test record.
3. Confirm reproducibility across multiple requests.
4. Never extract production data.

**Security impact.** Confidentiality breach (read any table), integrity (modify/delete), sometimes
authentication bypass and RCE.

**Severity assessment.** High to Critical. Read-only on public data = Medium; other users' PII/payment
data = Critical.

**Remediation.** Use parameterized queries / prepared statements everywhere. Never concatenate request
data into SQL. Validate types (cast integers). Principle of least privilege for the DB user.

```python
# Good
cur.execute("SELECT * FROM products WHERE id = %s", (product_id,))
```

**Professional report example.**
> **Title:** SQL injection on product search allows unauthorized data read
> **Severity:** Critical · CWE-89 · OWASP A03:2021
> **Asset:** shop.example.com
> **Description:** The `id` parameter is concatenated into a SQL query; `OR '1'='1` returns all
> products.
> **Impact:** Full database read; potential authentication bypass.
> **Fix:** Use prepared statements with bound parameters.

---

### Blind SQL Injection

**Technical explanation.** The application does not return query results or database errors directly,
but behavior differs based on whether an injected condition is true or false (boolean-based) or based
on time delay (time-based). The attacker extracts data one bit/character at a time.

**Root cause.** Same as SQLi — unsanitized interpolation into SQL — but responses are generic
(success/failure or timing only).

**Common vulnerable patterns.**
- Boolean: `id=1 AND SUBSTRING(password,1,1)='a'` changes response length/status.
- Time-based: `id=1 AND SLEEP(5)` delays response when true.
- Second-order blind where the effect appears in a later request.

**Where to look for it.** Generic 200/404 responses, login forms, any input reaching SQL without
visible output.

**Reconnaissance indicators.**
- `'` produces a generic error or behavior change.
- True vs false conditions produce measurably different responses.
- Time delays with sleep payloads.

**Detection methodology.**
1. Test `1' AND '1'='1` vs `1' AND '1'='0`; look for any consistent difference (status, length,
   timing).
2. Test time-based: `1' AND SLEEP(2)-- ` vs `1' AND SLEEP(0)-- `; compare response times (median of
   several requests to account for jitter).
3. Automate only with authorization and low request rates; one character at a time is enough to
   demonstrate.

**Safe testing methodology.** Use boolean tests and 1-2 second maximum delays. Never extract real
data; demonstrate on your own test record or show the timing difference only. Heavy automated blind
extraction can be denial-of-service — avoid.

**HTTP examples.**

```http
GET /api/user?id=1' AND '1'='1 HTTP/1.1
Host: app.example.com
```

vs

```http
GET /api/user?id=1' AND '1'='0 HTTP/1.1
```

Consistent difference (e.g. `Welcome back` vs `Not found`, or a 200ms vs 1200ms response) indicates
blind SQLi.

**Relevant parameters and endpoints.** Same as SQLi; anywhere input reaches SQL without visible output.

**Authentication and authorization considerations.** Same as SQLi; often pre-auth.

**Common false positives.**
- Network jitter mistaken for time-based SQLi — require multiple samples and a clear delta.
- WAF sleep detection blocking the request (that's a WAF, not SQLi).
- `1=1`/`1=0` both 200 because the query always returns the same page.

**Validation procedure.**
1. Demonstrate a reliable true/false difference or timing delta.
2. Show it on your own test record only.
3. Confirm with repeated requests to rule out noise.

**Security impact.** Same as SQLi but slower to exploit; still full read potential.

**Severity assessment.** High to Critical depending on data reachable.

**Remediation.** Same as SQLi: parameterized queries, input validation, least-privilege DB user, and
generic error handling.

**Professional report example.**
> **Title:** Blind SQL injection via time delay on `/api/user`
> **Severity:** High · CWE-89 · OWASP A03:2021
> **Asset:** app.example.com
> **Description:** `SLEEP(2)` conditionally delays the response, proving query control without visible
> output.
> **Impact:** Blind data extraction of any table row.

---

### NoSQL Injection

**Technical explanation.** NoSQL databases (MongoDB, CouchDB, Firebase, etc.) queried with
operator-rich JSON/JavaScript. User input inserted into query objects lets attackers inject query
operators (`$ne`, `$regex`, `$where`, `$gt`) and bypass authentication or read data.

**Root cause.** Request data merged directly into NoSQL query objects without type/scope validation
(CWE-943, OWASP A03:2021).

**Common vulnerable patterns.**
- PHP/Node: `db.users.find({username: req.body.username, password: req.body.password})` where body is
  `{"username": {"$ne": null}, "password": {"$ne": null}}` → matches any user.
- `$where: "this.password == '"+pass+"'"` → JavaScript injection.
- `$regex` for blind extraction.
- Express `req.body` spread into `findOne`.

**Where to look for it.** Login, registration, search, API endpoints backed by MongoDB/document stores,
mobile backends using Parse/Firebase.

**Reconnaissance indicators.**
- JSON bodies accepted at login/search.
- Responses differ with JSON operators vs strings.
- Stack traces mentioning Mongo/NoSQL.

**Detection methodology.**
1. Send JSON `{"$ne": null}` for username/password; observe login success without credentials.
2. Send `{"$regex": ".*"}` in search; observe broad results.
3. Test `$where` JavaScript injection with harmless arithmetic.
4. Compare with string input (control).

**Safe testing methodology.** Use `{"$ne": null}` style operators to prove bypass without extracting
other users' data. Do not run arbitrary `$where` JS against production beyond harmless constants.

**HTTP examples.**

```http
POST /api/login HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"username":{"$ne":null},"password":{"$ne":null}}
```

```http
HTTP/1.1 200 OK
{"token":"...","user":"first_user_in_collection"}
```

**Relevant parameters and endpoints.** JSON body fields `username`, `password`, `email`, `q`,
`filter`; `/login`, `/search`, `/users`.

**Authentication and authorization considerations.** Frequently pre-auth login bypass; high impact.

**Common false positives.**
- Application casts inputs to strings before querying.
- Schema validation rejects non-string fields.
- `$ne` login succeeds because the first user is a test/admin you already know about — confirm you
  did not supply credentials matching any real user.

**Validation procedure.**
1. Show operator-based login success without a valid password.
2. Confirm the returned account is not one you supplied credentials for.
3. Repeat to rule out coincidence.

**Security impact.** Authentication bypass, unauthorized data read, JavaScript execution (`$where`).

**Severity assessment.** Critical for login bypass; High for data read.

**Remediation.** Cast/sanitize inputs to expected types; whitelist allowed fields/operators; avoid
`$where`; use ODMs with strict schemas; never merge raw request bodies into queries.

**Professional report example.**
> **Title:** NoSQL injection bypasses login via `$ne` operator
> **Severity:** Critical · CWE-943 · OWASP A03:2021
> **Asset:** api.example.com
> **Description:** JSON body `{"$ne":null}` for username/password authenticates without a password.
> **Fix:** Cast inputs to strings; reject unexpected types.

---

### Command Injection

**Technical explanation.** User input reaches a shell command (system(), exec(), Runtime.exec(),
child_process) without sanitization, letting the attacker execute arbitrary OS commands with the
application's privileges.

**Root cause.** Unsanitized concatenation into shell command strings (CWE-78, OWASP A03:2021).

**Common vulnerable patterns.**
- Ping/lookup tools: `ping -c 1 ` + host
- File upload processors: `convert ` + filename
- Image/PDF processing with user-supplied filenames.
- Shell metacharacters: `;`, `&&`, `|`, `` ` ` ``, `$( )`, newline.

**Where to look for it.** Network tools (ping, DNS lookup, WHOIS), file converters, image processors,
log viewers, backup/export tools, any feature taking a hostname, filename, or IP.

**Reconnaissance indicators.**
- Features accepting hostnames, IPs, or filenames.
- Error messages revealing command execution (`sh:`, `bash:`, `not found`).
- Response timing changes with `sleep` payloads.

**Detection methodology.**
1. Test payloads: `; id`, `|| id`, `$(id)`, `` `id` ``, `| whoami`.
2. Test time-based: `; sleep 2` (small delay).
3. Compare against a benign value (`example.com`).
4. Observe command output in response or side effects.

**Safe testing methodology.** Use harmless commands only: `id`, `whoami`, `hostname`, `sleep 1`/`2`.
Never `curl|sh`, `rm`, `wget` external payloads, reverse shells, or anything touching real systems.
Use out-of-band (OOB) to a domain you control only if the program allows callbacks.

**HTTP examples.**

```http
POST /api/lookup HTTP/1.1
Host: tools.example.com
Content-Type: application/json

{"host":"8.8.8.8; id"}
```

```http
HTTP/1.1 200 OK
{"output":"PING 8.8.8.8 ...\nuid=0(root) gid=0(root)..."}
```

**Relevant parameters and endpoints.** `host`, `ip`, `domain`, `filename`, `url`, `target`, `cmd`;
`/ping`, `/lookup`, `/convert`, `/export`.

**Authentication and authorization considerations.** Command injection often runs as the app's OS user;
privilege depends on that. Post-auth features are common.

**Common false positives.**
- WAF blocks metacharacters (403) — not injection, a block.
- Input sanitized by stripping `;`/`|`.
- Output shown is from the legitimate command, not injected.

**Validation procedure.**
1. Show harmless command output (`id`, `hostname`) reflected in response.
2. Control: benign input works; injected input changes behavior.
3. Confirm reproducibility; stop at one harmless command.

**Security impact.** OS command execution with app privileges → file read/write, pivot, full host
compromise.

**Severity assessment.** Critical (RCE).

**Remediation.** Avoid shell execution; use safe APIs (child_process with args array, not shell=true);
validate input strictly (allowlist hosts/IPs); run with least privilege; never concatenate input into
shell strings.

```javascript
// Good
spawn('ping', ['-c', '1', host], { shell: false })
```

**Professional report example.**
> **Title:** Command injection via `host` parameter on ping tool
> **Severity:** Critical · CWE-78 · OWASP A03:2021
> **Asset:** tools.example.com
> **Description:** `host=8.8.8.8; id` executes `id` on the server; output reflected.
> **Fix:** Do not invoke a shell; pass arguments as an array.

---

### LDAP Injection

**Technical explanation.** User input inserted into LDAP search filters without escaping, letting the
attacker alter the filter to bypass authentication, enumerate directory entries, or escalate privileges.

**Root cause.** Unsanitized interpolation into LDAP filters (CWE-90, OWASP A03:2021).

**Common vulnerable patterns.**
- `(&(user="+user+")(password="+pass+"))` → `*)(|(password=*))(*)
- `*` wildcard enumeration.
- Attribute injection to return all attributes.

**Where to look for it.** Directory-login, single sign-on bridges, address books, VPN/SSL VPN portals.

**Reconnaissance indicators.**
- LDAP errors or directory behavior changes with `*`, `)`, `(`, `|`.
- Login works with wildcard input.

**Detection methodology.**
1. Inject `*)(|(uid=*))(*)` variants.
2. Test authentication bypass: `admin)(&)(` or `*)(|(password=*))`.
3. Observe directory responses vs control.

**Safe testing methodology.** Use harmless filter metacharacters; do not enumerate real directory
entries beyond demonstrating the bypass on your own test entry.

**HTTP examples.**

```http
POST /ldap/login HTTP/1.1
Host: dir.example.com
Content-Type: application/x-www-form-urlencoded

user=*)(|(password=*))(*)&pass=x
```

**Relevant parameters and endpoints.** `user`, `username`, `password`, `filter`, `dn`; `/ldap/*`,
`/directory/*`, SSO bridges.

**Authentication and authorization considerations.** Often pre-auth; bypass gives directory access.

**Common false positives.**
- LDAP library escapes input automatically.
- Input rejected by schema validation.

**Validation procedure.**
1. Show wildcard/injected filter authenticates or returns data.
2. Control: valid credentials work; garbage rejected consistently.

**Security impact.** Authentication bypass, directory enumeration, attribute disclosure.

**Severity assessment.** High to Critical.

**Remediation.** Escape LDAP special characters (`*`, `(`, `)`, `\`, NUL); use parameterized LDAP
queries; validate input.

**Professional report example.**
> **Title:** LDAP injection bypasses directory authentication
> **Severity:** High · CWE-90 · OWASP A03:2021
> **Asset:** dir.example.com
> **Description:** `user=*)(|(password=*))(*)` authenticates without a valid password.

---

### XPath Injection

**Technical explanation.** User input inserted into XPath 1.0 expressions for XML querying, letting the
attacker bypass authentication or extract XML document contents.

**Root cause.** Unsanitized interpolation into XPath expressions (CWE-643, OWASP A03:2021).

**Common vulnerable patterns.**
- `//user[login='"+user+"' and password='"+pass+"']` → `' or '1'='1`
- `'` breaking out of string context.
- Boolean blind extraction of XML nodes.

**Where to look for it.** XML-config-driven auth, XPath-based search, config files queried at runtime.

**Reconnaissance indicators.**
- XML/XPath errors; behavior change with `'`, `]`, ` or `.
- Authentication bypass with `or '1'='1`.

**Detection methodology.**
1. Inject `' or '1'='1` into login fields.
2. Test `1` vs `0` boolean conditions.
3. Extract XML structure blindly if needed (minimal, own data).

**Safe testing methodology.** Boolean conditions only; no extraction of production XML.

**HTTP examples.**

```http
POST /xpath/login HTTP/1.1
Host: app.example.com
Content-Type: application/x-www-form-urlencoded

user=x' or '1'='1&pass=x
```

**Relevant parameters and endpoints.** `user`, `pass`, `query`, `xpath`; `/xml/login`, `/xpath/*`.

**Authentication and authorization considerations.** Often pre-auth login bypass.

**Common false positives.**
- Input rejected by XML parser before XPath.
- `' or '1'='1` treated as literal username (no match — correct behavior).

**Validation procedure.**
1. Show bypass with `or '1'='1`.
2. Control: valid credentials accepted, invalid rejected consistently.

**Security impact.** Authentication bypass, XML document extraction.

**Severity assessment.** High.

**Remediation.** Parameterized XPath (XQuery variables), escape input, validate types.

**Professional report example.**
> **Title:** XPath injection bypasses XML-based authentication
> **Severity:** High · CWE-643 · OWASP A03:2021
> **Asset:** app.example.com
> **Description:** Login field `user=x' or '1'='1` bypasses the XPath password check.

---

### SSTI (Server-Side Template Injection)

**Technical explanation.** User input is embedded into a server-side template and executed by the
template engine (Jinja2, Twig, Freemarker, Velocity, ERB, Handlebars, etc.), leading to remote code
execution or data exfiltration.

**Root cause.** User input rendered as template syntax instead of plain text (CWE-94, CWE-78, OWASP
A03:2021).

**Common vulnerable patterns.**
- `render_template_string(user_input)` in Flask/Jinja2.
- Twig: `{{ user_input }}` rendered server-side.
- Freemarker/Velocity: `${...}` evaluated.
- ERB: `<%= user_input %>` in Rails views.
- Email templates, error pages, PDF generators, markdown renderers.

**Where to look for it.** User-controlled fields reflected in pages/emails/PDFs: usernames, error
messages, invoice fields, template preview, markdown input.

**Reconnaissance indicators.**
- `{{7*7}}` returns `49`.
- `${7*7}` returns `49`.
- `<%= 7*7 %>` returns `49`.
- Template syntax errors when injecting `{{`, `${`, `<%`.

**Detection methodology.**
1. Inject `{{7*7}}` (Jinja2/Twig), `${7*7}` (Freemarker/Velocity), `<%= 7*7 %>` (ERB).
2. Compare with control `7*7` (literal).
3. If `49` returned, identify the engine via polyglot/error probes.
4. Confirm code execution only if authorized; typically stop at arithmetic proof.

**Safe testing methodology.** Arithmetic polyglots only (`{{7*7}}`, `${7*7}`). Never execute
`id`, `whoami`, file reads, or reverse shells unless explicitly authorized and on test systems. Keep
proof minimal.

**HTTP examples.**

```http
POST /api/preview HTTP/1.1
Host: app.example.com
Content-Type: application/json

{"name":"{{7*7}}"}
```

```http
HTTP/1.1 200 OK
{"result":"Hello 49"}
```

**Relevant parameters and endpoints.** `name`, `template`, `message`, `subject`, `body`;
`/preview`, `/template`, `/email`, `/render`, error pages.

**Authentication and authorization considerations.** Often pre-auth or post-auth depending on feature;
RCE impact runs as the app server user.

**Common false positives.**
- Template engine escapes output (`{{7*7}}` rendered literally).
- Frontend JS evaluates `{{...}}` (client-side, not SSTI).
- `{{7*7}}` returns `49` because a WAF/app echoes math — verify it is server-side template execution.

**Validation procedure.**
1. Show arithmetic payload evaluated server-side.
2. Show literal `7*7` not evaluated.
3. Identify engine if possible via error/probe; stop at proof of evaluation.

**Security impact.** RCE, full server compromise, data exfiltration.

**Severity assessment.** Critical (RCE).

**Remediation.** Never render user input as templates; pass data as context variables; use
logic-less template engines; sandbox template execution if unavoidable.

```python
# Good
render_template('page.html', name=user_name)  # user_name is context, not template source
```

**Professional report example.**
> **Title:** SSTI via `{{7*7}}` in name field → template execution
> **Severity:** Critical · CWE-94 · OWASP A03:2021
> **Asset:** app.example.com
> **Description:** `name={{7*7}}` returns `49`, proving server-side template execution.
> **Fix:** Pass user input as template context, not template source.

---

### CRLF Injection

**Technical explanation.** Carriage return (`\r`) and line feed (`\n`) characters in user input are
passed to HTTP headers or response splitting, letting the attacker inject arbitrary headers, set
cookies, or split the response.

**Root cause.** Unsanitized input written into HTTP response headers (Location, Set-Cookie,
Content-Type) or written to log streams (CWE-93, OWASP A04:2021-related).

**Common vulnerable patterns.**
- Redirect: `Location: /page?next=` + user input with `%0d%0a`.
- Set-Cookie echoing user input.
- Log forging: user input written to logs with CRLF to fake log entries.

**Where to look for it.** Open redirect parameters, header reflection, logging endpoints, error pages
reflecting input in headers.

**Reconnaissance indicators.**
- User input reflected in `Location` or `Set-Cookie` headers.
- `%0d%0a` or `\r\n` accepted in input.

**Detection methodology.**
1. Inject `%0d%0a` (URL-encoded CRLF) into header-bound parameters.
2. Observe whether extra headers or a split response appear.
3. Test with `Set-Cookie` injection: inject a cookie for your own test domain.

**Safe testing methodology.** Inject headers only for domains you control; never set cookies on
real users; demonstrate splitting on your own session.

**HTTP examples.**

```http
GET /redirect?next=/home%0d%0aSet-Cookie: injected=1 HTTP/1.1
Host: app.example.com
```

Response may include:

```http
HTTP/1.1 302 Found
Location: /home
Set-Cookie: injected=1
Set-Cookie: session=...
```

**Relevant parameters and endpoints.** `next`, `return`, `redirect`, `url`, `lang`, `theme`;
`/redirect`, `/logout`, `/switch-lang`.

**Authentication and authorization considerations.** Header injection can set auth cookies or redirect
users; impact depends on header control.

**Common false positives.**
- `%0d%0a` stripped or encoded by the framework/WAF.
- Header reflection that does not actually add/split headers.
- CRLF in body only (not header injection).

**Validation procedure.**
1. Show injected header appears in the response.
2. Show control (no payload) lacks it.
3. Keep proof to your own session/domain.

**Security impact.** Response splitting, cookie setting, XSS via split, cache poisoning, log forging.

**Severity assessment.** Medium to High depending on header control and chaining.

**Remediation.** Strip/encode CR and LF in header values; use framework redirect helpers that sanitize;
never write user input to headers unvalidated.

**Professional report example.**
> **Title:** CRLF injection via `next` parameter injects Set-Cookie header
> **Severity:** Medium · CWE-93 · OWASP A04:2021
> **Asset:** app.example.com
> **Description:** `%0d%0aSet-Cookie:injected=1` in `next` adds an attacker-controlled cookie.

---

### HTTP Header Injection

**Technical explanation.** Closely related to CRLF injection: user-controlled data is reflected into
HTTP response headers without sanitization, enabling header injection, response splitting, or cache
poisoning.

**Root cause.** Response headers built from request data without validation/escaping (CWE-113, CWE-93,
OWASP A04:2021).

**Common vulnerable patterns.**
- `Location:` header from `next` parameter.
- `Set-Cookie` from user input.
- `Content-Type`/`X-` headers reflecting input.
- Header-based routing or CSP reflection.

**Where to look for it.** Redirects, language/theme switches, anti-CSRF token reflection, custom
headers echoing input.

**Reconnaissance indicators.**
- Any response header containing user input.
- `Location` header built from a parameter.

**Detection methodology.**
1. Inject test strings into header-bound parameters.
2. Check response headers for the injected value.
3. Combine with CRLF (`%0d%0a`) if header injection allows splitting.

**Safe testing methodology.** Inject into your own session/headers; no real-user cookie setting.

**HTTP examples.** See CRLF example above — same mechanics.

**Relevant parameters and endpoints.** `next`, `return_url`, `lang`, `theme`, `X-Forwarded-Host`;
`/redirect`, `/set-lang`.

**Authentication and authorization considerations.** Cookie/header injection can affect auth state.

**Common false positives.**
- Header value is URL-encoded and not interpreted.
- Framework sanitizes header injection automatically.

**Validation procedure.**
1. Show injected value present in a response header.
2. Show control lacks it.
3. Assess whether splitting/cookie control is achievable.

**Security impact.** Response splitting, session fixation via cookie, cache poisoning.

**Severity assessment.** Medium to High.

**Remediation.** Validate/encode header values; use allowlists for redirect targets; never echo raw
input into headers.

**Professional report example.**
> **Title:** HTTP header injection via `lang` parameter reflects input into `Content-Language`
> **Severity:** Medium · CWE-113 · OWASP A04:2021
> **Asset:** app.example.com
> **Description:** `lang=<script>` is reflected into `Content-Language` header.

---

### Expression Language Injection

**Technical explanation.** User input reaches an expression language evaluator (SpEL, OGNL, MVEL, EL)
and is executed server-side, leading to RCE or object access.

**Root cause.** Input evaluated as EL without sandboxing (CWE-94, CWE-78, OWASP A03:2021).

**Common vulnerable patterns.**
- Spring SpEL: `${userInput}` evaluated in view or message.
- OGNL (Struts2): `#param = ...` evaluated.
- MVEL: templates evaluating expressions.
- JSP EL: `${...}` in user-supplied content.

**Where to look for it.** Spring MVC apps, Struts2, MVEL templates, JSP pages with user input in EL
contexts, search/display fields.

**Reconnaissance indicators.**
- `${7*7}` or `#{7*7}` returns `49`.
- Expression syntax errors when injecting `${`, `#{`, `[`, `]`.
- Spring/Struts error pages.

**Detection methodology.**
1. Inject `${7*7}`, `#{7*7}`, `${T(java.lang.Math)}` probes.
2. Observe evaluation vs literal.
3. Identify engine via framework fingerprints (Spring, Struts).

**Safe testing methodology.** Arithmetic probes only (`${7*7}`); no class loading, no `Runtime.getRuntime()`,
no RCE proof unless authorized on test systems.

**HTTP examples.**

```http
GET /search?q=${7*7} HTTP/1.1
Host: app.example.com
```

```http
HTTP/1.1 200 OK
Results for 49
```

**Relevant parameters and endpoints.** `q`, `name`, `message`, `template`, `expression`;
`/search`, `/display`, `/message`.

**Authentication and authorization considerations.** EL injection often pre-auth; RCE as app server user.

**Common false positives.**
- EL disabled or sandboxed; `${7*7}` rendered literally.
- Frontend template engine evaluates (client-side).

**Validation procedure.**
1. Show expression evaluated server-side.
2. Control literal `7*7` not evaluated.

**Security impact.** RCE, object access, data exposure.

**Severity assessment.** Critical.

**Remediation.** Never evaluate user input as EL; use allowlisted expressions; disable EL in user-facing
templates; upgrade vulnerable frameworks (e.g. Struts2).

**Professional report example.**
> **Title:** EL injection via `${7*7}` on search parameter
> **Severity:** Critical · CWE-94 · OWASP A03:2021
> **Asset:** app.example.com
> **Description:** `${7*7}` evaluates to `49`, proving server-side EL execution.
