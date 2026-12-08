# Example Report — SSRF (Blind, Listener-Proven; Metadata Assessed)

A complete, submission-shaped report using fictional assets. Demonstrates the program-safe proof standard from references/ssrf.md: external listener callback proves the primitive; internal/metadata impact is assessed conditionally — never exercised against real targets.

---

**Title:** Server-side request forgery in webhook delivery — arbitrary URLs fetched from application servers

**Severity:** High assessed (per program definition "SSRF primitive demonstrated; internal reach evaluated by architecture") — blind primitive demonstrated; cloud-metadata impact assessed, not demonstrated (no metadata requests made)

**CWE / OWASP:** CWE-918 · OWASP A10:2021

**Asset:** app.example.com — webhook configuration/delivery (`POST /api/webhooks`, test-event delivery)

## Summary

Registered webhook URLs are fetched server-side at delivery time with no destination restrictions (scheme/host/port allowlist, private-range blocking, or redirect re-validation). Deliveries reached a researcher-controlled listener from the application's servers, proving an attacker who can configure a webhook (any authenticated workspace user in a test tenant) can make the server issue requests to arbitrary URLs.

## Affected Components

- `POST /api/webhooks` (register URL) + test-event delivery (`POST /api/webhooks/{id}/test`)
- Parameters: `url`, `events`
- Execution context: application webhook workers (cloud-hosted per [program architecture disclosure])
- Test environment: researcher's own test workspace/account; listener on researcher's own domain. No internal, localhost, or metadata targets were requested.

## Steps to Reproduce

1. As test user, register webhook: `{"url":"https://listener.canary.example.test/hook-ssrf-0142","events":["order.created"]}`.
2. Trigger a test event (or create a test order).
3. Listener logs `POST /hook-ssrf-0142` from the application server's egress IP with the app's webhook User-Agent and the delivery payload (unique path token correlates to this registration).
4. Control: register a second URL with a different token (`hook-ssrf-0143`) — only that path is hit on its delivery; a registered-but-never-triggered URL receives nothing (proves delivery-time fetch, not browser validation).

## Evidence

```http
POST /api/webhooks HTTP/1.1
Host: app.example.com
Authorization: Bearer <test-account-token-redacted>
Content-Type: application/json

{"url":"https://listener.canary.example.test/hook-ssrf-0142","events":["order.created"]}
```

```http
HTTP/1.1 201 Created
{"id":"wh_test_882","url":"https://listener.canary.example.test/hook-ssrf-0142"}
```

Listener log (researcher's infrastructure):

```http
POST /hook-ssrf-0142 HTTP/1.1
Host: listener.canary.example.test
User-Agent: ExampleApp-Webhook/2.4
Content-Type: application/json
... (test delivery payload, canary order) ...
Source: <application egress IP> · Time: <UTC, ~40s after test-event trigger>
```

**Control test:** The same registration with a syntactically invalid URL is rejected (`400`), and no delivery occurs for un-triggered webhooks. A browser-side fetch was ruled out: the callback's source/User-Agent is the server's, and it occurred with the researcher's browser closed.

## Impact

**Demonstrated:** Authenticated low-privilege users can cause application servers to issue HTTP requests to arbitrary external URLs (blind — response bodies are not returned to the registrant).

**Assessed (not demonstrated):** Per [architecture disclosure], webhook workers run inside the application VPC where [internal services/metadata route context]. If workers can reach link-local metadata or VPC-internal HTTP services, blind SSRF may reach them (e.g., GET-triggered internal actions). Per program safe-testing rules and ssrf.md discipline, no internal or metadata endpoints were requested; reachability of those hops is assessed from architecture, not proven.

**Severity factors:** Authenticated workspace user required (PR:L) · no victim interaction · server-side request authority with VPC network position · no destination controls observed (arbitrary host/scheme https tested; redirects followed to researcher hosts) · metadata/internal hops conditional.

## Root Cause

Delivery workers fetch the stored URL as-is: no host/scheme allowlist, no resolved-IP private-range checks, no redirect re-validation, and workers share the application's network trust zone.

## Remediation

- Validate destinations at registration *and* delivery: https-only (or explicit schemes), public-IP resolution checks at connect time (block private/link-local/reserved ranges), re-validate every redirect hop.
- Run webhook workers with egress restrictions (allowlisted egress or no route to metadata/internal ranges); least-privilege network identity.
- Sign deliveries (HMAC) so receivers can authenticate; integrity-monitor destination changes.

## Cleanup / Notes for Triage

Listener domain and registration are the researcher's; test webhook can be deleted (left registered for verification until triage confirms). No internal hosts, metadata endpoints, or third-party URLs were requested at any point — the full target list was the two canary listener URLs above. Researcher can provide listener logs with timestamps for correlation.
