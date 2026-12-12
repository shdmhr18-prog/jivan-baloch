# NEX PING — External integration intake

This checklist collects the minimum non-secret information needed to implement and verify the VPN seller-panel and payment-gateway adapters on the isolated staging branch.

**Never paste API tokens, passwords, private keys, signing secrets, customer credentials, or live WireGuard configurations into GitHub issues, source files, chat, or this document.** Credentials must be entered as Cloudflare Worker secrets after the adapter has been reviewed. Use provider-issued test credentials only.

## A. VPN seller panel

### Provider identity
- Provider / panel product name:
- Official documentation URL:
- Official API reference URL (if separate):
- Test / sandbox environment available: yes / no
- Support contact or API version:

### API contract (copy documentation links or sanitized examples; remove all secrets)
- API base URL for test environment:
- Authentication method (Bearer token, API key header, OAuth2, etc.):
- Create customer / VPN account endpoint and required fields:
- Assign package / traffic / expiry endpoint:
- Extend or renew endpoint:
- Suspend / disable endpoint:
- Revoke / delete endpoint:
- Retrieve WireGuard configuration endpoint:
- QR code or subscription URL support:
- Usage / traffic counters endpoint and units:
- Device-limit enforcement support:
- Rate limits, pagination, timeout, and retry guidance:
- Webhook support and signature-verification rules, if any:

### Required staging acceptance tests
- Create one test account exactly once for a paid order.
- Retry the same request and prove it does not create a duplicate account.
- Confirm the assigned traffic quota and expiry match the paid plan snapshot.
- Retrieve a valid WireGuard configuration without logging or exposing its private key.
- Extend an existing account without creating a duplicate.
- Suspend and revoke a test account and confirm provider-side state.
- Sync usage counters with documented byte units and reset semantics.
- Exercise provider timeout, rate limit, invalid response, and authentication failure; orders must not be marked fulfilled on an uncertain result.

## B. Payment gateway

### Provider identity
- Gateway name:
- Official merchant/API documentation URL:
- Official callback/webhook documentation URL:
- Test/sandbox environment available: yes / no
- Supported currency and required minor-unit convention:

### API contract
- Payment initiation endpoint and required fields:
- Return / redirect URL behavior:
- Server-to-server verification endpoint:
- Callback signature algorithm and canonical signed fields:
- Callback replay / timestamp validation requirements:
- Provider transaction ID field:
- Success, pending, failure, and refund status values:
- Refund endpoint and reconciliation/reporting support:
- Test-card / sandbox procedure (documentation only; do not share real card data):

### Required staging acceptance tests
- Initiate payment using the server-calculated order total only.
- Reject callbacks with missing, invalid, or altered signatures.
- Verify transaction status server-to-server before marking an order paid.
- Make callback processing idempotent under duplicate and concurrent delivery.
- Reject amount, currency, order, and merchant mismatches.
- Keep pending/failed payments from activating VPN service.
- Reconcile a refund and provider transaction reference without erasing the audit trail.

## C. Release and safety gates

- Implement provider adapters only after the official API contract is reviewed.
- Store credentials in Cloudflare Worker secrets; never commit them.
- Use isolated staging Worker and staging D1 only.
- Do not manually mark a server online to bypass provider verification.
- Do not activate a subscription or expose a configuration until payment is verified and provider provisioning succeeds.
- Record sanitized request IDs and outcome codes for support; never log tokens, passwords, private keys, QR payloads, or full configuration strings.
- Run repository regression checks, then staging API tests and provider sandbox end-to-end tests.
- Production deployment, Production D1 migrations, and live payment credentials require a separate explicit approval.

## D. What can be shared safely to begin

The provider names and public documentation URLs are sufficient to start reviewing the API contracts. If documentation requires a login, share a sanitized excerpt or ask the provider for a public API specification. Do not share the account password or secret token.
