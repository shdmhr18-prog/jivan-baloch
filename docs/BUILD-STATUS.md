# NEX PING — build plan and integration status

## Product direction

A Persian RTL gaming-network storefront and one integrated operating system for customers, staff, and the single Owner. The public catalog is data-driven; the Owner defines as many plans as needed. Every plan carries protocol, region, quota, duration, device limit, price in TOMAN, and publication status.

## Implemented in the reimagined branch

- Premium dark navy / cyan / violet public storefront.
- Public plan cards read from `GET /api/plans`; no hard-coded sale prices in the public homepage.
- Protocol filters for V2Ray/Xray and WireGuard.
- Owner can create and edit plan protocol and region alongside price, quota, duration, and devices.
- Customer registration grants a one-time 100 MiB server-side welcome-credit record, protected by a unique customer key and registration throttling.
- Customer session endpoint returns the stored welcome-credit balance.
- Customer panel displays the grant and explains that real traffic consumption awaits upstream integration.
- Fixed customer ticket replies to send the API's expected `body` field.
- Owner command center colors aligned to the new public design.
- Worker syntax, authorization checks, and inline page scripts pass GitHub Actions validation on the reimagined branch.

## Not represented as live yet

These features must not be advertised as active until the required provider credentials, API contract, and end-to-end tests exist:

1. **VPN provisioning:** create, extend, suspend, revoke, and fetch V2Ray/WireGuard configurations from the upstream seller panel.
2. **Usage synchronization:** pull byte counters, update subscription usage, enforce quota/device limits, and consume the welcome-credit balance.
3. **Payment:** payment initiation, signed callback verification, idempotent settlement, refunds, and reconciliation with the selected gateway.
4. **Email verification and abuse controls:** verified-email flow and Cloudflare Turnstile or equivalent signup challenge.
5. **Renewals:** renew existing subscriptions through a paid order, then update the upstream account without creating duplicate credentials.

## Required external integration inputs

Before implementing the provider adapter, obtain the seller panel's official API documentation and a test account. The implementation needs the API base URL, authentication method, endpoints and payloads for user creation, plan assignment, traffic/expiry updates, suspend/delete, configuration retrieval, QR/subscription links, and usage reporting. Do not put API keys in source files or commit them to Git.

For payment, choose the gateway and obtain its official callback/signature documentation. Secrets belong in Cloudflare Worker secrets only.

## Safe release sequence

1. Apply `migrations/0002_catalog_and_welcome_bonus.sql` to **staging only** after reviewing `docs/STAGING-MIGRATION-0002.md`.
2. Deploy the reimagined branch to the isolated staging Worker, never Production.
3. Test registration, duplicate-email handling, signup throttling, exactly-one welcome grant, plan filtering, Owner plan CRUD, cart, checkout-pending state, and support replies.
4. Connect the seller-panel adapter in staging and verify create/extend/revoke/usage against a test account.
5. Connect and test payment callbacks.
6. Only after full staging acceptance, prepare a separate Production release for explicit Owner approval.
