# NEX PING

A Persian, RTL gaming-network storefront and unified customer, staff, and Owner platform.

> **Current state:** feature development and automated validation are active on `nex-ping-reimagined`. This branch is not Production. No merge or Production deployment is authorized by this repository status.

## Product surfaces

- `index.html` — public storefront and plan catalog
- `customer.html` — customer registration, account, cart, orders, support, and connection guide
- `owner.html` — single-Owner command center
- `staff.html` — staff workspace
- `owner-servers.js` — Owner server inventory, protocol capabilities, capacity guard, and plan assignment
- `src/index.js` — Cloudflare Worker API
- `migrations/` — D1 schema and incremental migrations
- `docs/` — implementation status, staging migration notes, and release test plan

## Current implemented controls

- Single Owner setup and Owner-session gate.
- Customer email/password identity and customer-scoped data access.
- Staff hierarchy and server-side authorization checks.
- Owner-managed plans, coupons, orders, expenses, support, and finance views.
- Server inventory configured for WireGuard only; legacy V2Ray/Xray values are blocked from active catalog and purchase flows.
- Region/protocol compatibility checks for assigned plans.
- Active-subscription capacity guard; zero means no configured ceiling.
- One-time 100 MiB welcome-credit ledger entry per customer.
- Automated JavaScript, authorization-boundary, and regression validation through GitHub Actions.

## Important limitations

The following are **not live** until independently integrated and tested:

1. VPN account creation, renewal, suspension, configuration delivery, and usage synchronization through the upstream seller panel.
2. Actual consumption of the 100 MiB welcome credit.
3. Payment initiation, signed callbacks, settlement, refunds, and reconciliation.
4. Email verification and signup challenge.

Servers cannot be manually marked `online` from the Owner panel or API. Online readiness must follow real provider integration and verification. WireGuard-only capability metadata is not proof of live connectivity or provisioning. A pending order is not a paid order.

## Safe development and release

1. Work on `nex-ping-reimagined`.
2. Apply migrations only to the isolated `nex-ping-staging` database, following [the staging migration notes](docs/STAGING-MIGRATION-0002.md). Staging was bootstrapped manually; reconcile migration history before using Wrangler's automated migration runner.
3. Follow [the staging verification plan](docs/STAGING-TEST-PLAN.md).
4. Review [the build and integration status](docs/BUILD-STATUS.md).
5. Keep Production Worker, Production D1, and `main` unchanged until staging passes and the Owner explicitly approves a separate release.

Never commit API keys, passwords, setup secrets, customer credentials, or VPN private keys. Store integration secrets in Cloudflare Worker secrets only.

## Validation

GitHub Actions workflow: `.github/workflows/validate.yml`

The workflow checks Worker syntax, Owner server UI syntax, critical authorization/session boundaries, and inline scripts in the site pages.
