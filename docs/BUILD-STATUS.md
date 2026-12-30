# NEX PING — build plan and integration status

## Product direction

A Persian RTL gaming-network storefront and one integrated operating system for customers, staff, and the single Owner. The public catalog is data-driven; the Owner defines as many plans as needed. Every plan carries protocol, region, quota, duration, device limit, price in TOMAN, and publication status.

## Implemented in the reimagined branch

- Login throttling applies independently per normalized account identity (5 attempts per 15 minutes, regardless of source IP) and per source IP across account names (30 attempts per 15 minutes) for customer, Owner, and staff authentication; the shared D1 rate-limit table stores only hashed keys. Successful authentication clears that account's failed-attempt counter while retaining the IP-wide counter. Regression checks verify both keys and successful-login reset behavior across all three login flows.

- Premium dark navy / cyan / violet public storefront.
- Public homepage includes a transparent system-status panel. It checks the real `/api/health` response and reports only API/database reachability; it explicitly does not claim live VPN-node health, low ping, payment readiness, or automatic WireGuard provisioning. Payment and vendor provisioning remain visibly pending until their integrations are connected and tested.
- Public plan cards read from `GET /api/plans`; no hard-coded sale prices in the public homepage.
- The active catalog and Owner controls enforce WireGuard only; legacy V2Ray defaults in the original schema are normalized and blocked by migration `0007_wireguard_only.sql`.
- Owner can create and edit plan protocol and region alongside price, quota, duration, devices, and optional server assignment.
- Owner command center includes staff role hierarchy and configurable permissions: the single Owner creates Managers, Managers create their own Admins, Admins cannot create or promote staff; Owner can change permissions, block/reactivate staff, and revoke sessions.
- Owner has a server inventory control tab to create/update node records, manage region, WireGuard capability metadata, active-subscription capacity limit, and bind plans to managed server records. Manual activation to `online` is rejected by the API and omitted from the Owner editor; only a future real provider integration may establish online readiness. Positive capacity limits are guarded against being set below the current active-subscription count; zero means no configured ceiling. This is a database guard, not live provider capacity telemetry or a transactional slot reservation.
- A unified original NEX PING vector mark is used across public, customer, staff, and Owner surfaces.
- Customer registration grants a one-time 100 MiB server-side welcome-credit record, protected by a unique customer key and registration throttling.
- Customer account access uses one email/password identity and an HttpOnly, Secure, SameSite=Strict cookie scoped to the whole site; session records are checked server-side for expiry, revocation, and active account status.
- Customer login and logout state synchronizes across open site tabs with BroadcastChannel and a non-sensitive localStorage event; the public homepage account link reflects the current session.
- Customer panel revalidates the session when the page regains focus or visibility, and clears account UI when the server reports an expired/revoked session.
- Customer session endpoint returns the stored welcome-credit balance.
- Fixed customer ticket replies to send the API's expected `body` field.
- Added a public four-step onboarding section explaining registration, plan selection, pending checkout, and post-integration activation.
- Added a customer-only WireGuard connection guide covering credential safety and support troubleshooting; it explicitly avoids claiming provisioning is live.
- Added a public location showcase for Turkey, Germany, Netherlands, France, Finland, and expanding locations, with availability caveats.
- Owner command center colors aligned to the new public design.
- Portal navigation is unified: the public homepage, customer portal, Owner command center, and staff workspace share the same NEX PING identity and consistent return links. Owner and staff workspaces provide direct links back to the public site and customer portal; the public homepage intentionally does not expose privileged Owner/staff entry points.
- Public homepage applies Owner-managed site title, announcement, promotional banner, and section visibility flags from the public settings API; customer account switching clears the previous account's cart and support conversation UI before loading the new account.
- Owner plan and site-setting changes notify open public/customer tabs through a same-browser update channel, refreshing the public catalog, customer catalog/cart, and homepage settings without requiring a manual reload.

- Owner finance report separates database-recorded paid, pending, cancelled, failed, and refund-marked orders; payment-provider settlement is explicitly unverified.
- Owner expense ledger supports create/edit/soft-archive with same-origin checks and audit/security events. Expense descriptions are strictly limited to 240 characters, edits cannot target archived rows, and archive is a soft-delete operation.
- Owner traffic acquisition rates are retained by effective date; historical order margin estimates use the rate effective at payment time.
- New order lines snapshot the purchased plan quota so later plan edits do not rewrite future historical cost estimates; migration 0004 backfills legacy rows using the currently available plan quota.
- Checkout validates safe integer arithmetic per item and for the order total, and reserves coupon usage atomically with order creation. The no-coupon checkout path also creates an order group only while the authenticated customer's cart still contains items, preventing a second concurrent request from creating another group after the first request clears the cart. Cart clearing is scoped to that customer and the newly created group. Owner order search validates allowed statuses and pagination bounds; customer paid totals require both `status='paid'` and a recorded `paid_at`. Checkout explicitly remains pending with payment unconfigured, and Owner cancellation is limited to unpaid orders.
- Checkout derives prices and quota from the current active plan records and the customer's server-side cart; it does not accept browser-submitted unit prices or totals.
- Public catalog, cart addition, and checkout require a plan to be assigned to a server with verified `online` readiness and compatible WireGuard capability. Manual Owner/API changes to `online` are rejected; the current staging inventory has no verified provider connection, so no server should be fabricated or manually activated. Checkout fails closed and preserves unavailable cart entries.
- VPN server records retain protocol capability metadata, but the active product supports WireGuard only. Owner plan assignment, public catalog, cart listing/addition, and checkout enforce WireGuard compatibility. Changing a server's region or capability metadata is blocked if it would invalidate assigned plans. Migrations `0001`–`0007` have already been manually applied to staging; do not rerun prior migrations. Empty capability lists are treated as unsupported, not assumed to support WireGuard.
- Server capacity is the Owner-configured maximum for active subscription records. The API blocks lowering a positive limit below the current active-subscription count; `0` means no ceiling is configured. This is a database guard, not live provider capacity telemetry or a transactional slot reservation during checkout.
- Owner plan creation and edits validate the assigned server region against the plan region, mapping catalog regions such as `TURKEY` to server location prefixes such as `TR-IST`; changing a server region is blocked if it would invalidate assigned non-`GLOBAL` plans. Plan protocol values are validated as `WIREGUARD` only, and each server record stores an Owner-declared `supported_protocols` list. Plan assignment and customer catalog/cart/checkout selection enforce this declared compatibility. This is configuration metadata only, not proof from a live provider API; capabilities must be confirmed against the seller's official documentation and test account. Customer order and subscription reads are scoped to the authenticated customer, and malformed order IDs return a controlled client error.
- Regression validation now checks authoritative checkout pricing, active-plan filtering, immutable quota snapshots, customer order/subscription isolation, and ticket ownership checks.
- Customer support conversations refresh while open (15-second foreground polling, focus/visibility refresh, and same-browser support-change notifications). Owner and staff portals refresh affected ticket lists and open conversations on same-browser notifications. Customer UI displays open/closed state and disables replies for closed tickets; support APIs continue to enforce customer ownership, staff assignment scope, role permissions, and audit records. Cross-device customer refresh is provided by polling; cross-device staff/owner live push is not claimed.
- Manager ticket detail, reply, and status routes also return a controlled HTTP 400 for malformed URL-encoded ticket identifiers rather than leaking an unhandled decode exception.

- Owner server inventory editing uses a dedicated mobile-friendly inline form (no prompt-based multi-step editing); saves show inline feedback and refresh server/plan bindings. Plan-to-server assignment also refreshes after save and reports success/errors inline.
- Regression validation covers the Owner server editor, protocol checkboxes, capacity input validation, plan-binding refresh, and inline save feedback.
- Worker syntax, authorization checks, inline page scripts, server protocol compatibility, active-subscription capacity guards, and server inventory table rendering pass GitHub Actions validation on the reimagined branch.
- Staff authorization regression coverage also verifies that login sessions are created only for active staff under an active Manager, Managers can change only their own Admins, blocking an Admin revokes that Admin's sessions, blocking a Manager revokes the Manager and subordinate Admin sessions, and Admins cannot receive staff-management permission. GitHub Actions run `48618961156` passed all validation steps for this coverage.
- Static security regression validation now inventories all mutating API routes (POST/PUT/PATCH/DELETE) and verifies each enforces same-origin requests; it also checks the Origin comparison helper. GitHub Actions run `48619563905` passed Worker syntax, Owner extension syntax, authorization/session checks, and inline scripts for all site pages.

- Owner and staff logout now write typed security events and audit-ledger records atomically with the matching session revocation. Repeated logout attempts do not create duplicate events because the audit statements require a newly revoked/deleted session. Regression checks cover same-origin enforcement, session scope, cookie clearing, and atomic ordering.

- Removed the obsolete light green/white staff-workspace palette that contradicted the requested dark gaming UI; retained the authoritative dark neon palette and added a regression guard against reintroducing the light override.

- Expanded password-change regression coverage for Owner, Staff, and Customer: verifies each credential update, revocation of other sessions, audit-ledger entry, and typed security event are issued in one ordered D1 batch. This is static regression coverage; no live D1 execution is implied.

- Customer subscription cards now distinguish account status from actual VPN readiness. The API reports `ready` only when the subscription is active, its start time has arrived (or is unset), it is unexpired, its assigned server is online, and a non-revoked credential record exists; otherwise it reports pending/expired/not-ready. The response does not expose encrypted configuration. Customer UI no longer implies an active account record alone means a usable VPN connection. Static regression coverage added; no live provider or Cloudflare verification is implied.

- Added forward-only migration `0013_order_payment_state_integrity.sql`: payment/refund states require a settlement timestamp, pending/cancelled/failed states require none, order status transitions are restricted to pending → paid/cancelled/failed and paid → refunded, and a recorded `paid_at` timestamp is immutable. Added a staging preflight query and trigger verification instructions. The migration has **not** been applied to staging or Production; legacy rows must pass preflight first. Static regression checks added.

## Latest validation checkpoint

- GitHub Actions validation run **701** for commit `21f3ee62790f4952efeaffc4c437c9a463214013` completed successfully on `nex-ping-reimagined`. It validates Worker and page JavaScript syntax, static authorization/security regression checks, grouped-order migrations `0008`–`0012` against disposable in-memory SQLite fixtures, and inline scripts across all five site pages. It is not a live Cloudflare deployment, a D1 migration run, or an end-to-end VPN/payment test.
- Added a response-level regression test for the HTML cache policy: HTML application shells receive `Cache-Control: no-store` and `Pragma: no-cache`, while non-HTML static assets retain their configured cache policy. The Worker applies the same security-header baseline to API and static asset responses.
- Public owner-managed promotional and hero links are constrained to safe HTTP(S) destinations; external HTTP, credential-bearing URLs, and executable/data schemes fall back to the safe plans anchor.
- Owner server inventory and order-management paths remain gated by Owner authentication; server readiness is manually recorded metadata, not a live health check. Owner cancellation refuses paid orders and grouped unpaid cancellation is guarded against partial group changes.
- Checkout remains pending and the code does not currently write subscription activations, WireGuard credentials, or verified payment events. This is intentional fail-closed behavior until the official seller API and gateway callback contract are supplied.

- Customer-facing catalog, cart addition and checkout require each purchasable plan to be assigned to an Owner-marked online WireGuard server. Existing stale cart lines remain visible for removal; checkout rejects them with a clear readiness message. This is a metadata readiness gate, not a live health check or provisioning integration.

## Order and payment lifecycle audit

- Re-audited the customer checkout path: the server prices the cart from active database plans, rejects any cart containing unavailable/unassigned/incompatible plans, and stores a customer-scoped idempotency response before creating the grouped pending order in one D1 batch.
- Re-audited grouped cancellation: Owner cancellation is limited to unpaid orders; for a grouped order the Worker checks every child order, transitions the whole pending group, writes audit/security events, and releases the coupon reservation in the same D1 batch. Stale or partially paid groups are rejected rather than partially cancelled.
- Customer order history derives paid/pending/cancelled item counts from the child order records. Customer subscription history is read-only and computes expiry without changing stored lifecycle state.
- Payment event history is read-only. There is no verified payment callback/settlement path, and no subscription or VPN credential mutation is enabled. These remain deliberate fail-closed release blockers until the official payment gateway and VPN seller API are documented and integrated.
- Static source review does not replace concurrency testing against the actual staging D1 database. The documented staging test plan must still verify duplicate checkout requests, simultaneous cancellation/payment transitions, and customer isolation using disposable accounts.

## Mobile and accessibility hardening

- Shared portal CSS enforces 44px minimum touch targets and 16px form-control text on mobile.
- Staff order/customer/ticket search fields and status filters expose accessible names; Owner announcement and backup controls expose accessible names.
- Automated regression checks cover these mobile sizing rules and accessible names for the identified Owner/staff controls.
- GitHub Actions validates source and regression checks; these do not replace real-device/browser testing, which has not yet been completed.

## Not represented as live yet

These features must not be advertised as active until the required provider credentials, API contract, and end-to-end tests exist:

2. **VPN provisioning:** create, extend, suspend, revoke, and fetch WireGuard configurations from the upstream seller panel.
3. **Usage synchronization:** pull byte counters, update subscription usage, enforce quota/device limits, and consume the welcome-credit balance.
4. **Payment:** payment initiation, signed callback verification, idempotent settlement, refunds, and reconciliation with the selected gateway.
5. **Email verification and abuse controls:** verified-email flow and Cloudflare Turnstile or equivalent signup challenge.
6. **Renewals:** renew existing subscriptions through a paid order, then update the upstream account without creating duplicate credentials.

## Staging database and deployment state

- The isolated `nex-ping-staging` D1 database was manually bootstrapped with migrations `0001` through `0007`. The migration history table `d1_migrations` was not created during that manual process.
- **Do not rerun migrations `0001`–`0007` blindly.** Before any future schema change, inspect the live staging schema and reconcile the existing tables, indexes, and triggers with the intended migration. Apply only a verified, not-yet-applied migration to the staging database.
- GitHub Actions on `nex-ping-reimagined` performs syntax and static regression validation only; it does not deploy the Cloudflare Worker.
- The documentation alignment commit `d2567ffe276db451fea35deefece53b93aab9b72` passed GitHub Actions validation run `48903290258` on 2026-12-12. This confirms repository checks only; it does not confirm a Cloudflare deployment or runtime acceptance.
- The latest recorded staging Worker deployment known to this project predates commit `8b672bfc9d26a659aed854e997957fa76cf0596d`. Therefore, a successful GitHub Actions run does not prove that the latest branch code is running on the staging Worker. Confirm the deployed Worker version in Cloudflare before browser/API acceptance testing.
- Keep `main`, the Production Worker, and the Production D1 database unchanged.

## Required external integration inputs

Before implementing the provider adapter, obtain the seller panel's official API documentation and a test account. The implementation needs the API base URL, authentication method, endpoints and payloads for user creation, plan assignment, traffic/expiry updates, suspend/delete, configuration retrieval, QR/subscription links, and usage reporting. Do not put API keys in source files or commit them to Git.

For payment, choose the gateway and obtain its official callback/signature documentation. Secrets belong in Cloudflare Worker secrets only.

## Safe release sequence

1. Reconcile the live staging D1 schema against migrations `0001`–`0007`; do not rerun already-applied migrations. Apply only a separately reviewed migration that is proven absent from staging.
2. Deploy the reviewed `nex-ping-reimagined` commit to the isolated staging Worker, never Production, and record the deployed version ID.
3. Test registration, duplicate-email handling, signup throttling, exactly-one welcome grant, plan filtering, Owner plan CRUD, cart, checkout-pending state, and support replies.
4. Connect the seller-panel adapter in staging and verify create/extend/revoke/usage against a test account.
5. Connect and test payment callbacks.
6. Only after full staging acceptance, prepare a separate Production release for explicit Owner approval.

## Cloudflare staging build trigger

The `nex-ping-reimagined` branch has a GitHub Actions validation workflow, but that workflow only runs checks; it does not deploy Cloudflare Workers. The isolated Cloudflare Worker must be configured to build from this branch with deploy command `npx wrangler deploy --config wrangler.staging.toml`. A new push to this branch is required to trigger a fresh Git-integrated build after changing the branch setting. This documentation-only commit is intended to trigger that staging build; it does not change application code, database schema, or Production.


## Integer-only pagination guard

- Hardened the shared Worker pagination parser so fractional, infinite, and unsafe `limit`/`page` values fall back to safe defaults before reaching SQLite/D1. Integer limits remain capped at 50, page numbers at 10,000, and explicit offsets at 500,000.
- Added executable regression cases for fractional values, empty values, upper bounds, and offset clamping in `scripts/validate-security.mjs`.
- Worker commit: `128eb6114637b83f5bdc942691a503078080c08c`; test commit: `a68704319565217abbbb79f819466c74288783e8`; test matcher correction: `508dd55a538638e8d14410255457febd4657bebe`.
- GitHub Actions validation run `49027267130` (run 664) passed after the test matcher correction.
- This protects API pagination from malformed numeric inputs; it does not replace live D1/API testing.

## Owner server UI regression checks

- Added static regression assertions for the Owner server-management extension: it offers only unconfigured/offline/maintenance states, does not expose a manual online option, warns against entering provider API credentials, displays the active-subscription/capacity context, and escapes server-controlled inventory text before inserting it into the table.
- Test commit: `10fb0041209f3237a96b8022773243e6c4a07d74`. This is a repository-level regression check, not a browser interaction test or live provider test.

## Latest Owner server capacity concurrency guard

- Owner server capacity changes are checked against the current active-subscription count before update and re-checked inside the SQL `UPDATE` predicate. This prevents a concurrent subscription activation from making a previously accepted lower capacity stale before the write.
- If the atomic predicate no longer holds, the API returns HTTP 409 with a capacity-conflict message instead of reporting a missing server.
- Worker commit: `702db317403c12a114bd08067565157934045b51`; validation run 656 passed. Regression assertion commit: `6e527d1868fa655b641d7232065fff970392881a`; validation run 657 passed.
- These are repository syntax/static regression checks only. They do not test concurrent requests against live Cloudflare D1 and do not deploy the Worker.

## Latest grouped-order snapshot protection

- Added forward-only migration `0011_grouped_order_snapshot_immutability.sql` on `nex-ping-reimagined`. It blocks updates/deletes to grouped-order line snapshots and blocks edits to immutable order/group financial identity fields; order/group lifecycle status and order paid timestamp remain mutable.
- The Worker was checked for existing updates/deletes to grouped-order line items and for edits to immutable order financial fields; no such application workflow was found at the inspected branch head.
- Migration 0011 has **not** been applied to Cloudflare D1. Apply only on isolated staging after confirming 0008–0010, following `docs/STAGING-MIGRATION-0008-0010.md`. Production remains untouched.


## Password hashing compatibility note

The current Worker uses PBKDF2-HMAC-SHA-256 with 100,000 iterations. This is a compatibility-sensitive setting: `verifyPassword` currently accepts only hashes encoded with the active iteration count. Do not raise the constant alone, because existing accounts would be unable to log in. A future hardening change must accept the existing format, rehash only after successful authentication, and be evaluated against Cloudflare Worker CPU limits before rollout. No password hashes or accounts were modified by this audit.


## Email input boundary hardening

- Shared email validation now rejects values longer than 254 characters before authentication throttling keys, password work, or account writes are derived from them.
- Added regression cases for a conventional address, malformed input, the exact 254-character boundary, and a 255-character rejection.
- Worker commit: `daded3184fd3e42310ce26b8ee07f7e9ec44adfe`; test commits: `2bc2fc65623bd502e2283d778588e0c9bceb8e7f` and boundary correction `88e1e6aa048b0cb4ad9f757e0d2f01b1ae6a3d12`.
- GitHub Actions validation run **668** (`49029003805`) completed successfully. This is source-level CI validation only; no Cloudflare deployment or live account test was performed.


## Login throttle storage retention

- The shared login-throttle table is pruned during authentication-table maintenance: keys inactive for more than 24 hours are deleted. This is safely beyond the 15-minute throttle window and prevents stale IP/account hashes from accumulating indefinitely in D1.
- Active/recent throttle keys remain intact; the existing account/IP limits and atomic 15-minute reservation logic are unchanged.
- Worker commit: `bec9a4de0198f94c42194cdef0eddbdbdc12716c`; regression test commit: `3e7cddfc702623c3cb9f3d70a1f2b7151cb00f8d`.
- GitHub Actions validation run **670** (`49029170583`) passed. This is source-level CI validation only; it does not confirm live Cloudflare D1 behavior or deployment.


## Login throttle cleanup query index

- Added `idx_owner_login_limits_updated_at` on `owner_login_limits(updated_at)` so the 24-hour stale-key cleanup can use an indexed timestamp lookup instead of repeatedly scanning the entire throttle table.
- The index is created idempotently by the existing login-table ensure routine; no separate migration is required.
- Worker commit: `b92343b54984dd7c77d3a072a6997c45df67dd3f`; regression test commit: `785fb628d3686a21785627dfa4e9758d651a102d`.
- GitHub Actions run **673** (`49029309856`) passed for the Worker change. The test-file-only commit did not return a separate workflow run in the connector; do not treat that as an independently confirmed test execution. No live Cloudflare D1 deployment or runtime check was performed.


## Executable grouped-order migration regression

- Added `scripts/validate-migrations.py`, which creates a disposable in-memory SQLite schema and executes migrations 0008–0012 in order. It verifies valid idempotency writes, uniqueness, cross-customer/plan rejection, parent-row mutation/deletion guards, immutable order/group/item financial snapshots, allowed lifecycle updates, and append-only checkout replay records.
- GitHub Actions now runs this SQLite regression independently of the static JavaScript security checks. The test uses only an in-memory database and never connects to Cloudflare D1; it does not establish which migrations are currently applied to staging.
- This closes a source-test gap for SQL trigger behavior, but staging schema reconciliation and live checkout/payment/provider acceptance remain release blockers.


## Checkout idempotency replay immutability

- Added forward-only migration `0012_checkout_idempotency_immutability.sql` to prevent updates or deletes of stored customer checkout idempotency responses. The current Worker only inserts and reads these records; no existing application workflow requires mutation or deletion.
- Extended the disposable SQLite migration regression to execute migration 0012 and verify both mutation paths are rejected. Static validation also checks the Worker does not mutate these records and that the staging runbook applies 0012 only after 0011.
- Migration 0012 is not applied to Cloudflare D1. Verify migrations 0008–0011 on isolated staging before considering it; Production remains untouched.


## Latest validation after checkout replay guard

- GitHub Actions validation run **684** (`49029823693`) passed on commit `76451a67038c98aaf2f28a7c620b4c471abafa27`. It includes Worker/page JavaScript syntax, static authorization/security checks, execution of migrations 0008–0012 against disposable in-memory SQLite fixtures, and inline scripts across all site pages.
- The SQLite test confirms the migration SQL behavior on a disposable database only. It does not verify the live staging D1 schema, deploy the Worker, or activate payment/VPN integrations. Migrations 0008–0012 remain unconfirmed on Cloudflare staging and must not be applied until the runbook preflight is completed.


## Latest append-only checkout regression

- Extended the disposable SQLite regression to prove migration 0012 rejects updates and deletes while still allowing a new valid checkout idempotency record to be inserted. The complete 0008–0012 sequence is executed in the same test run.
- Corrected the fixture to use a customer that owns the referenced order group; the final test run is green.
- GitHub Actions validation run **687** completed successfully on commit `82db89547fcc90e67df349ee93624a2b436f2c33`. All workflow steps passed, including Worker syntax, security/authorization assertions, migrations 0008–0012 in disposable SQLite, and inline scripts for all site pages.
- This remains a source/fixture validation result. It does not confirm staging D1 migrations, live payment settlement, seller-panel provisioning, or production readiness.


## Latest integration-readiness checkpoint

- Added `docs/EXTERNAL-INTEGRATION-INTAKE.md` with the minimum public API-contract details and sandbox acceptance tests required for the VPN seller panel and payment gateway. It explicitly prohibits sharing or committing secrets and defines fail-closed behavior for uncertain provider/payment outcomes.
- GitHub Actions validation run **689** (`49030159020`) passed on commit `28ae2f68851ddf11d7f542101701e0423b0788ff`. All steps completed successfully: Worker syntax, Owner extension syntax, security/authorization checks, migrations 0008–0012 against disposable SQLite fixtures, and inline scripts across all site pages.
- The integration intake document is planning material only; no provider adapter, gateway, Cloudflare secret, D1 migration, or Worker deployment was created by this change.
- Remaining external blockers are the exact seller-panel product and official API documentation, plus the selected payment gateway and its official callback/signature contract. The application intentionally keeps checkout pending and does not provision VPN credentials until these contracts can be implemented and verified in isolated staging.
- Keep Production, `main`, and live credentials unchanged. A green GitHub Actions run is not a live staging or production acceptance test.

## December 2026 source-validation checkpoint

- Mobile accessibility hardening added 44px minimum touch targets and readable mobile form controls; accessible labels were added to Owner/Staff search and filter controls. The final regression test correction passed GitHub Actions run **701** (`49031052632`).
- The build-status and order/payment lifecycle audit updates passed runs **702** (`49031182925`) and **703** (`49031276291`). The order lifecycle review confirms checkout creates pending orders only; no live payment settlement or VPN provisioning is represented as complete.
- An attempted duplicate copy of existing customer/staff session assertions caused run **704** (`49031430470`) to fail at test-module parsing. The duplicate block was removed in commit `49bd313fcfe1fc2d0b960057bbfa8eda67a2bb9c`.
- GitHub Actions run **705** (`49031499277`) passed on that correction commit. All workflow steps passed: Worker and Owner extension syntax, security/authorization assertions, migrations 0008–0012 on disposable in-memory SQLite, and inline scripts across all site pages.
- These runs validate repository source and disposable fixtures only. They do not verify live Cloudflare staging D1 migrations, Worker deployment/runtime, payment settlement, seller-panel provisioning, or Production.
- Production, `main`, Cloudflare secrets, and live resources were not changed. Keep migrations 0008–0012 unconfirmed on staging until the staging migration preflight is completed.

## December 2026 continuation — staff support, Owner audit, and credential safeguards

- Added per-account staff reply throttling (60 replies per 15 minutes) to the Manager/Admin ticket response route. The customer ticket limits remain 5 new tickets and 20 replies per 15 minutes.
- Owner site settings now write the setting changes, audit ledger entry, and security event in one D1 batch, preventing a successful settings update from silently missing its corresponding audit trail.
- Owner plan creation, direct plan edits, and scheduled/special price-rule updates now also write both the audit ledger and security event record in their D1 batches.
- Added static regression guards for the above Owner audit/security coverage and for the existing password/session baseline: PBKDF2-SHA256 at the currently reviewed 100,000 iterations with a fresh 16-byte salt, constant-time hash comparison, Secure/HttpOnly/SameSite=Strict session cookies, browser security headers, and no-store caching.
- GitHub Actions run **49032635996** passed on commit `274acb15c016602818a1b604a2d4edeb8b933d94`. Worker syntax, Owner extension syntax, authorization/security assertions, migrations 0008–0012 against disposable SQLite fixtures, and inline scripts across all site pages passed.
- A new static test initially had a malformed template-literal assertion and then a stale fragment at end-of-file; both test-only defects were corrected. The final run above is green.
- These are repository-source and disposable-fixture checks, not live Cloudflare Worker/D1 acceptance tests. No Cloudflare deployment, production migration, secret change, payment settlement, or VPN seller-panel provisioning was performed.
- Keep the final integration scope reserved for the selected payment gateway and the exact VPN seller-panel provider/API contract. The site must not claim successful payment or create VPN credentials until both provider integrations are implemented and verified in isolated staging.

## Public homepage accessibility checkpoint — December 2026

- Added a keyboard-visible skip link to the main content on the public homepage.
- Added an accessible navigation label and explicit control relationship for the mobile menu; its expanded state, accessible label, and navigation region `aria-hidden` now update together when opening and closing the menu.
- Added visible focus styling for the skip link and ensured the mobile menu control and links meet 44px minimum touch targets.
- Regression assertions cover the skip link, main landmark target, mobile menu state synchronization, and responsive styling.
- GitHub Actions run **49032861822** passed on commit `93614b242420bff9d7b0221dd5c08f7c866bfe91`. Worker/Owner syntax, security assertions, disposable SQLite migration fixtures, and inline scripts passed.
- One initial assertion expected the wrong selector spelling for the menu close handler; the implementation was correct, the assertion was corrected, and the final CI run is green.
- This is source and automated regression validation, not a visual browser test or live Cloudflare acceptance test.

## Homepage accessibility and stylesheet delivery — December 2026

- The public homepage now has a keyboard skip link targeting the main content and an explicitly named primary navigation landmark.
- The mobile menu button exposes its controlled navigation and synchronizes `aria-expanded` and its accessible label when toggled. The navigation does not use a global `aria-hidden` attribute, so desktop navigation remains exposed to assistive technology.
- A follow-up review found the homepage loads `nex-ping-redesign.css`, not the shared portal stylesheet. The skip-link and mobile-menu styles were moved to the actual public stylesheet and use its defined theme tokens.
- The homepage stylesheet URL was version-bumped from `v=5` to `v=6` so browsers fetch the new accessibility styles instead of retaining a cached copy.
- Regression tests now verify the actual loaded public stylesheet, the cache-busting version, keyboard skip target, mobile menu state, and minimum touch target.
- GitHub Actions run **49033118361** passed on commit `949145e4d31891f69befdfd4911b1f30c01cea8e`: Worker syntax, Owner extension syntax, security assertions, disposable SQLite migration fixtures, and inline scripts across all site pages.
- These are source-level and automated checks; they do not replace visual browser testing or live Cloudflare acceptance testing.

## Owner discount audit integrity and plan-editor accessibility — December 2026

- Owner discount creation now writes the business audit record and a corresponding `security_events` record in the same D1 batch as the discount and its plan/customer rules. A failure rolls the complete operation back.
- Owner discount activation/deactivation now writes both audit ledgers in the same D1 batch as the status change.
- Regression assertions require both security-event writes and unique event IDs for these two discount mutation paths.
- Dynamically generated plan editor fields now expose descriptive accessible names for duration, quota, device limit, region, base price, special price, automatic discount, and special-price start/end timestamps.
- Regression tests verify the generated Owner plan controls carry the expected accessible names.
- CI run **49033276794** passed for the discount dual-audit change; CI run **49033338870** passed for the dynamic plan-editor accessibility change. Both runs include Worker and Owner JavaScript syntax checks, security/authorization assertions, disposable SQLite migration fixtures, and inline-script validation.
- These remain automated source/fixture checks, not live Cloudflare runtime or real-browser acceptance tests.

## Request-body limits, idempotent discount status, and customer-facing plan accessibility — December 2026

- Added executable regression coverage for the Worker JSON reader: valid payloads under the byte limit parse successfully; oversized streamed bodies and malformed JSON are rejected without an uncaught exception.
- Discount activation/deactivation now updates only when the stored state differs from the requested state. Audit and security-event rows are inserted only when the database confirms a real state transition, preventing duplicate audit noise and stale transition records under repeated/concurrent requests.
- The public plan list now exposes a polite live region and updates `aria-busy` during fetch, successful render, and failure, so assistive technology receives the correct loading state.
- CI run **49033521436** passed after adding the bounded-body regression test and correcting its source matcher. Worker/Owner syntax, authorization/security assertions, disposable SQLite migration fixtures, and all inline page scripts passed.
- The source checks still do not substitute for live Cloudflare, visual browser, or real VPN provider acceptance tests.

## Repository secret hygiene and homepage metadata — December 2026

- Added a root `.gitignore` for local Cloudflare `.dev.vars`, local `.env*` files, Wrangler state, dependencies, build output, coverage, and logs; safe example templates remain eligible for version control.
- Added a regression assertion so future changes cannot silently remove the local-secret ignore rules.
- Reviewed the current tracked tree for environment/secret/key file names; none were present at this branch head. This filename scan is not a full secret-scanning service and does not prove the absence of secrets in arbitrary source text or Git history.
- The public homepage now includes Persian search description metadata, a dark browser theme color, and Open Graph title/description metadata for link previews.
- GitHub Actions run **49033714821** passed after correcting the regression test's newline handling. Worker/Owner syntax, authorization/security assertions, disposable SQLite migrations 0008–0012, and inline scripts across all site pages passed.
- No credentials were added to the repository; Cloudflare secrets and Production resources remain unchanged.

## Search indexing hygiene — December 2026

- Updated `robots.txt` to ask crawlers not to index the Owner, Staff, Customer, and access pages, API routes, or the Owner server extension.
- This is crawler guidance only, not an access-control mechanism. Authentication and server-side authorization remain the actual protection for private endpoints and account data.
- Regression assertions cover each intended crawler exclusion.
- GitHub Actions run **49033787823** passed, including Worker/Owner syntax, security/authorization assertions, disposable SQLite migrations 0008–0012, and inline scripts across all site pages.

## Content Security Policy regression guard — December 2026

- Added regression checks for the existing Content Security Policy's same-origin default, base URI, frame, form, and network restrictions.
- The test also guards against adding `unsafe-eval` or wildcard network connections. Inline scripts remain permitted because the current static pages still use inline scripts; a future nonce/hash migration would require coordinated page refactoring.
- GitHub Actions run **49033857144** passed with Worker and Owner syntax, authorization/security assertions, disposable SQLite migrations 0008–0012, and inline scripts across all site pages.


## Customer support security-event audit — December 2026

- Customer ticket creation and customer replies now write a typed security_events record alongside the existing audit-ledger entry in the same D1 batch as the support mutation.
- Each security event is conditional on the corresponding audit entry, and the support mutation remains conditional on the authenticated customer's ticket ownership and open status.
- Regression assertions verify both customer support paths retain the audit entry and include the typed security event in the same atomic batch.
- This is source-level and CI verification only; no live Cloudflare D1 or browser runtime test is claimed.

- Customer registration now also emits a typed CUSTOMER_REGISTERED security event in the same atomic batch as account, session, and welcome-credit creation; regression coverage checks this transaction boundary.

- Customer checkout now writes CUSTOMER_ORDER_CREATED to both the audit ledger and typed security_events stream in the same D1 batch as the pending order group, child orders, snapshots, idempotency record, coupon reservation, and cart-row cleanup. Both events are conditional on the authenticated customer's pending group existing. Regression checks preserve the pending-only, payment-not-configured boundary.

- Customer logout now revokes only the active session matching the presented cookie and customer ID, writes CUSTOMER_LOGGED_OUT to the audit ledger and typed security_events stream in the same ordered D1 batch, and clears the HttpOnly cookie. Same-origin validation remains mandatory. Added regression coverage for session scoping, atomic audit ordering, and cookie clearing.

- Successful customer login now records CUSTOMER_LOGGED_IN in both audit streams in the same D1 batch as creation of the customer-owned active session. Logout revocation and cookie clearing are likewise audited; tests guard same-origin checks, customer/session scoping, atomic ordering, and HttpOnly cookie clearing.

- Checkout now validates persisted coupon configuration again at redemption time (type, percent/fixed bounds, integer-safe value, minimum order, usage counters/limits, and optional maximum discount). Invalid legacy or manually altered discount rows fail closed with a conflict before discount arithmetic or coupon reservation. Regression assertions cover these guards; normal Owner discount creation already applies matching input bounds.

- Coupon checkout validation also rejects malformed activation/expiry timestamps and inverted validity windows before comparing them with the current time.

- Historical traffic cost-rate records now have SQLite triggers that reject UPDATE and DELETE operations. Rates remain append-only so a later correction must be recorded with a new effective date rather than silently rewriting historical cost assumptions. Regression checks cover both database guards; the Owner-only route gate remains shared across financial endpoints.

- Financial dashboard correction: the Owner UI previously read an obsolete adjusted-profit response property, which could render an undefined value as zero. It now reads the exact API field. The API returns `null` for estimated adjusted profit whenever any paid order lacks a historical traffic cost rate, and the UI displays an explicit incomplete-coverage warning instead of a misleading total. Regression checks cover the API/UI contract and coverage guard.

- Customer wallet ledger now rejects inserts whose sign conflicts with the transaction type: credits/refunds must be positive and debits negative. Existing append-only update/delete guards remain in place. This is a database-level invariant for any future authorized wallet funding/debit workflow; no customer top-up endpoint or fake payment credit has been added.


- Subscription lifecycle safety review: customer VPN readiness requires a started, unexpired subscription, an online assigned server, and a present non-revoked credential. The schema enforces at most one credential row per subscription. Renewal, subscription mutation, credential provisioning, payment settlement, and provider event writes remain intentionally unavailable until the real signed payment gateway and seller-panel adapters are integrated. Regression checks protect the unique credential constraint and fail-closed boundary. GitHub Actions run **49039365877** passed; this is static/fixture CI, not a live Cloudflare or provider test.

- Owner/staff authorization regression coverage: tests now assert that Owner and staff cookies cannot authenticate across account types, the prefix-wide `/api/owner/` gate runs before Owner handlers, and Owner staff-directory access is not staff-session based. Manager financial reports are checked for `reports.view`, assigned-customer scope, paid-order filtering, and exclusion of Owner expense/cost-rate/security-event ledgers. Owner permission updates are checked for complete catalog validation, rejection of unknown/malformed permissions, atomic permission + audit + security-event writes, and no success response before the batch completes. Owner staff blocking is checked for audit/security-event records and session revocation, including a blocked Manager's team. GitHub Actions run **49039969897** passed all syntax, authorization/session, disposable SQLite migration, and inline-script checks. This is CI/static fixture evidence, not a live Cloudflare or browser test.

## Customer portal theme and account/order regression coverage — December 2026

- Removed the obsolete light green/gold customer-portal theme override so the customer workspace uses the unified dark NEX PING gaming theme.
- Added regression coverage to prevent the retired light palette from returning.
- Expanded customer-facing API regression checks for private, bounded, authenticated order history; owner-scoped order details; append-only read-only wallet access; profile updates bound to the active customer session and dual audit; and password changes that verify the current password, preserve the active session, revoke other sessions, and emit audit/security events.
- Customer order and wallet views remain explicitly transparent: pending is not paid, wallet funding is unavailable until a verified gateway exists, and VPN usage sync remains unavailable until the seller-panel integration is configured.
- GitHub Actions run 49042301113 passed the customer theme cleanup and all eight validation stages. Run 49042445328 passed the expanded customer account/order regression suite and all eight validation stages.
- These are source-level, syntax, security assertion, and disposable SQLite fixture checks. They are not live Cloudflare Worker/D1, real-browser, payment gateway, or VPN provider acceptance tests. Production and main were not changed; no migrations were applied.

## Owner permission normalization for Admin accounts — December 2026

- Owner permission reads now force `staff.admins.manage` to disabled for Admin accounts, even if a stale legacy `staff_permissions` row contains an enabled value. This keeps the Owner permission editor consistent with the server-side rule that Admins cannot manage staff and prevents a stale checked/disabled control from making a full permission save fail.
- Added regression assertions for the API normalization and the disabled Owner UI control. The save endpoint continues to reject any attempt to enable this permission for an Admin.
- GitHub Actions run 49042554417 passed after the Worker change; run 49042564717 passed after the regression assertions. Both runs completed all eight validation stages, including Worker/Owner syntax, authorization/security assertions, disposable SQLite migration fixtures, and inline page-script validation.
- No live Cloudflare runtime, real-browser, or D1 deployment test is claimed. No migration, Production resource, or `main` branch was changed.

## Owner plan and server validation regression coverage — December 2026

- Expanded the security regression script to check Owner-created plans use server-generated identity and title, WireGuard-only protocol, bounded duration/quota/device count, safe integer TOMAN price and quota bytes, and region/protocol compatibility with an assigned server.
- Expanded server-edit checks to require same-origin protection, reject manual `online` status until provider verification, validate capacity bounds, preserve compatibility with every assigned plan, prevent capacity reductions below active subscriptions, and dual-audit changes.
- The first CI run on the initial test edit exposed incorrect expected source fragments in the new assertions. Those assertions were corrected in the follow-up commit; CI run 49042725814 passed all eight validation stages on the corrected branch head.
- These are source-level regression checks plus the existing disposable SQLite migration fixture; they are not live Cloudflare, production D1, seller-panel, payment-gateway, or real-browser tests. No Production resource or `main` branch was changed.

## Owner scheduled plan pricing regression coverage — December 2026

- Added source-level regression checks for special TOMAN price bounds, automatic discount percentage bounds, mutually exclusive special-price/percentage rules, positive integer schedule timestamps, end-after-start windows, active flag validation, and preservation of omitted fields during partial edits.
- Confirmed the Worker writes the pricing rule plus audit and security-event records in one D1 batch. The corrected regression suite passed all eight CI stages in run 49042811531.
- This does not activate a payment provider or verify real checkout settlement. No Cloudflare runtime or production database test is claimed; no Production resources or `main` branch were changed.

## Payment lifecycle migration fixture coverage — December 2026

- Extended `scripts/validate-migrations.py` so the disposable in-memory SQLite fixture now executes migration `0013_order_payment_state_integrity.sql` after migrations 0008–0012.
- Added executable positive/negative cases: reject paid orders without `paid_at`; reject pending orders with `paid_at`; reject illegal paid-to-cancelled and refunded-to-paid transitions; reject edits to an existing settlement timestamp; allow the legal paid-to-refunded transition; reject malformed paid/pending inserts; and allow a valid pending order without a settlement timestamp.
- GitHub Actions run 49042951871 passed all eight validation stages, including the updated disposable SQLite migration fixture.
- This remains a local disposable SQLite regression fixture, not a Cloudflare D1 migration or staging deployment. Migration 0013 remains unapplied to staging and Production pending the documented preflight/review. No payment provider or VPN provisioning integration is enabled; no Production resources or `main` branch were changed.

## Customer and Owner subscription read-surface guards — December 2026

- Extended the security regression suite to require an explicit minimized field list for customer subscription history; it rejects `SELECT *`, private/public key fields, encrypted/raw configuration material, subscription URLs, QR payloads, and subscription/credential mutations in that read route.
- Added an explicit read-only assertion for the Owner subscription inventory API and prohibited subscription/credential mutations in that route.
- GitHub Actions run 49043078101 passed all eight validation stages, including authorization/security assertions, disposable SQLite migration fixtures, and page-script syntax checks.
- These are source-level and disposable-fixture checks, not browser or live Cloudflare tests. No provider integration, subscription issuance, credential creation, D1 deployment, Production change, or `main` merge occurred.


## 2026-12-13 — Staff ticket detail data minimization
- Manager/Admin ticket detail now selects only ticket identifiers, customer identifier, subject, category, status, timestamps, and the customer contact/display fields required by the support console. It no longer selects every ticket column.
- Added a regression guard that rejects reintroduction of `SELECT t.*` in the manager ticket detail route and checks the explicit projection.
- Code commit: `0861641fedf44aaf8d855428ba223c47c5d6905d`; CI run 852 succeeded.
- Regression-test commit: `e29a47a4357ec8c5cb3563dded5a3fad54f4de5c`; CI run 853 succeeded.
- This is source-level validation only; it does not replace Cloudflare runtime, D1 migration, or browser testing. No Production deployment or database migration was performed.


### Owner customer directory pagination hardening — 2026-12-13

- The Owner customer directory now parses its own pagination values before issuing D1 queries: integer limit is clamped to 1–100, and integer offset is clamped to 0–500,000. Fractional, non-finite, and unsafe values fall back to safe defaults.
- Added regression coverage for valid pagination, fractional values, Infinity/NaN, negative values, and upper-bound clamping.
- GitHub Actions validation run 49046065771 completed successfully for commit 42b405bc0247672ab6ce081534669c14c89da592.
- This is source-level validation only. It does not represent a live Cloudflare Worker request, D1 runtime test, browser test, deployment, or migration application. Production and main remain untouched.


### Staff support response caching protection
- Manager/Admin ticket list responses contain assigned-customer contact fields; ticket detail responses contain support conversation content.
- Both routes now return `Cache-Control: no-store` to prevent browser and intermediary caching of staff support data.
- Added source-level regression assertions for both response headers.
- GitHub Actions code validation passed for the implementation; test commit validation is pending at the time of this documentation update.
- This is source-level validation only; it does not represent a live Worker, browser, or Cloudflare runtime test.


### Owner support ticket data minimization
- Owner ticket detail no longer selects every support-ticket column; it returns only ticket ID, customer ID, subject, category, status, timestamps, and the customer email/display name needed by the console.
- Owner ticket list and conversation detail responses now set `Cache-Control: no-store`.
- Added source-level regression checks for the explicit projection and both no-store responses.
- No live Worker, browser, or Cloudflare runtime test is implied by these checks.


### Public plan availability and customer-record cache protection
- Public plan cards now require an explicit `is_available` value from the API before rendering a purchase link. Missing, false, or non-true availability is fail-closed and displayed as `به‌زودی · سرور در دسترس نیست`; no plan records are deleted or edited.
- The API availability flag represents a compatible online WireGuard server. Backend checkout guards remain authoritative and reject unavailable plans.
- Owner customer detail responses now set `Cache-Control: no-store` because they include customer identity, order/subscription history, and staff assignment information.
- Added source-level regression checks for the public availability gate and Owner customer detail cache header.
- GitHub Actions validates code and source assertions; this is not a live Cloudflare Worker, D1, or browser test.


## Automated verification added for release workstreams 1, 2, 5 and 6
- GitHub Actions now installs Playwright Chromium and runs a real headless browser smoke test against the static public, customer, staff, access and Owner pages at a mobile viewport.
- Browser smoke checks exercise the public plan catalogue with mocked API responses, verify that unavailable plans do not expose purchase links, verify RTL page loading, and verify that the Owner panel's real catalog notification refreshes the open public homepage through BroadcastChannel.
- The SQLite migration regression fixture now starts from a clean database and applies migrations 0001–0013 in order. It exercises WireGuard-only database guards, wallet-ledger constraints/immutability, grouped-order and idempotency integrity, and payment-state transitions.
- These automated tests are deterministic fixtures. They do not connect to Cloudflare, staging D1, a real payment provider, or a VPN vendor. Staging authentication, real API/database behavior, production-like mobile interaction, and release review remain manual gates.


### Browser verification results and defect fixed
- Playwright/Chromium run passed on commit `724940c47eb4b01b357f38bd37f7542fc8952202`: public, access, customer, staff and Owner pages loaded without uncaught browser errors; all portal pages declared RTL and had no horizontal overflow at 390px mobile and 1365px desktop viewports.
- The browser test exposed a real Staff pagination defect: plural list names were being used to build DOM IDs, while the actual controls use singular IDs (`orderPrev`, `customerPrev`, `subscriptionPrev`, `ticketPrev`). Both pagination state rendering and event binding now use an explicit mapping. The source regression test checks all four mappings; the subsequent browser run passed.
- Browser integration verifies both Owner catalog notifications and Owner site-settings notifications refresh an already-open public homepage through the actual BroadcastChannel notifier.
- The public catalog test verifies only plans explicitly marked available by the API expose a purchase link. The mobile homepage test verifies the health/status surface and no horizontal overflow.
- This remains a deterministic browser test with mocked API responses, not a live Cloudflare or staging-D1 test.


## 2026-12-30 — unified portal layout and expanded browser verification

- Added the shared `nex-ping-final-layout.css` stylesheet to the public homepage, access page, customer portal, staff workspace, and Owner command center to align the portal surfaces and responsive layout.
- Expanded the Playwright browser checks to verify customer navigation between Buy, Account, and Orders; multi-plan cart behavior including quantity edits, individual removal, and clear-cart state; and navigation across all 11 Owner command-center sections.
- GitHub Actions run `52738827136` for commit `689744528407bed69b286cce4fe7ce8613bbb921` completed successfully. The browser test passed the five-page RTL/no-horizontal-overflow checks at widths from 320px to 1365px, customer navigation and cart checks, all 11 Owner tabs, and the no-uncaught-browser-errors check. Worker/page syntax, security regression checks, and disposable SQLite migration fixtures also passed.
- This run uses mocked browser APIs and disposable SQLite fixtures. It does not prove that the latest branch is deployed to Cloudflare, that staging D1 has migrations 0008–0013 applied, or that real customer/Owner sessions work against live staging.
- Release blockers remain: verify and reconcile the live staging D1 schema before applying any migration; deploy the reviewed branch to the isolated staging Worker and perform the documented manual acceptance tests; integrate and verify the actual WireGuard seller API and payment gateway; complete email verification/abuse controls; and run end-to-end provisioning, payment, renewal, refund, and usage-sync tests. Production and `main` remain untouched.
