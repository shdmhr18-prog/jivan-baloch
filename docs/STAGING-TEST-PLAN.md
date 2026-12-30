# NEX PING — isolated staging verification plan

This document is a release gate for the feature branch. It is intentionally a test plan, not a deployment script. Do not point staging at the production D1 database.

## Environment isolation requirements

- Create a separate Cloudflare Worker for staging (for example, `nex-ping-staging`).
- Create a separate D1 database for staging. Record its database UUID; do not reuse the production database UUID.
- Bind the staging database to the staging Worker using the binding name `DB`.
- Configure staging-only secrets and variables. Never copy a production setup secret into a test environment.
- Deploy only the staging Worker after reviewing its Worker name, D1 database binding and secrets.
- Use test email addresses and non-production credentials. Do not import production customer, order, password or VPN credential rows.
- Keep the production Worker, production D1 and `main` unchanged during this plan.

## Automated checks in the feature branch

GitHub Actions runs the following checks on pushes to this branch:
- Worker module and Owner extension JavaScript syntax.
- Source-level authorization/session and security regression assertions.
- The complete SQL migration chain 0001–0013 against a disposable in-memory SQLite database, including WireGuard capability restrictions, wallet append-only constraints, grouped-order/idempotency integrity and payment-state transitions.
- Static inline-script syntax validation for the five site pages.
- Playwright/Chromium browser smoke tests at mobile (390px) and desktop (1365px) widths, including public catalog availability states, healthy/failed/recovered health-panel states, RTL loading and horizontal-overflow checks on all portal pages, uncaught browser errors, and Owner-to-public catalog plus site-settings refresh via the actual BroadcastChannel notifier.

These automated checks do not substitute for the live staging tests below. They do not execute the Worker inside Cloudflare, connect to staging D1, validate real cookies or secrets, or contact a VPN/payment provider.

## Test sequence and expected results

### 1. Health and schema bootstrap
- Call the staging health endpoint.
- Expected: success response and database connected.
- Open the staging D1 console and confirm the application tables exist after the relevant bootstrap/setup routes have run.
- Confirm the production D1 database has not been selected in the staging binding.

### 2. One-time Owner setup and authentication
- Set a new staging-only Owner setup secret.
- Create the first Owner with a test email and a strong unique password.
- Attempt a second Owner setup.
- Expected: first setup succeeds; second setup is rejected and no second Owner is created.
- Log in, inspect the Owner dashboard, log out, and verify the old session no longer authenticates.
- Do not record or share the setup secret or password in screenshots or chat.

### 3. Staff hierarchy and permissions
- As Owner, create a Manager; as that Manager, create an Admin.
- Verify an Admin cannot create staff or open Owner APIs.
- Verify a Manager can manage only their own Admins.
- Create a second Manager and verify neither Manager can view the other's assigned customers or Admin accounts.
- Disable an account and verify its existing sessions stop working.
- Change a permission as Owner and verify the corresponding navigation and API access change.

### 4. Customer account isolation
- Register two test customers using separate email addresses and passwords.
- Verify duplicate registration is rejected.
- Verify each customer can see only their own profile, orders, subscriptions, cart and tickets.
- Change one customer's display name and password; verify the active session behavior and that other sessions are revoked as specified.
- Attempt cross-customer reads and mutations using the other test account; expect authorization failure or an empty scoped result.

### 5. Plans, discounts and checkout
- Verify public plans show the existing configured Toman values; do not alter production prices.
- In staging only, create a test plan and verify create/edit/disable behavior.
- Create percentage and fixed-amount coupons; test minimum order, maximum discount, date window, global limit, per-customer limit, plan restriction and customer restriction.
- Assign each test plan to a staging WireGuard server marked online; verify unassigned, offline, or protocol-incompatible plans are not purchasable.
- Keep an unavailable plan already in a customer's cart; verify the cart line remains visible for removal and checkout rejects it with a readiness message.
- Submit a valid cart checkout and verify exactly one pending order group is created and the cart is cleared.
- Retry checkout with an empty cart and send two near-simultaneous checkout requests; verify no duplicate order group or duplicate coupon redemption is created.
- Create a pending checkout using a test coupon, then cancel the whole unpaid order group as the customer. Verify every child order and the parent group become cancelled, the coupon redemption row is removed, and the coupon's global usage counter decreases exactly once.
- Repeat the cancellation request and simulate two near-simultaneous cancellation requests; verify the already-cancelled order remains cancelled and the coupon usage counter is not decremented a second time.
- Attempt to cancel a paid group and a group containing a non-pending child order; verify the API rejects the request and does not change coupon usage or write a successful-cancellation audit event.
- Confirm the interface clearly states that order creation is not payment.

### 5A. Server inventory, protocol compatibility and capacity guards
- The current isolated staging D1 was previously bootstrapped manually through migrations `0001`–`0007`. **Do not rerun any of them** and do not apply them blindly; inspect the live schema first and prepare a new forward-only migration only if a verified schema gap exists.
- Verify `vpn_servers.supported_protocols` exists and that server rows remain unconfigured until the Owner records verified WireGuard support.
- WireGuard is the only supported protocol. Create a staging server with `WIREGUARD`, assign a WireGuard plan, and verify unsupported protocol values are rejected by both the Worker and database triggers.
- Change the server region or supported protocol list; verify the API rejects changes that would invalidate an assigned plan.
- Verify the Owner editor does not offer a manual `online` option and the API rejects attempts to set `status: online` (HTTP 409). Only provider integration may establish verified online readiness; do not create fake online servers.
- The current schema has no live provisioning/usage integration; do not fabricate active subscriptions merely to simulate provider capacity. Test capacity guards only with clearly marked disposable staging fixtures and remove them afterward.
- Verify the Owner UI displays active-subscription count versus configured limit and that the WireGuard capability control works on a phone.
- Remember: `online` and supported protocols are Owner-maintained metadata, not live provider health or verified provisioning.

### 5B. Welcome credit ledger
- Register a new staging customer and verify exactly one 104857600-byte welcome-credit row is created.
- Attempt duplicate registration and repeated credit creation; verify the unique customer constraint prevents a second grant.
- Verify the customer API returns the recorded balance and the browser cannot choose or increase the credited amount.
- Do not interpret the ledger as usable VPN traffic until provider usage synchronization is connected.

### 6. Owner operations and finance
- Test customer assignment, unpaid order cancellation, support ticket reply/status changes, staff performance reports, expenses and effective-dated traffic cost rates.
- Verify paid orders cannot be cancelled by the unpaid-order cancellation route.
- Verify audit and security-event records are written for successful mutations and not written for rejected/stale mutations.
- Verify financial totals are labeled as recorded database values; do not treat an order marked refunded as proof of a provider/bank refund.
- Verify traffic cost is labeled as an estimate based on plan quota and the effective rate, not actual traffic consumption.

### 6A. Public system-status panel
- Open the staging homepage and verify the status panel is visible unless the Owner has disabled the Network section.
- Confirm API status reflects the actual `/api/health` HTTP response.
- Confirm database status is shown as connected only when the health response reports `database="connected"`.
- Simulate an unavailable health endpoint in a disposable test environment and verify the panel shows an error state rather than a green/online claim.
- Confirm the payment and automatic WireGuard provisioning cards remain marked pending until their real integrations are configured and end-to-end tested.
- Confirm the disclaimer states that the health check does not verify VPN-node health or ping quality.

### 7. Browser and mobile checks
- Test the public site, customer page, staff page and Owner dashboard in a desktop browser and on a mobile viewport.
- Check Persian RTL layout, navigation, empty/loading/error states, forms, pagination, tables, confirmation dialogs and logout.
- Check browser console and network responses for failed requests, JavaScript errors, leaked secrets or mixed-origin requests.

## Release blockers

Do not merge or deploy to production until all applicable staging tests pass, unresolved failures are fixed, and the Owner explicitly approves the production release. Payment and VPN provisioning must remain labeled unavailable until their real providers/servers are connected and independently tested.
