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
- Submit a valid cart checkout and verify exactly one pending order group is created and the cart is cleared.
- Retry checkout with an empty cart and send two near-simultaneous checkout requests; verify no duplicate order group or duplicate coupon redemption is created.
- Confirm the interface clearly states that order creation is not payment.

### 6. Owner operations and finance
- Test customer assignment, unpaid order cancellation, support ticket reply/status changes, staff performance reports, expenses and effective-dated traffic cost rates.
- Verify paid orders cannot be cancelled by the unpaid-order cancellation route.
- Verify audit and security-event records are written for successful mutations and not written for rejected/stale mutations.
- Verify financial totals are labeled as recorded database values; do not treat an order marked refunded as proof of a provider/bank refund.
- Verify traffic cost is labeled as an estimate based on plan quota and the effective rate, not actual traffic consumption.

### 7. Browser and mobile checks
- Test the public site, customer page, staff page and Owner dashboard in a desktop browser and on a mobile viewport.
- Check Persian RTL layout, navigation, empty/loading/error states, forms, pagination, tables, confirmation dialogs and logout.
- Check browser console and network responses for failed requests, JavaScript errors, leaked secrets or mixed-origin requests.

## Release blockers

Do not merge or deploy to production until all applicable staging tests pass, unresolved failures are fixed, and the Owner explicitly approves the production release. Payment and VPN provisioning must remain labeled unavailable until their real providers/servers are connected and independently tested.
