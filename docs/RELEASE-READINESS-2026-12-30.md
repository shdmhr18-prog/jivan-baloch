# NEX PING — release-readiness checkpoint

**Checkpoint date:** 2026-12-30  
**Branch:** `nex-ping-reimagined`  
**Scope:** isolated development/staging preparation only. Production Worker, production D1, and `main` are out of scope.

## Verified in this checkpoint

- The latest visual-layout commit is `a67c7a52182cf7152ecc1b0b2abba04db24625c4`.
- GitHub Actions run `52743637001` for that exact commit completed with **success**.
- Its single validation job completed all listed steps successfully:
  1. Cloudflare Worker module syntax.
  2. Owner extension JavaScript syntax.
  3. Authorization and session boundary regression checks.
  4. SQL migration chain against disposable SQLite fixtures.
  5. Playwright/Chromium dependency installation.
  6. Public and Owner browser integration smoke tests.
  7. Inline script syntax on all five pages: `index.html`, `access.html`, `customer.html`, `staff.html`, and `owner.html`.
- Page-scoped redesign classes are present on the five main pages. The shared visual layer now uses the black/charcoal and metallic-gold direction with tighter desktop/mobile spacing.
- `wrangler.staging.toml` points to Worker `nex-ping-staging` and D1 `nex-ping-staging`; the production config remains separate.
- The customer UI contains cart, removal, clear, and checkout paths. The Owner UI contains plan, discount, manager, support, expense, and server-management areas. These code-presence checks do not prove every live workflow succeeds.

## Not verified / still blocked

- **Hero artwork:** the homepage still embeds the previous headset-gamer image. The selected soldier artwork has not yet been committed into the repository or served by the site.
- **Visual acceptance:** the latest workflow is not a screenshot-based design review. No fresh desktop/mobile screenshots have been captured and visually approved for all five pages.
- **Live staging deployment:** this checkpoint did not deploy to Cloudflare. The staging URL must not be presented as showing this branch until a staging deployment and post-deploy check are completed.
- **Live staging D1:** automated SQLite fixtures are disposable local test data; they are not proof that the current Cloudflare staging D1 has the expected schema or records.
- **VPN provisioning:** no verified provider API integration or live WireGuard server readiness is established. Do not manually mark a server online or claim that VPN credentials are automatically delivered.
- **Payment:** checkout remains a pending order flow while payment is unconfigured. No verified payment initiation, server-to-server transaction verification, signed callback/webhook, refund, or settlement integration is present.
- **Customer cart end-to-end:** code contains add/remove/clear/checkout paths, but this workflow needs dedicated browser tests for multi-item cart changes, unavailable plans, quantity/line removal, empty-cart behavior, and concurrent checkout.
- **Full mobile visual coverage:** current CI smoke tests are not a complete visual review at every requested breakpoint and do not certify every panel action on a physical Android device.

## Release gates before sharing a new staging preview

1. Commit and serve the chosen hero artwork; verify image dimensions, crop, alt text, cache behavior, and mobile rendering.
2. Run screenshot-based visual review of all five pages at representative phone and desktop sizes; fix any clipping, overlap, overflow, or unreadable controls.
3. Add/execute focused customer cart and checkout browser tests, including multi-item add/remove/clear and unavailable-plan states.
4. Deploy the feature branch only with `wrangler.staging.toml` to the isolated staging Worker, after checking the exact Worker and D1 binding.
5. Run live staging health, authentication, customer isolation, cart, Owner, Staff, and API smoke tests; capture sanitized evidence.
6. Keep payment and provider provisioning marked unavailable until official provider documentation, sandbox credentials, and end-to-end verification are supplied.
7. Do not merge to `main` or deploy production without a separate explicit release approval.

## Important boundary

Passing repository CI means the checks listed above passed. It does **not** mean the live site is fully finished, payment-ready, connected to a VPN seller, deployed to staging, or production-ready.