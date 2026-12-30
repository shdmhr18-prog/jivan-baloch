# NEX PING — visual redesign audit

## Decision

Do not append another global stylesheet or continue patching the current cascade. Rebuild the visual system deliberately while preserving the existing application logic, API contracts, authentication, cart, checkout safeguards, support workflows, and Owner/Staff capabilities.

## Confirmed causes in the current repository

- The public homepage loads its own large inline stylesheet and then three global stylesheets: `nex-ping-redesign.css`, `nex-ping-responsive.css`, and `nex-ping-final-layout.css`.
- Customer, Staff, and Owner pages each load a stack of shared stylesheets (including `nex-ping-unified.css`, theme/original/redesign/responsive/final-layout files), while also containing large page-local style blocks and appended theme override blocks.
- The shared stylesheets define overlapping global rules for `body`, headers, brands, cards, buttons, forms, navigation, panels, and mobile layouts. Several use `!important`; later stylesheets override earlier styles. The palette also changes between navy/cyan/violet, green/gold, and black/gold.
- Generic selectors such as `.brand`, `.nav`, `.panel`, `.card`, `.top`, and `.header` are reused for different structures on different pages. Global styling these names can change layout in places that were not intended.
- The customer, staff, and owner pages have different information architecture and cannot safely be made consistent by applying identical structural rules to all of them.
- The previous responsive smoke test checked horizontal overflow and some navigation/cart interactions. It did not establish visual quality, correct vertical placement, hierarchy, spacing, or screenshot equivalence across breakpoints.

## Redesign direction

- Brand: NEX PING, Persian RTL, premium charcoal/obsidian with restrained metallic gold; neon accents only for meaningful status and interaction states.
- Visual character: bespoke gaming-network command interface, layered depth, precise typography, strong editorial hierarchy, restrained 3D perspective/lighting, no noisy glow or excessive glass blur.
- Public storefront: distinctive hero and network visualization; obvious plan comparison; clear purchase journey; transparent availability and payment state; customer registration/login entry points with clear labels.
- Customer: shopping-first experience, with a familiar catalog/cart/order journey; cart editing and removal remain obvious; account and support are secondary but easy to find.
- Staff and Owner: operational dashboards with separate, consistent layouts; dense data must remain readable on desktop and usable on mobile. Owner mobile navigation must not cover content or cause sections to jump.
- Motion: short, purposeful transitions; respect reduced-motion settings; no animation required for basic operation.
- Performance: avoid heavy blur, large continuously animated 3D scenes, layout-shifting assets, and unnecessary dependencies. Use CSS depth and lightweight SVG/canvas only where measured and justified.

## Required implementation sequence

1. Capture the current page structure and existing functional contracts before visual edits.
2. Define page-scoped design tokens and components; stop using broad generic selectors to restyle unrelated page structures.
3. Rebuild the public homepage layout first, then access, customer, staff, and Owner layouts in separate passes.
4. Preserve element IDs, form names, data attributes, event listeners, API routes, and state transitions unless a functional change is separately tested.
5. Remove obsolete stylesheet links and duplicate appended theme blocks only after confirming which rules are replaced.
6. Run syntax, accessibility, interaction, and responsive tests at 320, 360, 390, 430, 600, 768, 900, 1024, and 1365px.
7. Add screenshot-based visual review for top, middle, and bottom of each page at mobile and desktop widths. A no-overflow test alone is not visual acceptance.
8. Test guest registration/login, authenticated customer views, cart add/change/remove/clear, order states, support, staff access, and all Owner tabs.
9. Keep all work on `nex-ping-reimagined`. Never deploy or change production as part of this redesign.

## Acceptance criteria

- No accidental vertical displacement, overlap, clipped controls, or unexpected sticky/fixed elements.
- Consistent brand, typography, spacing, button hierarchy, card geometry, and navigation behavior without flattening the differences between customer and management workflows.
- Desktop and mobile both look intentionally designed, not merely squeezed versions of each other.
- No regression in authentication, catalog, cart, checkout safeguards, orders, support, staff, or Owner actions.
- All visual claims backed by screenshots and browser checks; no claim of live staging deployment unless the staging environment is actually deployed and inspected.

## Explicitly out of scope until separate integration work

- Real payment gateway and settlement/webhook verification.
- VPN seller/provider API, real server provisioning, and subscription delivery.
- Production deployment, domain configuration, search indexing, and public launch.
