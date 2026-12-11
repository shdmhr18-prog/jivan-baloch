# NEX PING — staging schema update 0002

This change is intended for the isolated **nex-ping-staging** D1 database only.

- Database name: `nex-ping-staging`
- Database ID: `fdbeb74b-28ac-4e71-ac40-baee8258f02b`
- Never run this SQL against `jivan-baloch-prod` or any production database.

## Current staging status — 2026-12-12

Migrations `0001` through `0007` have already been manually applied to the isolated `nex-ping-staging` database and their schema objects were checked. The database does not have a `d1_migrations` history table from that manual bootstrap.

**The numbered apply steps below are historical setup instructions, not instructions to run now. Do not execute migration 0002, 0003, 0004, or 0005 again.** Before any future schema change, inspect the live staging schema and apply only a new migration that is confirmed absent. Never use these instructions against Production.

## Why this migration exists

It adds:
- `plans.protocol` (`V2RAY` or `WIREGUARD`)
- `plans.region_code` (for example `GLOBAL` or `TURKEY`)
- `customer_bonus_credits`, a one-row-per-customer ledger for the one-time 100 MiB welcome grant.

The registration endpoint writes the customer, session, bonus credit, and audit event in one D1 batch. The customer cannot choose the credited amount from the browser.

## Important: staging was bootstrapped manually

The current staging database was originally created from the schema-only SQL directly, not through Wrangler's migration tracker. Do **not** blindly run `wrangler d1 migrations apply` yet: if the `d1_migrations` table has no baseline record, Wrangler may try to execute `0001_staging_schema.sql` again against tables that already exist.

Cloudflare records applied migration names in `d1_migrations`; the migration tracker must be reconciled before using the automated apply command. See the official [D1 migrations guide](https://developers.cloudflare.com/d1/reference/migrations/).

## Apply procedure when staging is ready

1. Open Cloudflare → D1 → `nex-ping-staging` → Console.
2. Confirm the database name at the top before running anything.
3. Run the contents of `migrations/0002_catalog_and_welcome_bonus.sql` exactly once.
4. Verify:

```sql
PRAGMA table_info(plans);

SELECT name
FROM sqlite_master
WHERE type = 'table' AND name = 'customer_bonus_credits';

PRAGMA foreign_key_check;
```

5. Do not apply this migration to Production.

## Operational limitation

The 100 MiB record is a server-side welcome-credit balance. It becomes usable VPN traffic only after the upstream seller-panel adapter and usage synchronization are connected. This migration does not create a VPN account or pretend that traffic has already been provisioned.


## Migration 0003 — optional plan/server assignment

After migration 0002 is applied and verified on the isolated `nex-ping-staging` database, apply `migrations/0003_plan_server_binding.sql` exactly once. It adds nullable `plans.server_id` referencing `vpn_servers(id)` with `ON DELETE SET NULL`, plus an index. Existing plans remain unassigned. Do not apply to Production. The Owner server inventory and plan assignment UI requires both migrations 0002 and 0003 to be present in staging.


## Migration 0004 — preserve purchased plan quota

After migrations 0002 and 0003 are applied and verified on the isolated staging database, apply `migrations/0004_order_item_quota_snapshot.sql` exactly once. It adds `customer_order_group_items.quota_bytes` and backfills legacy rows from the currently available plan quota.

New checkout rows snapshot the plan quota at purchase time. Finance reports use that snapshot first, so later Owner edits to a plan's traffic allowance do not rewrite the estimated traffic cost for future reports. For old rows, the backfill can only use the plan value available when migration 0004 is applied; it cannot reconstruct a historical quota that was changed earlier.

Verify on staging:

```sql
PRAGMA table_info(customer_order_group_items);

SELECT COUNT(*) AS order_lines_without_quota
FROM customer_order_group_items
WHERE quota_bytes = 0;
```

A zero quota can be legitimate only if the underlying plan truly has no quota; investigate unexpected zero values before relying on margin reports. Do not apply migration 0004 to Production until the staging release is reviewed and explicitly approved.


## Migration 0005 — declared server protocol capabilities

After migrations 0002, 0003, and 0004 have been applied and verified on the isolated `nex-ping-staging` database, apply `migrations/0005_server_protocol_capabilities.sql` exactly once. It adds `vpn_servers.supported_protocols`, a comma-separated capability list containing only `V2RAY` and/or `WIREGUARD`. Existing servers receive an empty value, which is intentionally treated as supporting neither protocol until the Owner explicitly records verified capabilities.

Verify on staging:

```sql
PRAGMA table_info(vpn_servers);

SELECT id, label, region, status, supported_protocols
FROM vpn_servers
ORDER BY created_at DESC;
```

The Owner server editor can record capabilities after this migration. Do not mark a protocol as supported unless the upstream server/provider actually supports it. The field is operational metadata, not a live vendor API probe. Do not apply migration 0005 to Production without explicit release approval.
