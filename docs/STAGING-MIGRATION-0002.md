# NEX PING — staging schema update 0002

This change is intended for the isolated **nex-ping-staging** D1 database only.

- Database name: `nex-ping-staging`
- Database ID: `fdbeb74b-28ac-4e71-ac40-baee8258f02b`
- Never run this SQL against `jivan-baloch-prod` or any production database.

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
