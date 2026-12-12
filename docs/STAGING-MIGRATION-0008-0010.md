# NEX PING — safe staging application of migrations 0008–0012

This is an operator checklist, not an automated migration runner. It applies only to the isolated `nex-ping-staging` D1 database. Never select the production database or run these instructions against it.

## Known state and stop conditions

- Migrations `0001`–`0007` were previously applied manually to staging.
- Application of `0008` was not confirmed.
- Migrations `0009`, `0010`, and `0011` are repository files and have **not** been confirmed on staging.
- Do not rerun `0001`–`0007`.
- Do not infer migration state from GitHub. Check the live staging D1 database before changing it.
- If the Cloudflare console does not clearly identify database `nex-ping-staging` and its staging UUID, stop. Do not proceed.

## 1. Verify the selected database and existing objects

In Cloudflare Dashboard, open **Workers & Pages → D1 → nex-ping-staging → Console**. Confirm the database name and UUID against the staging environment record before running SQL.

Run this read-only query:

```sql
SELECT name, type
FROM sqlite_master
WHERE type IN ('table', 'trigger')
ORDER BY type, name;
```

Confirm the base tables exist: `customers`, `orders`, `customer_order_groups`, and `customer_order_group_items`.

Check whether migration 0008's table exists:

```sql
SELECT name
FROM sqlite_master
WHERE type='table' AND name='customer_checkout_idempotency';
```

If the table exists, inspect its columns before deciding whether 0008 is already present:

```sql
PRAGMA table_info(customer_checkout_idempotency);
```

Expected columns: `id`, `customer_id`, `idempotency_key`, `group_id`, `response_json`, `created_at`. If the table exists with a different shape, stop and investigate; do not try to repair it by blindly rerunning migrations.

## 2. Apply migration 0008 only if its table is absent

Open `migrations/0008_customer_checkout_idempotency.sql` on the `nex-ping-reimagined` branch. Copy and execute its complete contents in the **staging D1 Console only**.

Then rerun the table/column checks above. Confirm the unique index/constraint is present:

```sql
PRAGMA index_list(customer_checkout_idempotency);
```

If the table already existed with the expected columns and uniqueness constraint, record 0008 as present and do not needlessly rerun it.

## 3. Run migration 0009 preflight queries

Both queries must return **zero rows** before applying 0009.

Grouped-order references:

```sql
SELECT i.id, i.group_id, i.order_id, i.plan_id
FROM customer_order_group_items i
LEFT JOIN customer_order_groups g ON g.id=i.group_id
LEFT JOIN orders o ON o.id=i.order_id
WHERE g.id IS NULL
   OR o.id IS NULL
   OR g.customer_id<>o.customer_id
   OR i.plan_id<>o.plan_id;
```

Checkout idempotency references:

```sql
SELECT x.id, x.customer_id, x.group_id
FROM customer_checkout_idempotency x
LEFT JOIN customers c ON c.id=x.customer_id
LEFT JOIN customer_order_groups g ON g.id=x.group_id
WHERE c.id IS NULL
   OR g.id IS NULL
   OR g.customer_id<>x.customer_id;
```

If either query returns rows, stop. Do not delete or rewrite customer, order, payment, discount, or financial records to make the checks pass. Investigate the returned IDs and prepare a reviewed, forward-only repair plan first.

## 4. Apply migration 0009

Only after both preflight queries return zero rows, open `migrations/0009_grouped_order_integrity.sql` on the development branch, copy its complete contents, and execute them in staging D1.

Verify all four triggers exist:

```sql
SELECT name
FROM sqlite_master
WHERE type='trigger'
  AND name IN (
    'customer_order_group_items_integrity_insert',
    'customer_order_group_items_integrity_update',
    'customer_checkout_idempotency_integrity_insert',
    'customer_checkout_idempotency_integrity_update'
  )
ORDER BY name;
```

Expected: exactly four rows.

## 5. Apply migration 0010

Open `migrations/0010_grouped_order_parent_integrity.sql` on the development branch, copy its complete contents, and execute them in staging D1 only.

Verify all five triggers exist:

```sql
SELECT name
FROM sqlite_master
WHERE type='trigger'
  AND name IN (
    'customer_order_groups_customer_integrity_update',
    'orders_group_integrity_update',
    'customer_order_groups_restrict_delete',
    'orders_restrict_group_delete',
    'customers_restrict_group_delete'
  )
ORDER BY name;
```

Expected: exactly five rows.

## 6. Apply migration 0011

Apply `migrations/0011_grouped_order_snapshot_immutability.sql` only after migrations 0008, 0009, and 0010 have been verified on staging. This migration does not delete or rewrite rows. It blocks updates/deletes to grouped-order line snapshots and blocks edits to financial identity/amount fields on orders and order groups. Lifecycle fields used by the application (`orders.status`, `orders.paid_at`, and `customer_order_groups.status`) remain mutable.

Verify all four triggers exist:

```sql
SELECT name
FROM sqlite_master
WHERE type='trigger'
  AND name IN (
    'customer_order_group_items_restrict_update',
    'customer_order_group_items_restrict_delete',
    'customer_order_groups_snapshot_restrict_update',
    'orders_snapshot_restrict_update'
  )
ORDER BY name;
```

Expected: exactly four rows. If an existing workflow unexpectedly requires editing or deleting a grouped-order snapshot, stop and review that workflow before applying this migration.

## 7. Apply migration 0012

Apply `migrations/0012_checkout_idempotency_immutability.sql` only after migrations 0008–0011 have been verified on staging. The Worker currently inserts and reads checkout idempotency records but does not update or delete them. This migration makes those replay records append-only so a retry cannot silently receive a rewritten stored response.

Verify both triggers exist:

```sql
SELECT name
FROM sqlite_master
WHERE type='trigger'
  AND name IN (
    'customer_checkout_idempotency_restrict_update',
    'customer_checkout_idempotency_restrict_delete'
  )
ORDER BY name;
```

Expected: exactly two rows. If a future retention or repair workflow needs to remove these records, design and review a separate controlled policy before changing this guard.

## 8. Apply migration 0013

Before applying, run this preflight query in staging D1. It must return **zero rows**:

```sql
SELECT id, status, paid_at
FROM orders
WHERE (status IN ('paid','refunded') AND paid_at IS NULL)
   OR (status IN ('pending','cancelled','failed') AND paid_at IS NOT NULL);
```

If rows are returned, stop and review each order's payment history. Do not rewrite financial records merely to satisfy the migration.

After confirming zero rows, apply `migrations/0013_order_payment_state_integrity.sql` in staging D1 only. It adds four database guards:
- Payment/refund statuses require a non-null settlement timestamp; pending/cancelled/failed statuses require it to be null.
- Only pending → paid/cancelled/failed and paid → refunded transitions are allowed.
- Once set, `paid_at` cannot be changed or cleared.

Verify exactly four triggers exist:

```sql
SELECT name
FROM sqlite_master
WHERE type='trigger'
  AND name IN (
    'orders_payment_state_insert',
    'orders_payment_state_update',
    'orders_status_transition_guard',
    'orders_paid_at_immutable'
  )
ORDER BY name;
```

Expected: exactly four rows. This migration does not create a payment gateway or mark any order as paid; a future verified gateway webhook must perform the permitted pending → paid transition with its trusted settlement timestamp.

## 9. Record and verify

- Record the staging database name/UUID, date, operator, and which migrations were confirmed.
- Re-run both 0009 preflight queries; they should still return zero rows. Confirm the five 0010, four 0011, and two 0012 triggers are present.
- Run the staging health check and the checkout/order-history test plan in `docs/STAGING-TEST-PLAN.md`.
- Do not test destructive DELETE statements against real staging customer/order records. Use disposable fixtures only if a controlled SQL behavior test is separately approved.
- Do not mark payment or VPN provisioning as operational based on migration success.

## Important

A successful GitHub Actions run validates source syntax and static security assertions; it does not execute SQL against Cloudflare D1. This guide does not claim that any migration has been applied. Production remains untouched unless the Owner separately approves a production migration plan.
