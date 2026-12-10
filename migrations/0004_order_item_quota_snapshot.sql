-- Preserve the purchased quota on each order line so historical finance
-- estimates do not change when an Owner edits a plan's traffic allowance.
-- Apply only to the isolated nex-ping-staging database after reviewing the target.
ALTER TABLE customer_order_group_items
  ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 0 CHECK(quota_bytes >= 0);

-- Legacy order lines cannot recover the original quota if a plan was edited
-- before this migration; this backfill records the currently available value.
UPDATE customer_order_group_items
SET quota_bytes = COALESCE((
  SELECT p.quota_bytes
  FROM plans p
  WHERE p.id = customer_order_group_items.plan_id
), 0)
WHERE quota_bytes = 0;
