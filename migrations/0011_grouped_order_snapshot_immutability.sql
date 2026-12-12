-- Forward-only immutability guards for financial and grouped-order snapshots.
-- Apply only after migrations 0008, 0009 and 0010 have been verified on staging.
-- Mutable lifecycle fields (order status/paid_at and group status) remain writable.

CREATE TRIGGER IF NOT EXISTS customer_order_group_items_restrict_update
BEFORE UPDATE ON customer_order_group_items
BEGIN
  SELECT RAISE(ABORT, 'grouped order item snapshots are immutable');
END;

CREATE TRIGGER IF NOT EXISTS customer_order_group_items_restrict_delete
BEFORE DELETE ON customer_order_group_items
BEGIN
  SELECT RAISE(ABORT, 'grouped order item snapshots cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS customer_order_groups_snapshot_restrict_update
BEFORE UPDATE OF id, total_amount, currency, created_at ON customer_order_groups
BEGIN
  SELECT RAISE(ABORT, 'order group financial snapshot fields are immutable');
END;

CREATE TRIGGER IF NOT EXISTS orders_snapshot_restrict_update
BEFORE UPDATE OF id, customer_id, plan_id, amount_minor, currency, created_at ON orders
BEGIN
  SELECT RAISE(ABORT, 'order financial snapshot fields are immutable');
END;
