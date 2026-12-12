-- Forward-only parent-row integrity guards for grouped orders.
-- Apply after migrations 0008 and 0009. These guards preserve financial history
-- and prevent parent edits/deletes from invalidating existing group-item references.

CREATE TRIGGER IF NOT EXISTS customer_order_groups_customer_integrity_update
BEFORE UPDATE OF customer_id ON customer_order_groups
WHEN EXISTS (
  SELECT 1
  FROM customer_order_group_items i
  JOIN orders o ON o.id=i.order_id
  WHERE i.group_id=OLD.id AND o.customer_id<>NEW.customer_id
)
OR EXISTS (
  SELECT 1 FROM customer_checkout_idempotency x
  WHERE x.group_id=OLD.id AND x.customer_id<>NEW.customer_id
)
BEGIN
  SELECT RAISE(ABORT, 'order group customer cannot diverge from its orders or idempotency record');
END;

CREATE TRIGGER IF NOT EXISTS orders_group_integrity_update
BEFORE UPDATE OF customer_id, plan_id ON orders
WHEN EXISTS (
  SELECT 1
  FROM customer_order_group_items i
  JOIN customer_order_groups g ON g.id=i.group_id
  WHERE i.order_id=OLD.id
    AND (g.customer_id<>NEW.customer_id OR i.plan_id<>NEW.plan_id)
)
BEGIN
  SELECT RAISE(ABORT, 'order customer or plan cannot diverge from its order group item');
END;

CREATE TRIGGER IF NOT EXISTS customer_order_groups_restrict_delete
BEFORE DELETE ON customer_order_groups
WHEN EXISTS (
  SELECT 1 FROM customer_order_group_items i WHERE i.group_id=OLD.id
)
OR EXISTS (
  SELECT 1 FROM customer_checkout_idempotency x WHERE x.group_id=OLD.id
)
BEGIN
  SELECT RAISE(ABORT, 'order group with historical order or idempotency references cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS orders_restrict_group_delete
BEFORE DELETE ON orders
WHEN EXISTS (
  SELECT 1 FROM customer_order_group_items i WHERE i.order_id=OLD.id
)
BEGIN
  SELECT RAISE(ABORT, 'order referenced by an order group item cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS customers_restrict_group_delete
BEFORE DELETE ON customers
WHEN EXISTS (
  SELECT 1 FROM customer_order_groups g WHERE g.customer_id=OLD.id
)
OR EXISTS (
  SELECT 1 FROM customer_checkout_idempotency x WHERE x.customer_id=OLD.id
)
BEGIN
  SELECT RAISE(ABORT, 'customer with grouped order history cannot be deleted');
END;
