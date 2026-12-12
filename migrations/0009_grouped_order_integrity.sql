-- Forward-only integrity guards for grouped orders and checkout idempotency.
-- Apply only after the orphan preflight queries below return zero rows.
--
-- Preflight:
-- SELECT i.id FROM customer_order_group_items i
-- LEFT JOIN customer_order_groups g ON g.id=i.group_id
-- LEFT JOIN orders o ON o.id=i.order_id
-- WHERE g.id IS NULL OR o.id IS NULL OR g.customer_id<>o.customer_id OR i.plan_id<>o.plan_id;
--
-- SELECT x.id FROM customer_checkout_idempotency x
-- LEFT JOIN customers c ON c.id=x.customer_id
-- LEFT JOIN customer_order_groups g ON g.id=x.group_id
-- WHERE c.id IS NULL OR g.id IS NULL OR g.customer_id<>x.customer_id;
--
-- These triggers protect new writes without rebuilding historical tables or
-- deleting customer/order/finance records.

CREATE TRIGGER IF NOT EXISTS customer_order_group_items_integrity_insert
BEFORE INSERT ON customer_order_group_items
WHEN NOT EXISTS (
  SELECT 1
  FROM customer_order_groups g
  JOIN orders o ON o.id=NEW.order_id
  WHERE g.id=NEW.group_id
    AND g.customer_id=o.customer_id
    AND o.plan_id=NEW.plan_id
)
BEGIN
  SELECT RAISE(ABORT, 'order group item must match its group, customer, order and plan');
END;

CREATE TRIGGER IF NOT EXISTS customer_order_group_items_integrity_update
BEFORE UPDATE OF group_id, order_id, plan_id ON customer_order_group_items
WHEN NOT EXISTS (
  SELECT 1
  FROM customer_order_groups g
  JOIN orders o ON o.id=NEW.order_id
  WHERE g.id=NEW.group_id
    AND g.customer_id=o.customer_id
    AND o.plan_id=NEW.plan_id
)
BEGIN
  SELECT RAISE(ABORT, 'order group item must match its group, customer, order and plan');
END;

CREATE TRIGGER IF NOT EXISTS customer_checkout_idempotency_integrity_insert
BEFORE INSERT ON customer_checkout_idempotency
WHEN NOT EXISTS (
  SELECT 1
  FROM customers c
  JOIN customer_order_groups g ON g.customer_id=c.id
  WHERE c.id=NEW.customer_id AND g.id=NEW.group_id
)
BEGIN
  SELECT RAISE(ABORT, 'checkout idempotency must reference its customer order group');
END;

CREATE TRIGGER IF NOT EXISTS customer_checkout_idempotency_integrity_update
BEFORE UPDATE OF customer_id, group_id ON customer_checkout_idempotency
WHEN NOT EXISTS (
  SELECT 1
  FROM customers c
  JOIN customer_order_groups g ON g.customer_id=c.id
  WHERE c.id=NEW.customer_id AND g.id=NEW.group_id
)
BEGIN
  SELECT RAISE(ABORT, 'checkout idempotency must reference its customer order group');
END;
