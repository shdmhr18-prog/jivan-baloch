-- 0013: enforce order payment timestamp consistency and legal lifecycle transitions.
-- Forward-only: existing rows are not rewritten. Run the preflight queries in the
-- staging migration runbook and review any legacy inconsistencies before applying.

CREATE TRIGGER IF NOT EXISTS orders_payment_state_insert
BEFORE INSERT ON orders
WHEN
  (NEW.status IN ('paid','refunded') AND NEW.paid_at IS NULL)
  OR (NEW.status IN ('pending','cancelled','failed') AND NEW.paid_at IS NOT NULL)
BEGIN
  SELECT RAISE(ABORT, 'order status and paid_at are inconsistent');
END;

CREATE TRIGGER IF NOT EXISTS orders_payment_state_update
BEFORE UPDATE OF status, paid_at ON orders
WHEN
  (NEW.status IN ('paid','refunded') AND NEW.paid_at IS NULL)
  OR (NEW.status IN ('pending','cancelled','failed') AND NEW.paid_at IS NOT NULL)
BEGIN
  SELECT RAISE(ABORT, 'order status and paid_at are inconsistent');
END;

CREATE TRIGGER IF NOT EXISTS orders_status_transition_guard
BEFORE UPDATE OF status ON orders
WHEN OLD.status <> NEW.status
  AND NOT (
    (OLD.status='pending' AND NEW.status IN ('paid','cancelled','failed'))
    OR (OLD.status='paid' AND NEW.status='refunded')
  )
BEGIN
  SELECT RAISE(ABORT, 'illegal order status transition');
END;

CREATE TRIGGER IF NOT EXISTS orders_paid_at_immutable
BEFORE UPDATE OF paid_at ON orders
WHEN OLD.paid_at IS NOT NULL AND NEW.paid_at IS NOT OLD.paid_at
BEGIN
  SELECT RAISE(ABORT, 'order settlement timestamp is immutable');
END;
