-- Forward-only append-only guard for checkout idempotency replay records.
-- Apply only after migrations 0008–0011 have been verified on isolated staging.
-- The Worker inserts and reads these records; it does not update or delete them.

CREATE TRIGGER IF NOT EXISTS customer_checkout_idempotency_restrict_update
BEFORE UPDATE ON customer_checkout_idempotency
BEGIN
  SELECT RAISE(ABORT, 'checkout idempotency records are immutable');
END;

CREATE TRIGGER IF NOT EXISTS customer_checkout_idempotency_restrict_delete
BEFORE DELETE ON customer_checkout_idempotency
BEGIN
  SELECT RAISE(ABORT, 'checkout idempotency records cannot be deleted');
END;
