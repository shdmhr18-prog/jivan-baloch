-- Persist customer-scoped checkout idempotency so network retries cannot create duplicate order groups.
CREATE TABLE IF NOT EXISTS customer_checkout_idempotency (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  group_id TEXT NOT NULL,
  response_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(customer_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_customer_checkout_idempotency_group
  ON customer_checkout_idempotency(customer_id, group_id);
