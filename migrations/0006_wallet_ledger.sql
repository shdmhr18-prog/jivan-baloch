-- NEX PING wallet ledger, staging schema.
-- Idempotent: safe if the API has already initialized the empty ledger.
-- This creates no balances and does not credit any customer.
CREATE TABLE IF NOT EXISTS wallet_transactions (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL REFERENCES customers(id),
  amount_minor INTEGER NOT NULL CHECK(amount_minor <> 0),
  currency TEXT NOT NULL DEFAULT 'TOMAN' CHECK(currency = 'TOMAN'),
  transaction_type TEXT NOT NULL CHECK(transaction_type IN ('credit','debit','refund','adjustment')),
  status TEXT NOT NULL DEFAULT 'posted' CHECK(status = 'posted'),
  description TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  actor TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wallet_transactions_customer_time
  ON wallet_transactions(customer_id, created_at DESC);
CREATE TRIGGER IF NOT EXISTS wallet_transactions_no_update
BEFORE UPDATE ON wallet_transactions
BEGIN
  SELECT RAISE(ABORT, 'wallet ledger is append-only');
END;
CREATE TRIGGER IF NOT EXISTS wallet_transactions_no_delete
BEFORE DELETE ON wallet_transactions
BEGIN
  SELECT RAISE(ABORT, 'wallet ledger is append-only');
END;
