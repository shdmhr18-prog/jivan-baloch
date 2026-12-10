-- NEX PING catalog and welcome-credit expansion.
-- Apply only to the isolated nex-ping-staging database after reviewing the target.
ALTER TABLE plans ADD COLUMN protocol TEXT NOT NULL DEFAULT 'V2RAY'
  CHECK(protocol IN ('V2RAY','WIREGUARD'));
ALTER TABLE plans ADD COLUMN region_code TEXT NOT NULL DEFAULT 'GLOBAL'
  CHECK(length(region_code) BETWEEN 2 AND 32);
CREATE INDEX idx_plans_public_catalog
  ON plans(is_active, protocol, region_code, sort_order);

-- One immutable welcome grant per customer account. Traffic consumption is
-- updated only by the future provisioning/usage synchronizer, never by the browser.
CREATE TABLE customer_bonus_credits (
  customer_id TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,
  granted_bytes INTEGER NOT NULL CHECK(granted_bytes = 104857600),
  remaining_bytes INTEGER NOT NULL CHECK(remaining_bytes >= 0 AND remaining_bytes <= granted_bytes),
  source TEXT NOT NULL DEFAULT 'welcome_signup' CHECK(source = 'welcome_signup'),
  status TEXT NOT NULL DEFAULT 'available' CHECK(status IN ('available','consumed','revoked')),
  granted_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  consumed_at INTEGER
);
CREATE INDEX idx_customer_bonus_status ON customer_bonus_credits(status, updated_at);
