-- Link each catalog plan to an optional managed VPN server.
-- Apply after 0001_staging_schema.sql and 0002_catalog_and_welcome_bonus.sql.
ALTER TABLE plans ADD COLUMN server_id TEXT REFERENCES vpn_servers(id) ON DELETE SET NULL;
CREATE INDEX idx_plans_server_id ON plans(server_id);
