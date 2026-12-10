-- Explicit protocol capabilities for each managed VPN server.
-- Apply after migrations 0001 through 0004 on staging only.
ALTER TABLE vpn_servers ADD COLUMN supported_protocols TEXT NOT NULL DEFAULT '';
