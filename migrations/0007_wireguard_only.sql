-- NEX PING sells WireGuard only. Preserve historical orders while moving the active catalog.
-- Detach plans from servers that did not advertise WireGuard before the change.
UPDATE plans
SET server_id = CASE
  WHEN server_id IS NOT NULL AND EXISTS (
    SELECT 1 FROM vpn_servers s
    WHERE s.id = plans.server_id
      AND instr(',' || upper(coalesce(s.supported_protocols,'')) || ',', ',WIREGUARD,') > 0
  ) THEN server_id
  ELSE NULL
END,
protocol = 'WIREGUARD';

-- Keep only the remaining supported capability on the server registry.
-- An empty string means that no protocol is configured on that server yet.
UPDATE vpn_servers
SET supported_protocols = CASE
  WHEN instr(',' || upper(coalesce(supported_protocols,'')) || ',', ',WIREGUARD,') > 0
    THEN 'WIREGUARD'
  ELSE ''
END;

-- Enforce the catalog protocol in the database, not only in the Worker API.
-- Normalize case and whitespace and fail closed for null or empty values.
CREATE TRIGGER plans_wireguard_only_insert
BEFORE INSERT ON plans
WHEN upper(trim(coalesce(NEW.protocol, ''))) <> 'WIREGUARD'
BEGIN
  SELECT RAISE(ABORT, 'Only WireGuard plans are allowed');
END;

CREATE TRIGGER plans_wireguard_only_update
BEFORE UPDATE OF protocol ON plans
WHEN upper(trim(coalesce(NEW.protocol, ''))) <> 'WIREGUARD'
BEGIN
  SELECT RAISE(ABORT, 'Only WireGuard plans are allowed');
END;

-- A server may have no configured capability yet, or advertise WireGuard only.
CREATE TRIGGER vpn_servers_wireguard_only_insert
BEFORE INSERT ON vpn_servers
WHEN upper(trim(coalesce(NEW.supported_protocols, ''))) NOT IN ('WIREGUARD', '')
BEGIN
  SELECT RAISE(ABORT, 'Only WireGuard server capability is allowed');
END;

CREATE TRIGGER vpn_servers_wireguard_only_update
BEFORE UPDATE OF supported_protocols ON vpn_servers
WHEN upper(trim(coalesce(NEW.supported_protocols, ''))) NOT IN ('WIREGUARD', '')
BEGIN
  SELECT RAISE(ABORT, 'Only WireGuard server capability is allowed');
END;
