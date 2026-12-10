-- NEX PING now sells WireGuard only. Preserve historical orders while moving the active catalog.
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
UPDATE vpn_servers
SET supported_protocols = CASE
  WHEN instr(',' || upper(coalesce(supported_protocols,'')) || ',', ',WIREGUARD,') > 0
    THEN 'WIREGUARD'
  ELSE ''
END;
