-- NEX PING staging schema only.
-- This migration creates empty tables and indexes; it does not copy production data.
-- Do not add owner credentials, customer records, orders, sessions, or secrets here.

PRAGMA foreign_keys = ON;

CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT);
CREATE TABLE customer_cart_items (id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, plan_id TEXT NOT NULL, quantity INTEGER NOT NULL DEFAULT 1 CHECK(quantity BETWEEN 1 AND 20), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(customer_id, plan_id));
CREATE TABLE customer_order_group_items (id TEXT PRIMARY KEY, group_id TEXT NOT NULL, order_id TEXT NOT NULL, plan_id TEXT NOT NULL, plan_title TEXT NOT NULL, quantity INTEGER NOT NULL, unit_price INTEGER NOT NULL, line_total INTEGER NOT NULL);
CREATE TABLE customer_order_groups (id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, total_amount INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'TOMAN', status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL);
CREATE TABLE customer_otp_attempts (phone_hash TEXT NOT NULL, created_at INTEGER NOT NULL, outcome TEXT NOT NULL CHECK(outcome IN ('sent','verified','failed')));
CREATE TABLE customer_otp_requests (id TEXT PRIMARY KEY, phone_hash TEXT NOT NULL, code_hash TEXT NOT NULL, salt TEXT NOT NULL, ip_hash TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5), sent INTEGER NOT NULL DEFAULT 0 CHECK(sent IN (0,1)), consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1)));
CREATE TABLE customers (id TEXT PRIMARY KEY, phone TEXT, phone_hash TEXT UNIQUE, display_name TEXT, email TEXT, status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','blocked','pending')), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, password_hash TEXT);
CREATE TABLE customer_sessions (token_hash TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)));
CREATE TABLE discount_codes (id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE COLLATE NOCASE, discount_type TEXT NOT NULL CHECK(discount_type IN ('percent','fixed')), discount_value INTEGER NOT NULL CHECK(discount_value > 0), min_order_minor INTEGER NOT NULL DEFAULT 0, max_discount_minor INTEGER, max_uses INTEGER, per_customer_limit INTEGER, usage_count INTEGER NOT NULL DEFAULT 0, starts_at INTEGER, expires_at INTEGER, applies_to_all INTEGER NOT NULL DEFAULT 1, is_active INTEGER NOT NULL DEFAULT 1, created_by TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE discount_customer_rules (discount_id TEXT NOT NULL REFERENCES discount_codes(id), customer_id TEXT NOT NULL REFERENCES customers(id), PRIMARY KEY (discount_id, customer_id));
CREATE TABLE discount_plan_rules (discount_id TEXT NOT NULL REFERENCES discount_codes(id), plan_id TEXT NOT NULL REFERENCES plans(id), PRIMARY KEY (discount_id, plan_id));
CREATE TABLE discount_redemptions (id TEXT PRIMARY KEY, discount_id TEXT NOT NULL REFERENCES discount_codes(id), customer_id TEXT NOT NULL REFERENCES customers(id), order_group_id TEXT, order_id TEXT, discount_amount_minor INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE login_fail (ip TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE orders (id TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES customers(id), plan_id TEXT NOT NULL REFERENCES plans(id), amount_minor INTEGER NOT NULL CHECK(amount_minor >= 0), currency TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','cancelled','refunded','failed')), created_at INTEGER NOT NULL, paid_at INTEGER);
CREATE TABLE overrides (role TEXT NOT NULL, perm TEXT NOT NULL, enabled INTEGER NOT NULL, PRIMARY KEY(role,perm));
CREATE TABLE owner_account (singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1), email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE owner_login_limits (key_hash TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE owner_sessions (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE payment_events (id TEXT PRIMARY KEY, order_id TEXT NOT NULL REFERENCES orders(id), provider TEXT NOT NULL, provider_event_id TEXT, status TEXT NOT NULL, amount_minor INTEGER, currency TEXT, received_at INTEGER NOT NULL, verified_at INTEGER, UNIQUE(provider,provider_event_id));
CREATE TABLE plans (id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', duration_days INTEGER NOT NULL CHECK(duration_days BETWEEN 1 AND 3650), quota_bytes INTEGER, device_limit INTEGER NOT NULL DEFAULT 1 CHECK(device_limit BETWEEN 1 AND 20), price_minor INTEGER NOT NULL CHECK(price_minor >= 0), currency TEXT NOT NULL DEFAULT 'USD', is_active INTEGER NOT NULL DEFAULT 0 CHECK(is_active IN (0,1)), sort_order INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE plan_price_rules (plan_id TEXT PRIMARY KEY REFERENCES plans(id), special_price_minor INTEGER, auto_discount_percent INTEGER, starts_at INTEGER, ends_at INTEGER, is_active INTEGER NOT NULL DEFAULT 1, updated_by TEXT, updated_at INTEGER NOT NULL);
CREATE TABLE roles (role TEXT PRIMARY KEY CHECK(role IN ('MANAGER','ADMIN')), percent INTEGER NOT NULL CHECK(percent BETWEEN 0 AND 100 AND percent % 5 = 0));
CREATE TABLE security_events (id TEXT PRIMARY KEY, actor_type TEXT NOT NULL, actor_id TEXT, event_type TEXT NOT NULL, ip_address TEXT, detail TEXT, created_at INTEGER NOT NULL);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, created INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, elevated_until INTEGER NOT NULL DEFAULT 0);
CREATE TABLE site_settings (setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL, updated_by TEXT, updated_at INTEGER NOT NULL);
CREATE TABLE staff_accounts (id TEXT PRIMARY KEY, email TEXT NOT NULL COLLATE NOCASE UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('MANAGER', 'ADMIN')), manager_id TEXT REFERENCES staff_accounts(id) ON DELETE RESTRICT, status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'blocked')), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, CHECK ((role = 'MANAGER' AND manager_id IS NULL) OR (role = 'ADMIN' AND manager_id IS NOT NULL)));
CREATE TABLE staff_customer_assignments (customer_id TEXT PRIMARY KEY REFERENCES customers(id), manager_id TEXT NOT NULL REFERENCES staff_accounts(id), admin_id TEXT REFERENCES staff_accounts(id), assigned_by TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE staff_permissions (staff_id TEXT NOT NULL REFERENCES staff_accounts(id), permission_key TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, granted_by TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY (staff_id, permission_key));
CREATE TABLE staff_session_revocations (token_hash TEXT PRIMARY KEY, revoked_by TEXT, revoked_at INTEGER NOT NULL);
CREATE TABLE staff_sessions (token_hash TEXT PRIMARY KEY, staff_id TEXT NOT NULL REFERENCES staff_accounts(id) ON DELETE CASCADE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0, 1)));
CREATE TABLE vpn_servers (id TEXT PRIMARY KEY, label TEXT NOT NULL, region TEXT NOT NULL, provider_ref TEXT, status TEXT NOT NULL DEFAULT 'unconfigured' CHECK(status IN ('unconfigured','online','offline','maintenance')), capacity_limit INTEGER NOT NULL DEFAULT 0 CHECK(capacity_limit >= 0), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE subscriptions (id TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES customers(id), order_id TEXT NOT NULL UNIQUE REFERENCES orders(id), plan_id TEXT NOT NULL REFERENCES plans(id), server_id TEXT REFERENCES vpn_servers(id), status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','expired','suspended','revoked')), starts_at INTEGER, expires_at INTEGER, quota_bytes INTEGER, usage_bytes INTEGER NOT NULL DEFAULT 0 CHECK(usage_bytes >= 0), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE support_tickets (id TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES customers(id), subject TEXT NOT NULL, category TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','waiting','resolved','closed')), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE support_messages (id TEXT PRIMARY KEY, ticket_id TEXT NOT NULL REFERENCES support_tickets(id) ON DELETE CASCADE, sender_type TEXT NOT NULL CHECK(sender_type IN ('customer','staff')), sender_id TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE vpn_credentials (id TEXT PRIMARY KEY, subscription_id TEXT NOT NULL UNIQUE REFERENCES subscriptions(id) ON DELETE CASCADE, encrypted_config BLOB NOT NULL, encryption_key_id TEXT NOT NULL, config_hash TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER);

CREATE INDEX customer_otp_expiry ON customer_otp_requests(expires_at);
CREATE INDEX customer_otp_ip_time ON customer_otp_requests(ip_hash,created_at);
CREATE INDEX customer_otp_phone_time ON customer_otp_requests(phone_hash,created_at);
CREATE INDEX customer_otp_rate ON customer_otp_attempts(phone_hash,created_at);
CREATE INDEX customer_sessions_expiry ON customer_sessions(expires_at,revoked);
CREATE INDEX idx_customer_cart_customer ON customer_cart_items(customer_id);
CREATE INDEX idx_customer_order_group_items_group ON customer_order_group_items(group_id);
CREATE INDEX idx_customer_order_groups_customer ON customer_order_groups(customer_id, created_at);
CREATE UNIQUE INDEX idx_customers_email_unique ON customers(email) WHERE email IS NOT NULL;
CREATE INDEX idx_staff_assign_admin ON staff_customer_assignments(admin_id);
CREATE INDEX idx_staff_assign_manager ON staff_customer_assignments(manager_id);
CREATE INDEX idx_staff_manager ON staff_accounts(manager_id);
CREATE INDEX idx_staff_sessions_account ON staff_sessions(staff_id);
CREATE INDEX orders_customer_created ON orders(customer_id,created_at);
CREATE INDEX subscriptions_customer_status ON subscriptions(customer_id,status,expires_at);
CREATE INDEX support_ticket_messages ON support_messages(ticket_id,created_at);
