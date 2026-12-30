const encoder = new TextEncoder();
// Keep this value aligned with verifyPassword's accepted stored-hash format.
// Raising it requires backward-compatible verification plus successful-login rehashing;
// changing only this constant would lock out every account with an older hash.
// Review Worker CPU limits before increasing the iteration count.
const PBKDF2_ITERATIONS = 100000;

const SECURITY_HEADERS = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Strict-Transport-Security": "max-age=31536000",
  // Inline scripts/styles are currently used by the static pages. Keep them working
  // while restricting resource origins and disabling plugins/embedding by other sites.
  "Content-Security-Policy": "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'; form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: https:; connect-src 'self'; upgrade-insecure-requests"
});

function applySecurityHeaders(response) {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    headers.set(name, value);
  }
  // Never let browsers or shared caches retain the owner, staff, customer,
  // or public HTML application shell after access/session state changes.
  if ((headers.get("Content-Type") || "").toLowerCase().includes("text/html")) {
    headers.set("Cache-Control", "no-store");
    headers.set("Pragma", "no-cache");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function json(data, status = 200, headers = {}) {
  const responseHeaders = new Headers({
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    ...SECURITY_HEADERS,
    ...headers
  });
  return Response.json(data, { status, headers: responseHeaders });
}

function serverSupportsProtocol(server, protocol) {
  const supported = String(server?.supported_protocols || "").split(",").map(value => value.trim().toUpperCase()).filter(Boolean);
  return supported.includes(String(protocol || "").trim().toUpperCase());
}

function regionMatchesPlan(planRegion, serverRegion) {
  const plan = String(planRegion || "").trim().toUpperCase();
  const server = String(serverRegion || "").trim().toUpperCase();
  if (plan === "GLOBAL" || plan === server) return true;
  const prefixes = {
    TURKEY: "TR",
    GERMANY: "DE",
    FRANCE: "FR",
    NETHERLANDS: "NL",
    FINLAND: "FI"
  };
  const prefix = prefixes[plan];
  return Boolean(prefix && (server === prefix || server.startsWith(prefix + "-")));
}

function now() {
  return Math.floor(Date.now() / 1000);
}

function randomHex(bytes = 32) {
  return [...crypto.getRandomValues(new Uint8Array(bytes))]
    .map(b => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function passwordHash(password, saltHex, iterations = PBKDF2_ITERATIONS) {
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{2}/g).map(x => parseInt(x, 16)))
    : crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations,
    hash: "SHA-256"
  }, key, 256);

  const saltString = [...salt]
    .map(b => b.toString(16).padStart(2, "0")).join("");

  return `pbkdf2$${iterations}$${saltString}$${toBase64(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  if (typeof stored !== "string") return false;
  const parts = stored.split("$");

  if (
    parts.length !== 4 ||
    parts[0] !== "pbkdf2" ||
    Number(parts[1]) !== PBKDF2_ITERATIONS ||
    !/^[0-9a-f]{32}$/i.test(parts[2])
  ) return false;

  return constantTimeEqual(await passwordHash(password, parts[2]), stored);
}

async function tokenHash(token) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(token));
  return toBase64(new Uint8Array(digest));
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  return match ? match[1] : null;
}

function ownerCookie(token, maxAge) {
  return `jb_owner=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function clearOwnerCookie() {
  return "jb_owner=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

function staffCookie(token, maxAge) {
  return `jb_staff=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function clearStaffCookie() {
  return "jb_staff=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

function customerCookie(token, maxAge) {
  return `jb_customer=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function clearCustomerCookie() {
  return "jb_customer=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

async function customerAuth(request, env) {
  const token = getCookie(request, "jb_customer");
  if (!token) return null;

  const hash = await tokenHash(token);
  return env.DB.prepare(`
    SELECT c.id, c.email, c.display_name, c.status, c.created_at
    FROM customer_sessions s
    JOIN customers c ON c.id = s.customer_id
    WHERE s.token_hash = ?
      AND s.expires_at > ?
      AND s.revoked = 0
      AND c.status = 'active'
  `).bind(hash, now()).first();
}

function sameOrigin(request) {
  return request.headers.get("Origin") === new URL(request.url).origin;
}

async function ownerAuth(request, env) {
  const token = getCookie(request, "jb_owner");
  if (!token) return null;

  const hash = await tokenHash(token);
  return env.DB.prepare(`
    SELECT id FROM owner_sessions
    WHERE token_hash = ? AND expires_at > ?
      AND EXISTS (SELECT 1 FROM owner_account WHERE singleton_id = 1)
  `).bind(hash, now()).first();
}

async function staffAuth(request, env) {
  const token = getCookie(request, "jb_staff");
  if (!token) return null;

  const hash = await tokenHash(token);

  return env.DB.prepare(`
    SELECT
      s.staff_id AS id,
      a.email,
      a.role,
      a.manager_id,
      a.status,
      a.created_at,
      a.updated_at
    FROM staff_sessions s
    JOIN staff_accounts a ON a.id = s.staff_id
    LEFT JOIN staff_accounts m ON m.id = a.manager_id
    WHERE s.token_hash = ?
      AND s.expires_at > ?
      AND s.revoked = 0
      AND a.status = 'active'
      AND (
        a.role = 'MANAGER'
        OR (
          a.role = 'ADMIN'
          AND m.id IS NOT NULL
          AND m.role = 'MANAGER'
          AND m.status = 'active'
        )
      )
  `).bind(hash, now()).first();
}

const STAFF_PERMISSION_CATALOG = [
  { key: "dashboard.view", label: "مشاهده داشبورد" },
  { key: "orders.view", label: "مشاهده سفارش‌ها" },
  { key: "customers.view", label: "مشاهده مشتریان" },
  { key: "subscriptions.view", label: "مشاهده اشتراک‌ها" },
  { key: "tickets.view", label: "مشاهده تیکت‌ها" },
  { key: "tickets.reply", label: "پاسخ به تیکت‌ها" },
  { key: "tickets.manage", label: "تغییر وضعیت تیکت‌ها" },
  { key: "reports.view", label: "مشاهده گزارش‌ها" },
  { key: "staff.admins.manage", label: "مدیریت ادمین‌های زیرمجموعه" }
];

async function staffHasPermission(env, staffId, permissionKey, role) {
  const row = await env.DB.prepare(`
    SELECT
      a.role AS account_role,
      own.enabled AS own_enabled,
      m.id AS manager_id,
      m.role AS manager_role,
      m.status AS manager_status,
      manager_permission.enabled AS manager_enabled
    FROM staff_accounts a
    LEFT JOIN staff_permissions own
      ON own.staff_id=a.id AND own.permission_key=?
    LEFT JOIN staff_accounts m
      ON m.id=a.manager_id
    LEFT JOIN staff_permissions manager_permission
      ON manager_permission.staff_id=m.id AND manager_permission.permission_key=?
    WHERE a.id=? AND a.status='active'
  `).bind(permissionKey,permissionKey,staffId).first();

  if (!row) return false;

  if (row.account_role === "MANAGER") {
    // Managers retain the existing default until the Owner explicitly configures them.
    return row.own_enabled === null || row.own_enabled === undefined
      ? true
      : Number(row.own_enabled) === 1;
  }

  if (row.account_role !== "ADMIN") return false;

  // An Admin can never exceed the active Manager's effective permission.
  const managerAllows = row.manager_id
    && row.manager_role === "MANAGER"
    && row.manager_status === "active"
    && (row.manager_enabled === null || row.manager_enabled === undefined
      ? true
      : Number(row.manager_enabled) === 1);

  return Boolean(managerAllows) && Number(row.own_enabled) === 1;
}

async function readJson(request, maxBytes = 131072) {
  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) return null;
  const reader = request.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(part.value);
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    try { await reader.cancel(); } catch {}
    return null;
  }
}

async function ensureLoginTable(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS owner_login_limits (
      key_hash TEXT PRIMARY KEY,
      attempts INTEGER NOT NULL DEFAULT 0,
      window_start INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    )
  `).run();
  await env.DB.prepare(`
    CREATE INDEX IF NOT EXISTS idx_owner_login_limits_updated_at
    ON owner_login_limits(updated_at)
  `).run();
  // Retain only recent throttle keys; inactive 24-hour-old keys cannot
  // affect the 15-minute window and otherwise allow unbounded table growth.
  await env.DB.prepare(
    "DELETE FROM owner_login_limits WHERE updated_at < ?"
  ).bind(now() - 86400).run();
}

async function loginLimitKey(request, email, type = "OWNER") {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return tokenHash(`${type}|${ip}|${email}`);
}

async function loginLimitAccountKey(email, type) {
  return tokenHash(type + "|ACCOUNT|" + email);
}

async function loginLimitIpKey(request, type) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return tokenHash(`${type}|${ip}`);
}

async function reserveLoginAttempt(env, key, timestamp, maxAttempts = 5) {
  // Atomically admit a bounded number of requests per key in each 15-minute window.
  // RETURNING yields no row once the limit has already been reached.
  return env.DB.prepare(`
    INSERT INTO owner_login_limits (key_hash, attempts, window_start, updated_at)
    VALUES (?, 1, ?, ?)
    ON CONFLICT(key_hash) DO UPDATE SET
      attempts = CASE
        WHEN ? - owner_login_limits.window_start >= 900 THEN 1
        ELSE owner_login_limits.attempts + 1
      END,
      window_start = CASE
        WHEN ? - owner_login_limits.window_start >= 900 THEN excluded.window_start
        ELSE owner_login_limits.window_start
      END,
      updated_at = excluded.updated_at
    WHERE ? - owner_login_limits.window_start >= 900
       OR owner_login_limits.attempts < ?
    RETURNING attempts
  `).bind(key, timestamp, timestamp, timestamp, timestamp, timestamp, maxAttempts).first();
}

async function writeAudit(env, actor, action, detail = {}) {
  await env.DB.prepare(`
    INSERT INTO audit (ts, actor, action, detail)
    VALUES (?, ?, ?, ?)
  `).bind(now(), actor, action, JSON.stringify(detail)).run();
}

function validEmail(email) {
  return typeof email === "string" &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validPassword(password) {
  return typeof password === "string" &&
    password.length >= 12 &&
    password.length <= 128;
}

function managerDenied() {
  return json({ success: false, message: "Manager access required" }, 403);
}

function ownerCustomerDirectoryParams(url) {
  const rawLimit = url.searchParams.get("limit");
  const parsedLimit = rawLimit === null || rawLimit.trim() === "" ? 50 : Number(rawLimit);
  const limit = Number.isSafeInteger(parsedLimit)
    ? Math.max(1, Math.min(100, parsedLimit))
    : 50;
  const rawOffset = url.searchParams.get("offset");
  const parsedOffset = rawOffset === null || rawOffset.trim() === "" ? 0 : Number(rawOffset);
  const offset = Number.isSafeInteger(parsedOffset) && parsedOffset >= 0
    ? Math.min(500000, parsedOffset)
    : 0;
  return { limit, offset };
}

function pageParams(url) {
  const rawLimit = url.searchParams.get("limit");
  const parsedLimit = rawLimit === null || rawLimit.trim() === "" ? 20 : Number(rawLimit);
  // SQLite LIMIT/OFFSET require integer values. Reject fractional, infinite,
  // and unsafe numeric input instead of forwarding it into a D1 query.
  const limit = Number.isSafeInteger(parsedLimit)
    ? Math.max(1, Math.min(50, parsedLimit))
    : 20;
  const rawOffset = url.searchParams.get("offset");
  if (rawOffset !== null) {
    const parsedOffset = Number(rawOffset);
    const offset = Number.isSafeInteger(parsedOffset) && parsedOffset >= 0
      ? Math.min(500000, parsedOffset)
      : 0;
    return { page: Math.floor(offset / limit) + 1, limit, offset };
  }
  const rawPage = url.searchParams.get("page");
  const parsedPage = rawPage === null || rawPage.trim() === "" ? 1 : Number(rawPage);
  const page = Number.isSafeInteger(parsedPage)
    ? Math.max(1, Math.min(10000, parsedPage))
    : 1;
  return { page, limit, offset: (page - 1) * limit };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // HEALTH
    if (path === "/api/health") {
      try {
        const result = await env.DB.prepare("SELECT 1 AS connected").first();
        return json({
          success: true,
          worker: "NEX PING",
          database: result?.connected === 1 ? "connected" : "error"
        });
      } catch (error) {
        console.error("Health check:", error);
        return json({ success: false, database: "error" }, 500);
      }
    }

    if (path === "/api/site-settings" && method === "GET") {
      try {
        const publicKeys = new Set(["site_title","announcement_enabled","announcement_text","promo_enabled","promo_text","promo_link","maintenance_mode","maintenance_message","hero_badge","hero_title","hero_subtitle","hero_cta_text","hero_cta_link","hero_secondary_text","features_enabled","network_enabled","plans_enabled","games_enabled","faq_enabled"]);
        const rows = await env.DB.prepare("SELECT setting_key, setting_value FROM site_settings").all();
        const settings = {};
        for (const row of rows.results || []) if (publicKeys.has(row.setting_key)) settings[row.setting_key] = row.setting_value;
        return json({ success: true, settings });
      } catch (error) {
        console.error("Public site settings:", error);
        return json({ success: false, message: "تنظیمات سایت دریافت نشد" }, 500);
      }
    }

    // PUBLIC PLANS
    if (path === "/api/plans" && method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT p.id, p.title, p.description, p.duration_days,
            p.quota_bytes, p.device_limit, p.protocol, p.region_code, p.server_id,
            CASE WHEN p.server_id IS NOT NULL AND EXISTS (
              SELECT 1 FROM vpn_servers v
              WHERE v.id = p.server_id AND v.status = 'online'
                AND instr(',' || v.supported_protocols || ',', ',' || p.protocol || ',') > 0
            ) THEN 1 ELSE 0 END AS is_available,
            CASE WHEN r.is_active=1 AND (r.starts_at IS NULL OR r.starts_at<=?)
              AND (r.ends_at IS NULL OR r.ends_at>?)
              THEN CASE WHEN r.special_price_minor IS NOT NULL THEN r.special_price_minor
                WHEN r.auto_discount_percent IS NOT NULL AND r.auto_discount_percent>0
                THEN CAST(ROUND(p.price_minor*(100-r.auto_discount_percent)/100.0) AS INTEGER)
                ELSE p.price_minor END ELSE p.price_minor END AS price_minor,
            p.price_minor AS original_price_minor, p.currency, p.sort_order
          FROM plans p LEFT JOIN plan_price_rules r ON r.plan_id=p.id
          WHERE p.is_active = 1
          ORDER BY p.sort_order ASC, price_minor ASC
        `).bind(now(), now()).all();

        return json({ success: true, plans: result.results || [] });
      } catch (error) {
        console.error("Public plans:", error);
        return json({ success: false, message: "Could not load plans" }, 500);
      }
    }

    // CUSTOMER REGISTRATION
    if (path === "/api/customer/register" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = typeof body.password === "string" ? body.password : "";
      const displayName = typeof body.display_name === "string"
        ? body.display_name.trim().slice(0, 80)
        : "";

      if (!validEmail(email)) {
        return json({ success: false, message: "ایمیل معتبر وارد کنید" }, 400);
      }
      if (!validPassword(password)) {
        return json({ success: false, message: "رمز عبور باید حداقل ۱۲ و حداکثر ۱۲۸ کاراکتر باشد" }, 400);
      }

      try {
        await ensureLoginTable(env);
        const key = await loginLimitKey(request, email, "CUSTOMER_REGISTER");
        const ipKey = await loginLimitIpKey(request, "CUSTOMER_REGISTER_IP");
        const timestamp = now();
        const ipReservation = await reserveLoginAttempt(env, ipKey, timestamp);
        if (!ipReservation) {
          return json({ success: false, message: "از این شبکه ثبت‌نام‌های زیادی انجام شده است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
        }
        const reservation = await reserveLoginAttempt(env, key, timestamp);
        if (!reservation) {
          return json({ success: false, message: "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
        }

        const existing = await env.DB.prepare(
          "SELECT id FROM customers WHERE email = ? LIMIT 1"
        ).bind(email).first();

        if (existing) {
          if (Number(reservation.attempts) >= 5) {
            return json({ success: false, message: "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
          }
          return json({ success: false, message: "این ایمیل قبلاً ثبت‌نام کرده است" }, 409);
        }

        const customerId = crypto.randomUUID();
        const hash = await passwordHash(password);
        // Keep compatibility with the legacy schema where phone and phone_hash are NOT NULL.
        // Customer authentication is email/password; these values are placeholders only and
        // are never used to send SMS or identify the customer for login.
        const legacyPhoneValue = `email:${email}`;
        const legacyPhoneHash = await tokenHash(`email:${email}:${randomHex(8)}`);
        const token = randomHex();
        const expires = timestamp + 86400;
        const sessionHash = await tokenHash(token);
        const registrationResults = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO customers
              (id, phone, phone_hash, display_name, email, status, created_at, updated_at, password_hash)
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)
          `).bind(customerId, legacyPhoneValue, legacyPhoneHash, displayName || null, email, timestamp, timestamp, hash),
          env.DB.prepare(`
            INSERT INTO customer_sessions (token_hash, customer_id, created_at, expires_at, revoked)
            SELECT ?, ?, ?, ?, 0
            WHERE EXISTS (SELECT 1 FROM customers WHERE id=? AND email=? AND status='active')
          `).bind(sessionHash, customerId, timestamp, expires, customerId, email),
          env.DB.prepare(`
            INSERT INTO customer_bonus_credits
              (customer_id, granted_bytes, remaining_bytes, source, status, granted_at, updated_at)
            SELECT ?, 104857600, 104857600, 'welcome_signup', 'available', ?, ?
            WHERE EXISTS (
              SELECT 1 FROM customers WHERE id=? AND email=? AND status='active'
            )
            ON CONFLICT(customer_id) DO NOTHING
          `).bind(customerId, timestamp, timestamp, customerId, email),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, ?, 'WELCOME_BONUS_GRANTED', ?
            WHERE EXISTS (
              SELECT 1 FROM customer_bonus_credits
              WHERE customer_id=? AND source='welcome_signup'
            )
          `).bind(timestamp, `CUSTOMER:${customerId}`, JSON.stringify({ bytes: 104857600 }), customerId),
          env.DB.prepare(`
            INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_REGISTERED', ?, ?
            WHERE EXISTS (
              SELECT 1 FROM customers
              WHERE id=? AND email=? AND status='active'
            )
          `).bind(crypto.randomUUID(), customerId,
            JSON.stringify({ email, welcomeBonusBytes: 104857600 }), timestamp,
            customerId, email),
          env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ?").bind(key)
        ]);
        if (Number(registrationResults?.[0]?.meta?.changes || 0) !== 1 ||
            Number(registrationResults?.[1]?.meta?.changes || 0) !== 1 ||
            Number(registrationResults?.[2]?.meta?.changes || 0) !== 1) {
          return json({ success: false, message: "ثبت‌نام کامل نشد؛ دوباره تلاش کنید" }, 409);
        }

        return json({
          success: true,
          message: "ثبت‌نام با موفقیت انجام شد",
          customer: {
            id: customerId,
            email,
            display_name: displayName || null,
            status: "active",
            created_at: timestamp
          },
          expiresAt: expires
        }, 201, { "Set-Cookie": customerCookie(token, 86400) });
      } catch (error) {
        console.error("Customer registration:", error);
        if (String(error.message || "").includes("UNIQUE")) {
          return json({ success: false, message: "این ایمیل قبلاً ثبت‌نام کرده است" }, 409);
        }
        return json({ success: false, message: "ثبت‌نام انجام نشد؛ دوباره تلاش کنید" }, 500);
      }
    }

    // CUSTOMER LOGIN
    if (path === "/api/customer/login" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = typeof body.password === "string" ? body.password : "";
      if (!validEmail(email) || !password || password.length > 128) {
        return json({ success: false, message: "ایمیل یا رمز عبور اشتباه است" }, 401);
      }

      try {
        await ensureLoginTable(env);
        const key = await loginLimitAccountKey(email, "CUSTOMER");
        const ipKey = await loginLimitIpKey(request, "CUSTOMER_LOGIN_IP");
        const timestamp = now();
        const ipReservation = await reserveLoginAttempt(env, ipKey, timestamp, 30);
        if (!ipReservation) {
          return json({ success: false, message: "از این شبکه تلاش‌های ورود زیادی انجام شده است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
        }
        const reservation = await reserveLoginAttempt(env, key, timestamp);
        if (!reservation) {
          return json({ success: false, message: "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
        }

        const customer = await env.DB.prepare(`
          SELECT id, email, display_name, status, created_at, password_hash
          FROM customers WHERE email = ? LIMIT 1
        `).bind(email).first();

        const valid = customer && customer.status === "active" &&
          await verifyPassword(password, customer.password_hash);

        if (!valid) {
          if (Number(reservation.attempts) >= 5) {
            return json({ success: false, message: "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
          }
          return json({ success: false, message: "ایمیل یا رمز عبور اشتباه است" }, 401);
        }

        await env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ?").bind(key).run();

        const token = randomHex();
        const expires = timestamp + 86400;
        const sessionHash = await tokenHash(token);
        const loginResults = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO customer_sessions (token_hash, customer_id, created_at, expires_at, revoked)
            SELECT ?, id, ?, ?, 0 FROM customers
            WHERE id=? AND email=? AND status='active' AND password_hash=?
          `).bind(sessionHash, timestamp, expires, customer.id, email, customer.password_hash),
          env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ? AND changes()=1").bind(key),
          env.DB.prepare(`
            INSERT INTO audit (ts,actor,action,detail)
            SELECT ?,?,?,? WHERE EXISTS (
              SELECT 1 FROM customer_sessions
              WHERE token_hash=? AND customer_id=? AND revoked=0
            )
          `).bind(timestamp, "CUSTOMER:"+customer.id, "CUSTOMER_LOGGED_IN",
            JSON.stringify({ sessionCreated: true, expiresAt: expires }), sessionHash, customer.id),
          env.DB.prepare(`
            INSERT INTO security_events (id,actor_type,actor_id,event_type,detail,created_at)
            SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_LOGGED_IN', ?, ? WHERE changes()=1
          `).bind(crypto.randomUUID(), customer.id,
            JSON.stringify({ sessionCreated: true, expiresAt: expires }), timestamp)
        ]);
        if (Number(loginResults?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "اطلاعات حساب هم‌زمان تغییر کرده؛ دوباره وارد شوید" }, 409);

        return json({
          success: true,
          expiresAt: expires,
          customer: {
            id: customer.id,
            email: customer.email,
            display_name: customer.display_name,
            status: customer.status,
            created_at: customer.created_at
          }
        }, 200, { "Set-Cookie": customerCookie(token, 86400) });
      } catch (error) {
        console.error("Customer login:", error);
        return json({ success: false, message: "ورود انجام نشد؛ دوباره تلاش کنید" }, 500);
      }
    }

    // CURRENT CUSTOMER SESSION
    if (path === "/api/customer/me" && method === "GET") {
      try {
        const customer = await customerAuth(request, env);
        if (!customer) {
          return json({ success: false, customer: false }, 401);
        }
        const bonus = await env.DB.prepare(`
          SELECT granted_bytes, remaining_bytes, status, granted_at
          FROM customer_bonus_credits WHERE customer_id=? AND source='welcome_signup'
        `).bind(customer.id).first();
        return json({ success: true, customer: { ...customer, welcome_bonus: bonus || null } });
      } catch (error) {
        console.error("Customer session:", error);
        return json({ success: false, customer: false }, 500);
      }
    }


    // CUSTOMER PROFILE UPDATE: the identity and session are taken only from the authenticated cookie.
    if (path === "/api/customer/me" && method === "PATCH") {
      if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
      try {
        const customer = await customerAuth(request, env);
        if (!customer) return json({ success: false, message: "ابتدا وارد حساب مشتری شوید" }, 401);
        const body = await readJson(request);
        if (!body || typeof body.display_name !== "string")
          return json({ success: false, message: "نام واردشده معتبر نیست" }, 400);
        const displayName = body.display_name.trim();
        if (!displayName || displayName.length > 80)
          return json({ success: false, message: "نام باید بین ۱ تا ۸۰ کاراکتر باشد" }, 400);
        const token = getCookie(request, "jb_customer");
        if (!token) return json({ success: false, message: "نشست معتبر پیدا نشد" }, 401);
        const currentHash = await tokenHash(token), timestamp = now();
        const detail = JSON.stringify({ customerId: customer.id, displayNameChanged: true });
        const results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE customers SET display_name=?, updated_at=?
            WHERE id=? AND status='active'
              AND EXISTS (
                SELECT 1 FROM customer_sessions
                WHERE customer_id=? AND token_hash=? AND expires_at>? AND revoked=0
              )
          `).bind(displayName, timestamp, customer.id, customer.id, currentHash, timestamp),
          env.DB.prepare(`
            INSERT INTO audit (ts,actor,action,detail)
            SELECT ?,?,?,? WHERE changes()=1
          `).bind(timestamp, "CUSTOMER:"+customer.id, "CUSTOMER_PROFILE_UPDATED", detail),
          env.DB.prepare(`
            INSERT INTO security_events (id,actor_type,actor_id,event_type,detail,created_at)
            SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_PROFILE_UPDATED', ?, ? WHERE changes()=1
          `).bind(crypto.randomUUID(), customer.id, detail, timestamp)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "نشست منقضی شده یا اطلاعات حساب تغییر کرده است" }, 409);
        return json({
          success: true,
          message: "اطلاعات حساب ذخیره شد",
          customer: { ...customer, display_name: displayName, updated_at: timestamp }
        });
      } catch (error) {
        console.error("Customer profile update:", error);
        return json({ success: false, message: "ذخیره اطلاعات حساب انجام نشد" }, 500);
      }
    }

    // CUSTOMER SUPPORT TICKETS
    if (path === "/api/customer/tickets" && method === "GET") {
      try {
        const customer = await customerAuth(request, env);
        if (!customer) return json({ success: false, message: "ابتدا وارد حساب مشتری شوید" }, 401);
        const { page, limit, offset } = pageParams(url);
        const result = await env.DB.prepare(`
          SELECT t.id, t.subject, t.category, t.status, t.created_at, t.updated_at,
            (SELECT COUNT(*) FROM support_messages m WHERE m.ticket_id = t.id) AS message_count,
            (SELECT MAX(created_at) FROM support_messages m WHERE m.ticket_id = t.id) AS last_message_at
          FROM support_tickets t WHERE t.customer_id = ?
          ORDER BY t.updated_at DESC LIMIT ? OFFSET ?
        `).bind(customer.id, limit, offset).all();
        const count = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM support_tickets WHERE customer_id = ?"
        ).bind(customer.id).first();
        return json({ success: true, tickets: result.results || [],
          pagination: { page, limit, total: count?.total || 0 } },
          200, { "Cache-Control": "no-store" });
      } catch (error) {
        console.error("Customer tickets:", error);
        return json({ success: false, message: "دریافت تیکت‌ها انجام نشد" }, 500);
      }
    }

    if (path === "/api/customer/tickets" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      try {
        const customer = await customerAuth(request, env);
        if (!customer) return json({ success: false, message: "ابتدا وارد حساب مشتری شوید" }, 401);
        const body = await readJson(request);
        if (!body) return json({ success: false, message: "اطلاعات تیکت نامعتبر است" }, 400);
        const subject = typeof body.subject === "string" ? body.subject.trim() : "";
        const category = typeof body.category === "string" ? body.category.trim().toLowerCase() : "";
        const message = typeof body.message === "string" ? body.message.trim() : "";
        if (subject.length < 3 || subject.length > 120)
          return json({ success: false, message: "عنوان باید بین ۳ تا ۱۲۰ کاراکتر باشد" }, 400);
        if (!["technical", "payment", "account", "other"].includes(category))
          return json({ success: false, message: "دسته‌بندی تیکت معتبر نیست" }, 400);
        if (!message || message.length > 5000)
          return json({ success: false, message: "متن پیام باید بین ۱ تا ۵۰۰۰ کاراکتر باشد" }, 400);

        // Limit ticket creation per authenticated customer to reduce support spam.
        // The shared atomic counter uses the existing 15-minute login-throttle table.
        await ensureLoginTable(env);
        const ticketRateKey = await loginLimitAccountKey(customer.id, "CUSTOMER_TICKET_CREATE");
        const ticketReservation = await reserveLoginAttempt(env, ticketRateKey, now(), 5);
        if (!ticketReservation) {
          return json({ success: false, message: "در ۱۵ دقیقه اخیر تعداد زیادی تیکت ثبت کرده‌اید؛ کمی بعد دوباره تلاش کنید" }, 429);
        }

        const timestamp = now(), ticketId = crypto.randomUUID(), messageId = crypto.randomUUID();
        const ticketDetail = JSON.stringify({ ticketId, subject, category });
        const createResults = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO support_tickets (id, customer_id, subject, category, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'open', ?, ?)
          `).bind(ticketId, customer.id, subject, category, timestamp, timestamp),
          env.DB.prepare(`
            INSERT INTO support_messages (id, ticket_id, sender_type, sender_id, body, created_at)
            SELECT ?, ?, 'customer', ?, ?, ?
            WHERE EXISTS (SELECT 1 FROM support_tickets WHERE id=? AND customer_id=?)
          `).bind(messageId, ticketId, customer.id, message, timestamp, ticketId, customer.id),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, ?, 'CUSTOMER_TICKET_CREATED', ?
            WHERE EXISTS (SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?)
          `).bind(timestamp, `CUSTOMER:${customer.id}`, ticketDetail, messageId, ticketId),
          env.DB.prepare(`
            INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_TICKET_CREATED', ?, ?
            WHERE EXISTS (
              SELECT 1 FROM audit
              WHERE ts=? AND actor=? AND action='CUSTOMER_TICKET_CREATED' AND detail=?
            )
          `).bind(crypto.randomUUID(), customer.id, ticketDetail, timestamp,
            timestamp, `CUSTOMER:${customer.id}`, ticketDetail)
        ]);
        if (Number(createResults?.[0]?.meta?.changes || 0) !== 1 ||
            Number(createResults?.[1]?.meta?.changes || 0) !== 1) {
          return json({ success: false, message: "ثبت تیکت انجام نشد؛ دوباره تلاش کنید" }, 409);
        }
        return json({ success: true, message: "تیکت با موفقیت ثبت شد",
          ticket: { id: ticketId, subject, category, status: "open", created_at: timestamp, updated_at: timestamp },
          firstMessage: { id: messageId, ticket_id: ticketId, sender_type: "customer",
            sender_id: customer.id, body: message, created_at: timestamp } },
          201, { "Cache-Control": "no-store" });
      } catch (error) {
        console.error("Create customer ticket:", error);
        return json({ success: false, message: "ثبت تیکت انجام نشد" }, 500);
      }
    }

    if (path.startsWith("/api/customer/tickets/") && !path.endsWith("/messages") && method === "GET") {
      try {
        const customer = await customerAuth(request, env);
        if (!customer) return json({ success: false, message: "ابتدا وارد حساب مشتری شوید" }, 401);
        let ticketId;
        try { ticketId = decodeURIComponent(path.slice("/api/customer/tickets/".length)); }
        catch { return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400); }
        if (!ticketId || ticketId.includes("/"))
          return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400);
        const ticket = await env.DB.prepare(`
          SELECT id, customer_id, subject, category, status, created_at, updated_at
          FROM support_tickets WHERE id = ? AND customer_id = ?
        `).bind(ticketId, customer.id).first();
        if (!ticket) return json({ success: false, message: "تیکت پیدا نشد" }, 404);
        const messages = await env.DB.prepare(`
          SELECT id, ticket_id, sender_type, sender_id, body, created_at
          FROM support_messages WHERE ticket_id = ? ORDER BY created_at ASC
        `).bind(ticketId).all();
        return json({ success: true, ticket, messages: messages.results || [] },
          200, { "Cache-Control": "no-store" });
      } catch (error) {
        console.error("Customer ticket detail:", error);
        return json({ success: false, message: "دریافت جزئیات تیکت انجام نشد" }, 500);
      }
    }

    if (path.startsWith("/api/customer/tickets/") && path.endsWith("/messages") && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      try {
        const customer = await customerAuth(request, env);
        if (!customer) return json({ success: false, message: "ابتدا وارد حساب مشتری شوید" }, 401);
        let ticketId;
        try {
          ticketId = decodeURIComponent(path.slice("/api/customer/tickets/".length, -"/messages".length));
        } catch { return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400); }
        if (!ticketId || ticketId.includes("/"))
          return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400);
        const body = await readJson(request);
        const message = typeof body?.body === "string" ? body.body.trim() : "";
        if (!message || message.length > 5000)
          return json({ success: false, message: "متن پیام باید بین ۱ تا ۵۰۰۰ کاراکتر باشد" }, 400);
        const ticket = await env.DB.prepare(`
          SELECT id, status FROM support_tickets WHERE id = ? AND customer_id = ?
        `).bind(ticketId, customer.id).first();
        if (!ticket) return json({ success: false, message: "تیکت پیدا نشد" }, 404);
        if (ticket.status !== "open")
          return json({ success: false, message: "این تیکت بسته شده است" }, 409);

        // Bound customer replies to prevent message flooding while preserving normal support use.
        await ensureLoginTable(env);
        const replyRateKey = await loginLimitAccountKey(customer.id, "CUSTOMER_TICKET_REPLY");
        const replyReservation = await reserveLoginAttempt(env, replyRateKey, now(), 20);
        if (!replyReservation) {
          return json({ success: false, message: "تعداد پیام‌های شما در این بازه زیاد است؛ ۱۵ دقیقه دیگر دوباره تلاش کنید" }, 429);
        }

        const timestamp = now(), messageId = crypto.randomUUID();
        const replyDetail = JSON.stringify({ ticketId, messageId });
        const replyResults = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO support_messages (id, ticket_id, sender_type, sender_id, body, created_at)
            SELECT ?, ?, 'customer', ?, ?, ?
            WHERE EXISTS (
              SELECT 1 FROM support_tickets
              WHERE id=? AND customer_id=? AND status='open'
            )
          `).bind(messageId, ticketId, customer.id, message, timestamp, ticketId, customer.id),
          env.DB.prepare(`
            UPDATE support_tickets SET updated_at=?
            WHERE id=? AND customer_id=? AND EXISTS (
              SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?
            )
          `).bind(timestamp, ticketId, customer.id, messageId, ticketId),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, ?, 'CUSTOMER_TICKET_MESSAGE_SENT', ?
            WHERE EXISTS (SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?)
          `).bind(timestamp, `CUSTOMER:${customer.id}`, replyDetail, messageId, ticketId),
          env.DB.prepare(`
            INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_TICKET_MESSAGE_SENT', ?, ?
            WHERE EXISTS (
              SELECT 1 FROM audit
              WHERE ts=? AND actor=? AND action='CUSTOMER_TICKET_MESSAGE_SENT' AND detail=?
            )
          `).bind(crypto.randomUUID(), customer.id, replyDetail, timestamp,
            timestamp, `CUSTOMER:${customer.id}`, replyDetail)
        ]);
        if (Number(replyResults?.[0]?.meta?.changes || 0) !== 1) {
          return json({ success: false, message: "این تیکت بسته شده یا دیگر در دسترس نیست" }, 409);
        }
        return json({ success: true, message: "پیام ارسال شد", ticketId,
          sentMessage: { id: messageId, ticket_id: ticketId, sender_type: "customer",
            sender_id: customer.id, body: message, created_at: timestamp } },
          201, { "Cache-Control": "no-store" });
      } catch (error) {
        console.error("Customer ticket reply:", error);
        return json({ success: false, message: "ارسال پیام انجام نشد" }, 500);
      }
    }

    // CUSTOMER PASSWORD CHANGE
    if (path === "/api/customer/change-password" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
      try {
        const customer = await customerAuth(request, env);
        if (!customer) return json({ success: false, message: "ابتدا وارد حساب شوید" }, 401);
        const body = await readJson(request);
        if (!body) return json({ success: false, message: "درخواست نامعتبر است" }, 400);
        const currentPassword = typeof body.currentPassword === "string" ? body.currentPassword : "";
        const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
        const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
        if (!validPassword(newPassword)) return json({ success: false, message: "رمز جدید باید ۱۲ تا ۱۲۸ کاراکتر باشد" }, 400);
        if (newPassword !== confirmPassword) return json({ success: false, message: "تکرار رمز جدید یکسان نیست" }, 400);
        if (currentPassword === newPassword) return json({ success: false, message: "رمز جدید باید با رمز فعلی متفاوت باشد" }, 400);
        const account = await env.DB.prepare("SELECT password_hash FROM customers WHERE id=? AND status='active'").bind(customer.id).first();
        if (!account || !(await verifyPassword(currentPassword, account.password_hash)))
          return json({ success: false, message: "رمز عبور فعلی اشتباه است" }, 403);
        const token = getCookie(request, "jb_customer");
        if (!token) return json({ success: false, message: "نشست معتبر پیدا نشد" }, 401);
        const currentHash = await tokenHash(token), timestamp = now();
        const newHash = await passwordHash(newPassword);
        const results = await env.DB.batch([
          env.DB.prepare("UPDATE customers SET password_hash=?, updated_at=? WHERE id=? AND password_hash=? AND status='active' AND EXISTS (SELECT 1 FROM customer_sessions WHERE customer_id=? AND token_hash=? AND expires_at>? AND revoked=0)").bind(newHash, timestamp, customer.id, account.password_hash, customer.id, currentHash, timestamp),
          env.DB.prepare("UPDATE customer_sessions SET revoked=1 WHERE customer_id=? AND token_hash<>? AND revoked=0 AND EXISTS (SELECT 1 FROM customers WHERE id=? AND password_hash=?)").bind(customer.id, currentHash, customer.id, newHash),
          env.DB.prepare("INSERT INTO audit (ts,actor,action,detail) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM customers WHERE id=? AND password_hash=?)").bind(timestamp, "CUSTOMER:"+customer.id, "CUSTOMER_PASSWORD_CHANGED", JSON.stringify({ revokedOtherSessions: true }), customer.id, newHash),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_PASSWORD_CHANGED', ?, ? WHERE EXISTS (SELECT 1 FROM customers WHERE id=? AND password_hash=?)").bind(crypto.randomUUID(), customer.id, JSON.stringify({ revokedOtherSessions: true }), timestamp, customer.id, newHash)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "اطلاعات حساب هم‌زمان تغییر کرده؛ دوباره وارد شو" }, 409);
        return json({ success: true, message: "رمز عبور تغییر کرد؛ نشست فعلی فعال ماند و نشست‌های دیگر بسته شدند" });
      } catch (error) {
        console.error("Customer password change:", error);
        return json({ success: false, message: "تغییر رمز عبور انجام نشد" }, 500);
      }
    }

    // CUSTOMER LOGOUT
    if (path === "/api/customer/logout" && method === "POST") {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      try {
        const token = getCookie(request, "jb_customer");
        if (token) {
          const sessionHash = await tokenHash(token);
          const session = await env.DB.prepare(`
            SELECT customer_id FROM customer_sessions
            WHERE token_hash=? AND revoked=0
          `).bind(sessionHash).first();
          if (session?.customer_id) {
            const timestamp = now();
            const detail = JSON.stringify({ sessionRevoked: true });
            await env.DB.batch([
              env.DB.prepare(`
                UPDATE customer_sessions SET revoked=1
                WHERE token_hash=? AND customer_id=? AND revoked=0
              `).bind(sessionHash, session.customer_id),
              env.DB.prepare(`
                INSERT INTO audit (ts,actor,action,detail)
                SELECT ?,?,?,? WHERE changes()=1
              `).bind(timestamp, "CUSTOMER:"+session.customer_id, "CUSTOMER_LOGGED_OUT", detail),
              env.DB.prepare(`
                INSERT INTO security_events (id,actor_type,actor_id,event_type,detail,created_at)
                SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_LOGGED_OUT', ?, ? WHERE changes()=1
              `).bind(crypto.randomUUID(), session.customer_id, detail, timestamp)
            ]);
          }
        }
        return json({ success: true, message: "از حساب خارج شدید" }, 200, {
          "Set-Cookie": clearCustomerCookie()
        });
      } catch (error) {
        console.error("Customer logout:", error);
        return json({ success: false, message: "خروج انجام نشد" }, 500);
      }
    }


    // CUSTOMER WALLET: read-only ledger view. No balance can be created or changed by this endpoint.
    if (path === "/api/customer/wallet" && method === "GET") {
      const customer = await customerAuth(request, env);
      if (!customer) return json({ success: false, message: "برای مشاهده کیف پول وارد حساب خود شوید" }, 401);
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS wallet_transactions (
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
        )`).run();
        await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_wallet_transactions_customer_time ON wallet_transactions(customer_id, created_at DESC)").run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS wallet_transactions_no_update
          BEFORE UPDATE ON wallet_transactions
          BEGIN SELECT RAISE(ABORT, 'wallet ledger is append-only'); END`).run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS wallet_transactions_no_delete
          BEFORE DELETE ON wallet_transactions
          BEGIN SELECT RAISE(ABORT, 'wallet ledger is append-only'); END`).run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS wallet_transactions_amount_sign
          BEFORE INSERT ON wallet_transactions
          WHEN (NEW.transaction_type IN ('credit','refund') AND NEW.amount_minor < 0)
            OR (NEW.transaction_type='debit' AND NEW.amount_minor > 0)
          BEGIN SELECT RAISE(ABORT, 'wallet transaction amount sign does not match type'); END`).run();
        const [balance, rows, count] = await Promise.all([
          env.DB.prepare(`SELECT COALESCE(SUM(amount_minor),0) AS balance_minor
            FROM wallet_transactions WHERE customer_id=? AND currency='TOMAN' AND status='posted'`).bind(customer.id).first(),
          env.DB.prepare(`SELECT id, amount_minor, currency, transaction_type, description, created_at
            FROM wallet_transactions WHERE customer_id=? AND currency='TOMAN' AND status='posted'
            ORDER BY created_at DESC, id DESC LIMIT 50`).bind(customer.id).all(),
          env.DB.prepare(`SELECT COUNT(*) AS total
            FROM wallet_transactions WHERE customer_id=? AND currency='TOMAN' AND status='posted'`).bind(customer.id).first()
        ]);
        return json({
          success: true,
          wallet: {
            balance_minor: Number(balance?.balance_minor || 0),
            currency: "TOMAN",
            transaction_count: Number(count?.total || 0),
            transactions_returned: (rows.results || []).length
          },
          transactions: rows.results || [],
          note: "موجودی فقط از تراکنش‌های ثبت‌شده دفترکل محاسبه می‌شود؛ تا اتصال درگاه یا ثبت اعتبار مجاز، موجودی قابل شارژ نیست."
        }, 200, { "Cache-Control": "no-store" });
      } catch (error) {
        console.error("Customer wallet:", error);
        return json({ success: false, message: "اطلاعات کیف پول دریافت نشد" }, 500);
      }
    }

    // CUSTOMER CART: every cart is scoped to the authenticated customer.
    if (path === "/api/customer/cart") {
      const customer = await customerAuth(request, env);
      if (!customer) return json({ success: false, message: "برای ادامه وارد حساب خود شوید" }, 401);

      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS customer_cart_items (
            id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            plan_id TEXT NOT NULL,
            quantity INTEGER NOT NULL DEFAULT 1 CHECK(quantity BETWEEN 1 AND 20),
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            UNIQUE(customer_id, plan_id)
          )
        `).run();

        if (method === "GET") {
          const result = await env.DB.prepare(`
            SELECT ci.id, ci.plan_id, ci.quantity, ci.created_at, ci.updated_at,
              p.title, p.description, p.duration_days, p.quota_bytes,
              CASE WHEN r.is_active=1 AND (r.starts_at IS NULL OR r.starts_at<=?)
                AND (r.ends_at IS NULL OR r.ends_at>?)
                THEN CASE WHEN r.special_price_minor IS NOT NULL THEN r.special_price_minor
                  WHEN r.auto_discount_percent IS NOT NULL AND r.auto_discount_percent>0
                  THEN CAST(ROUND(p.price_minor*(100-r.auto_discount_percent)/100.0) AS INTEGER)
                  ELSE p.price_minor END ELSE p.price_minor END AS price_minor,
              p.price_minor AS original_price_minor, p.currency
            FROM customer_cart_items ci
            JOIN plans p ON p.id = ci.plan_id
            LEFT JOIN plan_price_rules r ON r.plan_id=p.id
            WHERE ci.customer_id = ? AND p.is_active = 1
            ORDER BY ci.created_at ASC
          `).bind(now(), now(), customer.id).all();
          const items = result.results || [];
          const total = items.reduce((sum, item) => sum + Number(item.price_minor || 0) * Number(item.quantity || 1), 0);
          return json({ success: true, items, total, currency: "TOMAN" });
        }

        if (method === "POST") {
          if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
          const body = await readJson(request);
          const planId = String(body?.plan_id || "").trim();
          const quantity = Number(body?.quantity ?? 1);
          if (!planId || planId.length > 100 || !Number.isInteger(quantity) || quantity < 1 || quantity > 20) {
            return json({ success: false, message: "پلن یا تعداد انتخاب‌شده معتبر نیست" }, 400);
          }
          // A cart is a planning area, so customers may save active WireGuard
          // plans before a compatible online server is assigned. Checkout performs
          // the strict live-server readiness check and refuses unsafe orders.
          const plan = await env.DB.prepare(`
            SELECT p.id FROM plans p
            WHERE p.id = ? AND p.is_active = 1 AND upper(p.protocol) = 'WIREGUARD'
          `).bind(planId).first();
          if (!plan) return json({ success: false, message: "این پلن در حال حاضر فعال نیست یا WireGuard نیست" }, 404);

          const timestamp = now();
          await env.DB.prepare(`
            INSERT INTO customer_cart_items (id, customer_id, plan_id, quantity, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(customer_id, plan_id) DO UPDATE SET
              quantity = MIN(customer_cart_items.quantity + excluded.quantity, 20),
              updated_at = excluded.updated_at
          `).bind(crypto.randomUUID(), customer.id, planId, quantity, timestamp, timestamp).run();

          return json({ success: true, message: "پلن به سبد خرید اضافه شد" }, 201);
        }

        if (method === "PUT") {
          if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
          const body = await readJson(request);
          const planId = String(body?.plan_id || "").trim();
          const quantity = Number(body?.quantity);
          if (!planId || planId.length > 100 || !Number.isInteger(quantity) || quantity < 1 || quantity > 20) {
            return json({ success: false, message: "پلن یا تعداد انتخاب‌شده معتبر نیست" }, 400);
          }
          const result = await env.DB.prepare(
            "UPDATE customer_cart_items SET quantity=?, updated_at=? WHERE customer_id=? AND plan_id=?"
          ).bind(quantity, now(), customer.id, planId).run();
          if (Number(result?.meta?.changes || 0) !== 1) {
            return json({ success: false, message: "این پلن در سبد خرید پیدا نشد" }, 404);
          }
          return json({ success: true, message: "تعداد سبد خرید به‌روزرسانی شد" });
        }

        if (method === "DELETE") {
          if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
          const body = await readJson(request);
          if (body?.clear === true) {
            await env.DB.prepare("DELETE FROM customer_cart_items WHERE customer_id = ?")
              .bind(customer.id).run();
            return json({ success: true, message: "سبد خرید خالی شد" });
          }
          const planId = String(body?.plan_id || "").trim();
          if (!planId) return json({ success: false, message: "شناسه پلن نامعتبر است" }, 400);
          await env.DB.prepare("DELETE FROM customer_cart_items WHERE customer_id = ? AND plan_id = ?")
            .bind(customer.id, planId).run();
          return json({ success: true, message: "پلن از سبد حذف شد" });
        }

        return json({ success: false, message: "Method not allowed" }, 405);
      } catch (error) {
        console.error("Customer cart:", error);
        return json({ success: false, message: "مدیریت سبد خرید انجام نشد" }, 500);
      }
    }

    // CUSTOMER CHECKOUT: creates pending orders only; payment must be confirmed by a real gateway.
    if (path === "/api/customer/checkout" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
      const customer = await customerAuth(request, env);
      if (!customer) return json({ success: false, message: "برای ادامه وارد حساب خود شوید" }, 401);

      let pendingReservationStatements = [];
      let expectedRedemptionId = null;
      let idempotencyKey = null;
      try {
        const checkoutBody = await readJson(request);
        if (!checkoutBody || typeof checkoutBody !== "object" || Array.isArray(checkoutBody)) {
          return json({ success: false, message: "درخواست ثبت سفارش نامعتبر است؛ دوباره تلاش کنید" }, 400);
        }
        idempotencyKey = String(checkoutBody.idempotency_key || "").trim();
        if (!/^[a-f0-9-]{36}$/i.test(idempotencyKey)) {
          return json({ success: false, message: "شناسه یکتای ثبت سفارش معتبر نیست؛ صفحه را تازه‌سازی کنید" }, 400);
        }
        const couponCode = String(checkoutBody.coupon_code || "").trim().toUpperCase();
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS customer_checkout_idempotency (
            id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            group_id TEXT NOT NULL,
            response_json TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            UNIQUE(customer_id, idempotency_key)
          )
        `).run();
        const priorCheckout = await env.DB.prepare(`
          SELECT response_json FROM customer_checkout_idempotency
          WHERE customer_id=? AND idempotency_key=?
        `).bind(customer.id, idempotencyKey).first();
        if (priorCheckout?.response_json) {
          try { return json(JSON.parse(priorCheckout.response_json), 201); }
          catch { return json({ success: false, message: "نتیجه سفارش قبلی قابل بازیابی نیست؛ با پشتیبانی تماس بگیرید" }, 500); }
        }
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS customer_order_groups (
            id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            total_amount INTEGER NOT NULL,
            currency TEXT NOT NULL DEFAULT 'TOMAN',
            status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL
          )
        `).run();
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS customer_order_group_items (
            id TEXT PRIMARY KEY,
            group_id TEXT NOT NULL,
            order_id TEXT NOT NULL,
            plan_id TEXT NOT NULL,
            plan_title TEXT NOT NULL,
            quota_bytes INTEGER NOT NULL DEFAULT 0,
            quantity INTEGER NOT NULL,
            unit_price INTEGER NOT NULL,
            line_total INTEGER NOT NULL
          )
        `).run();
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS customer_cart_items (
            id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL,
            plan_id TEXT NOT NULL,
            quantity INTEGER NOT NULL DEFAULT 1 CHECK(quantity BETWEEN 1 AND 20),
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            UNIQUE(customer_id, plan_id)
          )
        `).run();

        const cart = await env.DB.prepare(`
          SELECT ci.id AS cart_item_id, ci.quantity AS cart_item_quantity,
            ci.updated_at AS cart_item_updated_at,
            p.id AS plan_id, p.title, p.quota_bytes,
            CASE WHEN r.is_active=1 AND (r.starts_at IS NULL OR r.starts_at<=?)
              AND (r.ends_at IS NULL OR r.ends_at>?)
              THEN CASE WHEN r.special_price_minor IS NOT NULL THEN r.special_price_minor
                WHEN r.auto_discount_percent IS NOT NULL AND r.auto_discount_percent>0
                THEN CAST(ROUND(p.price_minor*(100-r.auto_discount_percent)/100.0) AS INTEGER)
                ELSE p.price_minor END ELSE p.price_minor END AS price_minor,
            p.currency, ci.quantity
          FROM customer_cart_items ci
          JOIN plans p ON p.id = ci.plan_id
          LEFT JOIN plan_price_rules r ON r.plan_id=p.id
          WHERE ci.customer_id = ? AND p.is_active = 1
            AND p.server_id IS NOT NULL
            AND EXISTS (
              SELECT 1 FROM vpn_servers v
              WHERE v.id = p.server_id AND v.status = 'online'
                AND instr(',' || v.supported_protocols || ',', ',' || p.protocol || ',') > 0
            )
          ORDER BY ci.created_at ASC
        `).bind(now(), now(), customer.id).all();
        const items = cart.results || [];
        const cartCount = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM customer_cart_items WHERE customer_id=?"
        ).bind(customer.id).first();
        const totalCartItems = Number(cartCount?.total || 0);
        // Never silently drop inactive, unassigned, offline, incompatible, or orphaned
        // cart entries while creating an order for only the remaining eligible plans.
        if (totalCartItems > items.length) {
          return json({ success: false, message: "حداقل یکی از پلن‌های سبد خرید هنوز به سرور آنلاین و تأییدشده WireGuard متصل نیست یا دیگر فعال نیست؛ هیچ سفارشی ثبت نشد و سبد خرید شما حفظ شد" }, 409);
        }
        if (!items.length) {
          return json({ success: false, message: "سبد خرید شما خالی است" }, 400);
        }
        if (items.some(x => x.currency !== "TOMAN" || !Number.isSafeInteger(Number(x.price_minor)) || Number(x.price_minor) < 0)) {
          return json({ success: false, message: "اطلاعات قیمت یکی از پلن‌ها معتبر نیست" }, 409);
        }

        const timestamp = now();
        const baseItems = items.map(item => {
          const unitPrice = Number(item.price_minor);
          const quantity = Number(item.quantity);
          const lineTotal = unitPrice * quantity;
          return { ...item, unitPrice, quantity, lineTotal, discountShare: 0 };
        });
        // Validate every line as well as the aggregate. A safe aggregate check alone
        // is not sufficient if an individual multiplication has already overflowed.
        if (baseItems.some(item =>
          !Number.isSafeInteger(item.unitPrice) || item.unitPrice < 0 ||
          !Number.isSafeInteger(item.quantity) || item.quantity < 1 || item.quantity > 20 ||
          !Number.isSafeInteger(item.lineTotal) || item.lineTotal < 0
        )) {
          return json({ success: false, message: "مبلغ یا تعداد یکی از اقلام سفارش معتبر نیست" }, 409);
        }
        const baseTotal = baseItems.reduce((sum, item) => sum + item.lineTotal, 0);
        if (!Number.isSafeInteger(baseTotal) || baseTotal < 0) {
          return json({ success: false, message: "مبلغ سفارش معتبر نیست" }, 409);
        }

        let appliedDiscount = null;
        let discountAmount = 0;
        const groupId = crypto.randomUUID();
        if (couponCode) {
          if (!/^[A-Z0-9_-]{3,32}$/.test(couponCode))
            return json({ success: false, message: "کد تخفیف معتبر نیست" }, 400);
          const coupon = await env.DB.prepare(`
            SELECT * FROM discount_codes WHERE code=? COLLATE NOCASE
          `).bind(couponCode).first();
          if (!coupon || Number(coupon.is_active) !== 1)
            return json({ success: false, message: "کد تخفیف پیدا نشد یا غیرفعال است" }, 400);
          // Treat malformed persisted coupon configuration as a server-side conflict.
          // Owner validation protects normal writes; this also fails closed for legacy
          // or manually altered rows before BigInt arithmetic or reservation begins.
          const couponValue = Number(coupon.discount_value);
          const couponMinOrder = Number(coupon.min_order_minor ?? 0);
          const couponUsage = Number(coupon.usage_count ?? 0);
          const couponMaxUses = coupon.max_uses === null ? null : Number(coupon.max_uses);
          const couponPerCustomerLimit = coupon.per_customer_limit === null
            ? null : Number(coupon.per_customer_limit);
          const couponMaxDiscount = coupon.max_discount_minor === null
            ? null : Number(coupon.max_discount_minor);
          const couponStartsAt = coupon.starts_at === null ? null : Number(coupon.starts_at);
          const couponExpiresAt = coupon.expires_at === null ? null : Number(coupon.expires_at);
          if (!["percent", "fixed"].includes(coupon.discount_type) ||
              !Number.isSafeInteger(couponValue) || couponValue <= 0 ||
              (coupon.discount_type === "percent" && couponValue > 100) ||
              (coupon.discount_type === "fixed" && couponValue > 1000000000) ||
              !Number.isSafeInteger(couponMinOrder) || couponMinOrder < 0 ||
              !Number.isSafeInteger(couponUsage) || couponUsage < 0 ||
              (couponMaxUses !== null && (!Number.isSafeInteger(couponMaxUses) || couponMaxUses <= 0)) ||
              (couponPerCustomerLimit !== null && (!Number.isSafeInteger(couponPerCustomerLimit) || couponPerCustomerLimit <= 0)) ||
              (couponMaxDiscount !== null && (!Number.isSafeInteger(couponMaxDiscount) || couponMaxDiscount <= 0)) ||
              (couponStartsAt !== null && (!Number.isSafeInteger(couponStartsAt) || couponStartsAt <= 0)) ||
              (couponExpiresAt !== null && (!Number.isSafeInteger(couponExpiresAt) || couponExpiresAt <= 0)) ||
              (couponStartsAt !== null && couponExpiresAt !== null && couponExpiresAt <= couponStartsAt)) {
            return json({ success: false, message: "تنظیمات این کد تخفیف معتبر نیست؛ با پشتیبانی تماس بگیرید" }, 409);
          }
          if (couponStartsAt !== null && couponStartsAt > timestamp)
            return json({ success: false, message: "زمان استفاده از این کد هنوز شروع نشده است" }, 400);
          if (couponExpiresAt !== null && couponExpiresAt <= timestamp)
            return json({ success: false, message: "مهلت استفاده از این کد تمام شده است" }, 400);
          if (baseTotal < couponMinOrder)
            return json({ success: false, message: "مبلغ خرید به حداقل لازم برای این تخفیف نرسیده است" }, 400);
          if (couponMaxUses !== null && couponUsage >= couponMaxUses)
            return json({ success: false, message: "ظرفیت استفاده از این کد تخفیف تمام شده است" }, 400);
          if (couponPerCustomerLimit !== null) {
            const used = await env.DB.prepare(`
              SELECT COUNT(*) AS total FROM discount_redemptions
              WHERE discount_id=? AND customer_id=?
            `).bind(coupon.id, customer.id).first();
            if (Number(used?.total || 0) >= couponPerCustomerLimit)
              return json({ success: false, message: "سقف استفاده شما از این کد تخفیف تمام شده است" }, 400);
          }
          const customerRuleCount = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM discount_customer_rules WHERE discount_id=?"
          ).bind(coupon.id).first();
          if (Number(customerRuleCount?.total || 0) > 0) {
            const allowedCustomer = await env.DB.prepare(
              "SELECT 1 AS allowed FROM discount_customer_rules WHERE discount_id=? AND customer_id=?"
            ).bind(coupon.id, customer.id).first();
            if (!allowedCustomer) return json({ success: false, message: "این کد برای حساب شما فعال نیست" }, 403);
          }

          let eligibleItems = baseItems;
          if (Number(coupon.applies_to_all) !== 1) {
            const rules = await env.DB.prepare(
              "SELECT plan_id FROM discount_plan_rules WHERE discount_id=?"
            ).bind(coupon.id).all();
            const allowedPlans = new Set((rules.results || []).map(x => x.plan_id));
            eligibleItems = baseItems.filter(item => allowedPlans.has(item.plan_id));
            if (!eligibleItems.length)
              return json({ success: false, message: "این کد برای پلن‌های سبد خرید شما قابل استفاده نیست" }, 400);
          }

          const eligibleSubtotal = eligibleItems.reduce((sum, item) => sum + item.lineTotal, 0);
          discountAmount = coupon.discount_type === "percent"
            ? Number((BigInt(eligibleSubtotal) * BigInt(couponValue)) / 100n)
            : Math.min(eligibleSubtotal, couponValue);
          if (couponMaxDiscount !== null)
            discountAmount = Math.min(discountAmount, couponMaxDiscount);
          discountAmount = Math.max(0, Math.min(eligibleSubtotal, Math.floor(discountAmount)));
          if (discountAmount <= 0)
            return json({ success: false, message: "مبلغ تخفیف قابل اعمال نیست" }, 400);

          let allocated = 0;
          for (const item of eligibleItems) {
            item.discountShare = Number(
              (BigInt(discountAmount) * BigInt(item.lineTotal)) / BigInt(eligibleSubtotal)
            );
            allocated += item.discountShare;
          }
          let remainder = discountAmount - allocated;
          for (const item of eligibleItems) {
            if (remainder <= 0) break;
            if (item.discountShare < item.lineTotal) {
              item.discountShare++;
              remainder--;
            }
          }
          appliedDiscount = { id: coupon.id, code: coupon.code };
          const redemptionId = crypto.randomUUID();
          // Keep the coupon reservation inside the same D1 transaction as the group,
          // child orders, group items and cart clearing. A Worker interruption can no
          // longer leave a redemption behind without its corresponding order.
          expectedRedemptionId = redemptionId;
          pendingReservationStatements = [
            env.DB.prepare(`
              UPDATE discount_codes SET usage_count=usage_count+1, updated_at=?
              WHERE id=? AND is_active=1
                AND (starts_at IS NULL OR starts_at<=?)
                AND (expires_at IS NULL OR expires_at>?)
                AND (max_uses IS NULL OR usage_count<max_uses)
                AND (per_customer_limit IS NULL OR (
                  SELECT COUNT(*) FROM discount_redemptions
                  WHERE discount_id=discount_codes.id AND customer_id=?
                ) < per_customer_limit)
                AND EXISTS (
                  SELECT 1 FROM customer_cart_items WHERE customer_id=?
                )
            `).bind(timestamp, coupon.id, timestamp, timestamp, customer.id, customer.id),
            env.DB.prepare(`
              INSERT INTO discount_redemptions
                (id, discount_id, customer_id, order_group_id, order_id, discount_amount_minor, created_at)
              SELECT ?, ?, ?, ?, NULL, ?, ? WHERE changes()=1
            `).bind(redemptionId, coupon.id, customer.id, groupId, discountAmount, timestamp)
          ];
        }

        const total = baseTotal - discountAmount;
        if (!Number.isSafeInteger(total) || total < 0) {
          return json({ success: false, message: "مبلغ سفارش معتبر نیست" }, 409);
        }

        const statements = [...pendingReservationStatements];
        const idempotencyGroupResponse = {
          success: true,
          message: "سفارش ثبت شد و در انتظار پرداخت است",
          order: { id: groupId, total_amount: total, currency: "TOMAN", status: "pending", item_count: items.reduce((sum, item) => sum + Number(item.quantity || 0), 0) },
          discount: appliedDiscount ? { code: appliedDiscount.code, amount_minor: discountAmount } : null,
          payment_required: true,
          payment_configured: false
        };
        const idempotencyInsertIndex = statements.length;
        statements.push(env.DB.prepare(`
          INSERT INTO customer_checkout_idempotency
            (id, customer_id, idempotency_key, group_id, response_json, created_at)
          SELECT ?, ?, ?, ?, ?, ?
          WHERE ${expectedRedemptionId
            ? "EXISTS (SELECT 1 FROM discount_redemptions WHERE id=?)"
            : "EXISTS (SELECT 1 FROM customer_cart_items WHERE customer_id=?)"}
        `).bind(
          crypto.randomUUID(), customer.id, idempotencyKey, groupId,
          JSON.stringify(idempotencyGroupResponse), timestamp,
          expectedRedemptionId || customer.id
        ));
        const groupInsertIndex = statements.length;
        const groupInsert = expectedRedemptionId
          ? env.DB.prepare(`
              INSERT INTO customer_order_groups (id, customer_id, total_amount, currency, status, created_at)
              SELECT ?, ?, ?, 'TOMAN', 'pending', ?
              WHERE EXISTS (
                SELECT 1 FROM customer_checkout_idempotency
                WHERE customer_id=? AND idempotency_key=? AND group_id=?
              )
            `).bind(groupId, customer.id, total, timestamp, customer.id, idempotencyKey, groupId)
          : env.DB.prepare(`
              INSERT INTO customer_order_groups (id, customer_id, total_amount, currency, status, created_at)
              SELECT ?, ?, ?, 'TOMAN', 'pending', ?
              WHERE EXISTS (
                SELECT 1 FROM customer_checkout_idempotency
                WHERE customer_id=? AND idempotency_key=? AND group_id=?
              )
            `).bind(groupId, customer.id, total, timestamp, customer.id, idempotencyKey, groupId);
        statements.push(groupInsert);
        const checkoutAuditDetail = JSON.stringify({
          groupId,
          totalAmount: total,
          currency: "TOMAN",
          itemCount: items.length,
          discountCode: appliedDiscount?.code || null
        });
        statements.push(env.DB.prepare(`
          INSERT INTO audit (ts, actor, action, detail)
          SELECT ?, ?, 'CUSTOMER_ORDER_CREATED', ?
          WHERE EXISTS (
            SELECT 1 FROM customer_order_groups
            WHERE id=? AND customer_id=? AND status='pending'
          )
        `).bind(timestamp, `CUSTOMER:${customer.id}`, checkoutAuditDetail, groupId, customer.id));
        statements.push(env.DB.prepare(`
          INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
          SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_ORDER_CREATED', ?, ?
          WHERE EXISTS (
            SELECT 1 FROM customer_order_groups
            WHERE id=? AND customer_id=? AND status='pending'
          )
        `).bind(crypto.randomUUID(), customer.id, checkoutAuditDetail, timestamp, groupId, customer.id));

        for (const item of items) {
          const orderId = crypto.randomUUID();
          const unitPrice = Number(item.price_minor);
          const pricedItem = baseItems.find(x => x.plan_id === item.plan_id);
          const lineTotal = pricedItem ? pricedItem.lineTotal - pricedItem.discountShare : unitPrice * Number(item.quantity);
          if (expectedRedemptionId) {
            statements.push(env.DB.prepare(`
              INSERT INTO orders (id, customer_id, plan_id, amount_minor, currency, status, created_at, paid_at)
              SELECT ?, ?, ?, ?, 'TOMAN', 'pending', ?, NULL
              WHERE EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)
            `).bind(orderId, customer.id, item.plan_id, lineTotal, timestamp, groupId));
            statements.push(env.DB.prepare(`
              INSERT INTO customer_order_group_items
                (id, group_id, order_id, plan_id, plan_title, quota_bytes, quantity, unit_price, line_total)
              SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
              WHERE EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)
            `).bind(crypto.randomUUID(), groupId, orderId, item.plan_id, item.title, Number(item.quota_bytes||0), Number(item.quantity), unitPrice, lineTotal, groupId));
          } else {
            statements.push(env.DB.prepare(`
              INSERT INTO orders (id, customer_id, plan_id, amount_minor, currency, status, created_at, paid_at)
              SELECT ?, ?, ?, ?, 'TOMAN', 'pending', ?, NULL
              WHERE EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)
            `).bind(orderId, customer.id, item.plan_id, lineTotal, timestamp, groupId));
            statements.push(env.DB.prepare(`
              INSERT INTO customer_order_group_items
                (id, group_id, order_id, plan_id, plan_title, quota_bytes, quantity, unit_price, line_total)
              SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
              WHERE EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)
            `).bind(crypto.randomUUID(), groupId, orderId, item.plan_id, item.title, Number(item.quota_bytes||0), Number(item.quantity), unitPrice, lineTotal, groupId));
          }
        }

        // Remove only the exact cart rows used for this checkout. If the customer
        // adds another plan or changes a quantity while checkout is in flight, keep
        // that newer cart state instead of silently deleting it.
        for (const item of items) {
          statements.push(env.DB.prepare(`
            DELETE FROM customer_cart_items
            WHERE id=? AND customer_id=? AND plan_id=?
              AND quantity=? AND updated_at=?
              AND EXISTS (SELECT 1 FROM customer_order_groups WHERE id=?)
          `).bind(
            item.cart_item_id, customer.id, item.plan_id,
            item.cart_item_quantity, item.cart_item_updated_at, groupId
          ));
        }
        const checkoutResults = await env.DB.batch(statements);
        const reservationOffset = expectedRedemptionId ? 2 : 0;
        if (expectedRedemptionId &&
            (!checkoutResults[0]?.meta?.changes || !checkoutResults[1]?.meta?.changes)) {
          return json({ success: false, message: "ظرفیت این کد یا سقف استفاده شما هم‌اکنون تکمیل شده است؛ دوباره تلاش کنید" }, 409);
        }
        if (Number(checkoutResults[idempotencyInsertIndex]?.meta?.changes || 0) !== 1) {
          return json({ success: false, message: "ثبت امن درخواست سفارش انجام نشد؛ دوباره تلاش کنید" }, 409);
        }
        if (Number(checkoutResults[groupInsertIndex]?.meta?.changes || 0) !== 1) {
          return json({ success: false, message: "ثبت گروه سفارش انجام نشد؛ دوباره تلاش کنید" }, 409);
        }

        return json(idempotencyGroupResponse, 201);
      } catch (error) {
        // Coupon reservation and order creation share one D1 batch transaction,
        // so a failed batch rolls both back without a separate compensating write.
        console.error("Customer checkout:", error);
        try {
          const saved = await env.DB.prepare(`
            SELECT response_json FROM customer_checkout_idempotency
            WHERE customer_id=? AND idempotency_key=?
          `).bind(customer.id, idempotencyKey || "").first();
          if (saved?.response_json) return json(JSON.parse(saved.response_json), 201);
        } catch (replayError) {
          console.error("Customer checkout replay:", replayError);
        }
        return json({ success: false, message: "ثبت سفارش انجام نشد؛ سبد خرید شما حفظ شده است. در صورت قطع ارتباط، دوباره تلاش کنید تا سفارش تکراری ساخته نشود." }, 500);
      }
    }

    // CUSTOMER ORDER HISTORY: only the signed-in customer's records are returned.
    if (path === "/api/customer/orders" && method === "GET") {
      const customer = await customerAuth(request, env);
      if (!customer) return json({ success: false, message: "برای ادامه وارد حساب خود شوید" }, 401);
      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS customer_order_groups (
            id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, total_amount INTEGER NOT NULL,
            currency TEXT NOT NULL DEFAULT 'TOMAN', status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL
          )
        `).run();
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS customer_order_group_items (
            id TEXT PRIMARY KEY, group_id TEXT NOT NULL, order_id TEXT NOT NULL,
            plan_id TEXT NOT NULL, plan_title TEXT NOT NULL, quantity INTEGER NOT NULL,
            unit_price INTEGER NOT NULL, line_total INTEGER NOT NULL
          )
        `).run();
        const result = await env.DB.prepare(`
          SELECT g.id, g.total_amount, g.currency, g.status, g.created_at,
            (SELECT COALESCE(SUM(i.quantity),0) FROM customer_order_group_items i WHERE i.group_id = g.id) item_count,
            (SELECT COALESCE(SUM(i.quantity),0) FROM customer_order_group_items i
              JOIN orders o ON o.id=i.order_id
              WHERE i.group_id=g.id AND o.status='paid' AND o.paid_at IS NOT NULL) paid_item_count,
            (SELECT COALESCE(SUM(i.quantity),0) FROM customer_order_group_items i
              JOIN orders o ON o.id=i.order_id
              WHERE i.group_id=g.id AND o.status='pending' AND o.paid_at IS NULL) pending_item_count,
            (SELECT COALESCE(SUM(i.quantity),0) FROM customer_order_group_items i
              JOIN orders o ON o.id=i.order_id
              WHERE i.group_id=g.id AND o.status='cancelled' AND o.paid_at IS NULL) cancelled_item_count
          FROM customer_order_groups g
          WHERE g.customer_id = ?
          ORDER BY g.created_at DESC
          LIMIT 100
        `).bind(customer.id).all();
        return json({ success: true, orders: result.results || [] }, 200, {
          "Cache-Control": "no-store"
        });
      } catch (error) {
        console.error("Customer orders:", error);
        return json({ success: false, message: "سفارش‌ها دریافت نشدند" }, 500);
      }
    }

    // CUSTOMER SUBSCRIPTIONS: return only the authenticated customer's own subscriptions.
    if (path === "/api/customer/subscriptions" && method === "GET") {
      const customer = await customerAuth(request, env);
      if (!customer) return json({ success: false, message: "برای ادامه وارد حساب خود شوید" }, 401);
      try {
        const result = await env.DB.prepare(`
          SELECT s.id, s.order_id, s.plan_id, s.status AS stored_status,
            CASE WHEN s.status='active' AND s.expires_at IS NOT NULL AND s.expires_at<=?
              THEN 'expired' ELSE s.status END AS effective_status,
            s.starts_at, s.expires_at, s.quota_bytes, s.usage_bytes, s.created_at, s.updated_at,
            p.title AS plan_title,
            CASE
              WHEN s.status='active' AND (s.starts_at IS NULL OR s.starts_at<=?)
                AND (s.expires_at IS NULL OR s.expires_at>?)
                AND v.status='online' AND vc.id IS NOT NULL AND vc.revoked_at IS NULL
                THEN 'ready'
              WHEN s.status='active' AND s.expires_at IS NOT NULL AND s.expires_at<=?
                THEN 'expired'
              WHEN s.status='pending' THEN 'pending'
              ELSE 'not_ready'
            END AS connection_state
          FROM subscriptions s
          LEFT JOIN plans p ON p.id = s.plan_id
          LEFT JOIN vpn_servers v ON v.id = s.server_id
          LEFT JOIN vpn_credentials vc ON vc.subscription_id = s.id
          WHERE s.customer_id = ?
          ORDER BY s.created_at DESC
          LIMIT 100
        `).bind(now(), now(), now(), now(), customer.id).all();
        return json({ success: true, subscriptions: result.results || [] }, 200, {
          "Cache-Control": "no-store"
        });
      } catch (error) {
        console.error("Customer subscriptions:", error);
        return json({ success: false, message: "دریافت اشتراک‌ها انجام نشد" }, 500);
      }
    }

    // CUSTOMER ORDER DETAIL: ownership is enforced in the query itself.
    if (path.startsWith("/api/customer/orders/") && method === "GET") {
      const customer = await customerAuth(request, env);
      if (!customer) return json({ success: false, message: "برای ادامه وارد حساب خود شوید" }, 401);
      let groupId;
      try { groupId = decodeURIComponent(path.slice("/api/customer/orders/".length)); }
      catch { return json({ success: false, message: "شناسه سفارش نامعتبر است" }, 400); }
      if (!groupId || groupId.includes("/")) return json({ success: false, message: "شناسه سفارش نامعتبر است" }, 400);
      try {
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS customer_order_group_items (
            id TEXT PRIMARY KEY, group_id TEXT NOT NULL, order_id TEXT NOT NULL,
            plan_id TEXT NOT NULL, plan_title TEXT NOT NULL, quantity INTEGER NOT NULL,
            unit_price INTEGER NOT NULL, line_total INTEGER NOT NULL
          )
        `).run();
        const order = await env.DB.prepare(`
          SELECT id, total_amount, currency, status, created_at
          FROM customer_order_groups WHERE id = ? AND customer_id = ?
        `).bind(groupId, customer.id).first();
        if (!order) return json({ success: false, message: "سفارش پیدا نشد" }, 404);
        const lines = await env.DB.prepare(`
          SELECT i.plan_id, i.plan_title, i.quantity, i.unit_price, i.line_total,
            o.status AS order_status, o.paid_at
          FROM customer_order_group_items i
          LEFT JOIN orders o ON o.id = i.order_id
          WHERE i.group_id = ?
          ORDER BY i.rowid ASC
        `).bind(groupId).all();
        return json({ success: true, order, items: lines.results || [] }, 200, {
          "Cache-Control": "no-store"
        });
      } catch (error) {
        console.error("Customer order detail:", error);
        return json({ success: false, message: "جزئیات سفارش دریافت نشد" }, 500);
      }
    }

    // CUSTOMER ORDER CANCELLATION: only wholly unpaid pending groups may be cancelled.
    if (path.startsWith("/api/customer/orders/") && path.endsWith("/cancel") && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
      const customer = await customerAuth(request, env);
      if (!customer) return json({ success: false, message: "برای ادامه وارد حساب خود شوید" }, 401);
      let groupId;
      try {
        groupId = decodeURIComponent(path.slice("/api/customer/orders/".length, -"/cancel".length));
      } catch {
        return json({ success: false, message: "شناسه سفارش نامعتبر است" }, 400);
      }
      if (!groupId || groupId.includes("/")) return json({ success: false, message: "شناسه سفارش نامعتبر است" }, 400);
      try {
        const current = await env.DB.prepare(
          "SELECT id, status FROM customer_order_groups WHERE id=? AND customer_id=?"
        ).bind(groupId, customer.id).first();
        if (!current) return json({ success: false, message: "سفارش پیدا نشد" }, 404);
        if (current.status === "cancelled") {
          return json({ success: true, message: "این سفارش قبلاً لغو شده است", status: "cancelled" });
        }
        if (current.status !== "pending") {
          return json({ success: false, message: "فقط سفارش در انتظار پرداخت قابل لغو است" }, 409);
        }
        const timestamp = now();
        await env.DB.batch([
          env.DB.prepare(`
            UPDATE orders
            SET status='cancelled'
            WHERE status='pending' AND paid_at IS NULL
              AND id IN (
                SELECT i.order_id
                FROM customer_order_group_items i
                JOIN customer_order_groups g ON g.id=i.group_id
                WHERE i.group_id=? AND g.customer_id=? AND g.status='pending'
              )
              AND (
                SELECT COUNT(*) FROM customer_order_group_items i
                JOIN orders o ON o.id=i.order_id
                WHERE i.group_id=? AND o.status='pending' AND o.paid_at IS NULL
              ) = (
                SELECT COUNT(*) FROM customer_order_group_items
                WHERE group_id=?
              )
          `).bind(groupId, customer.id, groupId, groupId),
          env.DB.prepare(`
            UPDATE customer_order_groups
            SET status='cancelled'
            WHERE id=? AND customer_id=? AND status='pending'
              AND EXISTS (SELECT 1 FROM customer_order_group_items WHERE group_id=?)
              AND NOT EXISTS (
                SELECT 1 FROM customer_order_group_items i
                JOIN orders o ON o.id=i.order_id
                WHERE i.group_id=? AND o.status<>'cancelled'
              )
          `).bind(groupId, customer.id, groupId, groupId),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, ?, 'CUSTOMER_ORDER_CANCELLED', ?
            WHERE changes()=1
          `).bind(timestamp, `CUSTOMER:${customer.id}`, JSON.stringify({ groupId }), groupId, customer.id),
          env.DB.prepare(`
            INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'CUSTOMER', ?, 'CUSTOMER_ORDER_CANCELLED', ?, ?
            WHERE EXISTS (
              SELECT 1 FROM audit
              WHERE ts=? AND actor=? AND action='CUSTOMER_ORDER_CANCELLED' AND detail=?
            )
          `).bind(crypto.randomUUID(), customer.id, JSON.stringify({ groupId }), timestamp,
            `CUSTOMER:${customer.id}`, JSON.stringify({ groupId })),
          env.DB.prepare(`
            UPDATE discount_codes
            SET usage_count=CASE WHEN usage_count>0 THEN usage_count-1 ELSE 0 END,
                updated_at=?
            WHERE id=(SELECT discount_id FROM discount_redemptions WHERE order_group_id=? LIMIT 1)
              AND EXISTS (
                SELECT 1 FROM audit
                WHERE ts=? AND actor=? AND action='CUSTOMER_ORDER_CANCELLED' AND detail=?
              )
          `).bind(timestamp, groupId, timestamp, `CUSTOMER:${customer.id}`, JSON.stringify({ groupId })),
          env.DB.prepare(`
            DELETE FROM discount_redemptions
            WHERE order_group_id=?
              AND EXISTS (
                SELECT 1 FROM audit
                WHERE ts=? AND actor=? AND action='CUSTOMER_ORDER_CANCELLED' AND detail=?
              )
          `).bind(groupId, timestamp, `CUSTOMER:${customer.id}`, JSON.stringify({ groupId }))
        ]);
        const updated = await env.DB.prepare(
          "SELECT status FROM customer_order_groups WHERE id=? AND customer_id=?"
        ).bind(groupId, customer.id).first();
        if (updated?.status !== "cancelled") {
          return json({ success: false, message: "این سفارش قابل لغو نیست؛ ممکن است وضعیت پرداخت آن تغییر کرده باشد" }, 409);
        }
        return json({ success: true, message: "سفارش با موفقیت لغو شد", status: "cancelled" }, 200, {
          "Cache-Control": "no-store"
        });
      } catch (error) {
        console.error("Customer order cancellation:", error);
        return json({ success: false, message: "لغو سفارش انجام نشد" }, 500);
      }
    }

    // OWNER SETUP - ONE TIME ONLY
    if (path === "/api/owner/setup" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      if (!env.OWNER_SETUP_SECRET) {
        return json({ success: false, message: "Setup secret is not configured" }, 500);
      }

      await ensureLoginTable(env);
      const setupKey = await loginLimitIpKey(request, "OWNER_SETUP");
      const setupReservation = await reserveLoginAttempt(env, setupKey, now());
      if (!setupReservation) {
        return json({ success: false, message: "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
      }

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const secret = typeof body.setupSecret === "string" ? body.setupSecret.trim() : "";
      if (!constantTimeEqual(secret, env.OWNER_SETUP_SECRET.trim())) {
        return json({ success: false, message: Number(setupReservation.attempts) >= 5
          ? "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید"
          : "Invalid setup secret" }, Number(setupReservation.attempts) >= 5 ? 429 : 403);
      }

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!validEmail(email)) return json({ success: false, message: "Invalid email" }, 400);
      if (!validPassword(password)) {
        return json({ success: false, message: "Password must be 12 to 128 characters" }, 400);
      }

      try {
        const existing = await env.DB.prepare(
          "SELECT singleton_id FROM owner_account WHERE singleton_id = 1"
        ).first();

        if (existing) {
          return json({ success: false, message: "Owner already exists; setup locked" }, 409);
        }

        const hash = await passwordHash(password);
        const timestamp = now();

        await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO owner_account
              (singleton_id, email, password_hash, created_at, updated_at)
            VALUES (1, ?, ?, ?, ?)
          `).bind(email, hash, timestamp, timestamp),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, 'OWNER', 'OWNER_ACCOUNT_CREATED', ?
            WHERE EXISTS (
              SELECT 1 FROM owner_account
              WHERE singleton_id = 1 AND email = ? AND password_hash = ?
            )
          `).bind(timestamp, JSON.stringify({ email }), email, hash),
          env.DB.prepare(`
            INSERT INTO security_events
              (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'OWNER', 'OWNER', 'OWNER_ACCOUNT_CREATED', ?, ?
            WHERE EXISTS (
              SELECT 1 FROM owner_account
              WHERE singleton_id = 1 AND email = ? AND password_hash = ?
            )
          `).bind(crypto.randomUUID(), JSON.stringify({ email }), timestamp, email, hash)
        ]);
        await env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ?").bind(setupKey).run();

        return json({ success: true, message: "مالک ساخته شد؛ ثبت اولیه قفل شد" });
      } catch (error) {
        console.error("Owner setup:", error);
        return json({ success: false, message: "Owner setup failed" }, 500);
      }
    }

    // OWNER RECOVERY
    if (path === "/api/owner/recover" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      if (!env.OWNER_SETUP_SECRET) {
        return json({ success: false, message: "Recovery is not configured" }, 500);
      }

      await ensureLoginTable(env);
      const recoveryKey = await loginLimitIpKey(request, "OWNER_RECOVERY");
      const recoveryReservation = await reserveLoginAttempt(env, recoveryKey, now());
      if (!recoveryReservation) {
        return json({ success: false, message: "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
      }

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const secret = typeof body.setupSecret === "string" ? body.setupSecret.trim() : "";
      if (!constantTimeEqual(secret, env.OWNER_SETUP_SECRET.trim())) {
        return json({ success: false, message: Number(recoveryReservation.attempts) >= 5
          ? "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید"
          : "Invalid recovery secret" }, Number(recoveryReservation.attempts) >= 5 ? 429 : 403);
      }

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.newPassword || "");

      if (!validEmail(email) || !validPassword(password)) {
        return json({ success: false, message: "Invalid email or password" }, 400);
      }

      try {
        const account = await env.DB.prepare(`
          SELECT email FROM owner_account WHERE singleton_id = 1
        `).first();

        if (!account || account.email !== email) {
          return json({ success: false, message: "Owner account not found" }, 404);
        }

        const timestamp = now();
        const newHash = await passwordHash(password);
        const results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE owner_account SET password_hash = ?, updated_at = ?
            WHERE singleton_id = 1 AND email = ?
          `).bind(newHash, timestamp, email),
          env.DB.prepare(`
            DELETE FROM owner_sessions
            WHERE EXISTS (
              SELECT 1 FROM owner_account
              WHERE singleton_id = 1 AND email = ? AND password_hash = ?
            )
          `).bind(email, newHash),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, 'OWNER', 'OWNER_PASSWORD_RECOVERED', ?
            WHERE EXISTS (
              SELECT 1 FROM owner_account
              WHERE singleton_id = 1 AND email = ? AND password_hash = ?
            )
          `).bind(timestamp, JSON.stringify({ sessionsRevoked: true }), email, newHash),
          env.DB.prepare(`
            INSERT INTO security_events
              (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'OWNER', 'OWNER', 'OWNER_PASSWORD_RECOVERED', ?, ?
            WHERE EXISTS (
              SELECT 1 FROM owner_account
              WHERE singleton_id = 1 AND email = ? AND password_hash = ?
            )
          `).bind(crypto.randomUUID(), JSON.stringify({ sessionsRevoked: true }), timestamp, email, newHash)
        ]);

        if (Number(results?.[0]?.meta?.changes || 0) !== 1) {
          return json({ success: false, message: "اطلاعات مالک هم‌زمان تغییر کرده؛ دوباره تلاش کنید" }, 409);
        }

        await env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ?").bind(recoveryKey).run();
        return json({ success: true, message: "رمز مالک بازیابی شد و همه نشست‌های قبلی بسته شدند" });
      } catch (error) {
        console.error("Owner recovery:", error);
        return json({ success: false, message: "Password recovery failed" }, 500);
      }
    }

    // OWNER LOGIN
    if (path === "/api/owner/login" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!email || password.length > 128) {
        return json({ success: false, message: "Invalid login" }, 401);
      }

      try {
        await ensureLoginTable(env);
        const key = await loginLimitAccountKey(email, "OWNER");
        const ipKey = await loginLimitIpKey(request, "OWNER_LOGIN_IP");
        const timestamp = now();
        const ipReservation = await reserveLoginAttempt(env, ipKey, timestamp, 30);
        if (!ipReservation) {
          return json({ success: false, message: "از این شبکه تلاش‌های ورود زیادی انجام شده است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
        }
        const reservation = await reserveLoginAttempt(env, key, timestamp);
        if (!reservation) {
          return json({ success: false, message: "Too many attempts. Try again in 15 minutes." }, 429);
        }

        const account = await env.DB.prepare(`
          SELECT email, password_hash FROM owner_account WHERE singleton_id = 1
        `).first();

        const valid = account && account.email === email &&
          await verifyPassword(password, account.password_hash);

        if (!valid) {
          if (Number(reservation.attempts) >= 5) {
            return json({ success: false, message: "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
          }
          return json({ success: false, message: "Invalid login" }, 401);
        }

        await env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ?").bind(key).run();

        const token = randomHex();
        const expires = timestamp + 86400;
        const sessionHash = await tokenHash(token);
        const loginResults = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO owner_sessions (id, token_hash, expires_at, created_at)
            SELECT ?, ?, ?, ? WHERE EXISTS (
              SELECT 1 FROM owner_account
              WHERE singleton_id=1 AND email=? AND password_hash=?
            )
          `).bind(crypto.randomUUID(), sessionHash, expires, timestamp, email, account.password_hash),
          env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ? AND changes()=1").bind(key)
        ]);
        if (Number(loginResults?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "اطلاعات مالک هم‌زمان تغییر کرده؛ دوباره وارد شوید" }, 409);

        return json({ success: true, expiresAt: expires }, 200, {
          "Set-Cookie": ownerCookie(token, 86400)
        });
      } catch (error) {
        console.error("Owner login:", error);
        return json({ success: false, message: "Login failed" }, 500);
      }
    }

    // OWNER PASSWORD CHANGE
    if (path === "/api/owner/change-password" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      try {
        const session = await ownerAuth(request, env);
        if (!session) return json({ success: false, message: "نشست مالک معتبر نیست" }, 401);
        const body = await readJson(request);
        if (!body) return json({ success: false, message: "درخواست نامعتبر است" }, 400);
        const currentPassword = typeof body.currentPassword === "string" ? body.currentPassword : "";
        const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
        const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
        if (!validPassword(newPassword)) return json({ success: false, message: "رمز جدید باید ۱۲ تا ۱۲۸ کاراکتر باشد" }, 400);
        if (newPassword !== confirmPassword) return json({ success: false, message: "تکرار رمز جدید یکسان نیست" }, 400);
        if (currentPassword === newPassword) return json({ success: false, message: "رمز جدید باید با رمز فعلی متفاوت باشد" }, 400);
        const account = await env.DB.prepare("SELECT password_hash FROM owner_account WHERE singleton_id=1").first();
        if (!account || !(await verifyPassword(currentPassword, account.password_hash)))
          return json({ success: false, message: "رمز عبور فعلی اشتباه است" }, 403);
        const token = getCookie(request, "jb_owner");
        if (!token) return json({ success: false, message: "نشست مالک معتبر پیدا نشد" }, 401);
        const currentHash = await tokenHash(token), timestamp = now();
        const newHash = await passwordHash(newPassword);
        const results = await env.DB.batch([
          env.DB.prepare("UPDATE owner_account SET password_hash=?, updated_at=? WHERE singleton_id=1 AND password_hash=? AND EXISTS (SELECT 1 FROM owner_sessions WHERE token_hash=? AND expires_at>?)").bind(newHash, timestamp, account.password_hash, currentHash, timestamp),
          env.DB.prepare("DELETE FROM owner_sessions WHERE token_hash<>? AND EXISTS (SELECT 1 FROM owner_account WHERE singleton_id=1 AND password_hash=?)").bind(currentHash, newHash),
          env.DB.prepare("INSERT INTO audit (ts,actor,action,detail) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM owner_account WHERE singleton_id=1 AND password_hash=?)").bind(timestamp, "OWNER", "OWNER_PASSWORD_CHANGED", JSON.stringify({ revokedOtherSessions: true }), newHash),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) SELECT ?, 'OWNER', 'OWNER', 'OWNER_PASSWORD_CHANGED', ?, ? WHERE EXISTS (SELECT 1 FROM owner_account WHERE singleton_id=1 AND password_hash=?)").bind(crypto.randomUUID(), JSON.stringify({ revokedOtherSessions: true }), timestamp, newHash)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "اطلاعات حساب هم‌زمان تغییر کرده؛ دوباره وارد شو" }, 409);
        return json({ success: true, message: "رمز مالک تغییر کرد؛ نشست فعلی فعال ماند و نشست‌های دیگر لغو شدند" });
      } catch (error) {
        console.error("Owner password change:", error);
        return json({ success: false, message: "تغییر رمز مالک انجام نشد" }, 500);
      }
    }

    if (path === "/api/owner/me" && method === "GET") {
      try {
        const session = await ownerAuth(request, env);
        return session
          ? json({ success: true, owner: true })
          : json({ success: false, owner: false }, 401);
      } catch (error) {
        console.error("Owner session:", error);
        return json({ success: false, owner: false }, 500);
      }
    }

    if (path === "/api/owner/logout" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

      const token = getCookie(request, "jb_owner");
      if (token) {
        const sessionHash = await tokenHash(token);
        const timestamp = now();
        const detail = JSON.stringify({ sessionRevoked: true });
        await env.DB.batch([
          env.DB.prepare("DELETE FROM owner_sessions WHERE token_hash = ?").bind(sessionHash),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, 'OWNER', 'OWNER_LOGGED_OUT', ? WHERE changes()=1
          `).bind(timestamp, detail),
          env.DB.prepare(`
            INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'OWNER', 'OWNER', 'OWNER_LOGGED_OUT', ?, ? WHERE changes()=1
          `).bind(crypto.randomUUID(), detail, timestamp)
        ]);
      }

      return json({ success: true }, 200, { "Set-Cookie": clearOwnerCookie() });
    }

    // STAFF LOGIN
    if (path === "/api/staff/login" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!email || password.length > 128) {
        return json({ success: false, message: "Invalid login" }, 401);
      }

      try {
        await ensureLoginTable(env);
        const key = await loginLimitAccountKey(email, "STAFF");
        const ipKey = await loginLimitIpKey(request, "STAFF_LOGIN_IP");
        const timestamp = now();
        const ipReservation = await reserveLoginAttempt(env, ipKey, timestamp, 30);
        if (!ipReservation) {
          return json({ success: false, message: "از این شبکه تلاش‌های ورود زیادی انجام شده است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
        }
        const reservation = await reserveLoginAttempt(env, key, timestamp);
        if (!reservation) {
          return json({ success: false, message: "Too many attempts. Try again in 15 minutes." }, 429);
        }

        const account = await env.DB.prepare(`
          SELECT a.id, a.email, a.password_hash, a.role, a.manager_id, a.status
          FROM staff_accounts a
          LEFT JOIN staff_accounts m ON m.id = a.manager_id
          WHERE a.email = ? AND a.status = 'active'
            AND (
              a.role = 'MANAGER'
              OR (a.role = 'ADMIN' AND m.id IS NOT NULL
                AND m.role = 'MANAGER' AND m.status = 'active')
            )
        `).bind(email).first();

        const valid = account && await verifyPassword(password, account.password_hash);

        if (!valid) {
          if (Number(reservation.attempts) >= 5) {
            return json({ success: false, message: "تعداد تلاش‌ها زیاد است؛ ۱۵ دقیقه دیگر تلاش کنید" }, 429);
          }
          return json({ success: false, message: "Invalid login" }, 401);
        }

        await env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ?").bind(key).run();

        const token = randomHex();
        const expires = timestamp + 86400;
        const sessionHash = await tokenHash(token);
        const loginResults = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO staff_sessions (token_hash, staff_id, created_at, expires_at, revoked)
            SELECT ?, a.id, ?, ?, 0 FROM staff_accounts a
            LEFT JOIN staff_accounts m ON m.id=a.manager_id
            WHERE a.id=? AND a.email=? AND a.password_hash=? AND a.status='active'
              AND (a.role='MANAGER' OR
                (a.role='ADMIN' AND m.id IS NOT NULL AND m.role='MANAGER' AND m.status='active'))
          `).bind(sessionHash, timestamp, expires, account.id, email, account.password_hash),
          env.DB.prepare("DELETE FROM owner_login_limits WHERE key_hash = ? AND changes()=1").bind(key)
        ]);
        if (Number(loginResults?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "وضعیت حساب هم‌زمان تغییر کرده؛ دوباره وارد شوید" }, 409);

        return json({
          success: true,
          expiresAt: expires,
          staff: {
            id: account.id,
            email: account.email,
            role: account.role,
            manager_id: account.manager_id
          }
        }, 200, { "Set-Cookie": staffCookie(token, 86400) });
      } catch (error) {
        console.error("Staff login:", error);
        return json({ success: false, message: "Staff login failed" }, 500);
      }
    }

    // STAFF PASSWORD CHANGE (MANAGER OR ADMIN)
    if (path === "/api/staff/change-password" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      try {
        const staff = await staffAuth(request, env);
        if (!staff) return json({ success: false, message: "ابتدا وارد حساب کارکنان شوید" }, 401);
        const body = await readJson(request);
        if (!body) return json({ success: false, message: "درخواست نامعتبر است" }, 400);
        const currentPassword = typeof body.currentPassword === "string" ? body.currentPassword : "";
        const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
        const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
        if (!validPassword(newPassword)) return json({ success: false, message: "رمز جدید باید ۱۲ تا ۱۲۸ کاراکتر باشد" }, 400);
        if (newPassword !== confirmPassword) return json({ success: false, message: "تکرار رمز جدید یکسان نیست" }, 400);
        if (currentPassword === newPassword) return json({ success: false, message: "رمز جدید باید با رمز فعلی متفاوت باشد" }, 400);
        const account = await env.DB.prepare("SELECT password_hash FROM staff_accounts WHERE id=? AND status='active'").bind(staff.id).first();
        if (!account || !(await verifyPassword(currentPassword, account.password_hash)))
          return json({ success: false, message: "رمز عبور فعلی اشتباه است" }, 403);
        const token = getCookie(request, "jb_staff");
        if (!token) return json({ success: false, message: "نشست معتبر پیدا نشد" }, 401);
        const currentHash = await tokenHash(token), timestamp = now();
        const newHash = await passwordHash(newPassword);
        const results = await env.DB.batch([
          env.DB.prepare("UPDATE staff_accounts SET password_hash=?, updated_at=? WHERE id=? AND status='active' AND password_hash=? AND EXISTS (SELECT 1 FROM staff_sessions WHERE staff_id=? AND token_hash=? AND expires_at>? AND revoked=0)").bind(newHash, timestamp, staff.id, account.password_hash, staff.id, currentHash, timestamp),
          env.DB.prepare("UPDATE staff_sessions SET revoked=1 WHERE staff_id=? AND token_hash<>? AND revoked=0 AND EXISTS (SELECT 1 FROM staff_accounts WHERE id=? AND password_hash=?)").bind(staff.id, currentHash, staff.id, newHash),
          env.DB.prepare("INSERT INTO audit (ts,actor,action,detail) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM staff_accounts WHERE id=? AND password_hash=?)").bind(timestamp, "STAFF:"+staff.id, "STAFF_PASSWORD_CHANGED", JSON.stringify({ role: staff.role, revokedOtherSessions: true }), staff.id, newHash),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) SELECT ?, 'STAFF', ?, 'STAFF_PASSWORD_CHANGED', ?, ? WHERE EXISTS (SELECT 1 FROM staff_accounts WHERE id=? AND password_hash=?)").bind(crypto.randomUUID(), staff.id, JSON.stringify({ role: staff.role, revokedOtherSessions: true }), timestamp, staff.id, newHash)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "اطلاعات حساب هم‌زمان تغییر کرده؛ دوباره وارد شو" }, 409);
        return json({ success: true, message: "رمز عبور تغییر کرد؛ نشست فعلی فعال ماند و نشست‌های دیگر بسته شدند" });
      } catch (error) {
        console.error("Staff password change:", error);
        return json({ success: false, message: "تغییر رمز کارکنان انجام نشد" }, 500);
      }
    }

    if (path === "/api/staff/me" && method === "GET") {
      try {
        const staff = await staffAuth(request, env);
        if (!staff) return json({ success: false, staff: false }, 401);
        // Return effective permissions, not only the Admin's own saved toggles.
        // This keeps the UI aligned with the server-side Manager permission ceiling.
        const effectivePermissions = await Promise.all(STAFF_PERMISSION_CATALOG.map(async permission => [
          permission.key,
          permission.key === "staff.admins.manage" && staff.role === "ADMIN"
            ? false
            : await staffHasPermission(env, staff.id, permission.key, staff.role)
        ]));
        const permissions = Object.fromEntries(effectivePermissions);
        return json({
          success: true,
          staff: {
            id: staff.id,
            email: staff.email,
            role: staff.role,
            manager_id: staff.manager_id,
            status: staff.status,
            permissions
          }
        });
      } catch (error) {
        console.error("Staff session:", error);
        return json({ success: false, staff: false }, 500);
      }
    }

    if (path === "/api/staff/logout" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

      const token = getCookie(request, "jb_staff");
      if (token) {
        const sessionHash = await tokenHash(token);
        const timestamp = now();
        const detail = JSON.stringify({ sessionRevoked: true });
        await env.DB.batch([
          env.DB.prepare("UPDATE staff_sessions SET revoked = 1 WHERE token_hash = ? AND revoked = 0").bind(sessionHash),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, 'STAFF:' || staff_id, 'STAFF_LOGGED_OUT', ?
            FROM staff_sessions WHERE token_hash = ? AND revoked = 1 AND changes()=1
          `).bind(timestamp, detail, sessionHash),
          env.DB.prepare(`
            INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'STAFF', staff_id, 'STAFF_LOGGED_OUT', ?, ?
            FROM staff_sessions WHERE token_hash = ? AND revoked = 1 AND changes()=1
          `).bind(crypto.randomUUID(), detail, timestamp, sessionHash)
        ]);
      }

      return json({ success: true }, 200, { "Set-Cookie": clearStaffCookie() });
    }

    // MANAGER ADMIN MANAGEMENT
    if (path === "/api/manager/admins" && method === "GET") {
      try {
        const staff = await staffAuth(request, env);
        if (!staff || staff.role !== "MANAGER") return managerDenied();
        if (!(await staffHasPermission(env, staff.id, "staff.admins.manage", staff.role))) return json({success:false,message:"اجازه مدیریت ادمین‌ها را نداری"},403);

        const result = await env.DB.prepare(`
          SELECT id, email, role, manager_id, status, created_at, updated_at
          FROM staff_accounts WHERE role = 'ADMIN' AND manager_id = ?
          ORDER BY created_at DESC
        `).bind(staff.id).all();

        return json({ success: true, admins: result.results || [] });
      } catch (error) {
        console.error("Manager admins:", error);
        return json({ success: false, message: "Could not load admins" }, 500);
      }
    }

    if (path === "/api/manager/admins" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

      try {
        const staff = await staffAuth(request, env);
        if (!staff || staff.role !== "MANAGER") return managerDenied();
        if (!(await staffHasPermission(env, staff.id, "staff.admins.manage", staff.role))) return json({success:false,message:"اجازه مدیریت ادمین‌ها را نداری"},403);

        const body = await readJson(request);
        if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!validEmail(email)) return json({ success: false, message: "Invalid email" }, 400);
        if (!validPassword(password)) return json({ success: false, message: "Password must be 12 to 128 characters" }, 400);

        const id = crypto.randomUUID();
        const timestamp = now();

        const detail=JSON.stringify({staffId:id,email,managerId:staff.id});
        const results=await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO staff_accounts
              (id, email, password_hash, role, manager_id, status, created_at, updated_at)
            VALUES (?, ?, ?, 'ADMIN', ?, 'active', ?, ?)
          `).bind(id,email,await passwordHash(password),staff.id,timestamp,timestamp),
          env.DB.prepare("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)").bind(timestamp,`MANAGER:${staff.id}`,"ADMIN_CREATED",detail),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) VALUES(?,'STAFF',?,'ADMIN_CREATED',?,?)").bind(crypto.randomUUID(),staff.id,detail,timestamp)
        ]);
        if(Number(results?.[0]?.meta?.changes||0)!==1)
          return json({success:false,message:"ایجاد ادمین انجام نشد"},409);

        return json({
          success: true,
          admin: { id, email, role: "ADMIN", manager_id: staff.id, status: "active", created_at: timestamp }
        }, 201);
      } catch (error) {
        console.error("Admin creation:", error);
        if (String(error.message || "").includes("UNIQUE")) {
          return json({ success: false, message: "This email is already registered" }, 409);
        }
        return json({ success: false, message: "Could not create admin" }, 500);
      }
    }

    if (path.startsWith("/api/manager/admins/") && method === "PATCH") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

      try {
        const staff = await staffAuth(request, env);
        if (!staff || staff.role !== "MANAGER") return managerDenied();
        if (!(await staffHasPermission(env, staff.id, "staff.admins.manage", staff.role))) return json({success:false,message:"اجازه مدیریت ادمین‌ها را نداری"},403);

        const adminId = path.slice("/api/manager/admins/".length);
        if (!adminId || adminId.includes("/")) return json({ success: false, message: "Invalid admin ID" }, 400);

        const body = await readJson(request);
        if (!body || !["active", "blocked"].includes(body.status)) {
          return json({ success: false, message: "Invalid status" }, 400);
        }

        const admin = await env.DB.prepare(`
          SELECT id, email, status FROM staff_accounts
          WHERE id = ? AND role = 'ADMIN' AND manager_id = ?
        `).bind(adminId, staff.id).first();

        if (!admin) return json({ success: false, message: "Admin not found" }, 404);

        const timestamp=now(),actor=`MANAGER:${staff.id}`;
        const detail=JSON.stringify({staffId:adminId,oldStatus:admin.status,newStatus:body.status});
        const results=await env.DB.batch([
          env.DB.prepare(`
            UPDATE staff_accounts SET status=?,updated_at=?
            WHERE id=? AND role='ADMIN' AND manager_id=? AND status=?
              AND (? <> 'active' OR NOT EXISTS (
                SELECT 1 FROM audit owner_block
                WHERE owner_block.actor='OWNER'
                  AND owner_block.action='STAFF_STATUS_CHANGED'
                  AND json_extract(owner_block.detail,'$.staffId')=staff_accounts.id
                  AND json_extract(owner_block.detail,'$.newStatus')='blocked'
                  AND NOT EXISTS (
                    SELECT 1 FROM audit owner_unblock
                    WHERE owner_unblock.actor='OWNER'
                      AND owner_unblock.action='STAFF_STATUS_CHANGED'
                      AND json_extract(owner_unblock.detail,'$.staffId')=staff_accounts.id
                      AND json_extract(owner_unblock.detail,'$.newStatus')='active'
                      AND owner_unblock.id > owner_block.id
                  )
              ))
          `).bind(body.status,timestamp,adminId,staff.id,admin.status,body.status),
          env.DB.prepare(`
            INSERT INTO audit(ts,actor,action,detail)
            SELECT ?,?,'ADMIN_STATUS_CHANGED',? WHERE changes()=1
          `).bind(timestamp,actor,detail),
          env.DB.prepare(`
            INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at)
            SELECT ?,'STAFF',?,'ADMIN_STATUS_CHANGED',?,? WHERE changes()=1
          `).bind(crypto.randomUUID(),staff.id,detail,timestamp),
          env.DB.prepare(`
            UPDATE staff_sessions SET revoked=1 WHERE staff_id=? AND ?
              AND EXISTS(SELECT 1 FROM audit WHERE ts=? AND actor=? AND action='ADMIN_STATUS_CHANGED' AND detail=?)
          `).bind(adminId,body.status==="blocked"?1:0,timestamp,actor,detail)
        ]);
        if(Number(results?.[0]?.meta?.changes||0)!==1)
          return json({success:false,message:"وضعیت ادمین هم‌زمان تغییر کرده؛ دوباره تلاش کن"},409);
        return json({success:true,admin:{id:adminId,email:admin.email,status:body.status}});
      } catch (error) {
        console.error("Admin status:", error);
        return json({ success: false, message: "Could not update admin" }, 500);
      }
    }

    // MANAGER OPERATIONAL DASHBOARD
    if (path.startsWith("/api/manager/")) {
      try {
        const staff = await staffAuth(request, env);
        if (!staff || !["MANAGER","ADMIN"].includes(staff.role)) return managerDenied();
        // Admin access must match both the Admin identity and its current Manager.
        // This fails closed if an assignment row is stale or has a mismatched manager_id.
        const assignmentPredicate = staff.role === "MANAGER"
          ? "a.manager_id=?"
          : "a.admin_id=? AND a.manager_id=(SELECT manager_id FROM staff_accounts WHERE id=a.admin_id AND role='ADMIN')";
        const isManagerTicketPath = path.startsWith("/api/manager/tickets/");
        const isManagerTicketMessagePath = isManagerTicketPath && path.endsWith("/messages");
        const requiredPermission =
          path === "/api/manager/overview" && method === "GET" ? "dashboard.view" :
          path === "/api/manager/orders" && method === "GET" ? "orders.view" :
          path === "/api/manager/customers" && method === "GET" ? "customers.view" :
          path === "/api/manager/subscriptions" && method === "GET" ? "subscriptions.view" :
          path === "/api/manager/tickets" && method === "GET" ? "tickets.view" :
          isManagerTicketMessagePath && method === "POST" ? "tickets.reply" :
          isManagerTicketPath && !isManagerTicketMessagePath && method === "PATCH" ? "tickets.manage" :
          isManagerTicketPath && !isManagerTicketMessagePath && method === "GET" ? "tickets.view" :
          path === "/api/manager/reports" && method === "GET" ? "reports.view" : null;
        // Every endpoint under this namespace must have an explicit method + permission mapping.
        if (!requiredPermission)
          return json({success:false,message:"مسیر یا روش درخواست مجاز نیست"},404);
        if (!(await staffHasPermission(env, staff.id, requiredPermission, staff.role)))
          return json({success:false,message:"این دسترسی توسط مالک برای حساب شما فعال نشده است"},403);


        // Overview
        if (path === "/api/manager/overview" && method === "GET") {
          const permissionKeys = ["orders.view","customers.view","subscriptions.view","tickets.view","staff.admins.manage","reports.view"];
          const permissionResults = await Promise.all(permissionKeys.map(key =>
            staffHasPermission(env,staff.id,key,staff.role)
          ));
          const canSee = Object.fromEntries(permissionKeys.map((key,index)=>[key,permissionResults[index]]));
          const [orders, customers, subscriptions, tickets, admins, revenue] = await Promise.all([
            canSee["orders.view"] ? env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) pending,
                SUM(CASE WHEN status='paid' THEN 1 ELSE 0 END) paid
              FROM orders o
              WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=o.customer_id AND ${assignmentPredicate})
            `).bind(staff.id).first() : null,
            canSee["customers.view"] ? env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN c.status='active' THEN 1 ELSE 0 END) active
              FROM customers c
              WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=c.id AND ${assignmentPredicate})
            `).bind(staff.id).first() : null,
            canSee["subscriptions.view"] ? env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN s.status='active' THEN 1 ELSE 0 END) active,
                SUM(CASE WHEN s.status='pending' THEN 1 ELSE 0 END) pending
              FROM subscriptions s
              WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=s.customer_id AND ${assignmentPredicate})
            `).bind(staff.id).first() : null,
            canSee["tickets.view"] ? env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN t.status='open' THEN 1 ELSE 0 END) open
              FROM support_tickets t
              WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=t.customer_id AND ${assignmentPredicate})
            `).bind(staff.id).first() : null,
            canSee["staff.admins.manage"] ? env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) active
              FROM staff_accounts
              WHERE role='ADMIN' AND manager_id=? AND ?='MANAGER'
            `).bind(staff.id,staff.role).first() : null,
            canSee["reports.view"] ? env.DB.prepare(`
              SELECT COALESCE(SUM(o.amount_minor),0) total
              FROM orders o
              WHERE o.status='paid' AND o.paid_at IS NOT NULL
                AND EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=o.customer_id AND ${assignmentPredicate})
            `).bind(staff.id).first() : null
          ]);

          return json({
            success: true,
            currency: "TOMAN",
            permissions: canSee,
            orders: orders || null,
            customers: customers || null,
            subscriptions: subscriptions || null,
            tickets: tickets || null,
            admins: admins || null,
            paidRevenue: revenue ? revenue.total : null
          });
        }

        // Orders list
        if (path === "/api/manager/orders" && method === "GET") {
          const { page, limit, offset } = pageParams(url);
          const q = (url.searchParams.get("q") || "").trim().slice(0, 100);
          const status = url.searchParams.get("status") || "";
          const allowed = ["pending", "paid", "cancelled", "refunded", "failed"];

          let where = `WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=o.customer_id AND ${assignmentPredicate})`;
          const values = [staff.id];

          if (allowed.includes(status)) {
            where += " AND o.status = ?";
            values.push(status);
          }
          if (q) {
            where += " AND (o.id LIKE ? OR c.phone LIKE ? OR c.display_name LIKE ?)";
            values.push(`%${q}%`, `%${q}%`, `%${q}%`);
          }

          const result = await env.DB.prepare(`
            SELECT o.id, o.customer_id, o.plan_id, o.amount_minor,
              o.currency, o.status, o.created_at, o.paid_at,
              c.phone, c.display_name, p.title AS plan_title
            FROM orders o
            LEFT JOIN customers c ON c.id = o.customer_id
            LEFT JOIN plans p ON p.id = o.plan_id
            ${where}
            ORDER BY o.created_at DESC
            LIMIT ? OFFSET ?
          `).bind(...values, limit, offset).all();

          const count = await env.DB.prepare(`
            SELECT COUNT(*) total
            FROM orders o
            LEFT JOIN customers c ON c.id = o.customer_id
            ${where}
          `).bind(...values).first();

          const canSeeOrderFinancials = await staffHasPermission(env,staff.id,"reports.view",staff.role);
          const visibleOrders = canSeeOrderFinancials
            ? (result.results || [])
            : (result.results || []).map(({amount_minor,currency,paid_at,...order})=>order);

          return json({
            success: true,
            orders: visibleOrders,
            financialsVisible: canSeeOrderFinancials,
            pagination: { page, limit, total: count?.total || 0 }
          });
        }

        // Customers list - never expose password_hash or phone_hash
        if (path === "/api/manager/customers" && method === "GET") {
          const { page, limit, offset } = pageParams(url);
          const q = (url.searchParams.get("q") || "").trim().slice(0, 100);
          let where = `WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=c.id AND ${assignmentPredicate})`;
          const values = [staff.id];
          if (q) {
            where += " AND (phone LIKE ? OR display_name LIKE ? OR email LIKE ?)";
            values.push(`%${q}%`, `%${q}%`, `%${q}%`);
          }

          const result = await env.DB.prepare(`
            SELECT c.id, c.phone, c.display_name, c.email, c.status,
              c.created_at, c.updated_at,
              (SELECT COUNT(*) FROM orders o WHERE o.customer_id=c.id) order_count,
              (SELECT COUNT(*) FROM subscriptions s WHERE s.customer_id=c.id) subscription_count
            FROM customers c ${where}
            ORDER BY c.created_at DESC
            LIMIT ? OFFSET ?
          `).bind(...values, limit, offset).all();

          const count = await env.DB.prepare(`
            SELECT COUNT(*) total FROM customers ${where}
          `).bind(...values).first();

          return json({
            success: true,
            customers: result.results || [],
            pagination: { page, limit, total: count?.total || 0 }
          });
        }

        // Subscriptions
        if (path === "/api/manager/subscriptions" && method === "GET") {
          const { page, limit, offset } = pageParams(url);
          const result = await env.DB.prepare(`
            SELECT s.id, s.customer_id, s.order_id, s.plan_id, s.server_id,
              s.status AS stored_status,
              CASE WHEN s.status='active' AND s.expires_at IS NOT NULL AND s.expires_at<=?
                THEN 'expired' ELSE s.status END AS effective_status,
              s.starts_at, s.expires_at, s.quota_bytes,
              s.usage_bytes, s.created_at, s.updated_at,
              c.phone, c.display_name, p.title AS plan_title
            FROM subscriptions s
            LEFT JOIN customers c ON c.id=s.customer_id
            LEFT JOIN plans p ON p.id=s.plan_id
            WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=s.customer_id AND ${assignmentPredicate})
            ORDER BY s.created_at DESC
            LIMIT ? OFFSET ?
          `).bind(now(), staff.id, limit, offset).all();

          const count = await env.DB.prepare(`SELECT COUNT(*) total FROM subscriptions s WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=s.customer_id AND ${assignmentPredicate})`).bind(staff.id).first()

          return json({
            success: true,
            subscriptions: result.results || [],
            pagination: { page, limit, total: count?.total || 0 }
          });
        }

        // Support ticket list
        if (path === "/api/manager/tickets" && method === "GET") {
          const { page, limit, offset } = pageParams(url);
          const status = url.searchParams.get("status");
          const q = (url.searchParams.get("q") || "").trim().slice(0, 100);

          let where = `WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=t.customer_id AND ${assignmentPredicate})`;
          const values = [staff.id];

          if (status === "open" || status === "closed") {
            where += " AND t.status=?";
            values.push(status);
          }
          if (q) {
            where += " AND (t.subject LIKE ? OR c.phone LIKE ? OR t.id LIKE ?)";
            values.push(`%${q}%`, `%${q}%`, `%${q}%`);
          }

          const result = await env.DB.prepare(`
            SELECT t.id, t.customer_id, t.subject, t.category, t.status,
              t.created_at, t.updated_at, c.phone,
              (SELECT COUNT(*) FROM support_messages m WHERE m.ticket_id=t.id) message_count,
              (SELECT MAX(created_at) FROM support_messages m WHERE m.ticket_id=t.id) last_message_at
            FROM support_tickets t
            LEFT JOIN customers c ON c.id=t.customer_id
            ${where}
            ORDER BY t.updated_at DESC
            LIMIT ? OFFSET ?
          `).bind(...values, limit, offset).all();

          const count = await env.DB.prepare(`
            SELECT COUNT(*) total FROM support_tickets t
            LEFT JOIN customers c ON c.id=t.customer_id
            ${where}
          `).bind(...values).first();

          return json({
            success: true,
            tickets: result.results || [],
            pagination: { page, limit, total: count?.total || 0 }
          }, 200, { "Cache-Control": "no-store" });
        }

        // Ticket detail
        if (path.startsWith("/api/manager/tickets/") &&
            !path.endsWith("/messages") && method === "GET") {
          let id;
          try { id = decodeURIComponent(path.slice("/api/manager/tickets/".length)); }
          catch { return json({ success: false, message: "شناسه تیکت نامعتبر است" }, 400); }
          if (!id || id.includes("/")) return json({ success: false, message: "Invalid ticket ID" }, 400);

          const ticket = await env.DB.prepare(`
            SELECT t.id, t.customer_id, t.subject, t.category, t.status,
              t.created_at, t.updated_at, c.phone, c.display_name
            FROM support_tickets t
            LEFT JOIN customers c ON c.id=t.customer_id
            WHERE t.id=? AND EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=t.customer_id AND ${assignmentPredicate})
          `).bind(id,staff.id).first();

          if (!ticket) return json({ success: false, message: "Ticket not found" }, 404);

          // Re-check the live assignment while reading messages. A reassignment can
          // happen after the ticket lookup above; never return a stale conversation.
          const messages = await env.DB.prepare(`
            SELECT id, ticket_id, sender_type, sender_id, body, created_at
            FROM support_messages
            WHERE ticket_id=?
              AND EXISTS (
                SELECT 1
                FROM support_tickets current_ticket
                JOIN staff_customer_assignments a
                  ON a.customer_id=current_ticket.customer_id
                WHERE current_ticket.id=support_messages.ticket_id
                  AND ${assignmentPredicate}
              )
            ORDER BY created_at ASC
          `).bind(id,staff.id).all();

          const stillAssigned = await env.DB.prepare(`
            SELECT 1 AS allowed
            FROM support_tickets current_ticket
            WHERE current_ticket.id=?
              AND EXISTS (
                SELECT 1 FROM staff_customer_assignments a
                WHERE a.customer_id=current_ticket.customer_id
                  AND ${assignmentPredicate}
              )
          `).bind(id,staff.id).first();
          if (!stillAssigned) return json({ success: false, message: "Ticket not found" }, 404);

          return json({ success: true, ticket, messages: messages.results || [] },
            200, { "Cache-Control": "no-store" });
        }

        // Manager replies to ticket
        if (path.startsWith("/api/manager/tickets/") &&
            path.endsWith("/messages") && method === "POST") {
          if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

          let id;
          try { id = decodeURIComponent(path.slice("/api/manager/tickets/".length, -"/messages".length)); }
          catch { return json({ success: false, message: "شناسه تیکت نامعتبر است" }, 400); }

          if (!id || id.includes("/")) return json({ success: false, message: "Invalid ticket ID" }, 400);

          const body = await readJson(request);
          const message = typeof body?.body === "string" ? body.body.trim() : "";

          if (!message || message.length > 5000) {
            return json({ success: false, message: "Message must be 1 to 5000 characters" }, 400);
          }

          const ticket = await env.DB.prepare(`
            SELECT id, status FROM support_tickets
            WHERE id=? AND EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=support_tickets.customer_id AND ${assignmentPredicate})
          `).bind(id,staff.id).first();

          if (!ticket) return json({ success: false, message: "Ticket not found" }, 404);
          if (ticket.status !== "open") return json({ success: false, message: "Ticket is closed" }, 409);

          await ensureLoginTable(env);
          const staffReplyRateKey = await loginLimitAccountKey(staff.id, "STAFF_TICKET_REPLY");
          const staffReplyReservation = await reserveLoginAttempt(env, staffReplyRateKey, now(), 60);
          if (!staffReplyReservation) {
            return json({ success: false, message: "تعداد پاسخ‌های پشتیبانی شما زیاد است؛ ۱۵ دقیقه دیگر دوباره تلاش کنید" }, 429);
          }

          const messageId = crypto.randomUUID();
          const timestamp = now();
          const replyDetail = JSON.stringify({ ticketId: id, messageId });
          const replyResults = await env.DB.batch([
            env.DB.prepare(`
              INSERT INTO support_messages
                (id, ticket_id, sender_type, sender_id, body, created_at)
              SELECT ?, ?, 'staff', ?, ?, ?
              WHERE EXISTS (
                SELECT 1 FROM support_tickets t
                WHERE t.id=? AND t.status='open'
                  AND EXISTS (
                    SELECT 1 FROM staff_customer_assignments a
                    WHERE a.customer_id=t.customer_id AND ${assignmentPredicate}
                  )
              )
            `).bind(messageId, id, staff.id, message, timestamp, id, staff.id),
            env.DB.prepare(`
              UPDATE support_tickets SET updated_at=?
              WHERE id=? AND EXISTS (
                SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?
              )
            `).bind(timestamp, id, messageId, id),
            env.DB.prepare(`
              INSERT INTO audit (ts, actor, action, detail)
              SELECT ?, ?, 'TICKET_REPLY', ?
              WHERE EXISTS (SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?)
            `).bind(timestamp, `MANAGER:${staff.id}`, replyDetail, messageId, id),
            env.DB.prepare(`
              INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
              SELECT ?, 'STAFF', ?, 'TICKET_REPLY', ?, ?
              WHERE EXISTS (SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?)
            `).bind(crypto.randomUUID(), staff.id, replyDetail, timestamp, messageId, id)
          ]);
          if (Number(replyResults?.[0]?.meta?.changes || 0) !== 1) {
            return json({ success: false, message: "تیکت بسته شده یا دیگر در محدوده دسترسی شما نیست" }, 409);
          }
          return json({ success: true, message: "Reply sent" }, 201);
        }

        // Close or reopen ticket
        if (path.startsWith("/api/manager/tickets/") && method === "PATCH") {
          if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

          let id;
          try { id = decodeURIComponent(path.slice("/api/manager/tickets/".length)); }
          catch { return json({ success: false, message: "شناسه تیکت نامعتبر است" }, 400); }
          if (!id || id.includes("/")) return json({ success: false, message: "Invalid ticket ID" }, 400);

          const body = await readJson(request);
          if (!body || !["open", "closed"].includes(body.status)) {
            return json({ success: false, message: "Status must be open or closed" }, 400);
          }

          const timestamp=now(),actor=`MANAGER:${staff.id}`;
          const detail=JSON.stringify({ticketId:id,status:body.status});
          const results=await env.DB.batch([
            env.DB.prepare(`
              UPDATE support_tickets SET status=?, updated_at=? WHERE id=?
                AND EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=support_tickets.customer_id AND ${assignmentPredicate})
            `).bind(body.status,timestamp,id,staff.id),
            env.DB.prepare(`
              INSERT INTO audit(ts,actor,action,detail)
              SELECT ?,?,'TICKET_STATUS_CHANGED',? WHERE changes()=1
            `).bind(timestamp,actor,detail),
            env.DB.prepare(`
              INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at)
              SELECT ?,'STAFF',?,'TICKET_STATUS_CHANGED',?,? WHERE changes()=1
            `).bind(crypto.randomUUID(),staff.id,detail,timestamp)
          ]);
          if(Number(results?.[0]?.meta?.changes||0)!==1)
            return json({success:false,message:"Ticket not found"},404);
          return json({success:true,message:"Ticket updated"});
        }

        // Reports
        if (path === "/api/manager/reports" && method === "GET") {
          const [daily, monthly, orderStatus, support] = await Promise.all([
            env.DB.prepare(`
              SELECT date(paid_at,'unixepoch') day,
                SUM(amount_minor) revenue, COUNT(*) orders
              FROM orders o
              WHERE o.status='paid' AND o.paid_at IS NOT NULL
                AND o.paid_at >= unixepoch('now','-30 days')
                AND EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=o.customer_id AND ${assignmentPredicate})
              GROUP BY date(o.paid_at,'unixepoch')
              ORDER BY day ASC
            `).bind(staff.id).all(),
            env.DB.prepare(`
              SELECT strftime('%Y-%m',paid_at,'unixepoch') month,
                SUM(amount_minor) revenue, COUNT(*) orders
              FROM orders o
              WHERE o.status='paid' AND o.paid_at IS NOT NULL
                AND o.paid_at >= unixepoch('now','-12 months')
                AND EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=o.customer_id AND ${assignmentPredicate})
              GROUP BY strftime('%Y-%m',o.paid_at,'unixepoch')
              ORDER BY month ASC
            `).bind(staff.id).all(),
            env.DB.prepare(`
              SELECT o.status, COUNT(*) total
              FROM orders o
              WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=o.customer_id AND ${assignmentPredicate})
              GROUP BY o.status
            `).bind(staff.id).all(),
            env.DB.prepare(`
              SELECT t.status, COUNT(*) total
              FROM support_tickets t
              WHERE EXISTS (SELECT 1 FROM staff_customer_assignments a WHERE a.customer_id=t.customer_id AND ${assignmentPredicate})
              GROUP BY t.status
            `).bind(staff.id).all()
          ]);

          return json({
            success: true,
            currency: "TOMAN",
            daily: daily.results || [],
            monthly: monthly.results || [],
            orderStatus: orderStatus.results || [],
            supportStatus: support.results || []
          });
        }

        return json({ success: false, message: "Manager endpoint not found" }, 404);
      } catch (error) {
        const requestId = crypto.randomUUID();
        console.error("Manager API error:", {
          requestId,
          method,
          path,
          message: error?.message || String(error)
        });
        return json({
          success: false,
          message: "عملیات پنل مدیر انجام نشد؛ شناسه خطا را برای بررسی نگه دارید",
          requestId
        }, 500);
      }
    }

    // OWNER-ONLY ROUTES: one prefix-wide session gate protects every endpoint.
    // Every Owner API route in this section is protected by the same session gate.
    // Keep the allowlist approach out of this boundary: newly added Owner endpoints
    // must not become public merely because their path was omitted from a list.
    const isOwnerRoute = path.startsWith("/api/owner/");

    if (isOwnerRoute) {
      const session = await ownerAuth(request, env);
      if (!session) return json({ success: false, message: "Owner login required" }, 401);
    }

    // OWNER SERVER REGISTRY — inventory only; provider connectivity is not implied.
    if (path === "/api/owner/servers" && method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT v.id,v.label,v.region,v.provider_ref,v.status,v.capacity_limit,v.supported_protocols,
            v.created_at,v.updated_at,
            (SELECT COUNT(*) FROM subscriptions s WHERE s.server_id=v.id AND s.status='active') AS active_subscriptions
          FROM vpn_servers v ORDER BY v.created_at DESC
        `).all();
        return json({success:true,servers:result.results||[]});
      } catch(error) {
        console.error("Owner servers:",error);
        return json({success:false,message:"فهرست سرورها دریافت نشد"},500);
      }
    }

    if (path === "/api/owner/servers" && method === "POST") {
      if(!sameOrigin(request))return json({success:false,message:"Origin check failed"},403);
      const body=await readJson(request);
      if(!body)return json({success:false,message:"اطلاعات ارسالی نامعتبر است"},400);
      const label=typeof body.label==="string"?body.label.trim().slice(0,100):"";
      const region=String(body.region||"").trim().toUpperCase();
      const providerRef=String(body.provider_ref||"").trim().slice(0,128)||null;
      const status=String(body.status||"unconfigured");
      const protocols=Array.isArray(body.supported_protocols)?[...new Set(body.supported_protocols.map(v=>String(v).trim().toUpperCase()))]:["WIREGUARD"];
      const capacity=Number(body.capacity_limit??0);
      if(!label)return json({success:false,message:"نام سرور الزامی است"},400);
      if(!/^[A-Z0-9_-]{2,32}$/.test(region))return json({success:false,message:"کد منطقه معتبر نیست"},400);
      if(!["unconfigured","offline","maintenance"].includes(status))return json({success:false,message:"وضعیت اولیه باید پیکربندی‌نشده، خاموش یا تعمیرات باشد"},400);
      // Empty means the server is not configured for any protocol yet; never advertise anything except WireGuard.
      if(protocols.length>1||(protocols.length===1&&protocols[0]!=="WIREGUARD"))return json({success:false,message:"فقط سرورهای WireGuard پشتیبانی می‌شوند"},400);
      if(!Number.isSafeInteger(capacity)||capacity<0||capacity>10000000)return json({success:false,message:"ظرفیت معتبر نیست"},400);
      const id=crypto.randomUUID(),timestamp=now(),detail=JSON.stringify({id,label,region,status,capacity_limit:capacity,provider_ref:providerRef});
      try{
        const result=await env.DB.batch([
          env.DB.prepare("INSERT INTO vpn_servers(id,label,region,provider_ref,status,capacity_limit,supported_protocols,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)").bind(id,label,region,providerRef,status,capacity,protocols.join(","),timestamp,timestamp),
          env.DB.prepare("INSERT INTO audit(ts,actor,action,detail) VALUES(?,'OWNER','VPN_SERVER_CREATED',?)").bind(timestamp,detail),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) VALUES(?,'OWNER','OWNER','VPN_SERVER_CREATED',?,?)").bind(crypto.randomUUID(),detail,timestamp)
        ]);
        if(Number(result?.[0]?.meta?.changes||0)!==1)return json({success:false,message:"ثبت سرور انجام نشد"},409);
        return json({success:true,server:{id,label,region,provider_ref:providerRef,status,capacity_limit:capacity,supported_protocols:protocols.join(","),created_at:timestamp,updated_at:timestamp}},201);
      }catch(error){console.error("Create server:",error);return json({success:false,message:"ثبت سرور انجام نشد"},500);}
    }

    if(path.startsWith("/api/owner/servers/")&&method==="PATCH"){
      if(!sameOrigin(request))return json({success:false,message:"Origin check failed"},403);
      let serverId;
      try{serverId=decodeURIComponent(path.slice("/api/owner/servers/".length));}catch{return json({success:false,message:"شناسه سرور نامعتبر است"},400);}
      if(!serverId||serverId.includes("/"))return json({success:false,message:"شناسه سرور نامعتبر است"},400);
      const body=await readJson(request);
      if(!body||typeof body!=="object")return json({success:false,message:"اطلاعات ارسالی نامعتبر است"},400);
      const allowed=["label","region","provider_ref","status","capacity_limit","supported_protocols"];
      const keys=allowed.filter(k=>Object.prototype.hasOwnProperty.call(body,k));
      if(!keys.length)return json({success:false,message:"تغییری ارسال نشده است"},400);
      const updates=[],values=[],changes={};
      if(keys.includes("label")){const v=String(body.label||"").trim().slice(0,100);if(!v)return json({success:false,message:"نام سرور الزامی است"},400);updates.push("label=?");values.push(v);changes.label=v;}
      if(keys.includes("region")){const v=String(body.region||"").trim().toUpperCase();if(!/^[A-Z0-9_-]{2,32}$/.test(v))return json({success:false,message:"کد منطقه معتبر نیست"},400);updates.push("region=?");values.push(v);changes.region=v;}
      if(keys.includes("provider_ref")){const v=String(body.provider_ref||"").trim().slice(0,128)||null;updates.push("provider_ref=?");values.push(v);changes.provider_ref=v;}
      if(keys.includes("status")){const v=String(body.status);if(v==="online")return json({success:false,message:"وضعیت آنلاین فقط پس از اتصال و تأیید واقعی پنل تأمین‌کننده فعال می‌شود"},409);if(!["unconfigured","offline","maintenance"].includes(v))return json({success:false,message:"وضعیت سرور معتبر نیست"},400);updates.push("status=?");values.push(v);changes.status=v;}
      if(keys.includes("capacity_limit")){const v=Number(body.capacity_limit);if(!Number.isSafeInteger(v)||v<0||v>10000000)return json({success:false,message:"ظرفیت معتبر نیست"},400);updates.push("capacity_limit=?");values.push(v);changes.capacity_limit=v;}
      if(keys.includes("supported_protocols")){if(!Array.isArray(body.supported_protocols))return json({success:false,message:"فهرست پروتکل‌های سرور معتبر نیست"},400);const v=[...new Set(body.supported_protocols.map(x=>String(x).trim().toUpperCase()))];if(v.length>1||(v.length===1&&v[0]!=="WIREGUARD"))return json({success:false,message:"فقط قابلیت WireGuard مجاز است"},400);updates.push("supported_protocols=?");values.push(v.join(","));changes.supported_protocols=v.join(",");}
      if (Object.prototype.hasOwnProperty.call(changes, "region") || Object.prototype.hasOwnProperty.call(changes, "supported_protocols")) {
        try {
          const current = await env.DB.prepare("SELECT region, supported_protocols FROM vpn_servers WHERE id=?").bind(serverId).first();
          if (!current) return json({success:false,message:"سرور پیدا نشد"},404);
          const nextRegion = changes.region || current.region;
          const nextProtocols = Object.prototype.hasOwnProperty.call(changes, "supported_protocols")
            ? changes.supported_protocols.split(",").filter(Boolean)
            : String(current.supported_protocols || "").split(",").filter(Boolean);
          const assignedPlans = await env.DB.prepare(
            "SELECT id, title, protocol, region_code FROM plans WHERE server_id=?"
          ).bind(serverId).all();
          const incompatiblePlan = (assignedPlans.results || []).find(plan =>
            (plan.region_code !== "GLOBAL" && !regionMatchesPlan(plan.region_code, nextRegion)) ||
            !nextProtocols.includes(String(plan.protocol || "").toUpperCase())
          );
          if (incompatiblePlan) {
            return json({success:false,message:"تغییر منطقه یا پروتکل‌های سرور با یکی از پلن‌های تخصیص‌یافته ناسازگار است؛ ابتدا پلن را اصلاح یا تخصیص آن را بردارید"},409);
          }
        } catch (error) {
          console.error("Server capability compatibility:", error);
          return json({success:false,message:"بررسی سازگاری سرور با پلن‌ها انجام نشد"},500);
        }
      }
      if (changes.status === "online" || Object.prototype.hasOwnProperty.call(changes, "capacity_limit")) {
        try {
          const current = await env.DB.prepare("SELECT status, capacity_limit, supported_protocols FROM vpn_servers WHERE id=?").bind(serverId).first();
          if (!current) return json({success:false,message:"سرور پیدا نشد"},404);
          const nextStatus = changes.status || current.status;
          const nextProtocols = Object.prototype.hasOwnProperty.call(changes, "supported_protocols")
            ? changes.supported_protocols.split(",").filter(Boolean)
            : String(current.supported_protocols || "").split(",").filter(Boolean);
          if (nextStatus === "online" && nextProtocols.length === 0) {
            return json({success:false,message:"برای آنلاین‌کردن سرور، ابتدا حداقل یک پروتکل پشتیبانی‌شده ثبت کنید"},409);
          }
          if (Object.prototype.hasOwnProperty.call(changes, "capacity_limit")) {
            const active = await env.DB.prepare(
              "SELECT COUNT(*) AS total FROM subscriptions WHERE server_id=? AND status='active'"
            ).bind(serverId).first();
            const activeCount = Number(active?.total || 0);
            if (changes.capacity_limit > 0 && activeCount > changes.capacity_limit) {
              return json({success:false,message:"ظرفیت جدید نمی‌تواند کمتر از تعداد اشتراک‌های فعال باشد"},409);
            }
          }
        } catch (error) {
          console.error("Server capacity validation:", error);
          return json({success:false,message:"بررسی ظرفیت یا وضعیت سرور انجام نشد"},500);
        }
      }
      const timestamp=now(),detail=JSON.stringify({serverId,changes});updates.push("updated_at=?");values.push(timestamp);
      // Re-check capacity inside the UPDATE itself so a concurrent subscription
      // activation cannot make a previously valid lower limit stale before commit.
      const hasCapacityChange=Object.prototype.hasOwnProperty.call(changes,"capacity_limit");
      const capacityGuard=hasCapacityChange
        ? " AND ( ? = 0 OR ? >= (SELECT COUNT(*) FROM subscriptions WHERE server_id=vpn_servers.id AND status='active'))"
        : "";
      const updateValues=[...values,serverId];
      if(hasCapacityChange)updateValues.push(changes.capacity_limit,changes.capacity_limit);
      try{
        const result=await env.DB.batch([
          env.DB.prepare("UPDATE vpn_servers SET "+updates.join(", ")+" WHERE id=?"+capacityGuard).bind(...updateValues),
          env.DB.prepare("INSERT INTO audit(ts,actor,action,detail) SELECT ?,'OWNER','VPN_SERVER_UPDATED',? WHERE changes()=1").bind(timestamp,detail),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) SELECT ?,'OWNER','OWNER','VPN_SERVER_UPDATED',?,? WHERE EXISTS(SELECT 1 FROM audit WHERE ts=? AND actor='OWNER' AND action='VPN_SERVER_UPDATED' AND detail=?)").bind(crypto.randomUUID(),detail,timestamp,timestamp,detail)
        ]);
        if(Number(result?.[0]?.meta?.changes||0)!==1){
          if(hasCapacityChange)return json({success:false,message:"ظرفیت تغییر کرده است؛ تعداد اشتراک‌های فعال را دوباره بررسی کنید"},409);
          return json({success:false,message:"سرور پیدا نشد یا تغییر نکرد"},404);
        }
        return json({success:true,server:{id:serverId,...changes,updated_at:timestamp}});
      }catch(error){console.error("Update server:",error);return json({success:false,message:"ویرایش سرور انجام نشد"},500);}
    }

    // OWNER SUBSCRIPTION LIFECYCLE VIEW: read-only inventory; no manual activation or quota edits.
    if (path === "/api/owner/subscriptions" && method === "GET") {
      const { page, limit, offset } = pageParams(url);
      const q = String(url.searchParams.get("q") || "").trim().slice(0, 120);
      const status = String(url.searchParams.get("status") || "").trim().toLowerCase();
      const allowedStatuses = ["", "pending", "active", "expired", "suspended", "revoked"];
      if (!allowedStatuses.includes(status)) {
        return json({ success:false, message:"فیلتر وضعیت اشتراک معتبر نیست" }, 400);
      }
      const expiringDaysRaw = url.searchParams.get("expiring_days");
      const expiringDays = expiringDaysRaw === null || expiringDaysRaw === "" ? null : Number(expiringDaysRaw);
      if (expiringDays !== null && (!Number.isSafeInteger(expiringDays) || expiringDays < 1 || expiringDays > 365)) {
        return json({ success:false, message:"بازه انقضای انتخاب‌شده معتبر نیست" }, 400);
      }
      const pattern = "%" + q.replace(/[\\%_]/g, "\\$&") + "%";
      const timestamp = now();
      try {
        const where = `
          WHERE (?='' OR c.email LIKE ? ESCAPE '\\\\' OR s.id LIKE ? ESCAPE '\\\\'
            OR s.order_id LIKE ? ESCAPE '\\\\' OR p.title LIKE ? ESCAPE '\\\\')
            AND (?='' OR (CASE WHEN s.status='active' AND s.expires_at IS NOT NULL
              AND s.expires_at<=? THEN 'expired' ELSE s.status END)=?)
            AND (? IS NULL OR (s.status='active' AND s.expires_at IS NOT NULL
              AND s.expires_at>? AND s.expires_at<=?))
        `;
        const params = [q, pattern, pattern, pattern, pattern, status, timestamp, status,
          expiringDays, timestamp, expiringDays === null ? timestamp : timestamp + expiringDays * 86400];
        const [rows, count, summary] = await Promise.all([
          env.DB.prepare(`
            SELECT s.id,s.customer_id,c.email AS customer_email,s.order_id,s.plan_id,p.title AS plan_title,
              s.server_id,v.label AS server_label,v.region AS server_region,
              s.status AS stored_status,
              CASE WHEN s.status='active' AND s.expires_at IS NOT NULL AND s.expires_at<=?
                THEN 'expired' ELSE s.status END AS effective_status,
              s.starts_at,s.expires_at,s.quota_bytes,s.usage_bytes,
              CASE WHEN s.quota_bytes IS NULL THEN NULL
                ELSE MAX(0,s.quota_bytes-s.usage_bytes) END AS remaining_bytes,
              CASE WHEN s.quota_bytes IS NULL OR s.quota_bytes<=0 THEN NULL
                ELSE ROUND(MIN(100.0,MAX(0.0,s.usage_bytes)*100.0/s.quota_bytes),1) END AS usage_percent,
              CASE WHEN s.expires_at IS NULL THEN NULL
                ELSE CAST((s.expires_at-?)/86400 AS INTEGER) END AS days_until_expiry,
              CASE WHEN vc.revoked_at IS NOT NULL THEN 'revoked'
                WHEN vc.id IS NOT NULL THEN 'stored'
                ELSE 'missing' END AS credential_state,
              s.created_at,s.updated_at
            FROM subscriptions s
            JOIN customers c ON c.id=s.customer_id
            LEFT JOIN plans p ON p.id=s.plan_id
            LEFT JOIN vpn_servers v ON v.id=s.server_id
            LEFT JOIN vpn_credentials vc ON vc.subscription_id=s.id
            ${where}
            ORDER BY CASE WHEN s.status='active' AND s.expires_at IS NOT NULL AND s.expires_at<=? THEN 2 WHEN s.status='active' THEN 0 WHEN s.status='pending' THEN 1 ELSE 2 END,
              s.expires_at ASC,s.created_at DESC
            LIMIT ? OFFSET ?
          `).bind(timestamp, timestamp, timestamp, ...params, limit, offset).all(),
          env.DB.prepare(`SELECT COUNT(*) AS total FROM subscriptions s
            JOIN customers c ON c.id=s.customer_id LEFT JOIN plans p ON p.id=s.plan_id ${where}`)
            .bind(...params).first(),
          env.DB.prepare(`
            SELECT COUNT(*) AS total,
              SUM(CASE WHEN status='active' AND (expires_at IS NULL OR expires_at>?) THEN 1 ELSE 0 END) AS active,
              SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending,
              SUM(CASE WHEN status='expired' OR (status='active' AND expires_at IS NOT NULL AND expires_at<=?) THEN 1 ELSE 0 END) AS expired,
              SUM(CASE WHEN status='suspended' THEN 1 ELSE 0 END) AS suspended,
              SUM(CASE WHEN status='revoked' THEN 1 ELSE 0 END) AS revoked,
              SUM(CASE WHEN status='active' AND expires_at IS NOT NULL AND expires_at>? AND expires_at<=? THEN 1 ELSE 0 END) AS expiring_7d
            FROM subscriptions
          `).bind(timestamp, timestamp, timestamp, timestamp + 7 * 86400).first()
        ]);
        return json({success:true,subscriptions:rows.results||[],total:Number(count?.total||0),
          page,limit,offset,summary:summary||{total:0,active:0,pending:0,expired:0,suspended:0,revoked:0,expiring_7d:0},
          filters:{q,status,expiring_days:expiringDays},read_only:true});
      } catch(error) {
        console.error("Owner subscriptions:",error);
        return json({success:false,message:"دریافت فهرست اشتراک‌ها انجام نشد"},500);
      }
    }

    // OWNER FINANCIAL REPORT: database-recorded amounts only; no external settlement claim.
    if (path === "/api/owner/finance" && method === "GET") {
      const fromDate = url.searchParams.get("from") || "";
      const toDate = url.searchParams.get("to") || "";
      const parseDate = value => {
        if (!value) return null;
        if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return NaN;
        const timestamp = Date.parse(value + "T00:00:00.000Z");
        if (!Number.isFinite(timestamp) || new Date(timestamp).toISOString().slice(0, 10) !== value) return NaN;
        return Math.floor(timestamp / 1000);
      };
      const fromTs = parseDate(fromDate);
      const toStart = parseDate(toDate);
      if (Number.isNaN(fromTs) || Number.isNaN(toStart) || (fromTs !== null && toStart !== null && fromTs > toStart)) {
        return json({ success: false, message: "بازه تاریخ معتبر نیست" }, 400);
      }
      const toExclusive = toStart === null ? null : toStart + 86400;
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS owner_expenses (
          id TEXT PRIMARY KEY, category TEXT NOT NULL, description TEXT NOT NULL,
          amount_minor INTEGER NOT NULL CHECK(amount_minor > 0),
          currency TEXT NOT NULL DEFAULT 'TOMAN' CHECK(currency = 'TOMAN'),
          expense_date INTEGER NOT NULL, created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, deleted_at INTEGER
        )`).run();
        await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_owner_expenses_date ON owner_expenses(expense_date, deleted_at)`).run();
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS owner_cost_rates (
          id TEXT PRIMARY KEY,
          cost_per_gb_minor INTEGER NOT NULL CHECK(cost_per_gb_minor > 0),
          effective_from INTEGER NOT NULL UNIQUE,
          created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL
        )`).run();
        await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_owner_cost_rates_effective ON owner_cost_rates(effective_from DESC)`).run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS owner_cost_rates_no_update
          BEFORE UPDATE ON owner_cost_rates
          BEGIN SELECT RAISE(ABORT, 'cost rate history is append-only'); END`).run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS owner_cost_rates_no_delete
          BEFORE DELETE ON owner_cost_rates
          BEGIN SELECT RAISE(ABORT, 'cost rate history is append-only'); END`).run();
        const [orders, discounts, expenses, planSales, customerSales, costCoverage] = await Promise.all([
          env.DB.prepare(`
            SELECT
              COUNT(*) AS total_orders,
              SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending_orders,
              SUM(CASE WHEN status='cancelled' THEN 1 ELSE 0 END) AS cancelled_orders,
              SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed_orders,
              SUM(CASE WHEN status='refunded' THEN 1 ELSE 0 END) AS refunded_marked_orders,
              SUM(CASE WHEN status='paid' AND paid_at IS NOT NULL THEN 1 ELSE 0 END) AS paid_orders,
              SUM(CASE WHEN status='paid' AND paid_at IS NULL THEN 1 ELSE 0 END) AS paid_missing_timestamp_orders,
              COALESCE(SUM(CASE WHEN status='pending' THEN amount_minor ELSE 0 END),0) AS pending_amount,
              COALESCE(SUM(CASE WHEN status='cancelled' THEN amount_minor ELSE 0 END),0) AS cancelled_amount,
              COALESCE(SUM(CASE WHEN status='failed' THEN amount_minor ELSE 0 END),0) AS failed_amount,
              COALESCE(SUM(CASE WHEN status='refunded' THEN amount_minor ELSE 0 END),0) AS refunded_marked_amount,
              COALESCE(SUM(CASE WHEN status='paid' AND paid_at IS NOT NULL THEN amount_minor ELSE 0 END),0) AS paid_amount
            FROM orders
            WHERE currency='TOMAN'
              AND (
                (status='paid' AND paid_at IS NOT NULL
                  AND (? IS NULL OR paid_at>=?) AND (? IS NULL OR paid_at<?))
                OR
                ((status!='paid' OR paid_at IS NULL)
                  AND (? IS NULL OR created_at>=?) AND (? IS NULL OR created_at<?))
              )
          `).bind(fromTs, fromTs, toExclusive, toExclusive, fromTs, fromTs, toExclusive, toExclusive).first(),
          env.DB.prepare(`
            SELECT COUNT(*) AS reserved_redemption_count,
              COALESCE(SUM(discount_amount_minor),0) AS reserved_discount_amount
            FROM discount_redemptions
            WHERE (? IS NULL OR created_at>=?) AND (? IS NULL OR created_at<?)
          `).bind(fromTs, fromTs, toExclusive, toExclusive).first(),
          env.DB.prepare(`
            SELECT COUNT(*) AS expense_count,
              COALESCE(SUM(amount_minor),0) AS expense_amount,
              COALESCE(SUM(CASE WHEN category='traffic' THEN amount_minor ELSE 0 END),0) AS recorded_traffic_expense_minor,
              COALESCE(SUM(CASE WHEN category!='traffic' THEN amount_minor ELSE 0 END),0) AS non_traffic_expense_minor
            FROM owner_expenses
            WHERE deleted_at IS NULL AND currency='TOMAN'
              AND (? IS NULL OR expense_date>=?) AND (? IS NULL OR expense_date<?)
          `).bind(fromTs, fromTs, toExclusive, toExclusive).first(),
          env.DB.prepare(`
            WITH paid_lines AS (
              SELECT o.id AS order_id,
                COALESCE(gi.plan_id,o.plan_id) AS plan_id,
                COALESCE(gi.plan_title,p.title,'پلن حذف‌شده') AS plan_title,
                COALESCE(gi.quantity,1) AS quantity,
                COALESCE(gi.line_total,o.amount_minor) AS revenue_minor,
                COALESCE(gi.quota_bytes,p.quota_bytes,0) AS quota_bytes,
                cr.cost_per_gb_minor
              FROM orders o
              LEFT JOIN customer_order_group_items gi ON gi.order_id=o.id
              LEFT JOIN plans p ON p.id=COALESCE(gi.plan_id,o.plan_id)
              LEFT JOIN owner_cost_rates cr ON cr.id=(
                SELECT r.id FROM owner_cost_rates r
                WHERE r.effective_from<=o.paid_at
                ORDER BY r.effective_from DESC LIMIT 1
              )
              WHERE o.status='paid' AND o.paid_at IS NOT NULL AND o.currency='TOMAN'
                AND (? IS NULL OR o.paid_at>=?) AND (? IS NULL OR o.paid_at<?)
            )
            SELECT plan_id,plan_title,COUNT(DISTINCT order_id) AS paid_orders,
              SUM(quantity) AS units_sold,SUM(revenue_minor) AS revenue_minor,
              SUM(quantity*quota_bytes) AS quota_bytes_sold,
              COALESCE(SUM(CASE WHEN cost_per_gb_minor IS NOT NULL
                THEN CAST(ROUND(quantity*quota_bytes/1073741824.0*cost_per_gb_minor) AS INTEGER) ELSE 0 END),0) AS estimated_traffic_cost_minor,
              COALESCE(SUM(CASE WHEN cost_per_gb_minor IS NOT NULL THEN revenue_minor ELSE 0 END),0) AS cost_covered_revenue_minor,
              COUNT(DISTINCT CASE WHEN cost_per_gb_minor IS NULL THEN order_id END) AS orders_without_cost_rate
            FROM paid_lines
            GROUP BY plan_id,plan_title
            ORDER BY revenue_minor DESC,units_sold DESC LIMIT 100
          `).bind(fromTs, fromTs, toExclusive, toExclusive).all(),
          env.DB.prepare(`
            WITH paid_lines AS (
              SELECT o.id AS order_id,o.customer_id,
                COALESCE(gi.line_total,o.amount_minor) AS revenue_minor,
                COALESCE(gi.quantity,1) AS quantity,
                COALESCE(gi.quota_bytes,p.quota_bytes,0) AS quota_bytes,
                cr.cost_per_gb_minor
              FROM orders o
              LEFT JOIN customer_order_group_items gi ON gi.order_id=o.id
              LEFT JOIN plans p ON p.id=COALESCE(gi.plan_id,o.plan_id)
              LEFT JOIN owner_cost_rates cr ON cr.id=(
                SELECT r.id FROM owner_cost_rates r
                WHERE r.effective_from<=o.paid_at
                ORDER BY r.effective_from DESC LIMIT 1
              )
              WHERE o.status='paid' AND o.paid_at IS NOT NULL AND o.currency='TOMAN'
                AND (? IS NULL OR o.paid_at>=?) AND (? IS NULL OR o.paid_at<?)
            )
            SELECT c.id AS customer_id,c.email,c.display_name,
              COUNT(DISTINCT paid_lines.order_id) AS paid_orders,
              SUM(paid_lines.revenue_minor) AS revenue_minor,
              COALESCE(SUM(CASE WHEN paid_lines.cost_per_gb_minor IS NOT NULL
                THEN CAST(ROUND(paid_lines.quantity*paid_lines.quota_bytes/1073741824.0*paid_lines.cost_per_gb_minor) AS INTEGER) ELSE 0 END),0) AS estimated_traffic_cost_minor,
              COALESCE(SUM(CASE WHEN paid_lines.cost_per_gb_minor IS NOT NULL THEN paid_lines.revenue_minor ELSE 0 END),0) AS cost_covered_revenue_minor,
              COUNT(DISTINCT CASE WHEN paid_lines.cost_per_gb_minor IS NULL THEN paid_lines.order_id END) AS orders_without_cost_rate
            FROM paid_lines
            JOIN customers c ON c.id=paid_lines.customer_id
            GROUP BY c.id,c.email,c.display_name
            ORDER BY revenue_minor DESC LIMIT 100
          `).bind(fromTs, fromTs, toExclusive, toExclusive).all(),
          env.DB.prepare(`
            SELECT COUNT(DISTINCT o.id) AS orders_without_cost_rate,
              COALESCE(SUM(CASE WHEN cr.cost_per_gb_minor IS NOT NULL
                THEN CAST(ROUND(COALESCE(gi.quantity,1)*COALESCE(gi.quota_bytes,p.quota_bytes,0)/1073741824.0*cr.cost_per_gb_minor) AS INTEGER)
                ELSE 0 END),0) AS known_traffic_cost_minor
            FROM orders o
            LEFT JOIN customer_order_group_items gi ON gi.order_id=o.id
            LEFT JOIN plans p ON p.id=COALESCE(gi.plan_id,o.plan_id)
            LEFT JOIN owner_cost_rates cr ON cr.id=(
              SELECT r.id FROM owner_cost_rates r
              WHERE r.effective_from<=o.paid_at
              ORDER BY r.effective_from DESC LIMIT 1
            )
            WHERE o.status='paid' AND o.paid_at IS NOT NULL AND o.currency='TOMAN'
              AND (? IS NULL OR o.paid_at>=?) AND (? IS NULL OR o.paid_at<?)
          `).bind(fromTs, fromTs, toExclusive, toExclusive).first()
        ]);
        const paidAmount = Number(orders?.paid_amount || 0);
        const knownTrafficCost = Number(costCoverage?.known_traffic_cost_minor || 0);
        const missingCostRateOrders = Number(costCoverage?.orders_without_cost_rate || 0);
        const recordedExpenses = Number(expenses?.expense_amount || 0);
        const nonTrafficExpenses = Number(expenses?.non_traffic_expense_minor || 0);
        const recordedTrafficExpenses = Number(expenses?.recorded_traffic_expense_minor || 0);
        // Keep actual ledger expenses and rate-based traffic estimates as separate scenarios.
        // Expense entries are not linked to individual orders, so mixing a partial recorded
        // traffic amount with estimated order costs could double-count or understate costs.
        return json({
          success: true,
          currency: "TOMAN",
          range: { from: fromDate || null, to: toDate || null },
          orders: orders || {},
          discounts: discounts || {},
          expenses: expenses || {},
          salesByPlan: planSales.results || [],
          salesByCustomer: customerSales.results || [],
          recorded: {
            paidOrderAmountExcludingRefundMarkedStatus: paidAmount,
            operatingProfitBeforeUnrecordedCosts: paidAmount - recordedExpenses,
            knownTrafficCostMinor: knownTrafficCost,
            recordedTrafficExpensesMinor: recordedTrafficExpenses,
            nonTrafficExpensesMinor: nonTrafficExpenses,
            ordersWithoutCostRate: missingCostRateOrders,
            residualAfterNonTrafficExpensesAndEstimatedTrafficCost: missingCostRateOrders > 0 ? null : paidAmount - nonTrafficExpenses - knownTrafficCost
          },
          refundEvidence: "order_status_only",
          paymentProviderSettlementVerified: false,
          note: "مبالغ از رکوردهای داخلی سفارش و تخفیف خوانده شده‌اند؛ وضعیت refunded فقط علامت ثبت‌شده در سفارش است و تأیید بازگشت وجه از بانک یا درگاه محسوب نمی‌شود."
        });
      } catch (error) {
        console.error("Owner financial report:", error);
        return json({ success: false, message: "گزارش مالی دریافت نشد" }, 500);
      }
    }

    // OWNER COST-RATE HISTORY: effective-dated per-GB acquisition cost, retained for historical reports.
    if (path === "/api/owner/cost-rates" && method === "GET") {
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS owner_cost_rates (
          id TEXT PRIMARY KEY,
          cost_per_gb_minor INTEGER NOT NULL CHECK(cost_per_gb_minor > 0),
          effective_from INTEGER NOT NULL UNIQUE,
          created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL
        )`).run();
        await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_owner_cost_rates_effective ON owner_cost_rates(effective_from DESC)`).run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS owner_cost_rates_no_update
          BEFORE UPDATE ON owner_cost_rates
          BEGIN SELECT RAISE(ABORT, 'cost rate history is append-only'); END`).run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS owner_cost_rates_no_delete
          BEFORE DELETE ON owner_cost_rates
          BEGIN SELECT RAISE(ABORT, 'cost rate history is append-only'); END`).run();
        const result = await env.DB.prepare(`
          SELECT id,cost_per_gb_minor,effective_from,created_at
          FROM owner_cost_rates ORDER BY effective_from DESC LIMIT 100
        `).all();
        return json({success:true,rates:result.results||[]});
      } catch(error) {
        console.error("Owner cost-rate history:",error);
        return json({success:false,message:"دریافت نرخ هزینه انجام نشد"},500);
      }
    }

    if (path === "/api/owner/cost-rates" && method === "POST") {
      if (!sameOrigin(request)) return json({success:false,message:"درخواست نامعتبر است"},403);
      const body=await readJson(request);
      if(!body) return json({success:false,message:"اطلاعات نامعتبر است"},400);
      const amount=Number(body.cost_per_gb_minor);
      const dateText=String(body.effective_date||"");
      if(!Number.isSafeInteger(amount)||amount<=0||amount>9000000000000) return json({success:false,message:"هزینه هر گیگابایت باید عدد صحیح مثبت به تومان باشد"},400);
      if(!/^\d{4}-\d{2}-\d{2}$/.test(dateText)) return json({success:false,message:"تاریخ شروع اعتبار معتبر نیست"},400);
      const dateMs=Date.parse(dateText+"T00:00:00.000Z");
      if(!Number.isFinite(dateMs)||new Date(dateMs).toISOString().slice(0,10)!==dateText) return json({success:false,message:"تاریخ شروع اعتبار معتبر نیست"},400);
      const timestamp=now(),id=crypto.randomUUID(),effectiveFrom=Math.floor(dateMs/1000);
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS owner_cost_rates (
          id TEXT PRIMARY KEY,
          cost_per_gb_minor INTEGER NOT NULL CHECK(cost_per_gb_minor > 0),
          effective_from INTEGER NOT NULL UNIQUE,
          created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL
        )`).run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS owner_cost_rates_no_update
          BEFORE UPDATE ON owner_cost_rates
          BEGIN SELECT RAISE(ABORT, 'cost rate history is append-only'); END`).run();
        await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS owner_cost_rates_no_delete
          BEFORE DELETE ON owner_cost_rates
          BEGIN SELECT RAISE(ABORT, 'cost rate history is append-only'); END`).run();
        const result=await env.DB.batch([
          env.DB.prepare(`INSERT INTO owner_cost_rates(id,cost_per_gb_minor,effective_from,created_by,created_at) VALUES(?,?,?,'OWNER',?)`).bind(id,amount,effectiveFrom,timestamp),
          env.DB.prepare("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)").bind(timestamp,"OWNER","COST_RATE_CREATED",JSON.stringify({id,cost_per_gb_minor:amount,effective_from:effectiveFrom})),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) VALUES(?,'OWNER','OWNER','COST_RATE_CREATED',?,?)").bind(crypto.randomUUID(),JSON.stringify({id,cost_per_gb_minor:amount,effective_from:effectiveFrom}),timestamp)
        ]);
        if(Number(result?.[0]?.meta?.changes||0)!==1) return json({success:false,message:"ثبت نرخ هزینه انجام نشد"},409);
        return json({success:true,id,message:"نرخ هزینه با تاریخ اعتبار ثبت شد"});
      } catch(error) {
        console.error("Owner cost-rate create:",error);
        if(String(error.message||"").includes("UNIQUE")) return json({success:false,message:"برای این تاریخ قبلاً نرخ ثبت شده است"},409);
        return json({success:false,message:"ثبت نرخ هزینه انجام نشد"},500);
      }
    }

    // OWNER EXPENSE LEDGER: owner-only CRUD with soft deletion and audit trail.
    if (path === "/api/owner/expenses" && method === "GET") {
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS owner_expenses (
          id TEXT PRIMARY KEY, category TEXT NOT NULL, description TEXT NOT NULL,
          amount_minor INTEGER NOT NULL CHECK(amount_minor > 0),
          currency TEXT NOT NULL DEFAULT 'TOMAN' CHECK(currency = 'TOMAN'),
          expense_date INTEGER NOT NULL, created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, deleted_at INTEGER
        )`).run();
        await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_owner_expenses_date ON owner_expenses(expense_date, deleted_at)`).run();
        const result = await env.DB.prepare(`
          SELECT id,category,description,amount_minor,currency,expense_date,created_at,updated_at
          FROM owner_expenses WHERE deleted_at IS NULL
          ORDER BY expense_date DESC,created_at DESC LIMIT 300
        `).all();
        return json({success:true,expenses:result.results||[]});
      } catch(error) {
        console.error("Owner expense list:",error);
        return json({success:false,message:"دریافت دفتر هزینه‌ها انجام نشد"},500);
      }
    }

    if (path === "/api/owner/expenses" && (method === "POST" || method === "PATCH")) {
      if (!sameOrigin(request)) return json({success:false,message:"درخواست نامعتبر است"},403);
      const body=await readJson(request);
      if(!body) return json({success:false,message:"اطلاعات نامعتبر است"},400);
      const categories=["seller_panel","server","traffic","gateway_fee","marketing","other"];
      const category=String(body.category||"");
      const description=typeof body.description==="string"?body.description.trim():"";
      const amount=Number(body.amount_minor);
      const dateText=String(body.expense_date||"");
      if(!categories.includes(category)) return json({success:false,message:"دسته‌بندی هزینه معتبر نیست"},400);
      if(!description||description.length>240) return json({success:false,message:"شرح هزینه باید بین ۱ تا ۲۴۰ کاراکتر باشد"},400);
      if(!Number.isSafeInteger(amount)||amount<=0||amount>9000000000000) return json({success:false,message:"مبلغ باید عدد صحیح مثبت به تومان باشد"},400);
      if(!/^\d{4}-\d{2}-\d{2}$/.test(dateText)) return json({success:false,message:"تاریخ هزینه معتبر نیست"},400);
      const dateMs=Date.parse(dateText+"T00:00:00.000Z");
      if(!Number.isFinite(dateMs)||new Date(dateMs).toISOString().slice(0,10)!==dateText) return json({success:false,message:"تاریخ هزینه معتبر نیست"},400);
      const expenseDate=Math.floor(dateMs/1000),timestamp=now(),detail={category,amount_minor:amount};
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS owner_expenses (
          id TEXT PRIMARY KEY, category TEXT NOT NULL, description TEXT NOT NULL,
          amount_minor INTEGER NOT NULL CHECK(amount_minor > 0),
          currency TEXT NOT NULL DEFAULT 'TOMAN' CHECK(currency = 'TOMAN'),
          expense_date INTEGER NOT NULL, created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, deleted_at INTEGER
        )`).run();
        await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_owner_expenses_date ON owner_expenses(expense_date, deleted_at)`).run();
        const id=method==="POST"?crypto.randomUUID():String(body.id||"");
        if(method==="PATCH"&&!id) return json({success:false,message:"شناسه هزینه نامعتبر است"},400);
        const statements=method==="POST"?[
          env.DB.prepare(`INSERT INTO owner_expenses(id,category,description,amount_minor,currency,expense_date,created_by,created_at,updated_at,deleted_at) VALUES(?,?,?,?,'TOMAN',?,'OWNER',?,?,NULL)`).bind(id,category,description,amount,expenseDate,timestamp,timestamp),
          env.DB.prepare("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)").bind(timestamp,"OWNER","EXPENSE_CREATED",JSON.stringify({...detail,id})),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) VALUES(?,'OWNER','OWNER','EXPENSE_CREATED',?,?)").bind(crypto.randomUUID(),JSON.stringify({...detail,id}),timestamp)
        ]:[
          env.DB.prepare(`UPDATE owner_expenses SET category=?,description=?,amount_minor=?,expense_date=?,updated_at=? WHERE id=? AND deleted_at IS NULL`).bind(category,description,amount,expenseDate,timestamp,id),
          env.DB.prepare("INSERT INTO audit(ts,actor,action,detail) SELECT ?,?,?,? WHERE changes()=1").bind(timestamp,"OWNER","EXPENSE_UPDATED",JSON.stringify({...detail,id})),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) SELECT ?,'OWNER','OWNER','EXPENSE_UPDATED',?,? WHERE changes()=1").bind(crypto.randomUUID(),JSON.stringify({...detail,id}),timestamp)
        ];
        const result=await env.DB.batch(statements);
        if(method==="PATCH"&&Number(result?.[0]?.meta?.changes||0)!==1) return json({success:false,message:"هزینه پیدا نشد یا تغییر کرده است"},404);
        return json({success:true,id,message:method==="POST"?"هزینه ثبت شد":"هزینه ویرایش شد"},method==="POST"?201:200);
      } catch(error) {
        console.error("Owner expense save:",error);
        return json({success:false,message:"ذخیره هزینه انجام نشد"},500);
      }
    }

    if (path === "/api/owner/expenses" && method === "DELETE") {
      if (!sameOrigin(request)) return json({success:false,message:"درخواست نامعتبر است"},403);
      const body=await readJson(request),id=String(body?.id||"");
      if(!id) return json({success:false,message:"شناسه هزینه نامعتبر است"},400);
      const timestamp=now(),detail=JSON.stringify({id});
      try {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS owner_expenses (
          id TEXT PRIMARY KEY, category TEXT NOT NULL, description TEXT NOT NULL,
          amount_minor INTEGER NOT NULL CHECK(amount_minor > 0),
          currency TEXT NOT NULL DEFAULT 'TOMAN' CHECK(currency = 'TOMAN'),
          expense_date INTEGER NOT NULL, created_by TEXT NOT NULL,
          created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, deleted_at INTEGER
        )`).run();
        const result=await env.DB.batch([
          env.DB.prepare("UPDATE owner_expenses SET deleted_at=?,updated_at=? WHERE id=? AND deleted_at IS NULL").bind(timestamp,timestamp,id),
          env.DB.prepare("INSERT INTO audit(ts,actor,action,detail) SELECT ?,?,?,? WHERE changes()=1").bind(timestamp,"OWNER","EXPENSE_ARCHIVED",detail),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) SELECT ?,'OWNER','OWNER','EXPENSE_ARCHIVED',?,? WHERE changes()=1").bind(crypto.randomUUID(),detail,timestamp)
        ]);
        if(Number(result?.[0]?.meta?.changes||0)!==1) return json({success:false,message:"هزینه پیدا نشد یا قبلاً حذف شده است"},404);
        return json({success:true,message:"هزینه از دفتر فعال بایگانی شد"});
      } catch(error) {
        console.error("Owner expense archive:",error);
        return json({success:false,message:"بایگانی هزینه انجام نشد"},500);
      }
    }

    // OWNER SUPPORT TICKET COMMAND CENTER
    if (path === "/api/owner/tickets" && method === "GET") {
      try {
        const { limit, offset } = pageParams(url);
        const status = String(url.searchParams.get("status") || "").trim();
        const q = String(url.searchParams.get("q") || "").trim().slice(0, 120);
        const where = [];
        const values = [];
        if (status && ["open", "closed"].includes(status)) {
          where.push("t.status = ?");
          values.push(status);
        }
        if (q) {
          where.push("(t.id LIKE ? OR t.subject LIKE ? OR c.email LIKE ? OR c.display_name LIKE ?)");
          const term = "%" + q + "%";
          values.push(term, term, term, term);
        }
        const clause = where.length ? "WHERE " + where.join(" AND ") : "";
        const [rows, count] = await Promise.all([
          env.DB.prepare(`
            SELECT t.id, t.customer_id, t.subject, t.category, t.status,
              t.created_at, t.updated_at, c.email AS customer_email,
              c.display_name AS customer_name,
              (SELECT COUNT(*) FROM support_messages m WHERE m.ticket_id=t.id) AS message_count,
              (SELECT MAX(created_at) FROM support_messages m WHERE m.ticket_id=t.id) AS last_message_at
            FROM support_tickets t
            LEFT JOIN customers c ON c.id=t.customer_id
            ${clause}
            ORDER BY CASE WHEN t.status='open' THEN 0 ELSE 1 END, t.updated_at DESC
            LIMIT ? OFFSET ?
          `).bind(...values, limit, offset).all(),
          env.DB.prepare(`
            SELECT COUNT(*) AS total FROM support_tickets t
            LEFT JOIN customers c ON c.id=t.customer_id
            ${clause}
          `).bind(...values).first()
        ]);
        return json({ success: true, tickets: rows.results || [], total: Number(count?.total || 0), limit, offset },
          200, { "Cache-Control": "no-store" });
      } catch (error) {
        console.error("Owner ticket list:", error);
        return json({ success: false, message: "فهرست تیکت‌ها دریافت نشد" }, 500);
      }
    }

    if (path.startsWith("/api/owner/tickets/") && path.endsWith("/messages") && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      let ticketId;
      try { ticketId = decodeURIComponent(path.slice("/api/owner/tickets/".length, -"/messages".length)); }
      catch { return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400); }
      if (!ticketId || ticketId.includes("/")) return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400);
      const body = await readJson(request);
      const message = typeof body?.body === "string" ? body.body.trim() : "";
      if (!message || message.length > 5000) return json({ success: false, message: "متن پاسخ باید بین ۱ تا ۵۰۰۰ کاراکتر باشد" }, 400);
      try {
        const ticket = await env.DB.prepare("SELECT id, status FROM support_tickets WHERE id=?").bind(ticketId).first();
        if (!ticket) return json({ success: false, message: "تیکت پیدا نشد" }, 404);
        if (ticket.status !== "open") return json({ success: false, message: "ابتدا تیکت را باز کنید تا پاسخ ارسال شود" }, 409);
        const timestamp = now(), messageId = crypto.randomUUID();
        const detail = { ticketId, messageId };
        const results = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO support_messages (id, ticket_id, sender_type, sender_id, body, created_at)
            SELECT ?, id, 'staff', 'OWNER', ?, ?
            FROM support_tickets WHERE id=? AND status='open'
          `).bind(messageId, message, timestamp, ticketId),
          env.DB.prepare(`
            UPDATE support_tickets SET updated_at=?
            WHERE id=? AND status='open'
              AND EXISTS (SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?)
          `).bind(timestamp, ticketId, messageId, ticketId),
          env.DB.prepare(`
            INSERT INTO audit (ts,actor,action,detail)
            SELECT ?, 'OWNER', 'OWNER_TICKET_REPLY', ?
            WHERE EXISTS (SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?)
          `).bind(timestamp, JSON.stringify(detail), messageId, ticketId),
          env.DB.prepare(`
            INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at)
            SELECT ?, 'OWNER', 'OWNER', 'OWNER_TICKET_REPLY', ?, ?
            WHERE EXISTS (SELECT 1 FROM support_messages WHERE id=? AND ticket_id=?)
          `).bind(crypto.randomUUID(), JSON.stringify(detail), timestamp, messageId, ticketId)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "وضعیت تیکت تغییر کرده؛ دوباره بارگذاری کن" }, 409);
        return json({ success: true, message: "پاسخ مالک ارسال شد", sentMessage: {
          id: messageId, ticket_id: ticketId, sender_type: "staff", sender_id: "OWNER",
          body: message, created_at: timestamp
        } }, 201);
      } catch (error) {
        console.error("Owner ticket reply:", error);
        return json({ success: false, message: "ارسال پاسخ انجام نشد" }, 500);
      }
    }

    if (path.startsWith("/api/owner/tickets/") && method === "GET" && !path.endsWith("/messages")) {
      let ticketId;
      try { ticketId = decodeURIComponent(path.slice("/api/owner/tickets/".length)); }
      catch { return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400); }
      if (!ticketId || ticketId.includes("/")) return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400);
      try {
        const ticket = await env.DB.prepare(`
          SELECT t.id, t.customer_id, t.subject, t.category, t.status,
            t.created_at, t.updated_at,
            c.email AS customer_email, c.display_name AS customer_name
          FROM support_tickets t LEFT JOIN customers c ON c.id=t.customer_id
          WHERE t.id=?
        `).bind(ticketId).first();
        if (!ticket) return json({ success: false, message: "تیکت پیدا نشد" }, 404);
        const messages = await env.DB.prepare(`
          SELECT id, ticket_id, sender_type, sender_id, body, created_at
          FROM support_messages WHERE ticket_id=? ORDER BY created_at ASC
        `).bind(ticketId).all();
        return json({ success: true, ticket, messages: messages.results || [] },
          200, { "Cache-Control": "no-store" });
      } catch (error) {
        console.error("Owner ticket detail:", error);
        return json({ success: false, message: "جزئیات تیکت دریافت نشد" }, 500);
      }
    }

    if (path.startsWith("/api/owner/tickets/") && method === "PATCH" && !path.endsWith("/messages")) {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      let ticketId;
      try { ticketId = decodeURIComponent(path.slice("/api/owner/tickets/".length)); }
      catch { return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400); }
      if (!ticketId || ticketId.includes("/")) return json({ success: false, message: "شناسه تیکت معتبر نیست" }, 400);
      const body = await readJson(request);
      if (!body || !["open", "closed"].includes(body.status))
        return json({ success: false, message: "وضعیت تیکت باید باز یا بسته باشد" }, 400);
      try {
        const ticket = await env.DB.prepare("SELECT id, status FROM support_tickets WHERE id=?").bind(ticketId).first();
        if (!ticket) return json({ success: false, message: "تیکت پیدا نشد" }, 404);
        if (ticket.status === body.status)
          return json({ success: true, unchanged: true, message: "وضعیت تیکت از قبل همین است" });
        const timestamp = now(), detail = { ticketId, oldStatus: ticket.status, status: body.status };
        const results = await env.DB.batch([
          env.DB.prepare("UPDATE support_tickets SET status=?, updated_at=? WHERE id=? AND status=?")
            .bind(body.status, timestamp, ticketId, ticket.status),
          env.DB.prepare(`
            INSERT INTO audit (ts,actor,action,detail)
            SELECT ?, 'OWNER', 'OWNER_TICKET_STATUS_CHANGED', ?
            WHERE EXISTS (SELECT 1 FROM support_tickets WHERE id=? AND status=?)
          `).bind(timestamp, JSON.stringify(detail), ticketId, body.status),
          env.DB.prepare(`
            INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at)
            SELECT ?, 'OWNER', 'OWNER', 'OWNER_TICKET_STATUS_CHANGED', ?, ?
            WHERE EXISTS (SELECT 1 FROM support_tickets WHERE id=? AND status=?)
          `).bind(crypto.randomUUID(), JSON.stringify(detail), timestamp, ticketId, body.status)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "وضعیت تیکت هم‌زمان تغییر کرده؛ دوباره تلاش کن" }, 409);
        return json({ success: true, message: body.status === "closed" ? "تیکت بسته شد" : "تیکت دوباره باز شد" });
      } catch (error) {
        console.error("Owner ticket status:", error);
        return json({ success: false, message: "تغییر وضعیت تیکت انجام نشد" }, 500);
      }
    }

    if (path === "/api/owner/settings" && method === "GET") {
      try {
        const rows = await env.DB.prepare("SELECT setting_key, setting_value FROM site_settings ORDER BY setting_key").all();
        const settings = {};
        for (const row of rows.results || []) settings[row.setting_key] = row.setting_value;
        return json({ success: true, settings });
      } catch (error) { console.error("Owner settings read:", error); return json({ success: false, message: "تنظیمات بارگذاری نشد" }, 500); }
    }
    if (path === "/api/owner/settings" && method === "PUT") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      const body = await readJson(request);
      if (!body || !body.settings || typeof body.settings !== "object" || Array.isArray(body.settings)) return json({ success: false, message: "تنظیمات ارسالی معتبر نیست" }, 400);
      const allowed = new Set(["site_title","announcement_enabled","announcement_text","promo_enabled","promo_text","promo_link","maintenance_mode","maintenance_message","hero_badge","hero_title","hero_subtitle","hero_cta_text","hero_cta_link","hero_secondary_text","features_enabled","network_enabled","plans_enabled","games_enabled","faq_enabled"]);
      const entries = Object.entries(body.settings);
      const booleanKeys = new Set(["announcement_enabled","promo_enabled","maintenance_mode","features_enabled","network_enabled","plans_enabled","games_enabled","faq_enabled"]);
      if (!entries.length || entries.some(([key,value]) =>
        !allowed.has(key) || typeof value !== "string" || value.length > 2000 ||
        (booleanKeys.has(key) && !["true","false"].includes(value)) ||
        (key === "site_title" && value.length > 120) ||
        (key === "hero_title" && value.length > 180) ||
        (key === "hero_subtitle" && value.length > 1000) ||
        (key === "announcement_text" && value.length > 300) ||
        (key === "promo_text" && value.length > 300) ||
        (key === "maintenance_message" && value.length > 1000) ||
        (key === "hero_badge" && value.length > 80) ||
        (key === "hero_cta_text" && value.length > 80) ||
        (key === "hero_secondary_text" && value.length > 80) ||
        ((key === "promo_link" || key === "hero_cta_link") && value.length > 500) ||
        ((key === "promo_link" || key === "hero_cta_link") && value !== "" && !/^(#|customer\.html(?:[?#]|$)|https:\/\/[^\s]+)$/i.test(value))
      )) return json({ success: false, message: "یکی از تنظیمات نامعتبر است" }, 400);
      try {
        const timestamp = now();
        const updatedKeys = entries.map(([key]) => key);
        const detail = JSON.stringify({ keys: updatedKeys });
        const statements = entries.map(([key,value]) => env.DB.prepare("INSERT INTO site_settings (setting_key, setting_value, updated_by, updated_at) VALUES (?, ?, 'OWNER', ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value, updated_by=excluded.updated_by, updated_at=excluded.updated_at").bind(key,value,timestamp));
        statements.push(
          env.DB.prepare("INSERT INTO audit (ts, actor, action, detail) VALUES (?, 'OWNER', 'SITE_SETTINGS_UPDATED', ?)").bind(timestamp, detail),
          env.DB.prepare("INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at) VALUES (?, 'OWNER', 'OWNER', 'SITE_SETTINGS_UPDATED', ?, ?)").bind(crypto.randomUUID(), detail, timestamp)
        );
        await env.DB.batch(statements);
        return json({ success: true, updated: updatedKeys });
      } catch (error) { console.error("Owner settings save:", error); return json({ success: false, message: "ذخیره تنظیمات انجام نشد" }, 500); }
    }

    // OWNER SECURITY CENTER
    if (path === "/api/owner/security" && method === "GET") {
      try {
        const events = await env.DB.prepare("SELECT id, actor_type, actor_id, event_type, ip_address, detail, created_at FROM security_events ORDER BY created_at DESC LIMIT 100").all();
        const staffSessions = await env.DB.prepare(`
          SELECT a.id AS staff_id, a.email, a.role,
            COUNT(CASE WHEN s.revoked=0 AND s.expires_at>? THEN 1 END) AS active_sessions,
            MAX(s.created_at) AS latest_login
          FROM staff_accounts a LEFT JOIN staff_sessions s ON s.staff_id=a.id
          GROUP BY a.id, a.email, a.role ORDER BY a.role, a.email
        `).bind(now()).all();
        const currentToken = getCookie(request, "jb_owner");
        const currentHash = currentToken ? await tokenHash(currentToken) : "";
        const ownerSessions = await env.DB.prepare("SELECT id, created_at, expires_at FROM owner_sessions WHERE token_hash<>? AND expires_at>? ORDER BY created_at DESC").bind(currentHash, now()).all();
        return json({ success: true, events: events.results || [], staff: staffSessions.results || [], ownerSessions: ownerSessions.results || [] });
      } catch (error) {
        console.error("Owner security center:", error);
        return json({ success: false, message: "اطلاعات امنیتی دریافت نشد" }, 500);
      }
    }

    if (path === "/api/owner/security" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      const body = await readJson(request);
      if (!body || typeof body.action !== "string") return json({ success: false, message: "درخواست نامعتبر است" }, 400);
      const timestamp = now();
      try {
        if (body.action === "revoke_staff_sessions") {
          const staffId = String(body.staffId || "").trim();
          if (!staffId || staffId.length > 128) return json({ success: false, message: "شناسه کارمند معتبر نیست" }, 400);
          const staff = await env.DB.prepare("SELECT id, email, role FROM staff_accounts WHERE id=?").bind(staffId).first();
          if (!staff) return json({ success: false, message: "کارمند پیدا نشد" }, 404);
          const detail = { staffId, email: staff.email, role: staff.role };
          const results = await env.DB.batch([
            env.DB.prepare("UPDATE staff_sessions SET revoked=1 WHERE staff_id=? AND revoked=0").bind(staffId),
            env.DB.prepare("INSERT INTO audit (ts,actor,action,detail) VALUES (?,?,?,?)")
              .bind(timestamp, "OWNER", "STAFF_SESSIONS_REVOKED", JSON.stringify(detail)),
            env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) VALUES(?,'OWNER','OWNER','STAFF_SESSIONS_REVOKED',?,?)")
              .bind(crypto.randomUUID(), JSON.stringify(detail), timestamp)
          ]);
          const count = Number(results?.[0]?.meta?.changes || 0);
          return json({ success: true, revoked: count, message: "نشست‌های کارمند لغو شد" });
        }
        if (body.action === "revoke_other_owner_sessions") {
          const token = getCookie(request, "jb_owner");
          if (!token) return json({ success: false, message: "نشست مالک پیدا نشد" }, 401);
          const currentHash = await tokenHash(token);
          const results = await env.DB.batch([
            env.DB.prepare("DELETE FROM owner_sessions WHERE token_hash<>?").bind(currentHash),
            env.DB.prepare("INSERT INTO audit (ts,actor,action,detail) VALUES (?,?,?,?)")
              .bind(timestamp, "OWNER", "OTHER_OWNER_SESSIONS_REVOKED", JSON.stringify({ action: "revoke_other_owner_sessions" })),
            env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) VALUES(?,'OWNER','OWNER','OTHER_OWNER_SESSIONS_REVOKED',?,?)")
              .bind(crypto.randomUUID(), JSON.stringify({ action: "revoke_other_owner_sessions" }), timestamp)
          ]);
          const count = Number(results?.[0]?.meta?.changes || 0);
          return json({ success: true, revoked: count, message: "نشست‌های دیگر مالک لغو شد؛ نشست فعلی فعال ماند" });
        }
        return json({ success: false, message: "عملیات امنیتی ناشناخته است" }, 400);
      } catch (error) {
        console.error("Owner security action:", error);
        return json({ success: false, message: "عملیات امنیتی انجام نشد" }, 500);
      }
    }

    // OWNER DISCOUNTS: CRUD, eligibility rules and live usage reporting.
    if (path === "/api/owner/discounts" && method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT d.*,
            (SELECT COUNT(*) FROM discount_redemptions r WHERE r.discount_id=d.id) AS redemption_rows,
            (SELECT COALESCE(SUM(r.discount_amount_minor),0) FROM discount_redemptions r WHERE r.discount_id=d.id) AS total_discount_minor
          FROM discount_codes d
          ORDER BY d.created_at DESC
          LIMIT 200
        `).all();
        const discounts = [];
        for (const item of (result.results || [])) {
          const [plans, customers] = await Promise.all([
            env.DB.prepare("SELECT plan_id FROM discount_plan_rules WHERE discount_id=?").bind(item.id).all(),
            env.DB.prepare("SELECT customer_id FROM discount_customer_rules WHERE discount_id=?").bind(item.id).all()
          ]);
          discounts.push({
            ...item,
            plan_ids: (plans.results || []).map(x => x.plan_id),
            customer_ids: (customers.results || []).map(x => x.customer_id)
          });
        }
        return json({ success: true, discounts });
      } catch (error) {
        console.error("Owner discounts:", error);
        return json({ success: false, message: "دریافت تخفیف‌ها انجام نشد" }, 500);
      }
    }

    if (path === "/api/owner/discounts" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
      const body = await readJson(request);
      if (!body) return json({ success: false, message: "اطلاعات نامعتبر است" }, 400);

      const code = String(body.code || "").trim().toUpperCase();
      const discountType = String(body.discount_type || "");
      const discountValue = Number(body.discount_value);
      const minOrder = Number(body.min_order_minor ?? 0);
      const maxDiscount = body.max_discount_minor === "" || body.max_discount_minor == null
        ? null : Number(body.max_discount_minor);
      const maxUses = body.max_uses === "" || body.max_uses == null ? null : Number(body.max_uses);
      const perCustomer = body.per_customer_limit === "" || body.per_customer_limit == null
        ? null : Number(body.per_customer_limit);
      const startsAt = body.starts_at === "" || body.starts_at == null ? null : Number(body.starts_at);
      const expiresAt = body.expires_at === "" || body.expires_at == null ? null : Number(body.expires_at);
      if (![true, false, 0, 1].includes(body.applies_to_all))
        return json({ success: false, message: "محدوده اعمال کد تخفیف معتبر نیست" }, 400);
      const appliesToAll = body.applies_to_all === true || body.applies_to_all === 1 ? 1 : 0;
      const planIds = Array.isArray(body.plan_ids) ? [...new Set(body.plan_ids.map(x => String(x).trim()).filter(Boolean))] : [];
      const customerIds = Array.isArray(body.customer_ids) ? [...new Set(body.customer_ids.map(x => String(x).trim()).filter(Boolean))] : [];

      if (!/^[A-Z0-9_-]{3,32}$/.test(code))
        return json({ success: false, message: "کد تخفیف باید ۳ تا ۳۲ کاراکتر و شامل حروف انگلیسی، عدد یا خط تیره باشد" }, 400);
      if (!["percent", "fixed"].includes(discountType) || !Number.isSafeInteger(discountValue) || discountValue <= 0 ||
          (discountType === "percent" && discountValue > 100) || (discountType === "fixed" && discountValue > 1000000000))
        return json({ success: false, message: "نوع یا مقدار تخفیف معتبر نیست" }, 400);
      if (!Number.isSafeInteger(minOrder) || minOrder < 0 ||
          (maxDiscount !== null && (!Number.isSafeInteger(maxDiscount) || maxDiscount <= 0)) ||
          (maxUses !== null && (!Number.isSafeInteger(maxUses) || maxUses <= 0)) ||
          (perCustomer !== null && (!Number.isSafeInteger(perCustomer) || perCustomer <= 0)) ||
          (startsAt !== null && (!Number.isSafeInteger(startsAt) || startsAt <= 0)) ||
          (expiresAt !== null && (!Number.isSafeInteger(expiresAt) || expiresAt <= 0)) ||
          (startsAt !== null && expiresAt !== null && expiresAt <= startsAt))
        return json({ success: false, message: "محدودیت‌ها یا بازه زمانی تخفیف معتبر نیست" }, 400);
      if (!appliesToAll && planIds.length === 0)
        return json({ success: false, message: "برای تخفیف انتخابی، حداقل یک پلن انتخاب کن" }, 400);

      try {
        const id = crypto.randomUUID();
        const timestamp = now();
        const statements = [env.DB.prepare(`
          INSERT INTO discount_codes
            (id, code, discount_type, discount_value, min_order_minor, max_discount_minor,
             max_uses, per_customer_limit, usage_count, starts_at, expires_at,
             applies_to_all, is_active, created_by, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 1, 'OWNER', ?, ?)
        `).bind(id, code, discountType, discountValue, minOrder, maxDiscount,
          maxUses, perCustomer, startsAt, expiresAt, appliesToAll, timestamp, timestamp)];

        for (const planId of planIds) {
          statements.push(env.DB.prepare(
            "INSERT INTO discount_plan_rules (discount_id, plan_id) VALUES (?, ?)"
          ).bind(id, planId));
        }
        for (const customerId of customerIds) {
          statements.push(env.DB.prepare(
            "INSERT INTO discount_customer_rules (discount_id, customer_id) VALUES (?, ?)"
          ).bind(id, customerId));
        }
        const auditDetail = JSON.stringify({
          discountId: id, code, discountType, discountValue, appliesToAll,
          planCount: planIds.length, customerCount: customerIds.length
        });
        statements.push(env.DB.prepare(
          "INSERT INTO audit (ts, actor, action, detail) VALUES (?, ?, ?, ?)"
        ).bind(timestamp, "OWNER", "DISCOUNT_CREATED", auditDetail));
        statements.push(env.DB.prepare(
          "INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) VALUES(?,'OWNER','OWNER','DISCOUNT_CREATED',?,?)"
        ).bind(crypto.randomUUID(), auditDetail, timestamp));
        await env.DB.batch(statements);
        return json({ success: true, discount: { id, code, discount_type: discountType,
          discount_value: discountValue, min_order_minor: minOrder, max_discount_minor: maxDiscount,
          max_uses: maxUses, per_customer_limit: perCustomer, starts_at: startsAt,
          expires_at: expiresAt, applies_to_all: appliesToAll, is_active: 1, usage_count: 0 } }, 201);
      } catch (error) {
        console.error("Create discount:", error);
        if (String(error.message || "").includes("UNIQUE"))
          return json({ success: false, message: "این کد تخفیف قبلاً ثبت شده است" }, 409);
        if (String(error.message || "").includes("FOREIGN KEY"))
          return json({ success: false, message: "یکی از پلن‌ها یا مشتریان انتخاب‌شده وجود ندارد" }, 400);
        return json({ success: false, message: "ساخت کد تخفیف انجام نشد" }, 500);
      }
    }

    if (path.startsWith("/api/owner/discounts/") && method === "PATCH") {
      if (!sameOrigin(request)) return json({ success: false, message: "درخواست نامعتبر است" }, 403);
      const discountId = path.slice("/api/owner/discounts/".length);
      if (!discountId || discountId.includes("/"))
        return json({ success: false, message: "شناسه تخفیف معتبر نیست" }, 400);
      const body = await readJson(request);
      if (!body || ![0, 1, true, false].includes(body.is_active))
        return json({ success: false, message: "وضعیت تخفیف معتبر نیست" }, 400);
      try {
        const active = body.is_active === true || body.is_active === 1 ? 1 : 0;
        const existing = await env.DB.prepare("SELECT id, code, is_active FROM discount_codes WHERE id=?")
          .bind(discountId).first();
        if (!existing) return json({ success: false, message: "کد تخفیف پیدا نشد" }, 404);
        const timestamp = now();
        const auditDetail = JSON.stringify({
          discountId, code: existing.code, oldStatus: existing.is_active, newStatus: active
        });
        const results = await env.DB.batch([
          env.DB.prepare("UPDATE discount_codes SET is_active=?, updated_at=? WHERE id=? AND is_active<>?")
            .bind(active, timestamp, discountId, active),
          env.DB.prepare("INSERT INTO audit (ts, actor, action, detail) SELECT ?, ?, ?, ? WHERE changes()=1")
            .bind(timestamp, "OWNER", "DISCOUNT_STATUS_CHANGED", auditDetail),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) SELECT ?,'OWNER','OWNER','DISCOUNT_STATUS_CHANGED',?,? WHERE changes()=1")
            .bind(crypto.randomUUID(), auditDetail, timestamp)
        ]);
        const changed = Number(results?.[0]?.meta?.changes || 0) === 1;
        return json({ success: true, changed, discount: { id: discountId, code: existing.code, is_active: active } });
      } catch (error) {
        console.error("Discount status:", error);
        return json({ success: false, message: "تغییر وضعیت تخفیف انجام نشد" }, 500);
      }
    }

    // OWNER OVERVIEW
    if (path === "/api/owner/overview" && method === "GET") {
      try {
        const [today, month, year, totalRevenue, customers, orderStats, plans, staff, tickets] =
          await Promise.all([
            env.DB.prepare(`
              SELECT COALESCE(SUM(amount_minor),0) revenue, COUNT(*) orders
              FROM orders WHERE status='paid' AND paid_at IS NOT NULL
                AND date(paid_at,'unixepoch')=date('now')
            `).first(),
            env.DB.prepare(`
              SELECT COALESCE(SUM(amount_minor),0) revenue, COUNT(*) orders
              FROM orders WHERE status='paid' AND paid_at IS NOT NULL
                AND strftime('%Y-%m',paid_at,'unixepoch')=strftime('%Y-%m','now')
            `).first(),
            env.DB.prepare(`
              SELECT COALESCE(SUM(amount_minor),0) revenue, COUNT(*) orders
              FROM orders WHERE status='paid' AND paid_at IS NOT NULL
                AND strftime('%Y',paid_at,'unixepoch')=strftime('%Y','now')
            `).first(),
            env.DB.prepare(`
              SELECT COALESCE(SUM(amount_minor),0) revenue, COUNT(*) orders
              FROM orders WHERE status='paid' AND paid_at IS NOT NULL
            `).first(),
            env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) active,
                SUM(CASE WHEN status='blocked' THEN 1 ELSE 0 END) blocked
              FROM customers
            `).first(),
            env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) pending,
                SUM(CASE WHEN status='paid' THEN 1 ELSE 0 END) paid,
                SUM(CASE WHEN status='cancelled' THEN 1 ELSE 0 END) cancelled,
                SUM(CASE WHEN status='refunded' THEN 1 ELSE 0 END) refunded,
                SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) failed
              FROM orders
            `).first(),
            env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN is_active=1 THEN 1 ELSE 0 END) active
              FROM plans
            `).first(),
            env.DB.prepare(`
              SELECT
                SUM(CASE WHEN role='MANAGER' THEN 1 ELSE 0 END) managers,
                SUM(CASE WHEN role='ADMIN' THEN 1 ELSE 0 END) admins,
                SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) active,
                SUM(CASE WHEN status='blocked' THEN 1 ELSE 0 END) blocked
              FROM staff_accounts
            `).first(),
            env.DB.prepare(`
              SELECT COUNT(*) total,
                SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) open,
                SUM(CASE WHEN status='closed' THEN 1 ELSE 0 END) closed
              FROM support_tickets
            `).first()
          ]);

        return json({
          success: true,
          generatedAt: now(),
          currency: "TOMAN",
          customers: customers || {},
          orders: orderStats || {},
          revenue: {
            today: today?.revenue || 0,
            todayOrders: today?.orders || 0,
            month: month?.revenue || 0,
            monthOrders: month?.orders || 0,
            year: year?.revenue || 0,
            yearOrders: year?.orders || 0,
            total: totalRevenue?.revenue || 0,
            totalOrders: totalRevenue?.orders || 0
          },
          plans: plans || {},
          staff: staff || {},
          tickets: tickets || {}
        });
      } catch (error) {
        console.error("Owner overview:", error);
        return json({ success: false, message: "Could not load dashboard overview" }, 500);
      }
    }

    // OWNER STAFF PERFORMANCE: aggregate operational metrics without exposing credentials.
    if (path === "/api/owner/performance" && method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT a.id, a.email, a.role, a.status, a.created_at,
            (SELECT COUNT(*) FROM staff_customer_assignments x WHERE
              (a.role='MANAGER' AND x.manager_id=a.id) OR (a.role='ADMIN' AND x.admin_id=a.id)) AS assigned_customers,
            (SELECT COUNT(*) FROM orders o WHERE EXISTS (
              SELECT 1 FROM staff_customer_assignments x WHERE x.customer_id=o.customer_id
                AND ((a.role='MANAGER' AND x.manager_id=a.id) OR (a.role='ADMIN' AND x.admin_id=a.id)))) AS total_orders,
            (SELECT COUNT(*) FROM orders o WHERE o.status='paid' AND o.paid_at IS NOT NULL AND EXISTS (
              SELECT 1 FROM staff_customer_assignments x WHERE x.customer_id=o.customer_id
                AND ((a.role='MANAGER' AND x.manager_id=a.id) OR (a.role='ADMIN' AND x.admin_id=a.id)))) AS paid_orders,
            (SELECT COALESCE(SUM(o.amount_minor),0) FROM orders o WHERE o.status='paid' AND o.paid_at IS NOT NULL AND EXISTS (
              SELECT 1 FROM staff_customer_assignments x WHERE x.customer_id=o.customer_id
                AND ((a.role='MANAGER' AND x.manager_id=a.id) OR (a.role='ADMIN' AND x.admin_id=a.id)))) AS paid_revenue_minor,
            (SELECT COUNT(*) FROM support_tickets t WHERE EXISTS (
              SELECT 1 FROM staff_customer_assignments x WHERE x.customer_id=t.customer_id
                AND ((a.role='MANAGER' AND x.manager_id=a.id) OR (a.role='ADMIN' AND x.admin_id=a.id)))) AS customer_tickets
          FROM staff_accounts a
          ORDER BY CASE a.role WHEN 'MANAGER' THEN 0 ELSE 1 END, a.created_at DESC LIMIT 500
        `).all();
        return json({ success: true, currency: "TOMAN", generatedAt: now(), staff: result.results || [] });
      } catch (error) {
        console.error("Owner staff performance:", error);
        return json({ success: false, message: "گزارش عملکرد کارکنان دریافت نشد" }, 500);
      }
    }

    // OWNER CUSTOMER DIRECTORY: searchable, paginated, never exposes password hashes.
    if (path === "/api/owner/customers" && method === "GET") {
      const q = String(url.searchParams.get("q") || "").trim().slice(0, 120);
      const { limit, offset } = ownerCustomerDirectoryParams(url);
      try {
      const pattern = "%" + q.replace(/[\\%_]/g, "\\$&") + "%";
        const result = await env.DB.prepare(`
          SELECT c.id, c.email, c.status, c.created_at,
            a.manager_id, a.admin_id,
            (SELECT COUNT(*) FROM orders o WHERE o.customer_id=c.id) AS order_count,
            (SELECT COALESCE(SUM(o.amount_minor),0) FROM orders o
              WHERE o.customer_id=c.id AND o.status='paid' AND o.paid_at IS NOT NULL) AS paid_total_minor,
            (SELECT COUNT(*) FROM subscriptions sub WHERE sub.customer_id=c.id) AS subscription_count
          FROM customers c
          LEFT JOIN staff_customer_assignments a ON a.customer_id=c.id
          WHERE (?='' OR c.email LIKE ? ESCAPE '\\' OR c.id LIKE ? ESCAPE '\\')
          ORDER BY c.created_at DESC LIMIT ? OFFSET ?
        `).bind(q, pattern, pattern, limit, offset).all();
        const count = await env.DB.prepare(`
          SELECT COUNT(*) AS total FROM customers
          WHERE (?='' OR email LIKE ? ESCAPE '\\' OR id LIKE ? ESCAPE '\\')
        `).bind(q, pattern, pattern).first();
        return json({ success:true, customers:result.results||[], total:count?.total||0, limit, offset });
      } catch(error) {
        console.error("Owner customers:",error);
        return json({ success:false,message:"دریافت فهرست مشتریان انجام نشد" },500);
      }
    }

    // OWNER CUSTOMER DETAIL: order and subscription history for one customer.
    if (path.startsWith("/api/owner/customers/") && method === "GET") {
      let customerId;
      try { customerId=decodeURIComponent(path.slice("/api/owner/customers/".length)); }
      catch { return json({success:false,message:"شناسه مشتری نامعتبر است"},400); }
      if(!customerId || customerId.includes("/")) return json({success:false,message:"شناسه مشتری نامعتبر است"},400);
      try {
        const customer=await env.DB.prepare(
          "SELECT id,email,status,created_at FROM customers WHERE id=?"
        ).bind(customerId).first();
        if(!customer)return json({success:false,message:"مشتری پیدا نشد"},404);
        const [orders,subscriptions,assignment]=await Promise.all([
          env.DB.prepare(`
            SELECT id,amount_minor,currency,status,created_at,paid_at
            FROM orders WHERE customer_id=? ORDER BY created_at DESC LIMIT 100
          `).bind(customerId).all(),
          env.DB.prepare(`
            SELECT id,status,created_at
            FROM subscriptions WHERE customer_id=? ORDER BY created_at DESC LIMIT 100
          `).bind(customerId).all(),
          env.DB.prepare(`
            SELECT customer_id,manager_id,admin_id,assigned_by,created_at,updated_at
            FROM staff_customer_assignments WHERE customer_id=?
          `).bind(customerId).first()
        ]);
        return json({success:true,customer,orders:orders.results||[],
          subscriptions:subscriptions.results||[],assignment:assignment||null},
          200, {"Cache-Control":"no-store"});
      } catch(error) {
        console.error("Owner customer detail:",error);
        return json({success:false,message:"دریافت پرونده مشتری انجام نشد"},500);
      }
    }

    // OWNER CUSTOMER ASSIGNMENT: manager must exist and be active; admin must belong to that manager.
    if (path.startsWith("/api/owner/assignments/") && method === "PUT") {
      if(!sameOrigin(request))return json({success:false,message:"درخواست نامعتبر است"},403);
      let customerId;
      try { customerId=decodeURIComponent(path.slice("/api/owner/assignments/".length)); }
      catch { return json({success:false,message:"شناسه مشتری نامعتبر است"},400); }
      if(!customerId || customerId.includes("/"))return json({success:false,message:"شناسه مشتری نامعتبر است"},400);
      const body=await readJson(request);
      if(!body)return json({success:false,message:"اطلاعات نامعتبر است"},400);
      const managerId=String(body.manager_id||"").trim();
      const adminId=body.admin_id?String(body.admin_id).trim():null;
      try{
        const customer=await env.DB.prepare("SELECT id FROM customers WHERE id=?").bind(customerId).first();
        if(!customer)return json({success:false,message:"مشتری پیدا نشد"},404);
        const manager=await env.DB.prepare(
          "SELECT id,role,status FROM staff_accounts WHERE id=?"
        ).bind(managerId).first();
        if(!manager || manager.role!=="MANAGER" || manager.status!=="active")
          return json({success:false,message:"مدیر فعال و معتبر انتخاب نشده است"},400);
        if(adminId){
          const admin=await env.DB.prepare(
            "SELECT id,role,status,manager_id FROM staff_accounts WHERE id=?"
          ).bind(adminId).first();
          if(!admin || admin.role!=="ADMIN" || admin.status!=="active" || admin.manager_id!==managerId)
            return json({success:false,message:"ادمین باید فعال و متعلق به همین مدیر باشد"},400);
        }
        const timestamp=now();
        const assignmentDetail = JSON.stringify({customerId,managerId,adminId});
        const results = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO staff_customer_assignments
              (customer_id,manager_id,admin_id,assigned_by,created_at,updated_at)
            SELECT ?,?,?, 'OWNER',?,?
            WHERE EXISTS (
              SELECT 1 FROM staff_accounts
              WHERE id=? AND role='MANAGER' AND status='active'
            )
              AND (? IS NULL OR EXISTS (
                SELECT 1 FROM staff_accounts
                WHERE id=? AND role='ADMIN' AND status='active' AND manager_id=?
              ))
              AND EXISTS (SELECT 1 FROM customers WHERE id=?)
            ON CONFLICT(customer_id) DO UPDATE SET
              manager_id=excluded.manager_id,admin_id=excluded.admin_id,
              assigned_by='OWNER',updated_at=excluded.updated_at
          `).bind(customerId,managerId,adminId,timestamp,timestamp,
            managerId,adminId,adminId,managerId,customerId),
          env.DB.prepare(`
            INSERT INTO audit(ts,actor,action,detail)
            SELECT ?,?,'CUSTOMER_ASSIGNED',? WHERE changes()=1
          `).bind(timestamp,"OWNER",assignmentDetail),
          env.DB.prepare(`
            INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at)
            SELECT ?,'OWNER','OWNER','CUSTOMER_ASSIGNED',?,?
            WHERE EXISTS (
              SELECT 1 FROM audit
              WHERE ts=? AND actor='OWNER' AND action='CUSTOMER_ASSIGNED' AND detail=?
            )
          `).bind(crypto.randomUUID(),assignmentDetail,timestamp,timestamp,assignmentDetail)
        ]);
        if(Number(results?.[0]?.meta?.changes||0)!==1)
          return json({success:false,message:"وضعیت مدیر یا ادمین هم‌زمان تغییر کرده؛ دوباره اطلاعات را بررسی کن"},409);
        return json({success:true,assignment:{customer_id:customerId,manager_id:managerId,admin_id:adminId}});
      }catch(error){
        console.error("Owner customer assignment:",error);
        return json({success:false,message:"تخصیص مشتری انجام نشد"},500);
      }
    }

    // OWNER STAFF LIST
    // OWNER ORDER MANAGEMENT: searchable list and safe cancellation of unpaid orders only.
    if (path === "/api/owner/orders" && method === "GET") {
      const q = String(url.searchParams.get("q") || "").trim().slice(0, 120);
      const status = String(url.searchParams.get("status") || "").trim();
      const allowedStatuses = new Set(["pending","paid","cancelled","failed","refunded"]);
      const rawLimit = url.searchParams.get("limit");
      const rawOffset = url.searchParams.get("offset");
      const limit = rawLimit === null || rawLimit === "" ? 50 : Number(rawLimit);
      const offset = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
      if ((status && !allowedStatuses.has(status)) ||
          !Number.isSafeInteger(limit) || limit < 1 || limit > 100 ||
          !Number.isSafeInteger(offset) || offset < 0 || offset > 10000000) {
        return json({success:false,message:"فیلتر یا محدوده صفحه‌بندی سفارش‌ها معتبر نیست"},400);
      }
      const pattern = "%" + q.replace(/[\\%_]/g, "\\$&") + "%";
      try {
        const result = await env.DB.prepare(`
          SELECT o.id,o.customer_id,c.email,o.plan_id,p.title AS plan_title,
            o.amount_minor,o.currency,o.status,o.created_at,o.paid_at
          FROM orders o
          LEFT JOIN customers c ON c.id=o.customer_id
          LEFT JOIN plans p ON p.id=o.plan_id
          WHERE (?='' OR c.email LIKE ? ESCAPE '\\' OR o.id LIKE ? ESCAPE '\\' OR p.title LIKE ? ESCAPE '\\')
            AND (?='' OR o.status=?)
          ORDER BY o.created_at DESC LIMIT ? OFFSET ?
        `).bind(q,pattern,pattern,pattern,status,status,limit,offset).all();
        const count = await env.DB.prepare(`
          SELECT COUNT(*) AS total FROM orders o
          LEFT JOIN customers c ON c.id=o.customer_id
          LEFT JOIN plans p ON p.id=o.plan_id
          WHERE (?='' OR c.email LIKE ? ESCAPE '\\' OR o.id LIKE ? ESCAPE '\\' OR p.title LIKE ? ESCAPE '\\')
            AND (?='' OR o.status=?)
        `).bind(q,pattern,pattern,pattern,status,status).first();
        return json({success:true,orders:result.results||[],total:count?.total||0,limit,offset});
      } catch(error) {
        console.error("Owner orders:",error);
        return json({success:false,message:"دریافت سفارش‌ها انجام نشد"},500);
      }
    }

    if (path.startsWith("/api/owner/orders/") && method === "GET") {
      let orderId;
      try { orderId=decodeURIComponent(path.slice("/api/owner/orders/".length)); }
      catch { return json({success:false,message:"شناسه سفارش نامعتبر است"},400); }
      if(!orderId || orderId.includes("/") || orderId.length>128)
        return json({success:false,message:"شناسه سفارش نامعتبر است"},400);
      try {
        const order=await env.DB.prepare(`
          SELECT o.id,o.customer_id,c.email,o.plan_id,p.title AS plan_title,
            o.amount_minor,o.currency,o.status,o.created_at,o.paid_at
          FROM orders o
          LEFT JOIN customers c ON c.id=o.customer_id
          LEFT JOIN plans p ON p.id=o.plan_id
          WHERE o.id=?
        `).bind(orderId).first();
        if(!order)return json({success:false,message:"سفارش پیدا نشد"},404);
        const groupItem=await env.DB.prepare(
          "SELECT group_id FROM customer_order_group_items WHERE order_id=?"
        ).bind(orderId).first();
        const groupId=groupItem?.group_id||"";
        const [group,items,payments,audit]=await Promise.all([
          groupId ? env.DB.prepare(
            "SELECT id,total_amount,currency,status,created_at FROM customer_order_groups WHERE id=?"
          ).bind(groupId).first() : Promise.resolve(null),
          groupId ? env.DB.prepare(`
            SELECT order_id,plan_id,plan_title,quantity,unit_price,line_total
            FROM customer_order_group_items WHERE group_id=? ORDER BY rowid ASC
          `).bind(groupId).all() : Promise.resolve({results:[]}),
          env.DB.prepare(`
            SELECT provider,status,amount_minor,currency,received_at,verified_at
            FROM payment_events WHERE order_id=? ORDER BY received_at DESC LIMIT 25
          `).bind(orderId).all(),
          env.DB.prepare(`
            SELECT ts,actor,action,detail FROM audit
            WHERE action IN ('ORDER_CANCELLED','ORDER_GROUP_CANCELLED')
              AND (instr(COALESCE(detail,''),?)>0 OR (?<>'' AND instr(COALESCE(detail,''),?)>0))
            ORDER BY ts DESC LIMIT 50
          `).bind(orderId,groupId,groupId).all()
        ]);
        return json({
          success:true,order,group:group||null,items:items.results||[],
          payment_events:payments.results||[],history:audit.results||[]
        });
      } catch(error) {
        console.error("Owner order detail:",error);
        return json({success:false,message:"دریافت جزئیات سفارش انجام نشد"},500);
      }
    }

    if (path.startsWith("/api/owner/orders/") && method === "PATCH") {
      if(!sameOrigin(request))return json({success:false,message:"درخواست نامعتبر است"},403);
      let orderId;
      try { orderId=decodeURIComponent(path.slice("/api/owner/orders/".length)); }
      catch { return json({success:false,message:"شناسه سفارش نامعتبر است"},400); }
      if(!orderId || orderId.includes("/"))return json({success:false,message:"شناسه سفارش نامعتبر است"},400);
      const body=await readJson(request);
      if(!body || body.status!=="cancelled")return json({success:false,message:"فقط لغو سفارش پرداخت‌نشده مجاز است"},400);
      try {
        const order=await env.DB.prepare(
          "SELECT id,status,paid_at FROM orders WHERE id=?"
        ).bind(orderId).first();
        if(!order)return json({success:false,message:"سفارش پیدا نشد"},404);
        if(order.status!=="pending" || order.paid_at!==null)
          return json({success:false,message:"این سفارش پرداخت‌شده یا غیرقابل لغو است؛ بازپرداخت واقعی باید از درگاه پرداخت انجام شود"},409);
        const timestamp=now();
        const groupItem=await env.DB.prepare(
          "SELECT group_id FROM customer_order_group_items WHERE order_id=?"
        ).bind(orderId).first();

        if(groupItem?.group_id){
          const groupId=groupItem.group_id;
          const groupCount=await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM customer_order_group_items WHERE group_id=?"
          ).bind(groupId).first();
          const itemCount=Number(groupCount?.total||0);
          if(itemCount<1)return json({success:false,message:"ساختار گروه سفارش معتبر نیست"},409);

          const auditDetail=JSON.stringify({orderId,groupId,itemCount});
          const eventId=crypto.randomUUID();
          const results=await env.DB.batch([
            env.DB.prepare(`
              UPDATE orders SET status='cancelled'
              WHERE id IN (SELECT order_id FROM customer_order_group_items WHERE group_id=?)
                AND status='pending' AND paid_at IS NULL
                AND EXISTS (SELECT 1 FROM customer_order_groups WHERE id=? AND status='pending')
                AND (SELECT COUNT(*) FROM customer_order_group_items WHERE group_id=?)
                    = (SELECT COUNT(*) FROM orders WHERE id IN
                        (SELECT order_id FROM customer_order_group_items WHERE group_id=?))
                AND (SELECT COUNT(*) FROM customer_order_group_items WHERE group_id=?) = ?
                AND NOT EXISTS (
                  SELECT 1 FROM customer_order_group_items gi
                  JOIN orders other ON other.id=gi.order_id
                  WHERE gi.group_id=? AND (other.status!='pending' OR other.paid_at IS NOT NULL)
                )
            `).bind(groupId,groupId,groupId,groupId,groupId,groupId,itemCount),
            env.DB.prepare(`
              UPDATE customer_order_groups SET status='cancelled'
              WHERE id=? AND status='pending' AND changes()=?
                AND EXISTS (
                  SELECT 1 FROM customer_order_group_items gi
                  JOIN orders child ON child.id=gi.order_id WHERE gi.group_id=?
                ) AND NOT EXISTS (
                  SELECT 1 FROM customer_order_group_items gi
                  JOIN orders child ON child.id=gi.order_id
                  WHERE gi.group_id=? AND child.status!='cancelled'
                )
            `).bind(groupId,itemCount,groupId,groupId),
            env.DB.prepare(`
              INSERT INTO audit(ts,actor,action,detail)
              SELECT ?, 'OWNER', 'ORDER_GROUP_CANCELLED', ?
              WHERE changes()=1
            `).bind(timestamp,auditDetail),
            env.DB.prepare(`
              INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at)
              SELECT ?, 'OWNER', 'OWNER', 'ORDER_GROUP_CANCELLED', ?, ?
              WHERE EXISTS (
                SELECT 1 FROM audit WHERE ts=? AND actor='OWNER'
                  AND action='ORDER_GROUP_CANCELLED' AND detail=?
              )
            `).bind(eventId,auditDetail,timestamp,timestamp,auditDetail),
            env.DB.prepare(`
              UPDATE discount_codes
              SET usage_count=CASE WHEN usage_count>0 THEN usage_count-1 ELSE 0 END,
                  updated_at=?
              WHERE id=(SELECT discount_id FROM discount_redemptions WHERE order_group_id=? LIMIT 1)
                AND EXISTS (
                  SELECT 1 FROM audit WHERE ts=? AND actor='OWNER'
                    AND action='ORDER_GROUP_CANCELLED' AND detail=?
                )
            `).bind(timestamp,groupId,timestamp,auditDetail),
            env.DB.prepare(`
              DELETE FROM discount_redemptions
              WHERE order_group_id=?
                AND EXISTS (
                  SELECT 1 FROM audit WHERE ts=? AND actor='OWNER'
                    AND action='ORDER_GROUP_CANCELLED' AND detail=?
                )
            `).bind(groupId,timestamp,auditDetail)
          ]);
          if(Number(results[0]?.meta?.changes||0)!==itemCount ||
             Number(results[1]?.meta?.changes||0)!==1 ||
             Number(results[2]?.meta?.changes||0)!==1 ||
             Number(results[3]?.meta?.changes||0)!==1){
            return json({success:false,message:"یکی از سفارش‌های این گروه پرداخت‌شده یا تغییر وضعیت داده است؛ هیچ لغوی انجام نشد"},409);
          }
          return json({success:true,message:"تمام اقلام پرداخت‌نشده این گروه سفارش لغو شد",group_id:groupId,cancelled_items:itemCount});
        }

        const auditDetail=JSON.stringify({orderId});
        const eventId=crypto.randomUUID();
        const cancellation=await env.DB.batch([
          env.DB.prepare(
            "UPDATE orders SET status='cancelled' WHERE id=? AND status='pending' AND paid_at IS NULL"
          ).bind(orderId),
          env.DB.prepare(`
            INSERT INTO audit(ts,actor,action,detail)
            SELECT ?, 'OWNER', 'ORDER_CANCELLED', ? WHERE changes()=1
          `).bind(timestamp,auditDetail),
          env.DB.prepare(`
            INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at)
            SELECT ?, 'OWNER', 'OWNER', 'ORDER_CANCELLED', ?, ?
            WHERE EXISTS (
              SELECT 1 FROM audit WHERE ts=? AND actor='OWNER'
                AND action='ORDER_CANCELLED' AND detail=?
            )
          `).bind(eventId,auditDetail,timestamp,timestamp,auditDetail)
        ]);
        if(Number(cancellation[0]?.meta?.changes||0)!==1 ||
           Number(cancellation[1]?.meta?.changes||0)!==1 ||
           Number(cancellation[2]?.meta?.changes||0)!==1)
          return json({success:false,message:"وضعیت سفارش هم‌زمان تغییر کرده یا ثبت گزارش انجام نشد؛ عملیات لغو نشد"},409);
        return json({success:true,message:"سفارش پرداخت‌نشده لغو شد"});
      } catch(error) {
        console.error("Owner cancel order:",error);
        return json({success:false,message:"لغو سفارش انجام نشد"},500);
      }
    }

    if (path === "/api/owner/staff" && method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT id, email, role, manager_id, status, created_at, updated_at
          FROM staff_accounts
          ORDER BY CASE role WHEN 'MANAGER' THEN 1 ELSE 2 END, created_at DESC
        `).all();

        return json({ success: true, staff: result.results || [] });
      } catch (error) {
        console.error("Owner staff:", error);
        return json({ success: false, message: "Could not load staff" }, 500);
      }
    }

    // OWNER CREATES MANAGER
    if (path === "/api/owner/managers" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!validEmail(email)) return json({ success: false, message: "Invalid email" }, 400);
      if (!validPassword(password)) return json({ success: false, message: "Password must be 12 to 128 characters" }, 400);

      try {
        const id = crypto.randomUUID();
        const timestamp = now();

        const detail=JSON.stringify({staffId:id,email});
        const results=await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO staff_accounts
              (id, email, password_hash, role, manager_id, status, created_at, updated_at)
            VALUES (?, ?, ?, 'MANAGER', NULL, 'active', ?, ?)
          `).bind(id,email,await passwordHash(password),timestamp,timestamp),
          env.DB.prepare("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,'MANAGER_CREATED',?)").bind(timestamp,"OWNER",detail),
          env.DB.prepare("INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at) VALUES(?,'OWNER','OWNER','MANAGER_CREATED',?,?)").bind(crypto.randomUUID(),detail,timestamp)
        ]);
        if(Number(results?.[0]?.meta?.changes||0)!==1)
          return json({success:false,message:"ایجاد مدیر انجام نشد"},409);

        return json({
          success: true,
          manager: { id, email, role: "MANAGER", status: "active", created_at: timestamp }
        }, 201);
      } catch (error) {
        console.error("Manager creation:", error);
        if (String(error.message || "").includes("UNIQUE")) {
          return json({ success: false, message: "This email is already registered" }, 409);
        }
        return json({ success: false, message: "Could not create manager" }, 500);
      }
    }

    // OWNER BLOCKS OR ACTIVATES STAFF
    if (path.startsWith("/api/owner/staff/") && path.endsWith("/permissions") && method === "GET") {
      let staffId;
      try { staffId=decodeURIComponent(path.slice("/api/owner/staff/".length,-"/permissions".length)); }
      catch { return json({success:false,message:"شناسه کارمند نامعتبر است"},400); }
      if(!staffId || staffId.includes("/"))return json({success:false,message:"شناسه کارمند نامعتبر است"},400);
      try{
        const staff=await env.DB.prepare("SELECT id,email,role,manager_id,status FROM staff_accounts WHERE id=?").bind(staffId).first();
        if(!staff)return json({success:false,message:"کارمند پیدا نشد"},404);
        const result=await env.DB.prepare("SELECT permission_key,enabled,granted_by,updated_at FROM staff_permissions WHERE staff_id=?").bind(staffId).all();
        const saved=new Map((result.results||[]).map(x=>[x.permission_key,x]));
        return json({success:true,staff,permissions:STAFF_PERMISSION_CATALOG.map(p=>({...p,enabled:staff.role==="ADMIN"&&p.key==="staff.admins.manage"?false:(saved.has(p.key)?Number(saved.get(p.key).enabled)===1:staff.role==="MANAGER")}))});
      }catch(error){console.error("Owner staff permissions:",error);return json({success:false,message:"دریافت مجوزها انجام نشد"},500);}
    }

    if (path.startsWith("/api/owner/staff/") && path.endsWith("/permissions") && method === "PUT") {
      if(!sameOrigin(request))return json({success:false,message:"درخواست نامعتبر است"},403);
      let staffId;
      try { staffId=decodeURIComponent(path.slice("/api/owner/staff/".length,-"/permissions".length)); }
      catch { return json({success:false,message:"شناسه کارمند نامعتبر است"},400); }
      if(!staffId || staffId.includes("/"))return json({success:false,message:"شناسه کارمند نامعتبر است"},400);
      const body=await readJson(request);
      if(!Array.isArray(body?.permissions))return json({success:false,message:"فهرست مجوزها نامعتبر است"},400);
      const staff=await env.DB.prepare("SELECT id,email,role FROM staff_accounts WHERE id=?").bind(staffId).first();
      if(!staff)return json({success:false,message:"کارمند پیدا نشد"},404);
      const allowed=new Set(STAFF_PERMISSION_CATALOG.map(p=>p.key));
      const submitted=new Map();
      for(const item of body.permissions){
        if(!item || !allowed.has(item.key) || typeof item.enabled!=="boolean")
          return json({success:false,message:"یکی از مجوزهای ارسالی نامعتبر است"},400);
        if(staff.role==="ADMIN" && item.key==="staff.admins.manage" && item.enabled)
          return json({success:false,message:"ادمین اجازه مدیریت کارکنان را ندارد"},400);
        submitted.set(item.key,item.enabled?1:0);
      }
      if(submitted.size!==STAFF_PERMISSION_CATALOG.length)
        return json({success:false,message:"همه مجوزها باید مشخص شوند"},400);
      const timestamp=now();
      try{
        const permissionDetail = {staffId,role:staff.role,permissions:Object.fromEntries(submitted)};
        const statements = [];
        for(const [key,enabled] of submitted){
          statements.push(env.DB.prepare(`
            INSERT INTO staff_permissions(staff_id,permission_key,enabled,granted_by,updated_at)
            VALUES(?,?,?,'OWNER',?)
            ON CONFLICT(staff_id,permission_key) DO UPDATE SET
              enabled=excluded.enabled,granted_by='OWNER',updated_at=excluded.updated_at
          `).bind(staffId,key,enabled,timestamp));
        }
        statements.push(env.DB.prepare(
          "INSERT INTO audit (ts,actor,action,detail) VALUES (?,?,?,?)"
        ).bind(timestamp,"OWNER","STAFF_PERMISSIONS_UPDATED",JSON.stringify(permissionDetail)));
        statements.push(env.DB.prepare(`
          INSERT INTO security_events(id,actor_type,actor_id,event_type,detail,created_at)
          VALUES(?,'OWNER','OWNER','STAFF_PERMISSIONS_UPDATED',?,?)
        `).bind(crypto.randomUUID(),JSON.stringify(permissionDetail),timestamp));
        await env.DB.batch(statements);
        return json({success:true,message:"مجوزهای کارمند ذخیره شد"});
      }catch(error){console.error("Save staff permissions:",error);return json({success:false,message:"ذخیره مجوزها انجام نشد"},500);}
    }

    if (path.startsWith("/api/owner/staff/") && method === "PATCH") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

      const staffId = path.slice("/api/owner/staff/".length);
      if (!staffId || staffId.includes("/")) return json({ success: false, message: "Invalid staff ID" }, 400);

      const body = await readJson(request);
      if (!body || !["active", "blocked"].includes(body.status)) {
        return json({ success: false, message: "Status must be active or blocked" }, 400);
      }

      try {
        const staff = await env.DB.prepare(`
          SELECT id, email, role, status FROM staff_accounts WHERE id=?
        `).bind(staffId).first();

        if (!staff) return json({ success: false, message: "Staff account not found" }, 404);

        const timestamp = now();
        const detail = {
          staffId, email: staff.email, role: staff.role,
          oldStatus: staff.status, newStatus: body.status
        };
        const detailJson = JSON.stringify(detail);
        const eventId = crypto.randomUUID();
        const revokeManagerTree = staff.role === "MANAGER" && body.status === "blocked";
        const revokeStaff = body.status === "blocked";
        const results = await env.DB.batch([
          env.DB.prepare(
            "UPDATE staff_accounts SET status=?, updated_at=? WHERE id=? AND status=?"
          ).bind(body.status, timestamp, staffId, staff.status),
          env.DB.prepare(`
            INSERT INTO audit (ts,actor,action,detail)
            SELECT ?, 'OWNER', 'STAFF_STATUS_CHANGED', ? WHERE changes()=1
          `).bind(timestamp, detailJson),
          env.DB.prepare(`
            INSERT INTO security_events
              (id,actor_type,actor_id,event_type,detail,created_at)
            SELECT ?, 'OWNER', 'OWNER', 'STAFF_STATUS_CHANGED', ?, ?
            WHERE changes()=1
          `).bind(eventId, detailJson, timestamp),
          env.DB.prepare(`
            UPDATE staff_sessions SET revoked=1
            WHERE ?=1
              AND (staff_id=? OR (?=1 AND staff_id IN (
                SELECT id FROM staff_accounts WHERE manager_id=?
              )))
              AND EXISTS (
                SELECT 1 FROM audit
                WHERE ts=? AND actor='OWNER' AND action='STAFF_STATUS_CHANGED' AND detail=?
              )
          `).bind(revokeStaff ? 1 : 0, staffId, revokeManagerTree ? 1 : 0,
            staffId, timestamp, detailJson)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "وضعیت این حساب هم‌زمان تغییر کرده؛ فهرست را تازه‌سازی کنید" }, 409);

        return json({
          success: true,
          staff: { id: staffId, email: staff.email, role: staff.role, status: body.status }
        });
      } catch (error) {
        console.error("Staff status:", error);
        return json({ success: false, message: "Could not update staff status" }, 500);
      }
    }

    // OWNER AUDIT
    if (path === "/api/owner/audit" && method === "GET") {
      const query=(url.searchParams.get("q")||"").trim().slice(0,120);
      const source=url.searchParams.get("source")||"all";
      const fromDate=url.searchParams.get("from")||"";
      const toDate=url.searchParams.get("to")||"";
      const rawLimit=Number(url.searchParams.get("limit")||100);
      const rawOffset=Number(url.searchParams.get("offset")||0);
      const limit=Number.isSafeInteger(rawLimit)?Math.min(100,Math.max(1,rawLimit)):100;
      const offset=Number.isSafeInteger(rawOffset)?Math.min(1000000,Math.max(0,rawOffset)):0;
      const parseDate=value=>{
        if(!value)return null;
        if(!/^\d{4}-\d{2}-\d{2}$/.test(value))return NaN;
        const stamp=Date.parse(value+"T00:00:00.000Z");
        return Number.isFinite(stamp)&&new Date(stamp).toISOString().slice(0,10)===value?Math.floor(stamp/1000):NaN;
      };
      const fromTs=parseDate(fromDate),toStart=parseDate(toDate);
      if(!["all","audit","security"].includes(source) || Number.isNaN(fromTs) || Number.isNaN(toStart) ||
        (fromTs!==null&&toStart!==null&&fromTs>toStart) || !Number.isSafeInteger(rawLimit) || rawLimit<1 || rawLimit>100 ||
        !Number.isSafeInteger(rawOffset) || rawOffset<0 || rawOffset>1000000)
        return json({success:false,message:"فیلتر یا صفحه‌بندی گزارش معتبر نیست"},400);
      const toExclusive=toStart===null?null:toStart+86400;
      try{
        const cte=`
          WITH all_logs AS (
            SELECT 'audit:'||id AS id,ts,actor,action,detail,'audit' AS source
            FROM audit
            UNION ALL
            SELECT 'security:'||id AS id,created_at AS ts,
              COALESCE(actor_type,'')||CASE WHEN actor_id IS NOT NULL AND actor_id<>'' THEN ':'||actor_id ELSE '' END AS actor,
              event_type AS action,detail,'security' AS source
            FROM security_events
          )
        `;
        const where=`
          FROM all_logs
          WHERE (?='all' OR source=?)
            AND (?='' OR instr(lower(COALESCE(actor,'')||' '||COALESCE(action,'')||' '||COALESCE(detail,'')),lower(?))>0)
            AND (? IS NULL OR ts>=?)
            AND (? IS NULL OR ts<?)
        `;
        const args=[source,source,query,query,fromTs,fromTs,toExclusive,toExclusive];
        const [count,rows]=await Promise.all([
          env.DB.prepare(cte+" SELECT COUNT(*) AS total "+where).bind(...args).first(),
          env.DB.prepare(cte+" SELECT id,ts,actor,action,detail,source "+where+" ORDER BY ts DESC,id DESC LIMIT ? OFFSET ?")
            .bind(...args,limit,offset).all()
        ]);
        return json({success:true,logs:rows.results||[],total:Number(count?.total||0),limit,offset,hasMore:offset+limit<Number(count?.total||0),filters:{q:query,source,from:fromDate||null,to:toDate||null}});
      }catch(error){
        console.error("Owner audit:",error);
        return json({success:false,message:"گزارش رویدادها دریافت نشد"},500);
      }
    }

    // OWNER PLANS
    if (path === "/api/owner/plans" && method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT p.id, p.title, p.description, p.duration_days, p.quota_bytes,
            p.device_limit, p.protocol, p.region_code, p.server_id,
            p.price_minor, p.currency, p.is_active, p.sort_order,
            r.special_price_minor, r.auto_discount_percent, r.starts_at AS price_starts_at,
            r.ends_at AS price_ends_at, COALESCE(r.is_active,0) AS price_rule_active
          FROM plans p LEFT JOIN plan_price_rules r ON r.plan_id=p.id
          ORDER BY p.sort_order ASC, p.duration_days ASC
        `).all();
        return json({ success: true, plans: result.results || [] });
      } catch (error) {
        console.error("Owner plans:", error);
        return json({ success: false, message: "Could not load plans" }, 500);
      }
    }

    // OWNER PLAN PRICING RULES: special price or automatic percentage discount.
    if (path.startsWith("/api/owner/plan-pricing/") && method === "PATCH") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      let planId;
      try { planId = decodeURIComponent(path.slice("/api/owner/plan-pricing/".length)); }
      catch { return json({ success: false, message: "Invalid plan ID" }, 400); }
      if (!planId || planId.includes("/")) return json({ success: false, message: "Invalid plan ID" }, 400);
      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);
      const hasSpecial = Object.prototype.hasOwnProperty.call(body, "special_price_minor");
      const hasPercent = Object.prototype.hasOwnProperty.call(body, "auto_discount_percent");
      const hasStart = Object.prototype.hasOwnProperty.call(body, "starts_at");
      const hasEnd = Object.prototype.hasOwnProperty.call(body, "ends_at");
      const hasActive = Object.prototype.hasOwnProperty.call(body, "is_active");
      if (!hasSpecial && !hasPercent && !hasStart && !hasEnd && !hasActive)
        return json({ success: false, message: "No pricing rule changes supplied" }, 400);
      const special = hasSpecial && body.special_price_minor !== null && body.special_price_minor !== ""
        ? Number(body.special_price_minor) : null;
      const percent = hasPercent && body.auto_discount_percent !== null && body.auto_discount_percent !== ""
        ? Number(body.auto_discount_percent) : null;
      const starts = hasStart && body.starts_at !== null && body.starts_at !== "" ? Number(body.starts_at) : null;
      const ends = hasEnd && body.ends_at !== null && body.ends_at !== "" ? Number(body.ends_at) : null;
      if (special !== null && (!Number.isSafeInteger(special) || special < 0 || special > 1000000000))
        return json({ success: false, message: "Invalid special price" }, 400);
      if (percent !== null && (!Number.isInteger(percent) || percent < 1 || percent > 90))
        return json({ success: false, message: "Automatic discount must be between 1 and 90 percent" }, 400);
      if (special !== null && percent !== null)
        return json({ success: false, message: "Choose either a special price or automatic discount" }, 400);
      if ((starts !== null && (!Number.isSafeInteger(starts) || starts <= 0)) ||
          (ends !== null && (!Number.isSafeInteger(ends) || ends <= 0)) ||
          (starts !== null && ends !== null && ends <= starts))
        return json({ success: false, message: "Invalid pricing rule dates" }, 400);
      if (hasActive && ![0,1,true,false].includes(body.is_active))
        return json({ success: false, message: "Invalid pricing rule status" }, 400);
      try {
        const plan = await env.DB.prepare("SELECT id FROM plans WHERE id=?").bind(planId).first();
        if (!plan) return json({ success: false, message: "Plan not found" }, 404);
        const old = await env.DB.prepare("SELECT * FROM plan_price_rules WHERE plan_id=?").bind(planId).first();
        const nextSpecial = hasSpecial ? special : (old?.special_price_minor ?? null);
        const nextPercent = hasPercent ? percent : (old?.auto_discount_percent ?? null);
        const nextStarts = hasStart ? starts : (old?.starts_at ?? null);
        const nextEnds = hasEnd ? ends : (old?.ends_at ?? null);
        const nextActive = hasActive ? (body.is_active === true || body.is_active === 1 ? 1 : 0) : (old?.is_active ?? 1);
        if (nextSpecial !== null && nextPercent !== null)
          return json({ success: false, message: "Choose either a special price or automatic discount" }, 400);
        if (nextStarts !== null && nextEnds !== null && nextEnds <= nextStarts)
          return json({ success: false, message: "Invalid pricing rule dates" }, 400);
        const timestamp = now();
        await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO plan_price_rules
              (plan_id, special_price_minor, auto_discount_percent, starts_at, ends_at, is_active, updated_by, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'OWNER', ?)
            ON CONFLICT(plan_id) DO UPDATE SET
              special_price_minor=excluded.special_price_minor,
              auto_discount_percent=excluded.auto_discount_percent,
              starts_at=excluded.starts_at, ends_at=excluded.ends_at,
              is_active=excluded.is_active, updated_by='OWNER', updated_at=excluded.updated_at
          `).bind(planId, nextSpecial, nextPercent, nextStarts, nextEnds, nextActive, timestamp),
          env.DB.prepare("INSERT INTO audit (ts, actor, action, detail) VALUES (?, ?, ?, ?)")
            .bind(timestamp, "OWNER", "PLAN_PRICE_RULE_UPDATED", JSON.stringify({
              planId, specialPrice: nextSpecial, autoDiscountPercent: nextPercent,
              startsAt: nextStarts, endsAt: nextEnds, isActive: nextActive
            })),
          env.DB.prepare(`INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'OWNER', 'OWNER', 'PLAN_PRICE_RULE_UPDATED', ?, ?
            WHERE EXISTS (SELECT 1 FROM audit WHERE ts=? AND actor='OWNER' AND action='PLAN_PRICE_RULE_UPDATED' AND detail=?)`)
            .bind(crypto.randomUUID(), JSON.stringify({
              planId, specialPrice: nextSpecial, autoDiscountPercent: nextPercent,
              startsAt: nextStarts, endsAt: nextEnds, isActive: nextActive
            }), timestamp, timestamp, JSON.stringify({
              planId, specialPrice: nextSpecial, autoDiscountPercent: nextPercent,
              startsAt: nextStarts, endsAt: nextEnds, isActive: nextActive
            }))
        ]);
        return json({ success: true, pricing: {
          plan_id: planId, special_price_minor: nextSpecial,
          auto_discount_percent: nextPercent, starts_at: nextStarts,
          ends_at: nextEnds, is_active: nextActive
        }});
      } catch (error) {
        console.error("Plan pricing rule:", error);
        return json({ success: false, message: "Plan pricing rule update failed" }, 500);
      }
    }

    // OWNER PLAN CREATION
    if (path === "/api/owner/plans" && method === "POST") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);
      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);
      // The server is authoritative for generated plan identity and defaults.
      // Ignore any browser-supplied title/description so the sequence cannot be
      // skipped or spoofed through a direct API request.
      const duration = body.duration_days === undefined || body.duration_days === "" ? 30 : Number(body.duration_days);
      const quotaGb = body.quota_gb === undefined || body.quota_gb === "" ? 10 : Number(body.quota_gb);
      const deviceLimit = body.device_limit === undefined || body.device_limit === "" ? 1 : Number(body.device_limit);
      const price = Number(body.price_minor);
      const protocol = "WIREGUARD";
      const regionCode = String(body.region_code || "GLOBAL").trim().toUpperCase();
      const serverId = body.server_id === "" || body.server_id == null ? null : String(body.server_id).trim();
      const requestedSortOrder = body.sort_order === undefined || body.sort_order === "" ? 0 : Number(body.sort_order);
      if (body.protocol !== undefined && String(body.protocol).trim().toUpperCase() !== "WIREGUARD") return json({ success: false, message: "فقط پلن WireGuard قابل ساخت است" }, 400);
      if (!/^[A-Z0-9_-]{2,32}$/.test(regionCode)) return json({ success: false, message: "کد منطقه پلن معتبر نیست" }, 400);
      if (serverId && (serverId.length > 128 || serverId.includes("/"))) return json({ success: false, message: "شناسه سرور معتبر نیست" }, 400);
      if (!Number.isInteger(duration) || duration < 1 || duration > 3650) return json({ success: false, message: "مدت پلن نامعتبر است" }, 400);
      if (!Number.isFinite(quotaGb) || quotaGb <= 0 || quotaGb > 100000) return json({ success: false, message: "حجم پلن نامعتبر است" }, 400);
      if (!Number.isInteger(deviceLimit) || deviceLimit < 1 || deviceLimit > 100) return json({ success: false, message: "محدودیت دستگاه نامعتبر است" }, 400);
      if (!Number.isSafeInteger(price) || price < 0 || price > 1000000000) return json({ success: false, message: "قیمت پلن نامعتبر است" }, 400);
      if (!Number.isInteger(requestedSortOrder) || requestedSortOrder < 0 || requestedSortOrder > 100000) return json({ success: false, message: "ترتیب نمایش نامعتبر است" }, 400);
      const quotaBytes = Math.round(quotaGb * 1073741824);
      if (!Number.isSafeInteger(quotaBytes) || quotaBytes <= 0) return json({ success: false, message: "حجم واردشده بیش از حد مجاز است" }, 400);
      const planId = crypto.randomUUID(), timestamp = now();
      try {
        const existingGeneratedTitles = await env.DB.prepare(
          "SELECT title FROM plans WHERE title LIKE 'NEX PING PRO %'"
        ).all();
        let highestSequence = 0;
        for (const row of existingGeneratedTitles.results || []) {
          const match = String(row.title || "").match(/^NEX PING PRO (\d+)$/i);
          if (match) highestSequence = Math.max(highestSequence, Number(match[1]) || 0);
        }
        const title = "NEX PING PRO " + String(highestSequence + 1).padStart(2, "0");
        const regionNames = {
          GLOBAL: "جهانی", TURKEY: "ترکیه", GERMANY: "آلمان",
          FRANCE: "فرانسه", NETHERLANDS: "هلند", FINLAND: "فنلاند"
        };
        const description = "پلن اختصاصی NEX PING با حجم " + quotaGb +
          " گیگابایت، اعتبار " + duration + " روز، اتصال WireGuard، منطقه " +
          (regionNames[regionCode] || regionCode) + " و پشتیبانی از " + deviceLimit + " دستگاه.";
        const maxSort = await env.DB.prepare(
          "SELECT COALESCE(MAX(sort_order), -1) AS max_sort FROM plans"
        ).first();
        const sortOrder = requestedSortOrder > 0 ? requestedSortOrder : Number(maxSort?.max_sort ?? -1) + 1;
        if (serverId) {
          const assignedServer = await env.DB.prepare(
            "SELECT id, region, supported_protocols FROM vpn_servers WHERE id=?"
          ).bind(serverId).first();
          if (!assignedServer) return json({ success: false, message: "سرور انتخاب‌شده وجود ندارد" }, 400);
          if (!regionMatchesPlan(regionCode, assignedServer.region)) {
            return json({ success: false, message: "منطقه پلن باید با منطقه سرور یکسان باشد یا GLOBAL انتخاب شود" }, 400);
          }
          if (!serverSupportsProtocol(assignedServer, protocol)) {
            return json({ success: false, message: "پروتکل این پلن در قابلیت‌های ثبت‌شدهٔ سرور پشتیبانی نمی‌شود" }, 400);
          }
        }
        const detail = JSON.stringify({ planId, title, durationDays: duration, quotaBytes, deviceLimit, priceMinor: price, serverId });
        const results = await env.DB.batch([
          env.DB.prepare(`
            INSERT INTO plans
              (id, title, description, duration_days, quota_bytes, device_limit,
               protocol, region_code, server_id, price_minor, currency, is_active, sort_order, created_at, updated_at)
            SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'TOMAN', 1, ?, ?, ?
            WHERE NOT EXISTS (SELECT 1 FROM plans WHERE title=? COLLATE NOCASE)
          `).bind(planId, title, description || "", duration, quotaBytes, deviceLimit, protocol, regionCode, serverId, price, sortOrder, timestamp, timestamp, title),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, 'OWNER', 'PLAN_CREATED', ? WHERE changes() = 1
          `).bind(timestamp, detail),
          env.DB.prepare(`
            INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'OWNER', 'OWNER', 'PLAN_CREATED', ?, ?
            WHERE EXISTS (SELECT 1 FROM audit WHERE ts=? AND actor='OWNER' AND action='PLAN_CREATED' AND detail=?)
          `).bind(crypto.randomUUID(), detail, timestamp, timestamp, detail)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "ساخت پلن انجام نشد" }, 409);
        return json({ success: true, plan: { id: planId, title, duration_days: duration, quota_bytes: quotaBytes, device_limit: deviceLimit, protocol, region_code: regionCode, server_id: serverId, price_minor: price, currency: "TOMAN", is_active: 1, sort_order: sortOrder } }, 201);
      } catch (error) {
        console.error("Plan creation:", error);
        return json({ success: false, message: "ساخت پلن انجام نشد" }, 500);
      }
    }

    if (path.startsWith("/api/owner/plans/") && method === "PATCH") {
      if (!sameOrigin(request)) return json({ success: false, message: "Origin check failed" }, 403);

      let planId;
      try {
        planId = decodeURIComponent(path.slice("/api/owner/plans/".length));
      } catch {
        return json({ success: false, message: "Invalid plan ID" }, 400);
      }

      if (!planId || planId.includes("/")) return json({ success: false, message: "Invalid plan ID" }, 400);

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const allowed = ["title", "description", "duration_days", "quota_gb", "device_limit", "price_minor", "is_active", "sort_order", "protocol", "region_code", "server_id"];
      const supplied = allowed.filter(key => Object.prototype.hasOwnProperty.call(body, key));
      if (!supplied.length) return json({ success: false, message: "No changes supplied" }, 400);
      const updates = [], values = [], changes = {};
      if (supplied.includes("title")) {
        const v = typeof body.title === "string" ? body.title.trim().slice(0, 100) : "";
        if (!v) return json({ success: false, message: "نام پلن الزامی است" }, 400);
        updates.push("title=?"); values.push(v); changes.title = v;
      }
      if (supplied.includes("description")) {
        const v = typeof body.description === "string" ? body.description.trim().slice(0, 500) : "";
        updates.push("description=?"); values.push(v); changes.description = v;
      }
      if (supplied.includes("duration_days")) {
        const v = Number(body.duration_days);
        if (!Number.isInteger(v) || v < 1 || v > 3650) return json({ success: false, message: "مدت پلن نامعتبر است" }, 400);
        updates.push("duration_days=?"); values.push(v); changes.duration_days = v;
      }
      if (supplied.includes("quota_gb")) {
        const gb = Number(body.quota_gb), bytes = Math.round(gb * 1073741824);
        if (!Number.isFinite(gb) || gb <= 0 || gb > 100000 || !Number.isSafeInteger(bytes) || bytes <= 0) return json({ success: false, message: "حجم پلن نامعتبر است" }, 400);
        updates.push("quota_bytes=?"); values.push(bytes); changes.quota_bytes = bytes;
      }
      if (supplied.includes("protocol")) {
        const v = String(body.protocol || "").trim().toUpperCase();
        if (v !== "WIREGUARD") return json({ success: false, message: "فقط پلن WireGuard مجاز است" }, 400);
        updates.push("protocol=?"); values.push(v); changes.protocol = v;
      }
      if (supplied.includes("region_code")) {
        const v = String(body.region_code || "").trim().toUpperCase();
        if (!/^[A-Z0-9_-]{2,32}$/.test(v)) return json({ success: false, message: "کد منطقه پلن معتبر نیست" }, 400);
        updates.push("region_code=?"); values.push(v); changes.region_code = v;
      }
      if (supplied.includes("server_id")) {
        const v = body.server_id === "" || body.server_id == null ? null : String(body.server_id).trim();
        if (v !== null && (v.length > 128 || v.includes("/"))) return json({ success: false, message: "شناسه سرور معتبر نیست" }, 400);
        updates.push("server_id=?"); values.push(v); changes.server_id = v;
      }
      if (supplied.includes("device_limit")) {
        const v = Number(body.device_limit);
        if (!Number.isInteger(v) || v < 1 || v > 100) return json({ success: false, message: "محدودیت دستگاه نامعتبر است" }, 400);
        updates.push("device_limit=?"); values.push(v); changes.device_limit = v;
      }
      if (supplied.includes("price_minor")) {
        const v = Number(body.price_minor);
        if (!Number.isSafeInteger(v) || v < 0 || v > 1000000000) return json({ success: false, message: "قیمت پلن نامعتبر است" }, 400);
        updates.push("price_minor=?"); values.push(v); changes.price_minor = v;
      }
      if (supplied.includes("is_active")) {
        if (![0, 1, true, false].includes(body.is_active)) return json({ success: false, message: "وضعیت پلن نامعتبر است" }, 400);
        const v = body.is_active === true || body.is_active === 1 ? 1 : 0;
        updates.push("is_active=?"); values.push(v); changes.is_active = v;
      }
      if (supplied.includes("sort_order")) {
        const v = Number(body.sort_order);
        if (!Number.isInteger(v) || v < 0 || v > 100000) return json({ success: false, message: "ترتیب نمایش نامعتبر است" }, 400);
        updates.push("sort_order=?"); values.push(v); changes.sort_order = v;
      }
      try {
        const existing = await env.DB.prepare(
          "SELECT id, title, protocol, region_code, server_id FROM plans WHERE id=?"
        ).bind(planId).first();
        if (!existing) return json({ success: false, message: "Plan not found" }, 404);
        const nextProtocol = "WIREGUARD";
        const nextRegion = changes.region_code || existing.region_code;
        const nextServerId = Object.prototype.hasOwnProperty.call(changes, "server_id")
          ? changes.server_id : existing.server_id;
        if (nextServerId) {
          const assignedServer = await env.DB.prepare(
            "SELECT id, region, supported_protocols FROM vpn_servers WHERE id=?"
          ).bind(nextServerId).first();
          if (!assignedServer) return json({ success: false, message: "سرور انتخاب‌شده وجود ندارد" }, 400);
          if (!regionMatchesPlan(nextRegion, assignedServer.region)) {
            return json({ success: false, message: "منطقه پلن باید با منطقه سرور یکسان باشد یا GLOBAL انتخاب شود" }, 400);
          }
          if (!serverSupportsProtocol(assignedServer, nextProtocol)) {
            return json({ success: false, message: "پروتکل این پلن در قابلیت‌های ثبت‌شدهٔ سرور پشتیبانی نمی‌شود" }, 400);
          }
          if (nextProtocol !== "WIREGUARD") {
            return json({ success: false, message: "پروتکل پلن معتبر نیست" }, 400);
          }
        }
        updates.push("currency='TOMAN'", "updated_at=?"); values.push(now(), planId);
        const timestamp = now();
        values[values.length - 1] = planId;
        const detail = JSON.stringify({ planId, title: existing.title, changes });
        const results = await env.DB.batch([
          env.DB.prepare("UPDATE plans SET " + updates.join(", ") + " WHERE id=?")
            .bind(...values),
          env.DB.prepare(`
            INSERT INTO audit (ts, actor, action, detail)
            SELECT ?, 'OWNER', 'PLAN_UPDATED', ? WHERE changes() = 1
          `).bind(timestamp, detail),
          env.DB.prepare(`
            INSERT INTO security_events (id, actor_type, actor_id, event_type, detail, created_at)
            SELECT ?, 'OWNER', 'PLAN_UPDATED', ?, ?
            WHERE EXISTS (SELECT 1 FROM audit WHERE ts=? AND actor='OWNER' AND action='PLAN_UPDATED' AND detail=?)
          `).bind(crypto.randomUUID(), detail, timestamp, timestamp, detail)
        ]);
        if (Number(results?.[0]?.meta?.changes || 0) !== 1)
          return json({ success: false, message: "پلن تغییر نکرد؛ دوباره فهرست را تازه‌سازی کنید" }, 409);
        return json({ success: true, plan: { id: planId, ...changes, currency: "TOMAN" } });
      } catch (error) {
        console.error("Plan update:", error);
        return json({ success: false, message: "Plan update failed" }, 500);
      }
    }

    // ROBOTS + SITEMAP: staging hosts stay out of search indexes; custom domains are crawlable.
    const host = url.hostname.toLowerCase();
    const isPreviewHost = host.endsWith(".workers.dev") || host.endsWith(".pages.dev");
    if (path === "/robots.txt" && (method === "GET" || method === "HEAD")) {
      const body = isPreviewHost
        ? "User-agent: *\nDisallow: /\n"
        : "User-agent: *\nAllow: /\nDisallow: /owner.html\nDisallow: /staff.html\nDisallow: /customer.html\nDisallow: /access.html\nSitemap: " + url.origin + "/sitemap.xml\n";
      return new Response(method === "HEAD" ? null : body, {
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=3600", ...SECURITY_HEADERS }
      });
    }
    if (path === "/sitemap.xml" && (method === "GET" || method === "HEAD")) {
      const body = isPreviewHost ? '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>'
        : '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>' + url.origin + '/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url></urlset>';
      return new Response(method === "HEAD" ? null : body, {
        headers: { "Content-Type": "application/xml; charset=utf-8", "Cache-Control": "public, max-age=3600", ...SECURITY_HEADERS }
      });
    }

    // UNKNOWN API
    if (path.startsWith("/api/")) {
      return json({ success: false, message: "API endpoint not found" }, 404);
    }

    // PUBLIC MAINTENANCE GATE: keep the Owner control room and APIs reachable.
    if (path === "/" || path === "/index.html") {
      try {
        const maintenance = await env.DB.prepare(
          "SELECT setting_value FROM site_settings WHERE setting_key='maintenance_mode' LIMIT 1"
        ).first();
        if (maintenance?.setting_value === "true") {
          const row = await env.DB.prepare(
            "SELECT setting_value FROM site_settings WHERE setting_key='maintenance_message' LIMIT 1"
          ).first();
          const message = String(row?.setting_value || "سایت موقتاً در حال به‌روزرسانی است. به‌زودی برمی‌گردیم.")
            .replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
          const html = `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><meta name="theme-color" content="#030805"><title>NEX PING | تعمیرات</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(ellipse at 50% 20%,#16451c,#030805 65%);color:#f4f6ee;font-family:Tahoma,sans-serif;text-align:center}.card{width:min(650px,100%);padding:clamp(28px,6vw,58px);border:1px solid #d9ac3f;border-radius:28px;background:#07130aee;box-shadow:0 0 70px #58ff2e33}.crown{font-size:58px;color:#ffe08a}.brand{direction:ltr;font-size:clamp(34px,8vw,58px);font-weight:900;font-style:italic;letter-spacing:2px}.brand b{color:#58ff2e}.line{width:90px;height:3px;margin:22px auto;background:#58ff2e;box-shadow:0 0 18px #58ff2e}p{line-height:2.2;color:#c5d5c0}</style></head><body><main class="card"><div class="crown">♛</div><div class="brand">NEX <b>PING</b></div><div class="line"></div><h1>در حال ارتقای امپراتوری گیمینگ</h1><p>${message}</p><small style="color:#ffe08a">به‌زودی بازمی‌گردیم</small></main></body></html>`;
          return new Response(html, {status:503,headers:{
            "Content-Type":"text/html; charset=utf-8",
            "Cache-Control":"no-store, no-cache, must-revalidate",
            "Retry-After":"300",
            ...SECURITY_HEADERS
          }});
        }
      } catch (error) {
        console.error("Maintenance gate:", error);
        return new Response("Service temporarily unavailable", {
          status:503, headers:{"Content-Type":"text/plain; charset=utf-8","Cache-Control":"no-store",...SECURITY_HEADERS}
        });
      }
    }

    // WEBSITE FILES: apply the same browser security baseline as API responses.
    const assetResponse = await env.ASSETS.fetch(request);
    if ((path === "/" || path === "/index.html") && assetResponse.ok) {
      const escapedOrigin = url.origin;
      return new HTMLRewriter().on("head", {
        element(element) {
          element.append('<meta name="description" content="NEX PING؛ سرویس گیمینگ مبتنی بر WireGuard با پلن‌های شفاف، مدیریت حساب و پشتیبانی اختصاصی.">', { html: true });
          element.append('<meta name="theme-color" content="#05080d"><meta property="og:type" content="website"><meta property="og:site_name" content="NEX PING"><meta property="og:title" content="NEX PING | سرویس WireGuard گیمینگ"><meta property="og:description" content="سرویس گیمینگ مبتنی بر WireGuard با پلن‌های شفاف و مدیریت حساب اختصاصی."><meta property="og:url" content="' + escapedOrigin + '/">', { html: true });
          if (isPreviewHost) {
            element.append('<meta name="robots" content="noindex,nofollow">', { html: true });
          } else {
            element.append('<link rel="canonical" href="' + escapedOrigin + '/"><meta name="robots" content="index,follow,max-image-preview:large">', { html: true });
          }
        }
      }).transform(applySecurityHeaders(assetResponse));
    }
    return applySecurityHeaders(assetResponse);
  }
};
