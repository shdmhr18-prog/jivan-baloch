
const encoder = new TextEncoder();
const PBKDF2_ITERATIONS = 100000;

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers });
}

function randomHex(bytes = 32) {
  const array = crypto.getRandomValues(new Uint8Array(bytes));
  return [...array].map(b => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let diff = a.length ^ b.length;
  const max = Math.max(a.length, b.length);

  for (let i = 0; i < max; i++) {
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
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations,
    hash: "SHA-256"
  }, key, 256);

  return `pbkdf2$${iterations}$${[...salt]
    .map(b => b.toString(16).padStart(2, "0")).join("")}$${toBase64(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  if (typeof stored !== "string") return false;

  const parts = stored.split("$");

  if (
    parts.length !== 4 ||
    parts[0] !== "pbkdf2" ||
    Number(parts[1]) !== PBKDF2_ITERATIONS ||
    !/^[0-9a-f]{32}$/i.test(parts[2])
  ) {
    return false;
  }

  const calculated = await passwordHash(password, parts[2]);
  return constantTimeEqual(calculated, stored);
}

async function tokenHash(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(token)
  );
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

function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  return origin === new URL(request.url).origin;
}

async function ownerAuth(request, env) {
  const token = getCookie(request, "jb_owner");
  if (!token) return null;

  const hash = await tokenHash(token);
  const now = Math.floor(Date.now() / 1000);

  return await env.DB.prepare(`
    SELECT id FROM owner_sessions
    WHERE token_hash = ? AND expires_at > ?
  `).bind(hash, now).first();
}

// Staff authentication also checks the manager account.
// An admin cannot continue using an account if their manager is blocked.
async function staffAuth(request, env) {
  const token = getCookie(request, "jb_staff");
  if (!token) return null;

  const hash = await tokenHash(token);
  const now = Math.floor(Date.now() / 1000);

  return await env.DB.prepare(`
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
  `).bind(hash, now).first();
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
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
}

async function loginLimitKey(request, email, type = "OWNER") {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return await tokenHash(`${type}|${ip}|${email}`);
}

async function writeAudit(env, actor, action, detail = {}) {
  await env.DB.prepare(`
    INSERT INTO audit (ts, actor, action, detail)
    VALUES (?, ?, ?, ?)
  `).bind(
    Math.floor(Date.now() / 1000),
    actor,
    action,
    JSON.stringify(detail)
  ).run();
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validPassword(password) {
  return typeof password === "string" &&
    password.length >= 12 &&
    password.length <= 128;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // Health check
    if (path === "/api/health") {
      try {
        const result = await env.DB.prepare(
          "SELECT 1 AS connected"
        ).first();

        return json({
          success: true,
          worker: "JIVAN BALOCH",
          database: result?.connected === 1 ? "connected" : "error"
        });
      } catch (error) {
        console.error("Health check failed:", error);
        return json({ success: false, database: "error" }, 500);
      }
    }

    // Public active plans
    if (path === "/api/plans" && request.method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT id, title, description, duration_days,
                 quota_bytes, device_limit, price_minor,
                 currency, sort_order
          FROM plans
          WHERE is_active = 1
          ORDER BY sort_order ASC, price_minor ASC
        `).all();

        return json({
          success: true,
          plans: result.results || []
        });
      } catch (error) {
        console.error("Public plans failed:", error);
        return json({
          success: false,
          message: "Could not load plans"
        }, 500);
      }
    }

    // One-time owner setup
    if (path === "/api/owner/setup" && request.method === "POST") {
      if (
        typeof env.OWNER_SETUP_SECRET !== "string" ||
        !env.OWNER_SETUP_SECRET.trim()
      ) {
        return json({
          success: false,
          message: "Setup secret is not configured"
        }, 500);
      }

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const setupSecret = typeof body.setupSecret === "string"
        ? body.setupSecret.trim()
        : "";

      if (!constantTimeEqual(setupSecret, env.OWNER_SETUP_SECRET.trim())) {
        return json({ success: false, message: "Invalid setup secret" }, 403);
      }

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!validEmail(email)) {
        return json({ success: false, message: "Invalid email address" }, 400);
      }

      if (!validPassword(password)) {
        return json({
          success: false,
          message: "Password must be 12 to 128 characters"
        }, 400);
      }

      try {
        const existing = await env.DB.prepare(
          "SELECT singleton_id FROM owner_account WHERE singleton_id = 1"
        ).first();

        if (existing) {
          return json({
            success: false,
            message: "Owner already exists; setup locked"
          }, 409);
        }

        const hash = await passwordHash(password);
        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          INSERT INTO owner_account
            (singleton_id, email, password_hash, created_at, updated_at)
          VALUES (1, ?, ?, ?, ?)
        `).bind(email, hash, now, now).run();

        return json({
          success: true,
          message: "Owner created; setup locked"
        });
      } catch (error) {
        console.error("Owner setup failed:", error);
        return json({ success: false, message: "Owner setup failed" }, 500);
      }
    }

    // Owner password recovery
    if (path === "/api/owner/recover" && request.method === "POST") {
      if (
        typeof env.OWNER_SETUP_SECRET !== "string" ||
        !env.OWNER_SETUP_SECRET.trim()
      ) {
        return json({
          success: false,
          message: "Recovery is not configured"
        }, 500);
      }

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const suppliedSecret = typeof body.setupSecret === "string"
        ? body.setupSecret.trim()
        : "";

      if (!constantTimeEqual(
        suppliedSecret,
        env.OWNER_SETUP_SECRET.trim()
      )) {
        return json({ success: false, message: "Invalid recovery secret" }, 403);
      }

      const email = String(body.email || "").trim().toLowerCase();
      const newPassword = String(body.newPassword || "");

      if (!validEmail(email)) {
        return json({ success: false, message: "Invalid email" }, 400);
      }

      if (!validPassword(newPassword)) {
        return json({
          success: false,
          message: "Password must be 12 to 128 characters"
        }, 400);
      }

      try {
        const account = await env.DB.prepare(`
          SELECT email FROM owner_account
          WHERE singleton_id = 1
        `).first();

        if (!account || account.email !== email) {
          return json({ success: false, message: "Owner account not found" }, 404);
        }

        const hash = await passwordHash(newPassword);
        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          UPDATE owner_account
          SET password_hash = ?, updated_at = ?
          WHERE singleton_id = 1
        `).bind(hash, now).run();

        await env.DB.prepare("DELETE FROM owner_sessions").run();
        await ensureLoginTable(env);
        await env.DB.prepare("DELETE FROM owner_login_limits").run();

        return json({
          success: true,
          message: "Owner password updated. All old sessions revoked."
        });
      } catch (error) {
        console.error("Owner recovery failed:", error);
        return json({ success: false, message: "Password recovery failed" }, 500);
      }
    }

    // Owner login
    if (path === "/api/owner/login" && request.method === "POST") {
      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!email || password.length > 128) {
        return json({ success: false, message: "Invalid login" }, 401);
      }

      try {
        await ensureLoginTable(env);

        const keyHash = await loginLimitKey(request, email, "OWNER");
        const now = Math.floor(Date.now() / 1000);
        const windowSeconds = 900;

        const limit = await env.DB.prepare(`
          SELECT attempts, window_start
          FROM owner_login_limits
          WHERE key_hash = ?
        `).bind(keyHash).first();

        if (
          limit &&
          now - limit.window_start < windowSeconds &&
          limit.attempts >= 5
        ) {
          return json({
            success: false,
            message: "Too many attempts. Try again in 15 minutes."
          }, 429);
        }

        const account = await env.DB.prepare(`
          SELECT email, password_hash
          FROM owner_account
          WHERE singleton_id = 1
        `).first();

        const valid = account &&
          account.email === email &&
          await verifyPassword(password, account.password_hash);

        if (!valid) {
          if (!limit || now - limit.window_start >= windowSeconds) {
            await env.DB.prepare(`
              INSERT INTO owner_login_limits
                (key_hash, attempts, window_start, updated_at)
              VALUES (?, 1, ?, ?)
              ON CONFLICT(key_hash) DO UPDATE SET
                attempts = 1,
                window_start = excluded.window_start,
                updated_at = excluded.updated_at
            `).bind(keyHash, now, now).run();
          } else {
            await env.DB.prepare(`
              UPDATE owner_login_limits
              SET attempts = attempts + 1, updated_at = ?
              WHERE key_hash = ?
            `).bind(now, keyHash).run();
          }

          return json({ success: false, message: "Invalid login" }, 401);
        }

        await env.DB.prepare(
          "DELETE FROM owner_login_limits WHERE key_hash = ?"
        ).bind(keyHash).run();

        const token = randomHex(32);
        const hash = await tokenHash(token);
        const sessionId = crypto.randomUUID();
        const expires = now + 86400;

        await env.DB.prepare(`
          INSERT INTO owner_sessions
            (id, token_hash, expires_at, created_at)
          VALUES (?, ?, ?, ?)
        `).bind(sessionId, hash, expires, now).run();

        return json(
          { success: true, expiresAt: expires },
          200,
          { "Set-Cookie": ownerCookie(token, 86400) }
        );
      } catch (error) {
        console.error("Owner login failed:", error);
        return json({ success: false, message: "Login failed" }, 500);
      }
    }

    // Owner session check
    if (path === "/api/owner/me" && request.method === "GET") {
      try {
        const session = await ownerAuth(request, env);
        if (!session) return json({ success: false, owner: false }, 401);
        return json({ success: true, owner: true });
      } catch (error) {
        console.error("Owner session check failed:", error);
        return json({ success: false, owner: false }, 500);
      }
    }

    // Owner logout
    if (path === "/api/owner/logout" && request.method === "POST") {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      const token = getCookie(request, "jb_owner");
      if (token) {
        const hash = await tokenHash(token);
        await env.DB.prepare(
          "DELETE FROM owner_sessions WHERE token_hash = ?"
        ).bind(hash).run();
      }

      return json(
        { success: true },
        200,
        { "Set-Cookie": clearOwnerCookie() }
      );
    }

    // Staff login: managers and admins
    if (path === "/api/staff/login" && request.method === "POST") {
      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!email || password.length > 128) {
        return json({ success: false, message: "Invalid login" }, 401);
      }

      try {
        await ensureLoginTable(env);

        const keyHash = await loginLimitKey(request, email, "STAFF");
        const now = Math.floor(Date.now() / 1000);
        const windowSeconds = 900;

        const limit = await env.DB.prepare(`
          SELECT attempts, window_start
          FROM owner_login_limits
          WHERE key_hash = ?
        `).bind(keyHash).first();

        if (
          limit &&
          now - limit.window_start < windowSeconds &&
          limit.attempts >= 5
        ) {
          return json({
            success: false,
            message: "Too many attempts. Try again in 15 minutes."
          }, 429);
        }

        const account = await env.DB.prepare(`
          SELECT
            a.id, a.email, a.password_hash, a.role,
            a.manager_id, a.status
          FROM staff_accounts a
          LEFT JOIN staff_accounts m ON m.id = a.manager_id
          WHERE a.email = ?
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
        `).bind(email).first();

        const valid = account &&
          await verifyPassword(password, account.password_hash);

        if (!valid) {
          if (!limit || now - limit.window_start >= windowSeconds) {
            await env.DB.prepare(`
              INSERT INTO owner_login_limits
                (key_hash, attempts, window_start, updated_at)
              VALUES (?, 1, ?, ?)
              ON CONFLICT(key_hash) DO UPDATE SET
                attempts = 1,
                window_start = excluded.window_start,
                updated_at = excluded.updated_at
            `).bind(keyHash, now, now).run();
          } else {
            await env.DB.prepare(`
              UPDATE owner_login_limits
              SET attempts = attempts + 1, updated_at = ?
              WHERE key_hash = ?
            `).bind(now, keyHash).run();
          }

          return json({ success: false, message: "Invalid login" }, 401);
        }

        await env.DB.prepare(
          "DELETE FROM owner_login_limits WHERE key_hash = ?"
        ).bind(keyHash).run();

        const token = randomHex(32);
        const hash = await tokenHash(token);
        const expires = now + 86400;

        await env.DB.prepare(`
          INSERT INTO staff_sessions
            (token_hash, staff_id, created_at, expires_at, revoked)
          VALUES (?, ?, ?, ?, 0)
        `).bind(hash, account.id, now, expires).run();

        return json(
          {
            success: true,
            expiresAt: expires,
            staff: {
              id: account.id,
              email: account.email,
              role: account.role,
              manager_id: account.manager_id
            }
          },
          200,
          { "Set-Cookie": staffCookie(token, 86400) }
        );
      } catch (error) {
        console.error("Staff login failed:", error);
        return json({ success: false, message: "Staff login failed" }, 500);
      }
    }

    // Staff session check
    if (path === "/api/staff/me" && request.method === "GET") {
      try {
        const staff = await staffAuth(request, env);
        if (!staff) return json({ success: false, staff: false }, 401);

        return json({
          success: true,
          staff: {
            id: staff.id,
            email: staff.email,
            role: staff.role,
            manager_id: staff.manager_id,
            status: staff.status
          }
        });
      } catch (error) {
        console.error("Staff session check failed:", error);
        return json({ success: false, staff: false }, 500);
      }
    }

    // Staff logout
    if (path === "/api/staff/logout" && request.method === "POST") {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      const token = getCookie(request, "jb_staff");
      if (token) {
        const hash = await tokenHash(token);
        await env.DB.prepare(
          "UPDATE staff_sessions SET revoked = 1 WHERE token_hash = ?"
        ).bind(hash).run();
      }

      return json(
        { success: true },
        200,
        { "Set-Cookie": clearStaffCookie() }
      );
    }

    // Manager-only: list their own admins
    if (path === "/api/manager/admins" && request.method === "GET") {
      try {
        const staff = await staffAuth(request, env);

        if (!staff || staff.role !== "MANAGER") {
          return json({ success: false, message: "Manager access required" }, 403);
        }

        const result = await env.DB.prepare(`
          SELECT id, email, role, manager_id, status, created_at, updated_at
          FROM staff_accounts
          WHERE role = 'ADMIN' AND manager_id = ?
          ORDER BY created_at DESC
        `).bind(staff.id).all();

        return json({
          success: true,
          admins: result.results || []
        });
      } catch (error) {
        console.error("Manager admin list failed:", error);
        return json({ success: false, message: "Could not load admins" }, 500);
      }
    }

    // Manager-only: create an admin belonging to this manager
    if (path === "/api/manager/admins" && request.method === "POST") {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      try {
        const staff = await staffAuth(request, env);

        if (!staff || staff.role !== "MANAGER") {
          return json({ success: false, message: "Manager access required" }, 403);
        }

        const body = await readJson(request);
        if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!validEmail(email)) {
          return json({ success: false, message: "Invalid email address" }, 400);
        }

        if (!validPassword(password)) {
          return json({
            success: false,
            message: "Password must be 12 to 128 characters"
          }, 400);
        }

        const id = crypto.randomUUID();
        const hash = await passwordHash(password);
        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          INSERT INTO staff_accounts
            (id, email, password_hash, role, manager_id,
             status, created_at, updated_at)
          VALUES (?, ?, ?, 'ADMIN', ?, 'active', ?, ?)
        `).bind(id, email, hash, staff.id, now, now).run();

        await writeAudit(env, `MANAGER:${staff.id}`, "ADMIN_CREATED", {
          staffId: id,
          email
        });

        return json({
          success: true,
          message: "Admin created",
          admin: {
            id,
            email,
            role: "ADMIN",
            manager_id: staff.id,
            status: "active",
            created_at: now
          }
        }, 201);
      } catch (error) {
        console.error("Admin creation failed:", error);

        if (String(error.message || "").includes("UNIQUE")) {
          return json({
            success: false,
            message: "This email is already registered"
          }, 409);
        }

        return json({ success: false, message: "Could not create admin" }, 500);
      }
    }

    // Manager-only: activate or block one of their own admins
    if (
      path.startsWith("/api/manager/admins/") &&
      request.method === "PATCH"
    ) {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      try {
        const staff = await staffAuth(request, env);

        if (!staff || staff.role !== "MANAGER") {
          return json({ success: false, message: "Manager access required" }, 403);
        }

        const adminId = path.slice("/api/manager/admins/".length);

        if (!adminId || adminId.includes("/")) {
          return json({ success: false, message: "Invalid admin ID" }, 400);
        }

        const body = await readJson(request);
        if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

        const status = body.status;

        if (status !== "active" && status !== "blocked") {
          return json({
            success: false,
            message: "Status must be active or blocked"
          }, 400);
        }

        const admin = await env.DB.prepare(`
          SELECT id, email, role, status
          FROM staff_accounts
          WHERE id = ?
            AND role = 'ADMIN'
            AND manager_id = ?
        `).bind(adminId, staff.id).first();

        if (!admin) {
          return json({
            success: false,
            message: "Admin not found under your management"
          }, 404);
        }

        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          UPDATE staff_accounts
          SET status = ?, updated_at = ?
          WHERE id = ? AND manager_id = ? AND role = 'ADMIN'
        `).bind(status, now, adminId, staff.id).run();

        if (status === "blocked") {
          await env.DB.prepare(`
            UPDATE staff_sessions
            SET revoked = 1
            WHERE staff_id = ?
          `).bind(adminId).run();
        }

        await writeAudit(env, `MANAGER:${staff.id}`, "ADMIN_STATUS_CHANGED", {
          staffId: adminId,
          email: admin.email,
          oldStatus: admin.status,
          newStatus: status
        });

        return json({
          success: true,
          message: "Admin status updated",
          admin: {
            id: adminId,
            email: admin.email,
            role: "ADMIN",
            status
          }
        });
      } catch (error) {
        console.error("Manager admin status update failed:", error);
        return json({
          success: false,
          message: "Could not update admin status"
        }, 500);
      }
    }

    // All following owner APIs require owner authentication
    const ownerRoutes = [
      "/api/owner/overview",
      "/api/owner/staff",
      "/api/owner/managers",
      "/api/owner/audit",
      "/api/owner/plans"
    ];

    const isOwnerRoute =
      ownerRoutes.includes(path) ||
      path.startsWith("/api/owner/staff/") ||
      path.startsWith("/api/owner/plans/");

    if (isOwnerRoute) {
      const session = await ownerAuth(request, env);

      if (!session) {
        return json({
          success: false,
          message: "Owner login required"
        }, 401);
      }
    }

    // Owner dashboard overview
    if (path === "/api/owner/overview" && request.method === "GET") {
      try {
        const now = Math.floor(Date.now() / 1000);

        const today = await env.DB.prepare(`
          SELECT COALESCE(SUM(amount_minor), 0) AS revenue,
                 COUNT(*) AS orders
          FROM orders
          WHERE status = 'paid'
            AND paid_at IS NOT NULL
            AND date(paid_at, 'unixepoch') = date('now')
        `).first();

        const month = await env.DB.prepare(`
          SELECT COALESCE(SUM(amount_minor), 0) AS revenue,
                 COUNT(*) AS orders
          FROM orders
          WHERE status = 'paid'
            AND paid_at IS NOT NULL
            AND strftime('%Y-%m', paid_at, 'unixepoch') =
                strftime('%Y-%m', 'now')
        `).first();

        const year = await env.DB.prepare(`
          SELECT COALESCE(SUM(amount_minor), 0) AS revenue,
                 COUNT(*) AS orders
          FROM orders
          WHERE status = 'paid'
            AND paid_at IS NOT NULL
            AND strftime('%Y', paid_at, 'unixepoch') =
                strftime('%Y', 'now')
        `).first();

        const totalRevenue = await env.DB.prepare(`
          SELECT COALESCE(SUM(amount_minor), 0) AS revenue,
                 COUNT(*) AS orders
          FROM orders
          WHERE status = 'paid'
            AND paid_at IS NOT NULL
        `).first();

        const customers = await env.DB.prepare(`
          SELECT COUNT(*) AS total,
                 SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active,
                 SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) AS blocked
          FROM customers
        `).first();

        const orderStats = await env.DB.prepare(`
          SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending,
            SUM(CASE WHEN status = 'paid' THEN 1 ELSE 0 END) AS paid,
            SUM(CASE WHEN status = 'cancelled' THEN 1 ELSE 0 END) AS cancelled,
            SUM(CASE WHEN status = 'refunded' THEN 1 ELSE 0 END) AS refunded,
            SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed
          FROM orders
        `).first();

        const plans = await env.DB.prepare(`
          SELECT COUNT(*) AS total,
                 SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END) AS active
          FROM plans
        `).first();

        const staff = await env.DB.prepare(`
          SELECT
            SUM(CASE WHEN role = 'MANAGER' THEN 1 ELSE 0 END) AS managers,
            SUM(CASE WHEN role = 'ADMIN' THEN 1 ELSE 0 END) AS admins,
            SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active,
            SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) AS blocked
          FROM staff_accounts
        `).first();

        return json({
          success: true,
          generatedAt: now,
          currency: "TOMAN",
          customers: {
            total: customers?.total || 0,
            active: customers?.active || 0,
            blocked: customers?.blocked || 0
          },
          orders: {
            total: orderStats?.total || 0,
            pending: orderStats?.pending || 0,
            paid: orderStats?.paid || 0,
            cancelled: orderStats?.cancelled || 0,
            refunded: orderStats?.refunded || 0,
            failed: orderStats?.failed || 0
          },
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
          plans: {
            total: plans?.total || 0,
            active: plans?.active || 0
          },
          staff: {
            managers: staff?.managers || 0,
            admins: staff?.admins || 0,
            active: staff?.active || 0,
            blocked: staff?.blocked || 0
          }
        });
      } catch (error) {
        console.error("Owner overview failed:", error);
        return json({
          success: false,
          message: "Could not load dashboard overview"
        }, 500);
      }
    }

    // Owner staff list
    if (path === "/api/owner/staff" && request.method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT id, email, role, manager_id, status,
                 created_at, updated_at
          FROM staff_accounts
          ORDER BY
            CASE role WHEN 'MANAGER' THEN 1 ELSE 2 END,
            created_at DESC
        `).all();

        return json({
          success: true,
          staff: result.results || []
        });
      } catch (error) {
        console.error("Owner staff list failed:", error);
        return json({ success: false, message: "Could not load staff" }, 500);
      }
    }

    // Owner creates a manager
    if (path === "/api/owner/managers" && request.method === "POST") {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!validEmail(email)) {
        return json({ success: false, message: "Invalid email address" }, 400);
      }

      if (!validPassword(password)) {
        return json({
          success: false,
          message: "Password must be 12 to 128 characters"
        }, 400);
      }

      try {
        const id = crypto.randomUUID();
        const hash = await passwordHash(password);
        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          INSERT INTO staff_accounts
            (id, email, password_hash, role, manager_id,
             status, created_at, updated_at)
          VALUES (?, ?, ?, 'MANAGER', NULL, 'active', ?, ?)
        `).bind(id, email, hash, now, now).run();

        await writeAudit(env, "OWNER", "MANAGER_CREATED", {
          staffId: id,
          email
        });

        return json({
          success: true,
          message: "Manager created",
          manager: {
            id,
            email,
            role: "MANAGER",
            status: "active",
            created_at: now
          }
        }, 201);
      } catch (error) {
        console.error("Manager creation failed:", error);

        if (String(error.message || "").includes("UNIQUE")) {
          return json({
            success: false,
            message: "This email is already registered"
          }, 409);
        }

        return json({ success: false, message: "Could not create manager" }, 500);
      }
    }

    // Owner activates or blocks staff accounts
    if (
      path.startsWith("/api/owner/staff/") &&
      request.method === "PATCH"
    ) {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      const staffId = path.slice("/api/owner/staff/".length);

      if (!staffId || staffId.includes("/")) {
        return json({ success: false, message: "Invalid staff ID" }, 400);
      }

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const status = body.status;

      if (status !== "active" && status !== "blocked") {
        return json({
          success: false,
          message: "Status must be active or blocked"
        }, 400);
      }

      try {
        const staff = await env.DB.prepare(`
          SELECT id, email, role, status
          FROM staff_accounts
          WHERE id = ?
        `).bind(staffId).first();

        if (!staff) {
          return json({ success: false, message: "Staff account not found" }, 404);
        }

        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          UPDATE staff_accounts
          SET status = ?, updated_at = ?
          WHERE id = ?
        `).bind(status, now, staffId).run();

        if (status === "blocked") {
          if (staff.role === "MANAGER") {
            await env.DB.prepare(`
              UPDATE staff_sessions
              SET revoked = 1
              WHERE staff_id = ?
                 OR staff_id IN (
                   SELECT id FROM staff_accounts WHERE manager_id = ?
                 )
            `).bind(staffId, staffId).run();
          } else {
            await env.DB.prepare(`
              UPDATE staff_sessions
              SET revoked = 1
              WHERE staff_id = ?
            `).bind(staffId).run();
          }
        }

        await writeAudit(env, "OWNER", "STAFF_STATUS_CHANGED", {
          staffId,
          email: staff.email,
          role: staff.role,
          oldStatus: staff.status,
          newStatus: status
        });

        return json({
          success: true,
          message: "Staff status updated",
          staff: {
            id: staffId,
            email: staff.email,
            role: staff.role,
            status
          }
        });
      } catch (error) {
        console.error("Staff status update failed:", error);
        return json({
          success: false,
          message: "Could not update staff status"
        }, 500);
      }
    }

    // Owner audit log
    if (path === "/api/owner/audit" && request.method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT id, ts, actor, action, detail
          FROM audit
          ORDER BY ts DESC, id DESC
          LIMIT 100
        `).all();

        return json({
          success: true,
          logs: result.results || []
        });
      } catch (error) {
        console.error("Owner audit failed:", error);
        return json({ success: false, message: "Could not load audit logs" }, 500);
      }
    }

    // Owner-only plan management
    if (path === "/api/owner/plans") {
      if (request.method !== "GET") {
        return json({ success: false, message: "Method not allowed" }, 405);
      }

      try {
        const result = await env.DB.prepare(`
          SELECT id, title, description, duration_days,
                 quota_bytes, device_limit, price_minor,
                 currency, is_active, sort_order
          FROM plans
          ORDER BY sort_order ASC, duration_days ASC
        `).all();

        return json({
          success: true,
          plans: result.results || []
        });
      } catch (error) {
        console.error("Owner plans failed:", error);
        return json({ success: false, message: "Could not load plans" }, 500);
      }
    }

    // Owner updates plan price and active status
    if (
      path.startsWith("/api/owner/plans/") &&
      request.method === "PATCH"
    ) {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      let planId;

      try {
        planId = decodeURIComponent(path.slice("/api/owner/plans/".length));
      } catch {
        return json({ success: false, message: "Invalid plan ID" }, 400);
      }

      if (!planId || planId.includes("/")) {
        return json({ success: false, message: "Invalid plan ID" }, 400);
      }

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const hasPrice = Object.prototype.hasOwnProperty.call(body, "price_minor");
      const hasActive = Object.prototype.hasOwnProperty.call(body, "is_active");

      if (!hasPrice && !hasActive) {
        return json({ success: false, message: "No changes supplied" }, 400);
      }

      let price = null;

      if (hasPrice) {
        price = Number(body.price_minor);

        if (
          !Number.isSafeInteger(price) ||
          price < 0 ||
          price > 1000000000
        ) {
          return json({ success: false, message: "Invalid plan price" }, 400);
        }
      }

      let isActive = null;

      if (hasActive) {
        if (
          body.is_active !== 0 &&
          body.is_active !== 1 &&
          body.is_active !== true &&
          body.is_active !== false
        ) {
          return json({
            success: false,
            message: "is_active must be true or false"
          }, 400);
        }

        isActive = body.is_active === true || body.is_active === 1 ? 1 : 0;
      }

      try {
        const existing = await env.DB.prepare(`
          SELECT id, title, price_minor, is_active
          FROM plans
          WHERE id = ?
        `).bind(planId).first();

        if (!existing) {
          return json({ success: false, message: "Plan not found" }, 404);
        }

        const newPrice = hasPrice ? price : existing.price_minor;
        const newActive = hasActive ? isActive : existing.is_active;
        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          UPDATE plans
          SET price_minor = ?,
              is_active = ?,
              currency = 'TOMAN',
              updated_at = ?
          WHERE id = ?
        `).bind(newPrice, newActive, now, planId).run();

        await writeAudit(env, "OWNER", "PLAN_UPDATED", {
          planId,
          title: existing.title,
          oldPrice: existing.price_minor,
          newPrice,
          oldActive: existing.is_active,
          newActive
        });

        return json({
          success: true,
          message: "Plan updated",
          plan: {
            id: planId,
            price_minor: newPrice,
            currency: "TOMAN",
            is_active: newActive
          }
        });
      } catch (error) {
        console.error("Plan update failed:", error);
        return json({ success: false, message: "Plan update failed" }, 500);
      }
    }

    // Unknown API routes
    if (path.startsWith("/api/")) {
      return json({ success: false, message: "API endpoint not found" }, 404);
    }

    // Website assets
    return env.ASSETS.fetch(request);
  }
};
