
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

  const calculated = await passwordHash(
    password,
    parts[2],
    PBKDF2_ITERATIONS
  );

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

function sessionCookie(token, maxAge) {
  return `jb_owner=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function clearCookie() {
  return "jb_owner=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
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

async function loginLimitKey(request, email) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return await tokenHash(`${ip}|${email}`);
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

      if (!body) {
        return json({
          success: false,
          message: "Invalid JSON"
        }, 400);
      }

      const setupSecret = typeof body.setupSecret === "string"
        ? body.setupSecret.trim()
        : "";

      const expectedSecret = env.OWNER_SETUP_SECRET.trim();

      if (!constantTimeEqual(setupSecret, expectedSecret)) {
        return json({
          success: false,
          message: "Invalid setup secret"
        }, 403);
      }

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return json({
          success: false,
          message: "Invalid email address"
        }, 400);
      }

      if (password.length < 12 || password.length > 128) {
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

        return json({
          success: false,
          message: "Owner setup failed"
        }, 500);
      }
    }

    // TEMPORARY OWNER PASSWORD RECOVERY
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

      if (!body) {
        return json({
          success: false,
          message: "Invalid JSON"
        }, 400);
      }

      const suppliedSecret = typeof body.setupSecret === "string"
        ? body.setupSecret.trim()
        : "";

      if (!constantTimeEqual(
        suppliedSecret,
        env.OWNER_SETUP_SECRET.trim()
      )) {
        return json({
          success: false,
          message: "Invalid recovery secret"
        }, 403);
      }

      const email = String(body.email || "").trim().toLowerCase();
      const newPassword = String(body.newPassword || "");

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return json({
          success: false,
          message: "Invalid email"
        }, 400);
      }

      if (newPassword.length < 12 || newPassword.length > 128) {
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
          return json({
            success: false,
            message: "Owner account not found"
          }, 404);
        }

        const hash = await passwordHash(newPassword);
        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          UPDATE owner_account
          SET password_hash = ?, updated_at = ?
          WHERE singleton_id = 1
        `).bind(hash, now).run();

        await env.DB.prepare(
          "DELETE FROM owner_sessions"
        ).run();

        await ensureLoginTable(env);

        await env.DB.prepare(
          "DELETE FROM owner_login_limits"
        ).run();

        return json({
          success: true,
          message: "Owner password updated. All old sessions revoked."
        });
      } catch (error) {
        console.error("Owner recovery failed:", error);
        return json({
          success: false,
          message: "Password recovery failed"
        }, 500);
      }
    }

    // Owner login with attempt limiting
    if (path === "/api/owner/login" && request.method === "POST") {
      const body = await readJson(request);

      if (!body) {
        return json({
          success: false,
          message: "Invalid JSON"
        }, 400);
      }

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!email || password.length > 128) {
        return json({
          success: false,
          message: "Invalid login"
        }, 401);
      }

      try {
        await ensureLoginTable(env);

        const keyHash = await loginLimitKey(request, email);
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

          return json({
            success: false,
            message: "Invalid login"
          }, 401);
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
          { "Set-Cookie": sessionCookie(token, 86400) }
        );
      } catch (error) {
        console.error("Owner login failed:", error);
        return json({
          success: false,
          message: "Login failed"
        }, 500);
      }
    }

    // Owner session check
    if (path === "/api/owner/me" && request.method === "GET") {
      try {
        const session = await ownerAuth(request, env);

        if (!session) {
          return json({ success: false, owner: false }, 401);
        }

        return json({ success: true, owner: true });
      } catch (error) {
        console.error("Owner session check failed:", error);
        return json({ success: false, owner: false }, 500);
      }
    }

    // Owner logout
    if (path === "/api/owner/logout" && request.method === "POST") {
      if (!sameOrigin(request)) {
        return json({
          success: false,
          message: "Origin check failed"
        }, 403);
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
        { "Set-Cookie": clearCookie() }
      );
    }

    // Owner-only plan management
    if (path === "/api/owner/plans") {
      const session = await ownerAuth(request, env);

      if (!session) {
        return json({
          success: false,
          message: "Owner login required"
        }, 401);
      }

      if (request.method !== "GET") {
        return json({
          success: false,
          message: "Method not allowed"
        }, 405);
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
        return json({
          success: false,
          message: "Could not load plans"
        }, 500);
      }
    }

    // Owner-only price updates
    if (
      path.startsWith("/api/owner/plans/") &&
      request.method === "PATCH"
    ) {
      if (!sameOrigin(request)) {
        return json({
          success: false,
          message: "Origin check failed"
        }, 403);
      }

      const session = await ownerAuth(request, env);

      if (!session) {
        return json({
          success: false,
          message: "Owner login required"
        }, 401);
      }

      let planId;

      try {
        planId = decodeURIComponent(
          path.slice("/api/owner/plans/".length)
        );
      } catch {
        return json({
          success: false,
          message: "Invalid plan ID"
        }, 400);
      }

      const body = await readJson(request);

      if (!body) {
        return json({
          success: false,
          message: "Invalid JSON"
        }, 400);
      }

      const price = Number(body.price_minor);

      if (
        !planId ||
        !Number.isSafeInteger(price) ||
        price < 0 ||
        price > 1000000000
      ) {
        return json({
          success: false,
          message: "Invalid plan or price"
        }, 400);
      }

      try {
        const result = await env.DB.prepare(`
          UPDATE plans
          SET price_minor = ?,
              currency = 'TOMAN',
              updated_at = ?
          WHERE id = ?
        `).bind(
          price,
          Math.floor(Date.now() / 1000),
          planId
        ).run();

        if (!result.meta?.changes) {
          return json({
            success: false,
            message: "Plan not found"
          }, 404);
        }

        return json({
          success: true,
          message: "Price updated"
        });
      } catch (error) {
        console.error("Price update failed:", error);
        return json({
          success: false,
          message: "Price update failed"
        }, 500);
      }
    }

    // Unknown API routes
    if (path.startsWith("/api/")) {
      return json({
        success: false,
        message: "API endpoint not found"
      }, 404);
    }

    // Website assets
    return env.ASSETS.fetch(request);
  }
};
