
const encoder = new TextEncoder();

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

async function passwordHash(password, saltHex) {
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

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 150000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$150000$${[...salt]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("")}$${toBase64(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;

  const calculated = await passwordHash(password, parts[2]);
  return constantTimeEqual(calculated, stored);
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

function sessionCookie(token, maxAge) {
  return `jb_owner=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

async function ownerAuth(request, env) {
  const token = getCookie(request, "jb_owner");
  if (!token) return null;

  const hash = await tokenHash(token);
  const now = Math.floor(Date.now() / 1000);

  const session = await env.DB.prepare(`
    SELECT id FROM owner_sessions
    WHERE token_hash = ? AND expires_at > ?
  `).bind(hash, now).first();

  return session || null;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // Health check
    if (path === "/api/health") {
      try {
        const result = await env.DB.prepare("SELECT 1 AS connected").first();
        return json({
          success: true,
          worker: "JIVAN BALOCH",
          database: result?.connected === 1 ? "connected" : "error"
        });
      } catch {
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

        return json({ success: true, plans: result.results || [] });
      } catch {
        return json({ success: false, message: "Could not load plans" }, 500);
      }
    }

    // Create the single owner account (one time only)
    if (path === "/api/owner/setup" && request.method === "POST") {
      if (!env.OWNER_SETUP_SECRET) {
        return json({ success: false, message: "Setup secret is not configured" }, 500);
      }

      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      if (!constantTimeEqual(body.setupSecret, env.OWNER_SETUP_SECRET)) {
        return json({ success: false, message: "Invalid setup secret" }, 403);
      }

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return json({ success: false, message: "Invalid email address" }, 400);
      }

      if (password.length < 12) {
        return json({ success: false, message: "Password must be at least 12 characters" }, 400);
      }

      try {
        const existing = await env.DB.prepare(
          "SELECT singleton_id FROM owner_account WHERE singleton_id = 1"
        ).first();

        if (existing) {
          return json({ success: false, message: "Owner already exists; setup is locked" }, 409);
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
          message: "Owner created. Setup is now locked."
        });
      } catch {
        return json({ success: false, message: "Owner setup failed" }, 500);
      }
    }

    // Owner login
    if (path === "/api/owner/login" && request.method === "POST") {
      const body = await readJson(request);
      if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      try {
        const account = await env.DB.prepare(`
          SELECT email, password_hash
          FROM owner_account
          WHERE singleton_id = 1
        `).first();

        if (!account || account.email !== email ||
            !(await verifyPassword(password, account.password_hash))) {
          return json({ success: false, message: "Invalid login" }, 401);
        }

        const token = randomHex(32);
        const hash = await tokenHash(token);
        const sessionId = crypto.randomUUID();
        const now = Math.floor(Date.now() / 1000);
        const expires = now + 86400;

        await env.DB.prepare(`
          INSERT INTO owner_sessions (id, token_hash, expires_at, created_at)
          VALUES (?, ?, ?, ?)
        `).bind(sessionId, hash, expires, now).run();

        return json(
          { success: true, message: "Logged in", expiresAt: expires },
          200,
          { "Set-Cookie": sessionCookie(token, 86400) }
        );
      } catch {
        return json({ success: false, message: "Login failed" }, 500);
      }
    }

    // Owner session check
    if (path === "/api/owner/me" && request.method === "GET") {
      const session = await ownerAuth(request, env);
      if (!session) return json({ success: false, owner: false }, 401);
      return json({ success: true, owner: true });
    }

    // Owner logout
    if (path === "/api/owner/logout" && request.method === "POST") {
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
        { "Set-Cookie": sessionCookie("", 0) }
      );
    }

    // Owner-only plan management
    if (path === "/api/owner/plans") {
      const session = await ownerAuth(request, env);
      if (!session) return json({ success: false, message: "Owner login required" }, 401);

      if (request.method === "GET") {
        const result = await env.DB.prepare(`
          SELECT id, title, description, duration_days,
                 quota_bytes, device_limit, price_minor,
                 currency, is_active, sort_order
          FROM plans
          ORDER BY sort_order ASC, duration_days ASC
        `).all();

        return json({ success: true, plans: result.results || [] });
      }

      return json({ success: false, message: "Method not allowed" }, 405);
    }

    // Owner-only price update
    if (path.startsWith("/api/owner/plans/") && request.method === "PATCH") {
      const session = await ownerAuth(request, env);
      if (!session) return json({ success: false, message: "Owner login required" }, 401);

      const planId = decodeURIComponent(path.slice("/api/owner/plans/".length));
      const body = await readJson(request);
      const price = Number(body?.price_minor);

      if (!planId || !Number.isSafeInteger(price) || price < 0) {
        return json({ success: false, message: "Invalid plan or price" }, 400);
      }

      const result = await env.DB.prepare(`
        UPDATE plans
        SET price_minor = ?, currency = 'TOMAN',
            updated_at = ?
        WHERE id = ?
      `).bind(price, Math.floor(Date.now() / 1000), planId).run();

      if (!result.meta?.changes) {
        return json({ success: false, message: "Plan not found" }, 404);
      }

      return json({ success: true, message: "Price updated" });
    }

    // Unknown API routes
    if (path.startsWith("/api/")) {
      return json({ success: false, message: "API endpoint not found" }, 404);
    }

    // Website assets
    return env.ASSETS.fetch(request);
  }
};
