
    // ==========================================
    // MANAGER OPERATIONS API
    // Manager-only: operational dashboard
    // ==========================================

    async function requireManager(request, env) {
      const staff = await staffAuth(request, env);
      if (!staff || staff.role !== "MANAGER") return null;
      return staff;
    }

    function managerDenied() {
      return json({
        success: false,
        message: "Manager access required"
      }, 403);
    }

    function pageParams(url) {
      const page = Math.max(1, Math.min(10000, Number(url.searchParams.get("page")) || 1));
      const limit = Math.max(1, Math.min(50, Number(url.searchParams.get("limit")) || 20));
      return {
        page,
        limit,
        offset: (page - 1) * limit
      };
    }

    // Manager dashboard summary
    if (path === "/api/manager/overview" && request.method === "GET") {
      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const [
          orders,
          customers,
          subscriptions,
          tickets,
          admins,
          revenue
        ] = await Promise.all([
          env.DB.prepare(`
            SELECT
              COUNT(*) AS total,
              SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending,
              SUM(CASE WHEN status = 'paid' THEN 1 ELSE 0 END) AS paid,
              SUM(CASE WHEN status = 'cancelled' THEN 1 ELSE 0 END) AS cancelled
            FROM orders
          `).first(),

          env.DB.prepare(`
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active
            FROM customers
          `).first(),

          env.DB.prepare(`
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active,
                   SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending
            FROM subscriptions
          `).first(),

          env.DB.prepare(`
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open
            FROM support_tickets
          `).first(),

          env.DB.prepare(`
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active
            FROM staff_accounts
            WHERE role = 'ADMIN' AND manager_id = ?
          `).bind(staff.id).first(),

          env.DB.prepare(`
            SELECT
              COALESCE(SUM(amount_minor), 0) AS total,
              COUNT(*) AS count
            FROM orders
            WHERE status = 'paid' AND paid_at IS NOT NULL
          `).first()
        ]);

        return json({
          success: true,
          currency: "TOMAN",
          orders: orders || {},
          customers: customers || {},
          subscriptions: subscriptions || {},
          tickets: tickets || {},
          admins: admins || {},
          revenue: revenue || {}
        });
      } catch (error) {
        console.error("Manager overview failed:", error);
        return json({ success: false, message: "Could not load manager overview" }, 500);
      }
    }

    // Manager: list and search orders (read-only)
    if (path === "/api/manager/orders" && request.method === "GET") {
      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const { page, limit, offset } = pageParams(url);
        const search = (url.searchParams.get("q") || "").trim().slice(0, 100);
        const status = (url.searchParams.get("status") || "").trim();

        const allowedStatuses = ["pending", "paid", "cancelled", "refunded", "failed"];
        if (status && !allowedStatuses.includes(status)) {
          return json({ success: false, message: "Invalid order status" }, 400);
        }

        const searchLike = `%${search}%`;

        const result = await env.DB.prepare(`
          SELECT
            o.id,
            o.customer_id,
            o.plan_id,
            o.amount_minor,
            o.currency,
            o.status,
            o.created_at,
            o.paid_at,
            c.display_name AS customer_name,
            c.phone AS customer_phone,
            c.email AS customer_email,
            p.title AS plan_title,
            (
              SELECT pe.status
              FROM payment_events pe
              WHERE pe.order_id = o.id
              ORDER BY pe.received_at DESC
              LIMIT 1
            ) AS latest_payment_status,
            (
              SELECT pe.verified_at
              FROM payment_events pe
              WHERE pe.order_id = o.id
              ORDER BY pe.received_at DESC
              LIMIT 1
            ) AS payment_verified_at
          FROM orders o
          LEFT JOIN customers c ON c.id = o.customer_id
          LEFT JOIN plans p ON p.id = o.plan_id
          WHERE
            (? = '' OR o.id LIKE ? OR c.phone LIKE ?
             OR c.display_name LIKE ? OR c.email LIKE ?)
            AND (? = '' OR o.status = ?)
          ORDER BY o.created_at DESC
          LIMIT ? OFFSET ?
        `).bind(
          search, searchLike, searchLike, searchLike, searchLike,
          status, status, limit, offset
        ).all();

        const count = await env.DB.prepare(`
          SELECT COUNT(*) AS total
          FROM orders o
          LEFT JOIN customers c ON c.id = o.customer_id
          WHERE
            (? = '' OR o.id LIKE ? OR c.phone LIKE ?
             OR c.display_name LIKE ? OR c.email LIKE ?)
            AND (? = '' OR o.status = ?)
        `).bind(
          search, searchLike, searchLike, searchLike, searchLike,
          status, status
        ).first();

        return json({
          success: true,
          orders: result.results || [],
          pagination: {
            page,
            limit,
            total: count?.total || 0
          }
        });
      } catch (error) {
        console.error("Manager orders failed:", error);
        return json({ success: false, message: "Could not load orders" }, 500);
      }
    }

    // Manager: list customers (read-only)
    if (path === "/api/manager/customers" && request.method === "GET") {
      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const { page, limit, offset } = pageParams(url);
        const search = (url.searchParams.get("q") || "").trim().slice(0, 100);
        const like = `%${search}%`;

        const result = await env.DB.prepare(`
          SELECT
            c.id,
            c.phone,
            c.display_name,
            c.email,
            c.status,
            c.created_at,
            c.updated_at,
            (SELECT COUNT(*) FROM orders o WHERE o.customer_id = c.id) AS order_count,
            (SELECT COUNT(*) FROM subscriptions s WHERE s.customer_id = c.id) AS subscription_count
          FROM customers c
          WHERE
            (? = '' OR c.phone LIKE ? OR c.display_name LIKE ?
             OR c.email LIKE ? OR c.id LIKE ?)
          ORDER BY c.created_at DESC
          LIMIT ? OFFSET ?
        `).bind(search, like, like, like, like, limit, offset).all();

        const count = await env.DB.prepare(`
          SELECT COUNT(*) AS total
          FROM customers c
          WHERE
            (? = '' OR c.phone LIKE ? OR c.display_name LIKE ?
             OR c.email LIKE ? OR c.id LIKE ?)
        `).bind(search, like, like, like, like).first();

        return json({
          success: true,
          customers: result.results || [],
          pagination: { page, limit, total: count?.total || 0 }
        });
      } catch (error) {
        console.error("Manager customers failed:", error);
        return json({ success: false, message: "Could not load customers" }, 500);
      }
    }

    // Manager: list subscriptions (read-only)
    if (path === "/api/manager/subscriptions" && request.method === "GET") {
      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const { page, limit, offset } = pageParams(url);

        const result = await env.DB.prepare(`
          SELECT
            s.id,
            s.customer_id,
            s.order_id,
            s.plan_id,
            s.server_id,
            s.status,
            s.starts_at,
            s.expires_at,
            s.quota_bytes,
            s.usage_bytes,
            s.created_at,
            s.updated_at,
            c.display_name AS customer_name,
            c.phone AS customer_phone,
            p.title AS plan_title
          FROM subscriptions s
          LEFT JOIN customers c ON c.id = s.customer_id
          LEFT JOIN plans p ON p.id = s.plan_id
          ORDER BY s.created_at DESC
          LIMIT ? OFFSET ?
        `).bind(limit, offset).all();

        const count = await env.DB.prepare(`
          SELECT COUNT(*) AS total FROM subscriptions
        `).first();

        return json({
          success: true,
          subscriptions: result.results || [],
          pagination: { page, limit, total: count?.total || 0 }
        });
      } catch (error) {
        console.error("Manager subscriptions failed:", error);
        return json({ success: false, message: "Could not load subscriptions" }, 500);
      }
    }

    // Manager: list support tickets
    if (path === "/api/manager/tickets" && request.method === "GET") {
      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const { page, limit, offset } = pageParams(url);
        const status = (url.searchParams.get("status") || "").trim();
        const search = (url.searchParams.get("q") || "").trim().slice(0, 100);

        if (status && !["open", "closed"].includes(status)) {
          return json({ success: false, message: "Invalid ticket status" }, 400);
        }

        const like = `%${search}%`;

        const result = await env.DB.prepare(`
          SELECT
            t.id,
            t.customer_id,
            t.subject,
            t.category,
            t.status,
            t.created_at,
            t.updated_at,
            c.display_name AS customer_name,
            c.phone AS customer_phone,
            (
              SELECT COUNT(*)
              FROM support_messages m
              WHERE m.ticket_id = t.id
            ) AS message_count,
            (
              SELECT MAX(m.created_at)
              FROM support_messages m
              WHERE m.ticket_id = t.id
            ) AS last_message_at
          FROM support_tickets t
          LEFT JOIN customers c ON c.id = t.customer_id
          WHERE
            (? = '' OR t.status = ?)
            AND (? = '' OR t.subject LIKE ? OR c.phone LIKE ?
                 OR c.display_name LIKE ? OR t.id LIKE ?)
          ORDER BY
            CASE WHEN t.status = 'open' THEN 0 ELSE 1 END,
            t.updated_at DESC
          LIMIT ? OFFSET ?
        `).bind(
          status, status,
          search, like, like, like, like,
          limit, offset
        ).all();

        const count = await env.DB.prepare(`
          SELECT COUNT(*) AS total
          FROM support_tickets t
          LEFT JOIN customers c ON c.id = t.customer_id
          WHERE
            (? = '' OR t.status = ?)
            AND (? = '' OR t.subject LIKE ? OR c.phone LIKE ?
                 OR c.display_name LIKE ? OR t.id LIKE ?)
        `).bind(
          status, status,
          search, like, like, like, like
        ).first();

        return json({
          success: true,
          tickets: result.results || [],
          pagination: { page, limit, total: count?.total || 0 }
        });
      } catch (error) {
        console.error("Manager tickets failed:", error);
        return json({ success: false, message: "Could not load tickets" }, 500);
      }
    }

    // Manager: read one ticket and its messages
    if (
      path.startsWith("/api/manager/tickets/") &&
      !path.endsWith("/messages") &&
      request.method === "GET"
    ) {
      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const ticketId = decodeURIComponent(
          path.slice("/api/manager/tickets/".length)
        );

        if (!ticketId || ticketId.includes("/")) {
          return json({ success: false, message: "Invalid ticket ID" }, 400);
        }

        const ticket = await env.DB.prepare(`
          SELECT
            t.id, t.customer_id, t.subject, t.category, t.status,
            t.created_at, t.updated_at,
            c.display_name AS customer_name,
            c.phone AS customer_phone,
            c.email AS customer_email
          FROM support_tickets t
          LEFT JOIN customers c ON c.id = t.customer_id
          WHERE t.id = ?
        `).bind(ticketId).first();

        if (!ticket) {
          return json({ success: false, message: "Ticket not found" }, 404);
        }

        const messages = await env.DB.prepare(`
          SELECT id, ticket_id, sender_type, sender_id, body, created_at
          FROM support_messages
          WHERE ticket_id = ?
          ORDER BY created_at ASC
          LIMIT 200
        `).bind(ticketId).all();

        return json({
          success: true,
          ticket,
          messages: messages.results || []
        });
      } catch (error) {
        console.error("Manager ticket detail failed:", error);
        return json({ success: false, message: "Could not load ticket" }, 500);
      }
    }

    // Manager: reply to a support ticket
    if (
      path.startsWith("/api/manager/tickets/") &&
      path.endsWith("/messages") &&
      request.method === "POST"
    ) {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const ticketId = decodeURIComponent(
          path.slice("/api/manager/tickets/".length, -"/messages".length)
        );

        if (!ticketId || ticketId.includes("/")) {
          return json({ success: false, message: "Invalid ticket ID" }, 400);
        }

        const body = await readJson(request);
        if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

        const message = typeof body.message === "string"
          ? body.message.trim()
          : "";

        if (!message || message.length > 5000) {
          return json({
            success: false,
            message: "Message must be between 1 and 5000 characters"
          }, 400);
        }

        const ticket = await env.DB.prepare(`
          SELECT id, status FROM support_tickets WHERE id = ?
        `).bind(ticketId).first();

        if (!ticket) {
          return json({ success: false, message: "Ticket not found" }, 404);
        }

        if (ticket.status !== "open") {
          return json({ success: false, message: "Ticket is closed" }, 409);
        }

        const now = Math.floor(Date.now() / 1000);
        const messageId = crypto.randomUUID();

        await env.DB.prepare(`
          INSERT INTO support_messages
            (id, ticket_id, sender_type, sender_id, body, created_at)
          VALUES (?, ?, 'STAFF', ?, ?, ?)
        `).bind(messageId, ticketId, staff.id, message, now).run();

        await env.DB.prepare(`
          UPDATE support_tickets SET updated_at = ? WHERE id = ?
        `).bind(now, ticketId).run();

        await writeAudit(env, `MANAGER:${staff.id}`, "SUPPORT_REPLY_SENT", {
          ticketId,
          messageId
        });

        return json({
          success: true,
          message: "Reply sent",
          messageId,
          createdAt: now
        }, 201);
      } catch (error) {
        console.error("Manager support reply failed:", error);
        return json({ success: false, message: "Could not send reply" }, 500);
      }
    }

    // Manager: close or reopen a ticket
    if (
      path.startsWith("/api/manager/tickets/") &&
      request.method === "PATCH"
    ) {
      if (!sameOrigin(request)) {
        return json({ success: false, message: "Origin check failed" }, 403);
      }

      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const ticketId = decodeURIComponent(
          path.slice("/api/manager/tickets/".length)
        );

        if (!ticketId || ticketId.includes("/")) {
          return json({ success: false, message: "Invalid ticket ID" }, 400);
        }

        const body = await readJson(request);
        if (!body) return json({ success: false, message: "Invalid JSON" }, 400);

        if (!["open", "closed"].includes(body.status)) {
          return json({ success: false, message: "Status must be open or closed" }, 400);
        }

        const existing = await env.DB.prepare(`
          SELECT id, status FROM support_tickets WHERE id = ?
        `).bind(ticketId).first();

        if (!existing) {
          return json({ success: false, message: "Ticket not found" }, 404);
        }

        const now = Math.floor(Date.now() / 1000);

        await env.DB.prepare(`
          UPDATE support_tickets
          SET status = ?, updated_at = ?
          WHERE id = ?
        `).bind(body.status, now, ticketId).run();

        await writeAudit(env, `MANAGER:${staff.id}`, "SUPPORT_TICKET_STATUS_CHANGED", {
          ticketId,
          oldStatus: existing.status,
          newStatus: body.status
        });

        return json({
          success: true,
          ticket: { id: ticketId, status: body.status }
        });
      } catch (error) {
        console.error("Manager ticket status failed:", error);
        return json({ success: false, message: "Could not update ticket" }, 500);
      }
    }

    // Manager: reports - real recorded data only
    if (path === "/api/manager/reports" && request.method === "GET") {
      try {
        const staff = await requireManager(request, env);
        if (!staff) return managerDenied();

        const [daily, monthly, orderStatus, support] = await Promise.all([
          env.DB.prepare(`
            SELECT
              date(paid_at, 'unixepoch') AS day,
              COUNT(*) AS orders,
              COALESCE(SUM(amount_minor), 0) AS revenue
            FROM orders
            WHERE status = 'paid'
              AND paid_at IS NOT NULL
              AND paid_at >= unixepoch('now', '-30 days')
            GROUP BY date(paid_at, 'unixepoch')
            ORDER BY day DESC
          `).all(),

          env.DB.prepare(`
            SELECT
              strftime('%Y-%m', paid_at, 'unixepoch') AS month,
              COUNT(*) AS orders,
              COALESCE(SUM(amount_minor), 0) AS revenue
            FROM orders
            WHERE status = 'paid' AND paid_at IS NOT NULL
            GROUP BY strftime('%Y-%m', paid_at, 'unixepoch')
            ORDER BY month DESC
            LIMIT 12
          `).all(),

          env.DB.prepare(`
            SELECT status, COUNT(*) AS total
            FROM orders
            GROUP BY status
          `).all(),

          env.DB.prepare(`
            SELECT status, COUNT(*) AS total
            FROM support_tickets
            GROUP BY status
          `).all()
        ]);

        return json({
          success: true,
          currency: "TOMAN",
          daily: daily.results || [],
          monthly: monthly.results || [],
          orderStatus: orderStatus.results || [],
          supportStatus: support.results || []
        });
      } catch (error) {
        console.error("Manager reports failed:", error);
        return json({ success: false, message: "Could not load reports" }, 500);
      }
    }
