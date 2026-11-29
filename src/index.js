

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Health check
    if (url.pathname === "/api/health") {
      try {
        const result = await env.DB
          .prepare("SELECT 1 AS connected")
          .first();

        return Response.json({
          success: true,
          worker: "JIVAN BALOCH",
          database: result?.connected === 1
            ? "connected"
            : "error"
        });
      } catch (error) {
        return Response.json({
          success: false,
          database: "error"
        }, { status: 500 });
      }
    }

    // Public active plans API
    if (url.pathname === "/api/plans") {
      if (request.method !== "GET") {
        return Response.json({
          success: false,
          message: "Method not allowed"
        }, { status: 405 });
      }

      try {
        const result = await env.DB
          .prepare(`
            SELECT
              id,
              title,
              description,
              duration_days,
              quota_bytes,
              device_limit,
              price_minor AS price_toman,
              currency,
              sort_order
            FROM plans
            WHERE is_active = 1
            ORDER BY sort_order ASC, price_minor ASC
          `)
          .all();

        return Response.json({
          success: true,
          currency: "TOMAN",
          plans: result.results || []
        });
      } catch (error) {
        return Response.json({
          success: false,
          message: "Could not load plans"
        }, { status: 500 });
      }
    }

    // Unknown API routes
    if (url.pathname.startsWith("/api/")) {
      return Response.json({
        success: false,
        message: "API endpoint not found"
      }, { status: 404 });
    }

    // Serve website files
    return env.ASSETS.fetch(request);
  }
};
