
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Health check: test database connection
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

    // API routes reserved for future project features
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
