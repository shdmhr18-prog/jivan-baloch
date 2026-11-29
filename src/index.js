
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      try {
        const result = await env.DB
          .prepare("SELECT 1 AS connected")
          .first();

        return Response.json({
          success: true,
          worker: "JIVAN BALOCH",
          database: result?.connected === 1 ? "connected" : "error"
        });
      } catch (error) {
        return Response.json({
          success: false,
          database: "error"
        }, { status: 500 });
      }
    }

    return new Response("JIVAN BALOCH Worker is running", {
      headers: { "Content-Type": "text/plain; charset=utf-8" }
    });
  }
};
