export interface Env {
  DB: D1Database;
}

const STRIPE_SECRET = "__FAKE_LIVE_SECRET_KEY__";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/proxy") {
      const target = url.searchParams.get("u");
      return fetch(target!);
    }
    if (url.pathname === "/lookup") {
      const email = url.searchParams.get("email");
      const row = await env.DB.prepare(`SELECT * FROM users WHERE email = '${email}'`).first();
      return Response.json(row);
    }
    return new Response("ok");
  },
};
