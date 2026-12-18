// PILK Worker entry point.
// Static files in ./public are served automatically by Cloudflare.
// Requests that do not match a static file arrive here.

import { onRequestGet, onRequestPost } from "../functions/api/reviews.js";
import { onRequestDelete } from "../functions/api/reviews/[id].js";

function json(data, status) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "");

    if (path === "/api/reviews") {
      if (request.method === "GET") return onRequestGet({ request, env });
      if (request.method === "POST") return onRequestPost({ request, env });
      return json({ error: "Method not allowed." }, 405);
    }

    const match = path.match(/^\/api\/reviews\/([^/]+)$/);
    if (match) {
      if (request.method === "DELETE") return onRequestDelete({ request, env, params: { id: match[1] } });
      return json({ error: "Method not allowed." }, 405);
    }

    if (path.startsWith("/api/")) return json({ error: "Not found." }, 404);

    return env.ASSETS.fetch(request);
  },
};