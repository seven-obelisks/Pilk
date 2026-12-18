// PILK API: DELETE /api/reviews/:id (admin only).
// Requires secret ADMIN_TOKEN. Send header: Authorization: Bearer <token>

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function onRequestDelete({ request, env, params }) {
  if (!env.ADMIN_TOKEN) return json({ error: "Admin is not configured." }, 503);

  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!safeEqual(token, env.ADMIN_TOKEN)) return json({ error: "Unauthorized." }, 401);

  const id = Number(params.id);
  if (!Number.isInteger(id) || id < 1) return json({ error: "Bad id." }, 400);

  const result = await env.DB.prepare("DELETE FROM reviews WHERE id = ?1").bind(id).run();
  if (!result.meta || result.meta.changes === 0) return json({ error: "Not found." }, 404);
  return json({ ok: true });
}
