// PILK API: GET lists reviews, POST creates a review.
// Bindings: DB (D1). Optional secret: IP_SALT.

const CATEGORIES = [
  "Soda",
  "Diet soda",
  "Coffee",
  "Tea",
  "Juice",
  "Dairy / plant milk",
  "Energy drink",
  "Sports drink",
  "Alcohol",
  "Other",
];

// Suggested whey types. Users can also type their own.
const WHEY_TYPES = [
  "Vanilla",
  "Chocolate",
  "Unflavored",
  "Strawberry",
  "Cookies and cream",
  "Peanut butter",
  "Salted caramel",
  "Birthday cake",
];

const RATE_LIMIT_COUNT = 5;      // max reviews per IP
const RATE_LIMIT_MINUTES = 10;   // per this window

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function cleanText(value, maxLen) {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, maxLen);
}

function cleanNotes(value, maxLen) {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u0009\u000b-\u001f\u007f]/g, " ").trim().slice(0, maxLen);
}

function intInRange(value, min, max) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) return null;
  return n;
}

function numInRange(value, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < min || n > max) return null;
  return Math.round(n * 100) / 100;
}

async function hashIp(ip, salt) {
  const data = new TextEncoder().encode(`${salt}:${ip}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function onRequestGet({ env }) {
  const { results } = await env.DB.prepare(
    `SELECT id, created_at, reviewer, whey, whey_key, mixer, mixer_key, category, extras,
            scoops, liquid_oz, taste, texture, mixability, overall, again, notes
       FROM reviews
      ORDER BY created_at DESC
      LIMIT 1000`
  ).all();
  return json({ reviews: results, categories: CATEGORIES, wheyTypes: WHEY_TYPES });
}

export async function onRequestPost({ request, env }) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: "Request body must be JSON." }, 400);
  }

  // Honeypot: real users never fill this hidden field.
  if (body.website) {
    return json({ ok: true }, 201);
  }

  const reviewer = cleanText(body.reviewer, 40);
  const whey = cleanText(body.whey, 40);
  const mixer = cleanText(body.mixer, 60);
  const category = CATEGORIES.includes(body.category) ? body.category : null;
  const extras = cleanText(body.extras, 80);
  const notes = cleanNotes(body.notes, 1000);
  const scoops = numInRange(body.scoops, 0.25, 6);
  const liquidOz = numInRange(body.liquid_oz, 1, 64);
  const taste = intInRange(body.taste, 1, 10);
  const texture = intInRange(body.texture, 1, 10);
  const mixability = intInRange(body.mixability, 1, 10);
  const overall = intInRange(body.overall, 1, 10);
  const again = body.again === true || body.again === 1 || body.again === "1" ? 1 : 0;

  const errors = [];
  if (!reviewer) errors.push("Name is required.");
  if (!whey) errors.push("Whey type is required.");
  if (!mixer) errors.push("Mixer is required.");
  if (!category) errors.push("Pick a category.");
  if (scoops === null) errors.push("Scoops must be between 0.25 and 6.");
  if (liquidOz === null) errors.push("Liquid must be between 1 and 64 oz.");
  if (taste === null || texture === null || mixability === null || overall === null) {
    errors.push("All ratings must be whole numbers from 1 to 10.");
  }
  if (errors.length) return json({ error: errors.join(" ") }, 400);

  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = await hashIp(ip, env.IP_SALT || "pilk-default-salt");

  const recent = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM reviews
      WHERE ip_hash = ?1
        AND created_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)`
  )
    .bind(ipHash, `-${RATE_LIMIT_MINUTES} minutes`)
    .first();
  if (recent && recent.n >= RATE_LIMIT_COUNT) {
    return json({ error: `Slow down. Limit is ${RATE_LIMIT_COUNT} reviews per ${RATE_LIMIT_MINUTES} minutes.` }, 429);
  }

  const wheyKey = whey.toLowerCase();
  const mixerKey = mixer.toLowerCase();

  const row = await env.DB.prepare(
    `INSERT INTO reviews
       (reviewer, whey, whey_key, mixer, mixer_key, category, extras, scoops, liquid_oz,
        taste, texture, mixability, overall, again, notes, ip_hash)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
     RETURNING id, created_at, reviewer, whey, whey_key, mixer, mixer_key, category, extras,
               scoops, liquid_oz, taste, texture, mixability, overall, again, notes`
  )
    .bind(reviewer, whey, wheyKey, mixer, mixerKey, category, extras, scoops, liquidOz,
          taste, texture, mixability, overall, again, notes, ipHash)
    .first();

  return json({ ok: true, review: row }, 201);
}
