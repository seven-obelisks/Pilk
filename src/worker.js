// PILK Worker: Powder Into Liquid Knowledgebase
// Static files in ./public are served by Cloudflare. API requests arrive here.
//
// Bindings: DB (D1), ASSETS (static files).
// Secrets:  ADMIN_TOKEN (admin actions), IP_SALT (hashing IPs).
//
// Access model:
//   Anyone can read reviews.
//   The admin creates one-time invite codes.
//   A person redeems an invite to create an account (username + password).
//   Signed-in accounts can post. Reviews are posted under the username.
//   The admin can issue a one-time reset code to set a new password.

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

const RATE_LIMIT_COUNT = 5;        // max reviews per IP
const RATE_LIMIT_MINUTES = 10;     // per this window
const LOGIN_FAIL_LIMIT = 10;       // max failed sign-ins per IP
const LOGIN_FAIL_MINUTES = 15;     // per this window
const INVITE_DAYS = 14;            // invite and reset codes expire after this
const SESSION_DAYS = 90;           // how long a sign-in lasts
const PASSWORD_MIN = 10;
const PASSWORD_MAX = 200;
const PBKDF2_ITERATIONS = 100000;  // maximum allowed by Workers

const COOKIE_NAME = "pilk_session";

// Code alphabet: no 0, O, 1 or I, so codes are easy to read aloud.
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 characters

// ---------- helpers ----------

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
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

function toHex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function ipHash(request, env) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return sha256Hex(`${env.IP_SALT || "pilk-default-salt"}:${ip}`);
}

function sqlNow(offset) {
  // Returns an SQL expression string for "now" shifted by an offset like '+14 days'.
  return offset
    ? `strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '${offset}')`
    : `strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`;
}

// ---------- passwords ----------

async function hashPassword(password, saltHex) {
  const salt = saltHex ? fromHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    key,
    256
  );
  return `pbkdf2$${PBKDF2_ITERATIONS}$${toHex(salt)}$${toHex(bits)}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const check = await hashPassword(password, parts[2]);
  return safeEqual(check, stored);
}

function validUsername(name) {
  return /^[A-Za-z0-9_-]{3,24}$/.test(name);
}

// ---------- codes and sessions ----------

function newCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let raw = "";
  for (const b of bytes) raw += CODE_ALPHABET[b & 31];
  return raw.match(/.{4}/g).join("-"); // XXXX-XXXX-XXXX-XXXX
}

function normalizeCode(code) {
  if (typeof code !== "string") return "";
  return code.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

async function hashCode(code) {
  return sha256Hex("pilk-code:" + normalizeCode(code));
}

function getCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return "";
}

function sessionCookie(value, maxAgeSeconds) {
  return `${COOKIE_NAME}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

async function startSession(env, accountId) {
  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare(
    `INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?1, ?2, ${sqlNow(`+${SESSION_DAYS} days`)})`
  ).bind(await sha256Hex(token), accountId).run();
  return sessionCookie(token, SESSION_DAYS * 86400);
}

async function currentAccount(request, env) {
  const token = getCookie(request, COOKIE_NAME);
  if (!/^[0-9a-f]{64}$/.test(token)) return null;
  const row = await env.DB.prepare(
    `SELECT a.id, a.username
       FROM sessions s JOIN accounts a ON a.id = s.account_id
      WHERE s.token_hash = ?1 AND s.expires_at > ${sqlNow()} AND a.active = 1`
  ).bind(await sha256Hex(token)).first();
  return row || null;
}

function isAdmin(request, env) {
  if (!env.ADMIN_TOKEN) return false;
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  return safeEqual(token, env.ADMIN_TOKEN);
}

function adminDenied(env) {
  if (!env.ADMIN_TOKEN) return json({ error: "Admin is not configured." }, 503);
  return json({ error: "Unauthorized." }, 401);
}

// ---------- public: reviews ----------

async function listReviews(env) {
  const { results } = await env.DB.prepare(
    `SELECT id, created_at, reviewer, brand, brand_key, whey, whey_key, mixer, mixer_key, category, extras,
            scoops, liquid_oz, taste, texture, mixability, overall, again, notes
       FROM reviews
      ORDER BY created_at DESC
      LIMIT 1000`
  ).all();
  return json({ reviews: results, categories: CATEGORIES, wheyTypes: WHEY_TYPES });
}

async function createReview(request, env) {
  const account = await currentAccount(request, env);
  if (!account) return json({ error: "Sign in to post a review." }, 401);

  const body = await readJson(request);
  if (!body) return json({ error: "Request body must be JSON." }, 400);

  const brand = cleanText(body.brand, 40);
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
  if (!brand) errors.push("Brand is required.");
  if (!whey) errors.push("Whey type is required.");
  if (!mixer) errors.push("Mixer is required.");
  if (!category) errors.push("Pick a category.");
  if (scoops === null) errors.push("Scoops must be between 0.25 and 6.");
  if (liquidOz === null) errors.push("Liquid must be between 1 and 64 oz.");
  if (taste === null || texture === null || mixability === null || overall === null) {
    errors.push("All ratings must be whole numbers from 1 to 10.");
  }
  if (errors.length) return json({ error: errors.join(" ") }, 400);

  const ipH = await ipHash(request, env);
  const recent = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM reviews WHERE ip_hash = ?1 AND created_at > ${sqlNow(`-${RATE_LIMIT_MINUTES} minutes`)}`
  ).bind(ipH).first();
  if (recent && recent.n >= RATE_LIMIT_COUNT) {
    return json({ error: `Slow down. Limit is ${RATE_LIMIT_COUNT} reviews per ${RATE_LIMIT_MINUTES} minutes.` }, 429);
  }

  const row = await env.DB.prepare(
    `INSERT INTO reviews
       (reviewer, account_id, brand, brand_key, whey, whey_key, mixer, mixer_key, category, extras, scoops, liquid_oz,
        taste, texture, mixability, overall, again, notes, ip_hash)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
     RETURNING id, created_at, reviewer, brand, brand_key, whey, whey_key, mixer, mixer_key, category, extras,
               scoops, liquid_oz, taste, texture, mixability, overall, again, notes`
  ).bind(
    account.username, account.id, brand, brand.toLowerCase(), whey, whey.toLowerCase(), mixer, mixer.toLowerCase(), category, extras,
    scoops, liquidOz, taste, texture, mixability, overall, again, notes, ipH
  ).first();

  return json({ ok: true, review: row }, 201);
}

// ---------- accounts: me, register, login, logout ----------

async function me(request, env) {
  const account = await currentAccount(request, env);
  return json({ user: account ? { name: account.username } : null });
}

async function tooManyFailures(env, ipH) {
  const row = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM login_failures WHERE ip_hash = ?1 AND created_at > ${sqlNow(`-${LOGIN_FAIL_MINUTES} minutes`)}`
  ).bind(ipH).first();
  return row && row.n >= LOGIN_FAIL_LIMIT;
}

async function recordFailure(env, ipH) {
  await env.DB.prepare("INSERT INTO login_failures (ip_hash) VALUES (?1)").bind(ipH).run();
  // Keep the table small.
  await env.DB.prepare(`DELETE FROM login_failures WHERE created_at < ${sqlNow("-1 day")}`).run();
}

// Redeem an invite (new account) or a reset code (new password for existing account).
async function register(request, env) {
  const ipH = await ipHash(request, env);
  if (await tooManyFailures(env, ipH)) {
    return json({ error: `Too many attempts. Try again in ${LOGIN_FAIL_MINUTES} minutes.` }, 429);
  }

  const body = await readJson(request);
  if (!body) return json({ error: "Request body must be JSON." }, 400);
  const code = normalizeCode(body.code);
  const password = typeof body.password === "string" ? body.password : "";

  const invite = code.length === 16
    ? await env.DB.prepare(
        `SELECT id, purpose, account_id FROM invites
          WHERE code_hash = ?1 AND used_at IS NULL AND expires_at > ${sqlNow()}`
      ).bind(await hashCode(code)).first()
    : null;
  if (!invite) {
    await recordFailure(env, ipH);
    return json({ error: "That code is not valid or has expired." }, 400);
  }

  if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) {
    return json({ error: `Password must be ${PASSWORD_MIN} to ${PASSWORD_MAX} characters.` }, 400);
  }
  const passwordHash = await hashPassword(password);

  let account;
  if (invite.purpose === "reset") {
    account = await env.DB.prepare(
      "UPDATE accounts SET password_hash = ?1, active = 1 WHERE id = ?2 RETURNING id, username"
    ).bind(passwordHash, invite.account_id).first();
    if (!account) return json({ error: "That account no longer exists." }, 400);
    // Sign out every other device.
    await env.DB.prepare("DELETE FROM sessions WHERE account_id = ?1").bind(account.id).run();
  } else {
    const username = typeof body.username === "string" ? body.username.trim() : "";
    if (!validUsername(username)) {
      return json({ error: "Username must be 3 to 24 characters: letters, numbers, _ or -." }, 400);
    }
    const taken = await env.DB.prepare("SELECT id FROM accounts WHERE username = ?1 COLLATE NOCASE").bind(username).first();
    if (taken) return json({ error: "That username is taken." }, 409);
    account = await env.DB.prepare(
      "INSERT INTO accounts (username, password_hash) VALUES (?1, ?2) RETURNING id, username"
    ).bind(username, passwordHash).first();
  }

  await env.DB.prepare(`UPDATE invites SET used_at = ${sqlNow()}, account_id = ?1 WHERE id = ?2`)
    .bind(account.id, invite.id).run();

  const cookie = await startSession(env, account.id);
  return json({ ok: true, user: { name: account.username }, reset: invite.purpose === "reset" }, 200, { "set-cookie": cookie });
}

async function login(request, env) {
  const ipH = await ipHash(request, env);
  if (await tooManyFailures(env, ipH)) {
    return json({ error: `Too many attempts. Try again in ${LOGIN_FAIL_MINUTES} minutes.` }, 429);
  }

  const body = await readJson(request);
  const username = body && typeof body.username === "string" ? body.username.trim() : "";
  const password = body && typeof body.password === "string" ? body.password : "";

  const account = username
    ? await env.DB.prepare(
        "SELECT id, username, password_hash, active FROM accounts WHERE username = ?1 COLLATE NOCASE"
      ).bind(username).first()
    : null;

  // Always run a hash so response time does not reveal whether the username exists.
  const ok = account
    ? await verifyPassword(password, account.password_hash)
    : (await hashPassword(password), false);

  if (!ok || !account.active) {
    await recordFailure(env, ipH);
    return json({ error: "Username or password is incorrect." }, 401);
  }

  const cookie = await startSession(env, account.id);
  return json({ ok: true, user: { name: account.username } }, 200, { "set-cookie": cookie });
}

async function logout(request, env) {
  const token = getCookie(request, COOKIE_NAME);
  if (/^[0-9a-f]{64}$/.test(token)) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?1").bind(await sha256Hex(token)).run();
  }
  return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
}

// ---------- admin ----------

async function deleteReview(request, env, id) {
  if (!isAdmin(request, env)) return adminDenied(env);
  const result = await env.DB.prepare("DELETE FROM reviews WHERE id = ?1").bind(Number(id)).run();
  if (!result.meta || result.meta.changes === 0) return json({ error: "Not found." }, 404);
  return json({ ok: true });
}

async function listAccounts(request, env) {
  if (!isAdmin(request, env)) return adminDenied(env);
  const { results } = await env.DB.prepare(
    `SELECT a.id, a.username, a.active, a.created_at,
            (SELECT COUNT(*) FROM reviews r WHERE r.account_id = a.id) AS review_count
       FROM accounts a
      ORDER BY a.created_at DESC`
  ).all();
  return json({ accounts: results });
}

async function setAccountActive(request, env, id, active) {
  if (!isAdmin(request, env)) return adminDenied(env);
  const account = await env.DB.prepare(
    "UPDATE accounts SET active = ?1 WHERE id = ?2 RETURNING id, username, active"
  ).bind(active ? 1 : 0, Number(id)).first();
  if (!account) return json({ error: "Not found." }, 404);
  if (!active) await env.DB.prepare("DELETE FROM sessions WHERE account_id = ?1").bind(account.id).run();
  return json({ ok: true, account });
}

async function createResetCode(request, env, id) {
  if (!isAdmin(request, env)) return adminDenied(env);
  const account = await env.DB.prepare("SELECT id, username FROM accounts WHERE id = ?1").bind(Number(id)).first();
  if (!account) return json({ error: "Not found." }, 404);
  // Cancel any earlier unused reset codes for this account.
  await env.DB.prepare(
    "DELETE FROM invites WHERE purpose = 'reset' AND account_id = ?1 AND used_at IS NULL"
  ).bind(account.id).run();
  const code = newCode();
  await env.DB.prepare(
    `INSERT INTO invites (code_hash, purpose, note, account_id, expires_at)
     VALUES (?1, 'reset', ?2, ?3, ${sqlNow(`+${INVITE_DAYS} days`)})`
  ).bind(await hashCode(code), `Password reset for ${account.username}`, account.id).run();
  return json({ ok: true, code, note: `Password reset for ${account.username}` });
}

async function listInvites(request, env) {
  if (!isAdmin(request, env)) return adminDenied(env);
  const { results } = await env.DB.prepare(
    `SELECT id, purpose, note, created_at, expires_at FROM invites
      WHERE used_at IS NULL AND expires_at > ${sqlNow()}
      ORDER BY created_at DESC`
  ).all();
  return json({ invites: results });
}

async function createInvite(request, env) {
  if (!isAdmin(request, env)) return adminDenied(env);
  const body = await readJson(request);
  const note = cleanText(body && body.note, 60);
  if (!note) return json({ error: "Add a note saying who the invite is for." }, 400);
  const code = newCode();
  await env.DB.prepare(
    `INSERT INTO invites (code_hash, purpose, note, expires_at)
     VALUES (?1, 'signup', ?2, ${sqlNow(`+${INVITE_DAYS} days`)})`
  ).bind(await hashCode(code), note).run();
  return json({ ok: true, code, note }, 201);
}

async function revokeInvite(request, env, id) {
  if (!isAdmin(request, env)) return adminDenied(env);
  const result = await env.DB.prepare("DELETE FROM invites WHERE id = ?1 AND used_at IS NULL").bind(Number(id)).run();
  if (!result.meta || result.meta.changes === 0) return json({ error: "Not found." }, 404);
  return json({ ok: true });
}

// ---------- router ----------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "");
    const method = request.method;
    let m;

    try {
      if (path === "/api/reviews") {
        if (method === "GET") return await listReviews(env);
        if (method === "POST") return await createReview(request, env);
        return json({ error: "Method not allowed." }, 405);
      }
      if ((m = path.match(/^\/api\/reviews\/(\d+)$/)) && method === "DELETE") return await deleteReview(request, env, m[1]);

      if (path === "/api/me" && method === "GET") return await me(request, env);
      if (path === "/api/register" && method === "POST") return await register(request, env);
      if (path === "/api/login" && method === "POST") return await login(request, env);
      if (path === "/api/logout" && method === "POST") return await logout(request, env);

      if (path === "/api/admin/accounts" && method === "GET") return await listAccounts(request, env);
      if ((m = path.match(/^\/api\/admin\/accounts\/(\d+)\/(deactivate|activate|reset)$/)) && method === "POST") {
        if (m[2] === "reset") return await createResetCode(request, env, m[1]);
        return await setAccountActive(request, env, m[1], m[2] === "activate");
      }
      if (path === "/api/admin/invites") {
        if (method === "GET") return await listInvites(request, env);
        if (method === "POST") return await createInvite(request, env);
      }
      if ((m = path.match(/^\/api\/admin\/invites\/(\d+)$/)) && method === "DELETE") return await revokeInvite(request, env, m[1]);

      if (path.startsWith("/api/")) return json({ error: "Not found." }, 404);
    } catch (err) {
      console.error(err);
      return json({ error: "Server error." }, 500);
    }

    return env.ASSETS.fetch(request);
  },
};
