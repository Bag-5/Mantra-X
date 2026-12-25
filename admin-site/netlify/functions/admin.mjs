import { neon } from "@neondatabase/serverless";
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
  });
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function sessionSecret() {
  const seed = process.env.MANTRAX_ADMIN_SESSION_SECRET || process.env.MANTRAX_ADMIN_PASSWORD || "mantra-x-admin";
  return createHash("sha256").update("mantra-x-admin-session:" + seed).digest();
}

function makeSession(user) {
  const payload = Buffer.from(JSON.stringify({ u: user, exp: Date.now() + 7 * 24 * 3600 * 1000 })).toString("base64url");
  const sig = createHmac("sha256", sessionSecret()).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function sessionUser(req) {
  const cookie = req.headers.get("cookie") || "";
  const match = cookie.match(/(?:^|;\s*)mx_admin=([^;]+)/);
  if (!match) return null;
  const [payload, sig] = decodeURIComponent(match[1]).split(".");
  if (!payload || !sig) return null;
  const expected = createHmac("sha256", sessionSecret()).update(payload).digest("base64url");
  if (!safeEqual(sig, expected)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf-8"));
    return Date.now() < data.exp ? data.u : null;
  } catch { return null; }
}

function adminUser(req) {
  const expectedUser = process.env.MANTRAX_ADMIN_USERNAME || "Bag-5";
  const expectedPass = process.env.MANTRAX_ADMIN_PASSWORD || "";
  const fromCookie = sessionUser(req);
  if (fromCookie && safeEqual(fromCookie, expectedUser)) return fromCookie;
  const header = req.headers.get("authorization") || "";
  let user = "";
  if (header.toLowerCase().startsWith("basic ")) {
    const decoded = Buffer.from(header.slice(6), "base64").toString("utf-8");
    user = decoded.split(":")[0];
    const pass = decoded.slice(user.length + 1);
    if (expectedPass && safeEqual(user, expectedUser) && safeEqual(pass, expectedPass)) return user;
  }
  return null;
}

export default async (req) => {
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api\/admin/, "") || "/";

  // Login / logout (no session required)
  if (req.method === "POST" && path === "/login") {
    const body = await req.json().catch(() => ({}));
    const expectedUser = process.env.MANTRAX_ADMIN_USERNAME || "Bag-5";
    const expectedPass = process.env.MANTRAX_ADMIN_PASSWORD || "";
    const ok = expectedPass && safeEqual(body.username || "", expectedUser) && safeEqual(body.password || "", expectedPass);
    if (!ok) return json({ detail: "Invalid username or password." }, 401);
    const cookie = `mx_admin=${encodeURIComponent(makeSession(expectedUser))}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${7 * 24 * 3600}`;
    return json({ ok: true, username: expectedUser }, 200, { "set-cookie": cookie });
  }
  if (req.method === "POST" && path === "/logout") {
    return json({ ok: true }, 200, { "set-cookie": "mx_admin=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" });
  }

  const actor = adminUser(req);
  if (!actor) {
    // No WWW-Authenticate header: the browser would pop its native Basic
    // prompt over our own login page. The SPA shows the login screen on 401.
    return json({ detail: "Admin login required." }, 401);
  }
  if (!process.env.MANTRAX_DATABASE_URL) {
    return json({ detail: "MANTRAX_DATABASE_URL is not set on this Netlify site." }, 503);
  }
  const sql = neon(process.env.MANTRAX_DATABASE_URL);
  const audit = async (action, detail = "") => {
    try { await sql`INSERT INTO admin_audit_log (actor, action, detail) VALUES (${actor}, ${action}, ${detail})`; } catch {}
  };

  try {
    // Overview
    if (req.method === "GET" && path === "/overview") {
      const clients = await sql`SELECT * FROM api_clients ORDER BY created_at DESC`;
      const usage = await sql`SELECT COUNT(*)::int AS total FROM api_usage WHERE created_at >= now() - interval '30 days'`;
      const byDay = await sql`SELECT to_char(created_at,'YYYY-MM-DD') AS day, COUNT(*)::int AS calls FROM api_usage WHERE created_at >= now() - interval '30 days' GROUP BY day ORDER BY day`;
      const scans = await sql`SELECT * FROM scan_records ORDER BY created_at DESC LIMIT 20`;
      return json({
        actor,
        clients: clients.length,
        active_clients: clients.filter((c) => c.active).length,
        usage_30d: { total_calls: usage[0]?.total || 0, by_day: byDay, by_endpoint: [] },
        recent_scans: scans,
      });
    }
    // Clients
    if (req.method === "GET" && path === "/clients") {
      return json(await sql`
        SELECT c.*, COUNT(DISTINCT k.id)::int AS key_count,
               (SELECT COUNT(*) FROM api_usage u WHERE u.client_id = c.id AND u.created_at >= date_trunc('month', now()))::int AS calls_this_month
        FROM api_clients c LEFT JOIN api_keys k ON k.client_id = c.id
        GROUP BY c.id ORDER BY c.created_at DESC`);
    }
    if (req.method === "POST" && path === "/clients") {
      const body = await req.json().catch(() => ({}));
      if (!body.name?.trim()) return json({ detail: "Client name is required." }, 422);
      const rows = await sql`
        INSERT INTO api_clients (name, contact_email, tier, monthly_quota)
        VALUES (${body.name.trim()}, ${body.contact_email || ""}, ${body.tier || "free"}, ${Number(body.monthly_quota || 1000)})
        RETURNING *`;
      await audit("client.create", `${body.name} (id=${rows[0].id})`);
      return json(rows[0], 201);
    }
    const activeMatch = path.match(/^\/clients\/(\d+)\/active$/);
    if (req.method === "POST" && activeMatch) {
      const body = await req.json().catch(() => ({}));
      await sql`UPDATE api_clients SET active = ${Boolean(body.active)} WHERE id = ${Number(activeMatch[1])}`;
      await audit("client.set_active", `id=${activeMatch[1]} active=${Boolean(body.active)}`);
      return json({ client_id: Number(activeMatch[1]), active: Boolean(body.active) });
    }
    // Keys
    if (req.method === "GET" && path === "/keys") {
      const cid = url.searchParams.get("client_id");
      return json(cid
        ? await sql`SELECT * FROM api_keys WHERE client_id = ${Number(cid)} ORDER BY created_at DESC`
        : await sql`SELECT * FROM api_keys ORDER BY created_at DESC LIMIT 200`);
    }
    const newKeyMatch = path.match(/^\/clients\/(\d+)\/keys$/);
    if (req.method === "POST" && newKeyMatch) {
      const body = await req.json().catch(() => ({}));
      const plaintext = "mx_" + randomBytes(32).toString("hex");
      const hash = createHash("sha256").update(plaintext).digest("hex");
      const rows = await sql`
        INSERT INTO api_keys (client_id, key_prefix, key_hash, label)
        VALUES (${Number(newKeyMatch[1])}, ${plaintext.slice(0, 11)}, ${hash}, ${body.label || ""})
        RETURNING *`;
      await audit("key.create", `client=${newKeyMatch[1]} key=${rows[0].key_prefix}`);
      return json({ api_key: plaintext, key: rows[0] }, 201);
    }
    const revokeMatch = path.match(/^\/keys\/(\d+)\/revoke$/);
    if (req.method === "POST" && revokeMatch) {
      await sql`UPDATE api_keys SET active = FALSE WHERE id = ${Number(revokeMatch[1])}`;
      await audit("key.revoke", `id=${revokeMatch[1]}`);
      return json({ revoked: Number(revokeMatch[1]) });
    }
    // Usage / scans / audit
    if (req.method === "GET" && path === "/usage") {
      const days = Math.min(365, Math.max(1, Number(url.searchParams.get("days") || 30)));
      const cid = url.searchParams.get("client_id");
      const total = cid
        ? await sql`SELECT COUNT(*)::int AS total FROM api_usage WHERE client_id = ${Number(cid)} AND created_at >= now() - (${days} || ' days')::interval`
        : await sql`SELECT COUNT(*)::int AS total FROM api_usage WHERE created_at >= now() - (${days} || ' days')::interval`;
      const byDay = cid
        ? await sql`SELECT to_char(created_at,'YYYY-MM-DD') AS day, COUNT(*)::int AS calls FROM api_usage WHERE client_id = ${Number(cid)} AND created_at >= now() - (${days} || ' days')::interval GROUP BY day ORDER BY day`
        : await sql`SELECT to_char(created_at,'YYYY-MM-DD') AS day, COUNT(*)::int AS calls FROM api_usage WHERE created_at >= now() - (${days} || ' days')::interval GROUP BY day ORDER BY day`;
      return json({ total_calls: total[0]?.total || 0, by_day: byDay, by_endpoint: [] });
    }
    if (req.method === "GET" && path === "/scans") {
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get("limit") || 50)));
      return json(await sql`SELECT * FROM scan_records ORDER BY created_at DESC LIMIT ${limit}`);
    }
    if (req.method === "GET" && path === "/audit") {
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get("limit") || 50)));
      return json(await sql`SELECT * FROM admin_audit_log ORDER BY created_at DESC LIMIT ${limit}`);
    }
    return json({ detail: "Not found." }, 404);
  } catch (err) {
    return json({ detail: `Neon error: ${err.message}` }, 502);
  }
};
