//! The WebRTC signaling mailbox.
//!
//! This Worker is a dumb relay and nothing more. Two peers that want a direct
//! DataChannel need to exchange SDP offers/answers and a handful of ICE
//! candidates before they can see each other; this table holds those messages
//! until the other side polls. Once the connection is up, not one application
//! byte — no screen frame, terminal input or file — goes through here.
//!
//! The wire format mirrors `aixodia-p2p::signaling`: each row has a recipient
//! inbox, a sender inbox, a kind (`offer`, `answer`, `ice_candidate`,
//! `challenge`, `proof`, `bye`) and an opaque string payload. The Worker never
//! interprets the payload; the pairing gate verifies the signature end to end,
//! so a compromised mailbox cannot substitute a device key.

const DEFAULT_CONSOLE_ORIGINS = "https://aixodia.dpdns.org,http://localhost:5173";
const ALLOWED_METHODS = "GET, POST, OPTIONS";

/// A SDP blob or a proof can be a few kilobytes; keep a hard ceiling so an
/// anonymous writer cannot store megabytes in D1.
const MAX_PAYLOAD = 64 * 1024;
const MAX_INBOX = 128;
/// Messages older than a day are debris from a rendezvous that never finished.
const MAX_AGE_SECONDS = 86_400;
/// A single drain returns at most this many messages; the client polls again.
const DRAIN_LIMIT = 256;

function consoleOrigins(env) {
  return String(env.CONSOLE_ORIGINS || DEFAULT_CONSOLE_ORIGINS)
    .split(",")
    .map((value) => value.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

function allowedOrigin(request, env) {
  const origin = request.headers.get("origin");
  return origin && consoleOrigins(env).includes(origin) ? origin : "";
}

function preflight(request, origin) {
  const headers = new Headers({
    "access-control-allow-origin": origin,
    "access-control-allow-methods": ALLOWED_METHODS,
    "access-control-max-age": "600",
    vary: "Origin"
  });
  const asked = request.headers.get("access-control-request-headers");
  if (asked) headers.set("access-control-allow-headers", asked);
  return new Response(null, { status: 204, headers });
}

function json(status, body, origin = "") {
  const headers = {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  };
  if (origin) headers["access-control-allow-origin"] = origin;
  return new Response(JSON.stringify(body), { status, headers });
}

function error(status, message, origin = "") {
  return json(status, { error: message }, origin);
}

function validInbox(value) {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_INBOX && !/[\x00-\x1f]/.test(value);
}

function validKind(value) {
  return ["offer", "answer", "ice_candidate", "challenge", "proof", "bye"].includes(value);
}

async function write(db, message) {
  const now = Math.floor(Date.now() / 1000);
  await db.prepare(
    "INSERT INTO signals (recipient, sender, kind, payload, created_at) VALUES (?, ?, ?, ?, ?)"
  ).bind(message.to, message.from, message.kind, message.payload, now).run();
}

async function drain(db, recipient) {
  const now = Math.floor(Date.now() / 1000);
  const cutoff = now - MAX_AGE_SECONDS;
  // Return the oldest messages first, then delete everything we handed out plus
  // any expired debris. The recipient drains, so a message is delivered once.
  const { results } = await db.prepare(
    "SELECT id, sender, kind, payload FROM signals WHERE recipient = ? ORDER BY id ASC LIMIT ?"
  ).bind(recipient, DRAIN_LIMIT).all();
  const rows = results || [];
  if (rows.length) {
    const ids = rows.map((row) => row.id);
    const marks = ids.map(() => "?").join(",");
    await db.prepare(`DELETE FROM signals WHERE id IN (${marks})`).bind(...ids).run();
  }
  await db.prepare("DELETE FROM signals WHERE created_at < ?").bind(cutoff).run();
  return rows.map((row) => ({
    to: recipient,
    from: row.sender,
    kind: row.kind,
    payload: row.payload
  }));
}

export default {
  async fetch(request, env) {
    const origin = allowedOrigin(request, env);
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return preflight(request, origin);

    const db = env.DB;
    if (!db) return error(503, "Signaling store is unavailable", origin);

    if (request.method === "POST" && url.pathname === "/signal") {
      let message;
      try {
        message = await request.json();
      } catch {
        return error(400, "Malformed JSON", origin);
      }
      if (!message || typeof message !== "object") return error(400, "Malformed signal", origin);
      if (!validInbox(message.to) || !validInbox(message.from)) {
        return error(400, "Invalid inbox", origin);
      }
      if (!validKind(message.kind)) return error(400, "Invalid signal kind", origin);
      if (typeof message.payload !== "string" || message.payload.length > MAX_PAYLOAD) {
        return error(400, "Invalid or oversized payload", origin);
      }
      try {
        await write(db, message);
      } catch {
        return error(503, "Could not store signal", origin);
      }
      return json(200, { ok: true }, origin);
    }

    if (request.method === "GET" && url.pathname === "/signal") {
      const recipient = url.searchParams.get("to");
      if (!validInbox(recipient)) return error(400, "Invalid inbox", origin);
      try {
        const messages = await drain(db, recipient);
        return json(200, messages, origin);
      } catch {
        return error(503, "Could not read signals", origin);
      }
    }

    return error(404, "Not found", origin);
  }
};
