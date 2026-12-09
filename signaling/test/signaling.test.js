import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

/// A tiny in-memory stand-in for the D1 binding: enough of prepare/bind/run/all
/// to exercise write and drain without a real database.
function mailbox() {
  const rows = [];
  let nextId = 1;
  const db = {
    prepare(sql) {
      const stmt = {
        values: [],
        bind(...values) { stmt.values = values; return stmt; },
        async run() {
          if (/INSERT INTO signals/.test(sql)) {
            const [to, from, kind, payload, created_at] = stmt.values;
            rows.push({ id: nextId++, recipient: to, sender: from, kind, payload, created_at });
          } else if (/DELETE FROM signals WHERE id IN/.test(sql)) {
            const ids = new Set(stmt.values.map(Number));
            for (let i = rows.length - 1; i >= 0; i--) if (ids.has(rows[i].id)) rows.splice(i, 1);
          } else if (/DELETE FROM signals WHERE created_at/.test(sql)) {
            const cutoff = Number(stmt.values[0]);
            for (let i = rows.length - 1; i >= 0; i--) if (rows[i].created_at < cutoff) rows.splice(i, 1);
          } else {
            throw new Error(`unexpected statement: ${sql}`);
          }
        },
        async all() {
          if (!/SELECT id, sender, kind, payload FROM signals/.test(sql)) {
            throw new Error(`unexpected query: ${sql}`);
          }
          const [recipient, limit] = stmt.values;
          const results = rows
            .filter((row) => row.recipient === recipient)
            .sort((a, b) => a.id - b.id)
            .slice(0, limit)
            .map((row) => ({ id: row.id, sender: row.sender, kind: row.kind, payload: row.payload }));
          return { results };
        }
      };
      return stmt;
    }
  };
  return { db, rows };
}

const env = (db) => ({ DB: db, CONSOLE_ORIGINS: "https://console.example" });

async function post(db, body, headers = {}) {
  return worker.fetch(new Request("https://signal.example/signal", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body)
  }), env(db));
}

async function get(db, to, headers = {}) {
  return worker.fetch(new Request(`https://signal.example/signal?to=${encodeURIComponent(to)}`, {
    method: "GET",
    headers
  }), env(db));
}

test("a signal is delivered once and drained", async () => {
  const { db } = mailbox();
  const sent = await post(db, { to: "engine-1", from: "phone-1", kind: "offer", payload: "v=0..." });
  assert.equal(sent.status, 200);

  const first = await get(db, "engine-1");
  assert.equal(first.status, 200);
  const messages = await first.json();
  assert.equal(messages.length, 1);
  assert.equal(messages[0].kind, "offer");
  assert.equal(messages[0].from, "phone-1");
  assert.equal(messages[0].payload, "v=0...");

  const second = await get(db, "engine-1");
  assert.deepEqual(await second.json(), []);
});

test("messages are routed to their recipient inbox only", async () => {
  const { db } = mailbox();
  await post(db, { to: "engine-1", from: "phone-1", kind: "challenge", payload: "nonce" });
  await post(db, { to: "engine-2", from: "phone-1", kind: "answer", payload: "sdp" });
  assert.equal((await (await get(db, "engine-1")).json()).length, 1);
  assert.equal((await (await get(db, "engine-2")).json())[0].kind, "answer");
});

test("invalid signals are rejected", async () => {
  const { db } = mailbox();
  assert.equal((await post(db, { to: "", from: "p", kind: "offer", payload: "x" })).status, 400);
  assert.equal((await post(db, { to: "e", from: "p", kind: "bogus", payload: "x" })).status, 400);
  assert.equal((await post(db, { to: "e", from: "p", kind: "offer", payload: "x".repeat(70000) })).status, 400);
  assert.equal((await get(db, "")).status, 400);
});

test("CORS preflight is answered for an allowed console origin", async () => {
  const { db } = mailbox();
  const res = await worker.fetch(new Request("https://signal.example/signal", {
    method: "OPTIONS",
    headers: { origin: "https://console.example", "access-control-request-method": "POST" }
  }), env(db));
  assert.equal(res.status, 204);
  assert.equal(res.headers.get("access-control-allow-origin"), "https://console.example");
});

test("missing store returns 503", async () => {
  const res = await worker.fetch(new Request("https://signal.example/signal?to=e"), { CONSOLE_ORIGINS: "" });
  assert.equal(res.status, 503);
});
