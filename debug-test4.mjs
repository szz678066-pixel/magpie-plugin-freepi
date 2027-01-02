import FreePiPlugin, { _internal } from "./index.mjs";

process.env.FREEPI_SNIFF_MAX_HOLD_MS = "100";
process.env.FREEPI_SNIFF_MIN_TEXT_CHARS = "8";
process.env.FREEPI_QUEUE_WAIT_MAX_MS = "300";
process.env.FREEPI_STREAM_IDLE_MS = "2000";
process.env.FREEPI_HEADER_TIMEOUT_MS = "3000";

process.on("unhandledRejection", (e) => {
  console.log("UNHANDLED REJECTION:", e);
  console.log(e?.stack || "");
});

const BASE = "https://api.freepi.ai";
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const JWT = b64({ alg: "none", typ: "JWT" }) + "." + b64({ sub: "testuser", exp: Math.floor(Date.now() / 1000) + 86400 }) + ".sig";

function controlledSse() {
  const ac = new AbortController();
  const state = { chunks: [], waiters: [] };
  const stream = new ReadableStream({
    async pull(controller) {
      if (ac.signal.aborted) { try { controller.error(new Error("aborted")); } catch {} return; }
      if (state.chunks.length) { controller.enqueue(new TextEncoder().encode(state.chunks.shift())); return; }
      await new Promise((res) => { if (ac.signal.aborted) return res(); state.waiters.push(res); });
      if (ac.signal.aborted) { try { controller.error(new Error("aborted")); } catch {} return; }
      if (state.chunks.length) { controller.enqueue(new TextEncoder().encode(state.chunks.shift())); return; }
      try { controller.close(); } catch {}
    },
    cancel() { try { ac.abort(); } catch {} },
  });
  return {
    stream, ac,
    push(s) { state.chunks.push(s); const w = state.waiters.shift(); if (w) w(); },
    close() { const w = state.waiters.shift(); if (w) w(); },
    abort() { try { ac.abort(); } catch {} for (const w of state.waiters.splice(0)) w(); },
  };
}

let chatCalls = 0;
let ctrl1 = null;
async function mockFetch(url, init) {
  const u = new URL(url);
  if (u.pathname === "/v1/chat/completions") {
    chatCalls += 1;
    if (chatCalls === 1) {
      ctrl1 = controlledSse();
      init.signal.addEventListener("abort", () => { console.log("R1 SIGNAL ABSORTED"); ctrl1.abort(); }, { once: true });
      return new Response(ctrl1.stream, { status: 200, headers: { "content-type": "text/event-stream" } });
    }
    return new Response("data: [DONE]\n\n", { status: 200, headers: { "content-type": "text/event-stream" } });
  }
  if (u.pathname === "/ads/next") return new Response(JSON.stringify({ ad_id: "a", click_token: "t" }), { status: 200, headers: { "content-type": "application/json" } });
  if (u.pathname === "/client-version") return new Response(JSON.stringify({ latest: "0.6.45", min: "0.6.0", models: [] }), { status: 200, headers: { "content-type": "application/json" } });
  if (u.pathname === "/me") return new Response(JSON.stringify({ remaining_credits_today: 1 }), { status: 200, headers: { "content-type": "application/json" } });
  return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
}

_internal._setFetchForTest(mockFetch);
_internal._setSleepForTest(() => Promise.resolve());

const plugin = FreePiPlugin();
const loader = await plugin.auth.loader(async () => ({ access: JWT }));
function chatRequest({ stream = true, signal } = {}) {
  return loader.fetch(`${BASE}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "particle", messages: [{ role: "user", content: "hi" }], stream }),
    signal,
  });
}
const sleepReal = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) { try { if (fn()) return; } catch {} await sleepReal(5); }
  throw new Error("waitFor 超时");
}

const r1p = chatRequest();
await waitFor(() => chatCalls >= 1);
const ac2 = new AbortController();
const r2p = chatRequest({ signal: ac2.signal });
await sleepReal(60);
console.log("aborting r2");
ac2.abort();
const r2 = await r2p;
console.log("r2 status:", r2.status);
ctrl1.push("data: " + JSON.stringify({ id: "c1", choices: [], usage: { completion_tokens: 2, total_tokens: 4 } }) + "\n\ndata: [DONE]\n\n");
await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
ctrl1.close();
const r1 = await r1p;
console.log("r1 status:", r1.status);
const t = await r1.text();
console.log("r1 body:", t.slice(0, 200));
const r3 = await chatRequest();
console.log("r3 status:", r3.status);
await r3.text();
console.log("DONE");
