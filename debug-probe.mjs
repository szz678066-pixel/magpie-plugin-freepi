import FreePiPlugin, { _internal } from "./index.mjs";

_internal._setFetchForTest(async (url, init) => {
  console.log("MOCK CALLED:", url, init?.method || "");
  if (String(url).includes("/v1/chat/completions")) {
    return new Response("data: " + JSON.stringify({ id: "c1", choices: [{ delta: { content: "hello world this is a long enough text" } }] }) + "\n\ndata: [DONE]\n\n", { status: 200, headers: { "content-type": "text/event-stream" } });
  }
  if (String(url).includes("/ads/next")) return new Response(JSON.stringify({ ad_id: "a", click_token: "t" }), { status: 200, headers: { "content-type": "application/json" } });
  if (String(url).includes("/client-version")) return new Response(JSON.stringify({ latest: "0.6.45", min: "0.6.0", models: [] }), { status: 200, headers: { "content-type": "application/json" } });
  if (String(url).includes("/me")) return new Response(JSON.stringify({ remaining_credits_today: 1 }), { status: 200, headers: { "content-type": "application/json" } });
  return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
});
_internal._setSleepForTest(() => Promise.resolve());

const plugin = FreePiPlugin();
const loader = await plugin.auth.loader(async () => ({ access: "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZXN0IiwiZXhwIjoxOTk5OTk5OTk5fQ.sig" }));
try {
  const r = await loader.fetch("https://api.freepi.ai/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "particle", messages: [{ role: "user", content: "hi" }], stream: true }),
  });
  console.log("STATUS:", r.status);
  console.log("BODY:", (await r.text()).slice(0, 400));
} catch (e) {
  console.log("THREW:", e);
}
