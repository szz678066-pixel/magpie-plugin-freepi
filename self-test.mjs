// magpie-plugin-freepi 1.0.14 离线自测脚本
// 目的：不发任何真实网络请求、不花任何积分，用 mock fetch/Response 验证：
//   1) 串行队列槽位在所有路径释放（EOF / 上游错误 / 客户端取消 / 排队超时 / 短回复短路）
//   2) 取消路径（abort 后上游中止、队列释放、返回 499 或明确错误）
//   3) 瞬时 429 内部重试（普通 rate_limit 与并发上限 one-request-at-a-time）
//   4) 上游 short circuit 判定与回退
//   5) 健壮性（非 SSE 回退、空 body、响应头超时、畸形 SSE 透传）
// 运行：node self-test.mjs   （退出码 0=全部通过，1=存在失败）

import FreePiPlugin, { _internal } from "./index.mjs";

// 缩短各类超时，让自测快速收敛（均为插件支持的环境变量，仅影响本进程）。
process.env.FREEPI_SNIFF_MAX_HOLD_MS = "100";
process.env.FREEPI_SNIFF_MIN_TEXT_CHARS = "8";
process.env.FREEPI_QUEUE_WAIT_MAX_MS = "300";
process.env.FREEPI_STREAM_IDLE_MS = "2000";
process.env.FREEPI_HEADER_TIMEOUT_MS = "3000";

const BASE = "https://api.freepi.ai";

// ── 测试基础设施 ──────────────────────────────────────────────────────────────
process.on("unhandledRejection", (e) => {
  console.log("UNHANDLED REJECTION:", e?.message || e);
  console.log(e?.stack || "");
});
let pass = 0, fail = 0;
const failures = [];
async function test(name, fn) {
  _internal._resetCacheForTest();
  mock.chatCalls = 0; // 每个用例从第 1 次补全请求开始计数
  try {
    await fn();
    pass++;
    console.log("PASS  " + name);
  } catch (e) {
    fail++;
    failures.push({ name, error: e?.message || String(e) });
    console.log("FAIL  " + name + " -> " + (e?.message || e));
  }
}
function assert(cond, msg) { if (!cond) throw new Error(msg || "断言失败"); }
function assertEq(a, b, msg) { if (a !== b) throw new Error(`${msg || "assertEq"}: 期望 ${JSON.stringify(b)}，实际 ${JSON.stringify(a)}`); }
const sleepReal = (ms) => new Promise((r) => setTimeout(r, ms));
async function tick(n = 5) { for (let i = 0; i < n; i++) await Promise.resolve(); }
async function waitFor(fn, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { if (fn()) return; } catch {}
    await sleepReal(5);
  }
  throw new Error("waitFor 超时");
}

function makeJwt(sub = "testuser") {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return b64({ alg: "none", typ: "JWT" }) + "." + b64({ sub, exp: Math.floor(Date.now() / 1000) + 86400 }) + ".sig";
}
const JWT = makeJwt();

function jsonRes(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } });
}
function sseRes(text, status = 200) {
  return new Response(text, { status, headers: { "content-type": "text/event-stream", "cache-control": "no-cache" } });
}
// 可控 SSE 流：测试可随时 push 帧 / 关闭 / 中止，模拟长流与卡死。
let __ctrlSeq = 0;
function controlledSse() {
  const ac = new AbortController();
  const state = { chunks: [], waiters: [] };
  const id = ++__ctrlSeq;
  const stream = new ReadableStream({
    async pull(controller) {
      console.log(`CTRL#${id} pull enter`);
      if (ac.signal.aborted) { console.log(`CTRL#${id} pull error(aborted)`); try { controller.error(new Error("aborted")); } catch {} return; }
      if (state.chunks.length) { controller.enqueue(new TextEncoder().encode(state.chunks.shift())); return; }
      await new Promise((res) => { if (ac.signal.aborted) return res(); state.waiters.push(res); });
      if (ac.signal.aborted) { console.log(`CTRL#${id} pull error(aborted after wait)`); try { controller.error(new Error("aborted")); } catch {} return; }
      if (state.chunks.length) { controller.enqueue(new TextEncoder().encode(state.chunks.shift())); return; }
      console.log(`CTRL#${id} pull close`);
      try { controller.close(); } catch {}
    },
    cancel() { console.log(`CTRL#${id} cancel`); try { ac.abort(); } catch {} },
  });
  return {
    stream,
    ac,
    push(s) { state.chunks.push(s); const w = state.waiters.shift(); if (w) w(); },
    close() { const w = state.waiters.shift(); if (w) w(); },
    abort() { try { ac.abort(); } catch {} for (const w of state.waiters.splice(0)) w(); },
  };
}

class MockUpstream {
  constructor() { this.chatCalls = 0; this.chatHandler = null; }
  setChatHandler(fn) { this.chatHandler = fn; }
  async fetch(url, init) {
    const u = new URL(url);
    if (u.pathname === "/v1/chat/completions") {
      this.chatCalls += 1;
      return this.chatHandler(init, this.chatCalls);
    }
    if (u.pathname === "/ads/next") return jsonRes({ ad_id: "ad1", click_token: "tok_123", imp_url: "" });
    if (u.pathname === "/ads/impression") return jsonRes({ ok: true });
    if (u.pathname === "/client-version") return jsonRes({ latest: "0.6.45", min: "0.6.0", models: [] });
    if (u.pathname === "/me") return jsonRes({ remaining_credits_today: 100, daily_credits_cap: 200 });
    throw new Error("mock 未预期的 URL: " + url);
  }
}

function fullSse(text, id = "chatcmpl-t") {
  const usage = { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 };
  return "data: " + JSON.stringify({ id, object: "chat.completion.chunk", created: 1, model: "particle", choices: [{ index: 0, delta: { content: text }, finish_reason: null }] }) + "\n\n"
    + "data: " + JSON.stringify({ id, object: "chat.completion.chunk", created: 1, model: "particle", choices: [], usage }) + "\n\n"
    + "data: [DONE]\n\n";
}

// ── 挂载插件 ──────────────────────────────────────────────────────────────────
const mock = new MockUpstream();
_internal._setFetchForTest(mock.fetch.bind(mock));
_internal._setSleepForTest(() => Promise.resolve()); // 插件内部 sleep 全部瞬时化

const plugin = FreePiPlugin();
const loader = await plugin.auth.loader(async () => ({ access: JWT }));
const doFetch = loader.fetch;

function chatRequest({ stream = true, signal } = {}) {
  return doFetch(`${BASE}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "particle", messages: [{ role: "user", content: "请介绍一下你自己" }], stream }),
    signal,
  });
}

// ── 测试用例 ──────────────────────────────────────────────────────────────────

// 1. 队列释放-EOF：流结束后槽位释放，后续请求不被排队超时拒绝
await test("队列释放-EOF：流正常结束后槽位释放，后续请求立即成功", async () => {
  mock.setChatHandler(async (init, n) => sseRes(fullSse("回复内容" + n)));
  const r1 = await chatRequest();
  assertEq(r1.status, 200, "第一次请求");
  const t1 = await r1.text();
  assert(t1.includes("data:"), "应包含 SSE 数据帧");
  const r2 = await chatRequest();
  assertEq(r2.status, 200, "EOF 后第二次请求不应被排队超时拒绝");
  await r2.text();
});

// 2. 队列释放-上游错误：流中途出错后槽位释放
await test("队列释放-上游错误：流中途出错后槽位释放", async () => {
  let ctrl1 = null;
  mock.setChatHandler(async (init, n) => {
    if (n === 1) {
      ctrl1 = controlledSse();
      init.signal.addEventListener("abort", () => ctrl1.abort(), { once: true });
      return new Response(ctrl1.stream, { status: 200, headers: { "content-type": "text/event-stream" } });
    }
    return sseRes(fullSse("第二次"));
  });
  const r1 = await chatRequest();
  assertEq(r1.status, 200, "第一次请求应建立流");
  // 先给一帧带 usage 的数据让 sniff 放行，再让上游流出错
  ctrl1.push("data: " + JSON.stringify({ id: "c1", choices: [], usage: { completion_tokens: 3, total_tokens: 6 } }) + "\n\n");
  await tick(10);
  ctrl1.abort();
  let err = null;
  try { await r1.text(); } catch (e) { err = e; }
  assert(err, "上游流出错后读取应报错");
  const r2 = await chatRequest();
  assertEq(r2.status, 200, "上游错误后槽位应释放，第二次请求成功");
  await r2.text();
});

// 3. 取消路径：abort 后上游中止、返回 499、槽位释放
await test("取消路径：abort 后上游中止、返回 499、槽位释放", async () => {
  let ctrl1 = null, upstreamAborted = false;
  mock.setChatHandler(async (init, n) => {
    if (n === 1) {
      ctrl1 = controlledSse();
      init.signal.addEventListener("abort", () => { upstreamAborted = true; ctrl1.abort(); }, { once: true });
      return new Response(ctrl1.stream, { status: 200, headers: { "content-type": "text/event-stream" } });
    }
    return sseRes(fullSse("第二次"));
  });
  const ac = new AbortController();
  const r1p = chatRequest({ signal: ac.signal });
  await waitFor(() => mock.chatCalls >= 1);
  ac.abort();
  const r1 = await r1p;
  assertEq(r1.status, 499, "取消应返回 499");
  assert(upstreamAborted, "上游请求应被中止");
  const r2 = await chatRequest();
  assertEq(r2.status, 200, "取消后槽位应释放");
  await r2.text();
});

// 4. 排队等待期取消：等待中的请求 abort 立即返回 499，槽位链正常释放
await test("取消路径-排队等待期：等待中的请求 abort 立即返回 499", async () => {
  let ctrl1 = null;
  mock.setChatHandler(async (init, n) => {
    if (n === 1) {
      ctrl1 = controlledSse();
      init.signal.addEventListener("abort", () => ctrl1.abort(), { once: true });
      return new Response(ctrl1.stream, { status: 200, headers: { "content-type": "text/event-stream" } });
    }
    return sseRes(fullSse("后续"));
  });
  const r1p = chatRequest();
  await waitFor(() => mock.chatCalls >= 1);
  const ac2 = new AbortController();
  const r2p = chatRequest({ signal: ac2.signal });
  await sleepReal(60); // 让 r2 进入排队等待
  ac2.abort();
  const r2 = await r2p;
  assertEq(r2.status, 499, "排队等待期取消应返回 499");
  // 结束作业 1，链上槽位依次释放
  ctrl1.push("data: " + JSON.stringify({ id: "c1", choices: [], usage: { completion_tokens: 2, total_tokens: 4 } }) + "\n\ndata: [DONE]\n\n");
  await tick(10);
  ctrl1.close();
  const r1 = await r1p;
  assertEq(r1.status, 200, "作业 1 应正常结束");
  await r1.text();
  const r3 = await chatRequest();
  assertEq(r3.status, 200, "取消排队请求后槽位链应正常释放");
  await r3.text();
});

// 5. 队列释放-排队超时：长作业下排队请求得 429 queue_busy，作业结束后槽位释放
await test("队列释放-排队超时：长作业下排队请求得 429，作业结束后槽位释放", async () => {
  let ctrl1 = null;
  mock.setChatHandler(async (init, n) => {
    if (n === 1) {
      ctrl1 = controlledSse();
      init.signal.addEventListener("abort", () => ctrl1.abort(), { once: true });
      return new Response(ctrl1.stream, { status: 200, headers: { "content-type": "text/event-stream" } });
    }
    return sseRes(fullSse("后续"));
  });
  const r1p = chatRequest();
  await waitFor(() => mock.chatCalls >= 1);
  const r2 = await chatRequest();
  assertEq(r2.status, 429, "排队超时应返回 429");
  const t2 = await r2.text();
  assert(t2.includes("queue_busy"), "应为 queue_busy 错误");
  // 结束作业 1，槽位释放
  ctrl1.push("data: " + JSON.stringify({ id: "c1", choices: [], usage: { completion_tokens: 2, total_tokens: 4 } }) + "\n\ndata: [DONE]\n\n");
  await tick(10);
  ctrl1.close();
  const r1 = await r1p;
  assertEq(r1.status, 200, "作业 1 应正常结束");
  await r1.text();
  const r3 = await chatRequest();
  assertEq(r3.status, 200, "作业结束后槽位应释放");
  await r3.text();
});

// 6. 队列释放-短回复短路：canned notice 判为 upstream_short_circuit 且槽位释放
await test("短回复短路：canned notice 判为 upstream_short_circuit 且槽位释放", async () => {
  mock.setChatHandler(async (init, n) => {
    if (n === 1) {
      return sseRes("data: " + JSON.stringify({ id: "notice-1", choices: [{ index: 0, delta: { content: "您的免费额度已用完，请稍后再试" } }] }) + "\n\ndata: [DONE]\n\n");
    }
    return sseRes(fullSse("正常回复"));
  });
  const r1 = await chatRequest();
  assertEq(r1.status, 429, "canned notice 应判为 429");
  const t1 = await r1.text();
  assert(t1.includes("upstream_short_circuit"), "应标记 upstream_short_circuit");
  const r2 = await chatRequest();
  assertEq(r2.status, 200, "短路后槽位应释放");
  await r2.text();
});

// 7. 瞬时 429 重试：普通 rate_limit 非配额 429 内部重试后成功
await test("429 重试：非配额瞬时 429 内部重试后成功", async () => {
  mock.setChatHandler(async (init, n) => {
    if (n === 1) return jsonRes({ code: "rate_limited", message: "slow down, please retry", retry_after_seconds: 1 }, 429, { "retry-after": "1" });
    return sseRes(fullSse("重试成功"));
  });
  const r = await chatRequest();
  assertEq(r.status, 200, "瞬时 429 应内部重试后返回 200");
  assertEq(mock.chatCalls, 2, "应发生一次重试（共 2 次补全请求）");
  await r.text();
});

// 8. 并发上限 429 重试：one request at a time 触发内部重试
await test("429 重试：并发上限 one-request-at-a-time 内部重试后成功", async () => {
  mock.setChatHandler(async (init, n) => {
    if (n === 1) return jsonRes({ code: "concurrent", message: "one request at a time" }, 429, { "retry-after": "1" });
    return sseRes(fullSse("并发重试成功"));
  });
  const r = await chatRequest();
  assertEq(r.status, 200, "并发上限 429 应内部重试后返回 200");
  assertEq(mock.chatCalls, 2, "应发生一次重试（共 2 次补全请求）");
  await r.text();
});

// 9. 非 SSE 回退：流式请求收到 JSON 补全时合成 SSE
await test("非 SSE 回退：流式请求收到 JSON 补全时合成 SSE 事件流", async () => {
  mock.setChatHandler(async (init, n) => jsonRes({
    id: "chatcmpl-json", object: "chat.completion", created: 1, model: "particle",
    choices: [{ index: 0, message: { role: "assistant", content: "JSON 回复" }, finish_reason: "stop" }],
    usage: { prompt_tokens: 8, completion_tokens: 4, total_tokens: 12 },
  }));
  const r = await chatRequest({ stream: true });
  assertEq(r.status, 200, "JSON 补全应正常返回");
  const ct = r.headers.get("content-type") || "";
  assert(ct.includes("text/event-stream"), "应回退为 text/event-stream，实际 " + ct);
  const t = await r.text();
  assert(t.includes("data:") && t.includes("[DONE]"), "应包含 SSE 帧与 [DONE]");
});

// 10. 空响应体：2xx 无 body 返回 502 明确错误
await test("空响应体：2xx 无 body 返回 502 明确错误", async () => {
  mock.setChatHandler(async (init, n) => new Response(null, { status: 200 }));
  const r = await chatRequest();
  assertEq(r.status, 502, "空 body 应返回 502");
  const t = await r.text();
  assert(t.includes("empty_body"), "应标记 empty_body");
});

// 11. 响应头超时：FREEPI_HEADER_TIMEOUT_MS 到期返回 504 而非 499
await test("响应头超时：FREEPI_HEADER_TIMEOUT_MS 到期返回 504 而非 499", async () => {
  mock.setChatHandler(async (init) => new Promise((_, rej) => {
    init.signal.addEventListener("abort", () => rej(Object.assign(new Error("aborted"), { name: "AbortError" })), { once: true });
  }));
  const r = await chatRequest();
  assertEq(r.status, 504, "响应头超时应返回 504");
  const t = await r.text();
  assert(t.includes("header_timeout"), "应标记 header_timeout");
});

// 12. 畸形 SSE：非 JSON 数据帧原样透传不崩
await test("畸形 SSE：非 JSON 数据帧原样透传不崩", async () => {
  mock.setChatHandler(async (init, n) => sseRes("data: {not valid json\n\ndata: [DONE]\n\n"));
  const r = await chatRequest();
  assertEq(r.status, 200, "畸形 SSE 不应导致 5xx");
  const t = await r.text();
  assert(t.includes("data: {not valid json"), "非 JSON 帧应透传");
});

// ── 汇总 ──────────────────────────────────────────────────────────────────────
console.log("");
console.log(`自测结果：通过 ${pass} / 总数 ${pass + fail}`);
if (fail > 0) {
  console.log("失败明细：");
  for (const f of failures) console.log("  - " + f.name + ": " + f.error);
  process.exit(1);
}
console.log("全部通过");
process.exit(0);
