// magpie-plugin-freepi —— FreePi（api.freepi.ai）自研 Magpie 1.x 供应商插件
//
// 协议要点（参考公开客户端协议整理，纯 Node 内置模块，零第三方依赖）：
//   1. 上游基址：https://api.freepi.ai，补全接口为 OpenAI 兼容的 POST /v1/chat/completions（原生透传 SSE 与工具调用）。
//   2. 请求头：authorization: Bearer <JWT>、x-session-id（每账号固定隔离的 UUID）、x-client-version（动态取 /client-version 的 latest/min，须 >= min 强制版本）。
//   3. 广告横幅曝光门控：免费补全前拉取 GET /ads/next?slot=banner（带 x-turn-id / x-ad-trigger 等），
//      把 click_token 作为 x-freepi-ad-token 附在本次补全请求头上，并异步上报 POST /ads/impression（+ 可选 imp_url）。
//      若补全遇到 403 code=ads_required，重新拉取并上报广告后重试一次。
//   4. 登录：GitHub 设备码（先 /auth/consent 再轮询 /auth/token）与浏览器 Connect（/auth/connect/start + 确认码 + /auth/connect/poll），
//      均自开独立 Google Chrome（绝不回退 Edge）；另有粘贴 JWT 与读取本机 ~/.free-pi/agent/credentials.json 导入。
//   5. JWT 寿命约 90 天，上游无 refresh token 端点：不挂假 refresh，401 / exp 到期标 signIn:"expired" 引导重新登录；绝不挂假 checkin。

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes, randomUUID, createHash } from "node:crypto";
import { launchChromeWindow, findChromeExe } from "./chrome-login.mjs";

const PROVIDER_ID = "freepi";
const BASE_URL = (process.env.FREEPI_BASE_URL || "https://api.freepi.ai").replace(/\/+$/, "");
const CONSENT_VERSION = "4";
const DEFAULT_CLIENT_VERSION = "0.6.45";
const JWT_DEFAULT_TTL_MS = 90 * 24 * 60 * 60_000;
const AUTH_SKEW_MS = 60_000;
const CATALOG_TTL_MS = 10 * 60_000;

// 已知模型上下文窗口参考表（目录未声明 context_window 时使用保守值）
const CONTEXT_FALLBACK = {
  particle: 0,
  "deepseek-v4-flash": 0,
  "deepseek-v4-pro": 0,
  "deepseek-v4.1-flash": 0,
  "glm-5.3-flash": 0,
  fusion: 0,
  "savant-1.4": 262_144,
};
const SEED_MODELS = [
  { id: "particle", name: "Particle-1", context_window: 0, free: true, reasoning: true },
  { id: "deepseek-v4.1-flash", name: "DeepSeek V4.1 Flash", context_window: 0, free: true, reasoning: true },
  { id: "glm-5.3-flash", name: "GLM 5.3 Flash", context_window: 262_144, free: false },
];
const CONTEXT_OVERFLOW_CODES = new Set(["context_too_long", "context_too_long_for_fallback", "context_ceiling"]);
const LIMIT_RETRY_FALLBACK = {
  hourly_ceiling: 900,
  daily_cap: 1800,
  queue_wait: 30,
  rolling_cap: 60,
  premium_allowance: 60,
  model_at_capacity: 120,
};

function dataDir() {
  const dir = process.env.FREEPI_DATA_DIR || "D:/MagpieData/freepi";
  try { fs.mkdirSync(dir, { recursive: true }); } catch {}
  return dir;
}
const realSleep = (ms) => new Promise((r) => setTimeout(r, ms));
let sleep = realSleep;

let fetchImpl = (...args) => globalThis.fetch(...args);
let browserRunnerForTest = null;

// ── JWT 解析与有效期 ─────────────────────────────────────────────────────────
function bareJwt(v) {
  let s = String(v ?? "").trim();
  for (let i = 0; i < 3 && /^bearer\s+/i.test(s); i++) s = s.replace(/^bearer\s+/i, "").trim();
  return /^bearer$/i.test(s) ? "" : s;
}
function jwtPayload(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) return {};
  try {
    return JSON.parse(Buffer.from(parts[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")) || {};
  } catch { return {}; }
}
function jwtExpiresAtMs(token, fallbackExpires) {
  const exp = jwtPayload(token).exp;
  if (typeof exp === "number" && Number.isFinite(exp) && exp > 0) return exp * 1000;
  return typeof fallbackExpires === "number" && fallbackExpires > 0 ? fallbackExpires : Date.now() + JWT_DEFAULT_TTL_MS;
}
function jwtSub(token) {
  const sub = jwtPayload(token).sub;
  return typeof sub === "string" && sub ? sub : "";
}
function tokenFromAuth(a) {
  if (!a) return "";
  if (typeof a.access === "string" && a.access.trim()) return bareJwt(a.access);
  if (typeof a.key === "string" && a.key.trim()) return bareJwt(a.key);
  return "";
}
// 为每个账号（按 JWT sub / token 哈希隔离）生成持久稳定的会话 UUID，绝不跨账号共用
function stableUuidFor(seed) {
  const h = createHash("sha256").update("freepi-session-v1:" + seed).digest();
  h[6] = (h[6] & 0x0f) | 0x40;
  h[8] = (h[8] & 0x3f) | 0x80;
  const hex = h.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
function wireSessionFor(token) {
  const seed = jwtSub(token) || createHash("sha256").update(token || "anon").digest("hex");
  return stableUuidFor(seed);
}

function localeInfo() {
  try {
    const { timeZone, locale } = Intl.DateTimeFormat().resolvedOptions();
    return { ...(timeZone ? { timezone: timeZone } : {}), ...(locale ? { locale } : {}) };
  } catch { return {}; }
}
function localeHeaders() {
  const { timezone, locale } = localeInfo();
  return {
    ...(timezone ? { "x-client-timezone": timezone } : {}),
    ...(locale ? { "x-client-locale": locale } : {}),
  };
}
function auxHeaders() {
  return { accept: "*/*", "accept-language": "*", "sec-fetch-mode": "cors", "user-agent": "node" };
}

// ── 客户端版本与动态模型目录 ─────────────────────────────────────────────────
let catalogCache = { at: 0, body: null, promise: null };
let effectiveClientVersion = DEFAULT_CLIENT_VERSION;

function applyCatalogVersion(body) {
  // x-client-version 必须 >= 上游 min 强制门控；优先对齐 latest，其次 min
  const v = String(body?.latest || body?.min || "").trim();
  if (/^\d+\.\d+\.\d+/.test(v)) effectiveClientVersion = v;
}

async function getCatalog(force = false) {
  if (!force && catalogCache.body && Date.now() - catalogCache.at < CATALOG_TTL_MS) return catalogCache.body;
  if (catalogCache.promise) return catalogCache.promise;
  catalogCache.promise = (async () => {
    try {
      const res = await fetchImpl(`${BASE_URL}/client-version`, {
        headers: { ...auxHeaders(), "x-freepi-cost-exp": "1" },
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      if (body && typeof body === "object" && !Array.isArray(body)) {
        catalogCache = { at: Date.now(), body, promise: null };
        applyCatalogVersion(body);
        try { fs.writeFileSync(path.join(dataDir(), "catalog-cache.json"), JSON.stringify(body)); } catch {}
        return body;
      }
      throw new Error("目录格式异常");
    } catch (e) {
      // 网络失败回落磁盘缓存，但保留已知的最低版本号
      if (catalogCache.body) return catalogCache.body;
      try {
        const disk = JSON.parse(fs.readFileSync(path.join(dataDir(), "catalog-cache.json"), "utf8"));
        applyCatalogVersion(disk);
        return disk;
      } catch {}
      return null;
    } finally {
      catalogCache.promise = null;
    }
  })();
  return catalogCache.promise;
}

function contextWindowOf(item) {
  const id = item.id || "";
  const declared = Number(item.context_window || item.contextWindow || item.limit?.context || 0);
  if (declared > 0) return declared;
  return CONTEXT_FALLBACK[id] || CONTEXT_FALLBACK[id.split("/").pop()] || 0;
}
function toProviderModel(item) {
  const id = item.id;
  const label = String(item.display_name || item.name || id);
  const ctx = contextWindowOf(item);
  const maxOut = Number(item.max_output_tokens || item.maxTokens || item.limit?.output) || 0;
  const vision = item.vision !== false && item.modalities?.input !== undefined ? item.modalities.input.includes("image") : item.vision !== false;
  const reasoning = item.reasoning !== undefined ? Boolean(item.reasoning) : true;
  const isPremium = item.access === "premium_only" || (item.tier === "premium" && item.free !== true);
  const isFree = item.free === true || item.access === "free_unlimited";
  const usageX = typeof item.usage_x === "string" || typeof item.usage_x === "number" ? Number(item.usage_x) : NaN;
  return {
    id,
    name: label,
    family: item.family || "freepi",
    api: { id, url: BASE_URL, npm: "@ai-sdk/openai-compatible" },
    status: item.unavailable ? "deprecated" : "active",
    headers: {},
    options: {},
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    limit: { context: ctx, output: maxOut },
    ...(isFree ? { free: true } : {}),
    ...(!isFree && Number.isFinite(usageX) && usageX > 0 ? { rate: usageX } : {}),
    attachment: vision,
    tool_call: item.tool_call !== false,
    reasoning,
    modalities: { input: vision ? ["text", "image"] : ["text"], output: ["text"] },
    capabilities: {
      temperature: item.temperature !== false,
      reasoning,
      attachment: vision,
      toolcall: item.tool_call !== false,
      input: { text: true, image: vision },
      output: { text: true },
      interleaved: false,
    },
    tag: isPremium ? "需付费" : undefined,
    release_date: item.release_date || "",
    variants: {},
  };
}
function catalogModelsToMap(catalog) {
  const list = (Array.isArray(catalog?.models) ? catalog.models : []).filter((m) => m && typeof m.id === "string" && m.id && !m.unavailable);
  const chosen = list.length ? list : SEED_MODELS;
  const out = {};
  for (const m of chosen) {
    const model = toProviderModel(m);
    out[model.id] = model;
  }
  if (catalog?.default_model && !out[catalog.default_model]) {
    out[catalog.default_model] = toProviderModel({ id: catalog.default_model, name: catalog.default_model });
  }
  return out;
}

// ── 广告横幅拉取与曝光上报（补全前必做）──────────────────────────────────────
const impressionDone = new Set();
let adPullCount = 0;
let lastMeIssuedAt = 0;
// per-JWT 串行互斥队列（键为 sha256(jwt)，不同账号互不阻塞）：
// 同一账号的「拉广告 → 上报曝光 → 发补全」必须串行，否则 5 个并发对话会互相抢 click_token /
// 冲掉上游广告会话状态导致批量 403 ads_required。
const adCycleQueues = new Map(); // keyHash -> tail Promise
// FreePi upstream enforces ONE in-flight completion per account ("one request at a time").
// Jobs run sequentially on an internal worker chain: upstream response body is pumped through a bounded queue
// so the client receives its stream immediately (never deadlocks on parallel Promise.all consumers), while
// the next upstream request only starts after the previous upstream stream has fully finished + >=1.5s gap.
const upstreamJobsV105 = new Map(); // keyHash -> tail Promise
// FreePi's edge can answer HTTP 200 with a canned notice instead of a model reply (measured on Claude Code:
// two turns ended after ~2 s with ~125 tokens and byte-identical down_bytes, with no tool call). A real reply
// carries usage (include_usage is requested). Treat a usage-less short notice as a retryable rate limit so the
// gateway routes on instead of telling the agent "turn finished".
function isFreepiShortCircuit(raw, expectStream) {
  let usage = false, tool = false, think = false, text = "", hasId = false;
  const blocks = expectStream ? String(raw || "").split(/\r?\n\r?\n/) : [String(raw || "")];
  for (const blk of blocks) {
    const lines = blk.split(/\r?\n/).filter((l) => l.startsWith("data:"));
    const datas = lines.length ? lines.map((l) => l.slice(5).trim()) : [blk.trim()];
    for (const d of datas) {
      if (!d || d === "[DONE]") continue;
      let j; try { j = JSON.parse(d); } catch { continue; }
      if (j.id) hasId = true;
      if (j.usage && (Number(j.usage.completion_tokens) > 0 || Number(j.usage.total_tokens) > 0)) usage = true;
      for (const ch of (Array.isArray(j.choices) ? j.choices : [])) {
        const m = ch.delta || ch.message || {};
        if (Array.isArray(m.tool_calls) && m.tool_calls.length) tool = true;
        if (m.reasoning_content || m.reasoning) think = true;
        if (typeof m.content === "string") text += m.content;
      }
    }
  }
  // 非流式回退路径加 id 门控：真实补全必带 chatcmpl id，可避免上游偶发省略 usage 的
  // 真实短回复被误判为 canned notice；流式路径维持线上实测过的原判定（notice 无 usage）。
  return !usage && !tool && !think && text.trim().length > 0 && text.length < 2000 && (expectStream || !hasId);
}

// 1.0.14: bounded queue wait — a new request never sits invisibly behind another stream.
// Env overrides exist for offline tests.
function envMs(name, dflt) {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= 0 ? n : dflt;
}
// 带超时的响应体文本读取：超时取消 body，避免上游错误响应挂起 body 时把串行槽位永久占住。
async function readBodyText(res, timeoutMs) {
  if (!res || typeof res !== "object" || !res.body) return "";
  const t = setTimeout(() => { try { res.body?.cancel?.(); } catch {} }, timeoutMs);
  try {
    return await res.text();
  } catch {
    return "";
  } finally {
    clearTimeout(t);
  }
}
function runSerialUpstreamV105(jwt, jobFn, waitMaxMs = envMs("FREEPI_QUEUE_WAIT_MAX_MS", 8000)) {
  const k = createHash("sha256").update(String(jwt)).digest("hex");
  const prev = upstreamJobsV105.get(k) || Promise.resolve();
  let releaseSlot;
  const slot = new Promise(r => { releaseSlot = r; });
  upstreamJobsV105.set(k, slot);
  slot.then(() => { if (upstreamJobsV105.get(k) === slot) upstreamJobsV105.delete(k); }).catch(() => {});

  let skipped = false;
  let started = false;
  const runJob = async () => {
    if (skipped) { try { releaseSlot(); } catch {} return { __queueTimeout: true }; }
    started = true;
    let jobDoneResolve;
    const jobDone = new Promise(r => { jobDoneResolve = r; });
    const holdMs = Math.max(1000, envMs("FREEPI_QUEUE_HOLD_MAX_MS", 180_000));
    // 看门狗：只在“无进展”时强制释放槽位。健康长流（持续有 pull/读）不会在 180s 被误杀，
    // 而客户端弃流（既不读也不取消）的卡死作业会被中止上游并释放槽位，后续请求不再全卡。
    const holdCtrl = new AbortController();
    let lastAlive = 0;
    let alive = false;
    const markAlive = () => { lastAlive = Date.now(); alive = true; };
    let holdTimer = null;
    const stopHold = () => { if (holdTimer) { clearInterval(holdTimer); holdTimer = null; } };
    const fireHold = () => {
      stopHold();
      try { holdCtrl.abort(); } catch {}
      try { releaseSlot(); } catch {}
    };
    holdTimer = setInterval(() => {
      if (alive && Date.now() - lastAlive < holdMs) return;
      fireHold();
    }, 10_000);
    holdTimer.unref?.();
    markAlive(); // 作业已启动，进入 fetch/sniff 阶段也算有进展
    jobDone.then(() => { stopHold(); try { releaseSlot(); } catch {} });
    const doneNow = () => {
      stopHold();
      try { jobDoneResolve(); } catch {}
      try { releaseSlot(); } catch {}
    };
    try {
      const r = await jobFn(jobDoneResolve, doneNow, holdCtrl.signal, markAlive);
      if (!r || r.__holdSlot !== true) doneNow();
      return r;
    } catch (e) {
      doneNow();
      throw e;
    }
  };
  const chain = prev.catch(() => {}).then(runJob);

  // Queue-wait timeout ONLY applies while waiting behind `prev` (not during our own job).
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = !(waitMaxMs > 0) ? null : setTimeout(() => {
      if (settled || started) return;
      settled = true;
      skipped = true;
      // queue-wait timer is local; slot stays owned by chain (released when runJob runs or sees skipped)
      resolve({ __queueTimeout: true });
    }, waitMaxMs);
    chain.then(
      (r) => { if (settled) return; settled = true; if (timer) clearTimeout(timer); resolve(r); },
      (e) => { if (settled) return; settled = true; if (timer) clearTimeout(timer); reject(e); },
    );
  });
}

function withAdCycleMutex(jwt, fn) {
  const k = createHash("sha256").update(String(jwt)).digest("hex");
  const prev = adCycleQueues.get(k) || Promise.resolve();
  const run = prev.catch(() => {}).then(fn);
  const tail = run.catch(() => {}).finally(() => {
    if (adCycleQueues.get(k) === tail) adCycleQueues.delete(k);
  });
  adCycleQueues.set(k, tail);
  return run;
}

async function reportImpression(jwt, sessionId, ad) {
  const clickToken = ad.click_token;
  if (!clickToken) return;
  const dedupKey = `${ad.ad_id || ""}:${clickToken.slice(-16)}`;
  if (impressionDone.has(dedupKey)) return;
  impressionDone.add(dedupKey);
  if (impressionDone.size > 500) impressionDone.clear();
  try {
    await fetchImpl(`${BASE_URL}/ads/impression`, {
      method: "POST",
      headers: {
        ...auxHeaders(),
        authorization: `Bearer ${jwt}`,
        "content-type": "application/json",
        "x-session-id": sessionId,
      },
      body: JSON.stringify({ ad_id: ad.ad_id || "", click_token: clickToken, imp_fired: true }),
      signal: AbortSignal.timeout(5000),
    });
  } catch {}
  // 兼容官方 CLI / 旧版 Gravity 上报：若广告返回 imp_url，附带打一次曝光像素
  if (ad.imp_url) {
    try {
      await fetchImpl(ad.imp_url, {
        headers: { ...auxHeaders(), authorization: `Bearer ${jwt}` },
        signal: AbortSignal.timeout(3000),
      });
    } catch {}
  }
}

async function pullBannerAd(jwt, sessionId, signal) {
  const turnId = randomUUID();
  const trigger = adPullCount === 0 ? "launch" : "user_message";
  adPullCount += 1;
  try {
    const res = await fetchImpl(`${BASE_URL}/ads/next?slot=banner`, {
      headers: {
        ...auxHeaders(),
        authorization: `Bearer ${jwt}`,
        "content-type": "application/json",
        "x-session-id": sessionId,
        "x-client-version": effectiveClientVersion,
        "x-turn-id": turnId,
        "x-ad-trigger": trigger,
        "x-client-os": process.platform || "win32",
        "x-client-arch": process.arch || "x64",
        "x-ad-layout": "2",
        ...localeHeaders(),
      },
      signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(envMs("FREEPI_AD_TIMEOUT_MS", 2500))]) : AbortSignal.timeout(envMs("FREEPI_AD_TIMEOUT_MS", 2500)),
    });
    if (!res.ok || res.status === 204) return null;
    const ad = await res.json();
    if (!ad || typeof ad !== "object") return null;
    // 1.0.14: 曝光上报放后台，不再阻塞补全请求（原先最多等 400ms；上报本身仍有 5s+3s 超时）
    Promise.resolve().then(() => reportImpression(jwt, sessionId, ad)).catch(() => {});
    return { clickToken: typeof ad.click_token === "string" ? ad.click_token : "", adId: ad.ad_id || "", turnId };
  } catch {
    return null;
  }
}

// ── 额度信息 (/me) ──────────────────────────────────────────────────────────
function numOrNull(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function nextUtcMidnightIso() {
  const now = new Date();
  const next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0));
  return next.toISOString();
}

async function fetchMe(jwt) {
  const res = await fetchImpl(`${BASE_URL}/me`, {
    headers: {
      ...auxHeaders(),
      authorization: `Bearer ${jwt}`,
      "x-client-version": effectiveClientVersion,
      "x-freepi-features": "choice-prompts",
    },
    signal: AbortSignal.timeout(8000),
  });
  const text = await res.text();
  if (res.status === 401) {
    const err = new Error("FreePi JWT 无效或已过期，请重新登录");
    err.signIn = "expired";
    throw err;
  }
  if (!res.ok) {
    const err = new Error(`FreePi /me 返回 HTTP ${res.status}：${text.slice(0, 120)}`);
    err.signIn = "kept";
    throw err;
  }
  try { return JSON.parse(text); } catch { return {}; }
}

function meToUsage(me, token, renewed = false) {
  const remainingUsd = numOrNull(me.remaining_usd_today);
  const remainingCredits = numOrNull(me.remaining_credits_today);
  const bonusCredits = numOrNull(me.bonus_credits) ?? 0;
  const walletCredits = (numOrNull(me.bonus_wallet_credits) ?? 0) + (numOrNull(me.regular_wallet_credits) ?? 0) + (numOrNull(me.bonus_credits) ?? 0);
  const premiumCredits =
    (numOrNull(me.premium_credits) ?? 0) +
    (numOrNull(me.premium_bought_credits) ?? 0) +
    (numOrNull(me.premium_gifted_credits) ?? 0);
  const resetsAt = nextUtcMidnightIso();

  const windows = [];
  // 每日免费额度窗口：有 cap 时 amount=已用数量、limit=总量、used=已用百分比（0~100），进度条与数字完全一致；
  // 无 cap 时作为纯文本钱包/状态行展示，绝不画条也不显示 0/limit 矛盾数字。
  const samePool = remainingUsd !== null && remainingCredits !== null && Math.abs(remainingUsd * 10000 - remainingCredits) < 2;
  if (remainingUsd !== null && !samePool) {
    const cap = numOrNull(me.daily_cap_usd) ?? numOrNull(me.daily_limit_usd) ?? numOrNull(me.allowance_usd_daily);
    if (cap && cap > 0) {
      const usedAmount = Math.max(0, Math.round((cap - remainingUsd) * 10000) / 10000);
      const pct = Math.max(0, Math.min(100, Math.round((usedAmount / cap) * 10000) / 100));
      windows.push({
        name: "每日免费额度",
        aside: true,
        used: pct,
        amount: usedAmount,
        limit: cap,
        unit: "美元",
        resetsAt,
        display: `今日已用 ${usedAmount.toFixed(3)} / 共 ${cap.toFixed(2)} 美元（剩余 ${remainingUsd.toFixed(3)} 美元）`,
      });
    } else {
      windows.push({
        name: "每日免费额度",
        balance: remainingUsd,
        unit: "美元",
        balanceText: `今日剩余 ${remainingUsd.toFixed(4)} 美元（每日自动刷新）`,
        aside: true,
        resetsAt,
        display: `今日剩余 ${remainingUsd.toFixed(4)} 美元（每日自动刷新）`,
      });
    }
  }
  if (remainingCredits !== null) {
    const cap = numOrNull(me.daily_credits_cap) ?? numOrNull(me.daily_cap) ?? numOrNull(me.credits_today_limit);
    if (cap && cap > 0) {
      const usedAmount = Math.max(0, cap - remainingCredits);
      const pct = Math.max(0, Math.min(100, Math.round((usedAmount / cap) * 10000) / 100));
      windows.push({
        name: "每日免费积分",
        aside: true,
        used: pct,
        amount: usedAmount,
        limit: cap,
        unit: "积分",
        resetsAt,
        display: `今日已用 ${usedAmount} / 共 ${cap} 积分（剩余 ${remainingCredits} 积分${samePool ? `，约 ${remainingUsd.toFixed(4)} 美元` : ""}）`,
      });
    } else {
      const extraUsd = samePool ? `（约 ${remainingUsd.toFixed(4)} 美元）` : "";
      windows.push({
        name: "每日免费积分",
        balance: remainingCredits,
        unit: "积分",
        balanceText: `今日剩余 ${remainingCredits} 积分${extraUsd}（每日自动刷新）`,
        aside: true,
        resetsAt,
        display: `今日剩余 ${remainingCredits} 积分${extraUsd}（每日自动刷新）`,
      });
    }
  }
  if (remainingUsd === null && remainingCredits === null) {
    windows.push({
      name: "每日额度说明",
      aside: true,
      display: `登录凭证有效期至 ${new Date(jwtExpiresAtMs(token)).toLocaleString("zh-CN")}；上游暂未返回今日剩余额度数值`,
    });
  }
  if (premiumCredits > 0 || walletCredits > 0 || bonusCredits > 0) {
    const totalExtra = premiumCredits + walletCredits;
    windows.push({
      name: "额外积分",
      balance: totalExtra,
      balanceText: `高级积分 ${premiumCredits} + 钱包积分 ${walletCredits}（共 ${totalExtra} 积分）`,
      aside: true,
    });
  }
  const sub = jwtSub(token);
  return {
    plan: "免费版（额度每日自动刷新，无需签到）",
    user: sub ? `GitHub 账号 ${sub.slice(0, 8)}` : "FreePi 用户",
    until: new Date(jwtExpiresAtMs(token)).toISOString(),
    renew: "off",
    signIn: renewed ? "renewed" : "kept",
    balance: remainingCredits !== null
      ? `今日剩余 ${remainingCredits} 积分${premiumCredits + walletCredits > 0 ? ` · 额外积分 ${premiumCredits + walletCredits}` : ""}`
      : remainingUsd !== null
        ? `今日剩余 ${remainingUsd.toFixed(3)} 美元`
        : "额度每日自动刷新",
    windows,
    actions: [{ id: "open_browser", label: "打开 FreePi 网页控制台" }],
  };
}

// ── 登录辅助 ────────────────────────────────────────────────────────────────
function oauthResultFromJwt(token, issuer = BASE_URL) {
  const exp = jwtExpiresAtMs(token);
  const sub = jwtSub(token);
  return {
    type: "success",
    access: token,
    refresh: "",
    expires: exp,
    accountId: sub ? `FreePi·${sub.slice(0, 8)}` : "FreePi",
    email: sub ? `FreePi·${sub.slice(0, 8)}` : "FreePi",
    ...(sub ? { uid: sub } : {}),
    metadata: { issuer, sub },
  };
}

async function postJson(pathName, body, extraHeaders = {}, timeoutMs = 15000) {
  const res = await fetchImpl(`${BASE_URL}${pathName}`, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "node", ...extraHeaders },
    body: JSON.stringify(body || {}),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, ok: res.ok, body: json || {}, text };
}
function failureMessage(r, fallback) {
  const b = r.body || {};
  return b.message || b.error?.message || b.error || `${fallback}（HTTP ${r.status}）`;
}

// 轮询 /auth/token：必须先提交 consent 成功后才调用；尊重 retry_after 与 slow_down
async function pollDeviceToken(session, intervalSec, expiresInSec, signal) {
  const sid = session.session_id;
  const pollSecret = session.poll_secret;
  let waitSec = Math.max(1, Number(intervalSec) || 5);
  const deadline = Date.now() + Math.min(15 * 60_000, Math.max(60, Number(expiresInSec) || 900) * 1000);
  let netFails = 0;
  while (Date.now() < deadline) {
    await sleep(Math.min(waitSec, 30) * 1000);
    if (Date.now() >= deadline) break;
    let r;
    try {
      const body = { session_id: sid, ...(pollSecret ? { poll_secret: pollSecret } : {}), ...deviceReport() };
      r = await postJson("/auth/token", body, {}, 30000);
    } catch (e) {
      if (signal?.aborted) throw new Error("登录已取消");
      netFails += 1;
      if (netFails >= 6) throw new Error("FreePi 登录轮询网络连续失败，请检查网络后重试");
      waitSec = Math.max(waitSec, 5);
      continue;
    }
    const b = r.body || {};
    if (r.status === 200 && typeof b.token === "string" && b.token) return b.token;
    if ((r.status === 403 && (b.code === "consent_required" || b.consent_required)) || b.code === "consent_required") {
      // 上游若因会话状态要求重提 consent，补提一次再继续
      await postJson("/auth/consent", { session_id: sid, consent_version: CONSENT_VERSION }).catch(() => {});
      waitSec = Math.max(waitSec, 5);
      continue;
    }
    if ((r.status === 403 || r.status === 400) && (b.code === "denied" || b.code === "access_denied")) {
      throw new Error("GitHub 授权被拒绝或取消（denied）");
    }
    if (r.status === 410 || b.message === "expired_token" || b.code === "expired") {
      throw new Error("GitHub 设备码已过期，请重新发起登录");
    }
    if (b.code === "account_ceiling") {
      throw new Error(failureMessage(r, "FreePi 账号关联数量已达上限"));
    }
    if (r.status === 429 || r.status >= 500) {
      netFails += 1;
      if (netFails >= 8) throw new Error(failureMessage(r, "FreePi 登录服务暂不可用"));
      waitSec = Math.max(waitSec, 5);
      continue;
    }
    if (r.status === 200 && (b.status === "pending" || b.code === "authorization_pending" || !b.code)) {
      netFails = 0;
      const retryAfter = Number(b.retry_after || 0);
      waitSec = retryAfter > 0 ? Math.min(Math.max(waitSec, retryAfter), 60) : Math.max(waitSec, 5);
      continue;
    }
    throw new Error(failureMessage(r, `FreePi 登录失败（code=${b.code ?? r.status}）`));
  }
  throw new Error("FreePi 设备码登录超时未完成");
}

// 轮询 /auth/connect/poll（浏览器 Connect 确认码流程）
async function pollConnectToken(session, signal) {
  let waitSec = Math.max(1, Number(session.interval) || 2);
  const deadline = Date.now() + Math.min(30 * 60_000, Number(session.expires_in || 1800) * 1000);
  while (Date.now() < deadline) {
    await sleep(Math.min(waitSec, 5) * 1000);
    if (Date.now() >= deadline) break;
    let r;
    try {
      r = await postJson(
        "/auth/connect/poll",
        { session_id: session.session_id, poll_secret: session.poll_secret, ...deviceReport() },
        {},
        Number(session.poll_timeout_ms) || 120_000,
      );
    } catch {
      await sleep(3000);
      continue;
    }
    const b = r.body || {};
    if (r.status === 200 && typeof b.token === "string" && b.token) return b.token;
    if (b.code === "denied" || b.code === "access_denied") throw new Error("浏览器授权已被拒绝");
    if (r.status === 410 || b.code === "expired") throw new Error("浏览器登录会话已过期，请重新发起");
    if (r.status === 429 || r.status >= 500) { await sleep(4000); continue; }
    if (r.status === 200 && (b.status === "pending" || !b.code || b.code === "authorization_pending")) {
      const ra = Number(b.retry_after || 0);
      if (ra > 0) waitSec = ra;
      continue;
    }
    throw new Error(failureMessage(r, `浏览器 Connect 登录失败（HTTP ${r.status}）`));
  }
  throw new Error("FreePi 浏览器登录超时未完成");
}
function deviceReport() {
  return localeInfo();
}

// 自开独立 Chrome 打开指定 URL，并跟踪关闭句柄（绝不调用系统默认浏览器 / Edge）
async function openIsolatedChrome(url, namespace) {
  if (browserRunnerForTest) return await browserRunnerForTest({ url, namespace });
  findChromeExe(); // 提前确认 Chrome 存在，缺失时抛清晰中文错
  return await launchChromeWindow({
    startUrl: url,
    namespace,
    rootDir: path.join(dataDir(), "chrome-tmp"),
  });
}

function githubDeviceMethod() {
  return {
    type: "oauth",
    label: "FreePi GitHub 设备码登录（独立 Chrome）",
    async authorize() {
      const start = await postJson("/auth/github/device", { poll_secret: true });
      if (!start.ok || !start.body?.session_id || !start.body?.user_code) {
        throw new Error(`启动 FreePi GitHub 设备流失败：${failureMessage(start, "无法获取设备码")}`);
      }
      const dev = start.body;
      const userCode = String(dev.user_code).trim();
      // 先提交 consent（上游要求记录同意书后才签发 token），失败时重试 2 次
      let consentOk = false;
      for (let i = 0; i < 3 && !consentOk; i++) {
        const c = await postJson("/auth/consent", { session_id: dev.session_id, consent_version: CONSENT_VERSION });
        consentOk = c.ok;
        if (!consentOk && i < 2) await sleep(1000);
      }
      if (!consentOk) throw new Error("FreePi 提交服务条款同意记录（/auth/consent）失败，请稍后重试");

      const baseUrl = dev.verification_uri || "https://github.com/login/device";
      const target = new URL(dev.verification_uri_complete || baseUrl);
      if (!target.searchParams.has("user_code")) target.searchParams.set("user_code", userCode);
      const verifyUrl = target.toString();

      // 立即自开独立 Chrome 打开设备验证页（带 user_code 预填），后台启动轮询
      const winPromise = openIsolatedChrome(verifyUrl, "freepi-device").catch(() => null);
      const tokenPromise = pollDeviceToken(dev, dev.interval || 5, dev.expires_in || 900);
      tokenPromise.catch(() => {});

      return {
        url: "",
        opened: true,
        method: "auto",
        instructions: `已自开独立 Google Chrome 窗口打开 GitHub 设备验证页。请确认页面中的代码 ${userCode}（若未自动填入，请手动输入该代码），登录 GitHub 并点击 Authorize/授权；完成后窗口会自动关闭。`,
        async callback() {
          let win = null;
          try {
            win = await winPromise;
            const jwt = await tokenPromise;
            return oauthResultFromJwt(jwt);
          } catch (e) {
            return { type: "failed", error: e?.message || String(e) };
          } finally {
            if (win && typeof win.close === "function") await win.close().catch(() => {});
          }
        },
      };
    },
  };
}

function browserConnectMethod() {
  return {
    type: "oauth",
    label: "FreePi 浏览器一键连接登录（独立 Chrome · 网页确认码）",
    async authorize() {
      await getCatalog(false).catch(() => null);
      const r = await postJson(
        "/auth/connect/start",
        { consent_version: CONSENT_VERSION, client: { os: process.platform || "win32", cli_version: effectiveClientVersion } },
        { "x-freepi-signin-exp": "1" },
      );
      if (!r.ok || !r.body?.connect_url || !r.body?.poll_secret) {
        throw new Error(`启动浏览器 Connect 登录失败：${failureMessage(r, "上游未返回 connect_url")}`);
      }
      const sess = r.body;
      const winPromise = openIsolatedChrome(sess.connect_url, "freepi-connect").catch(() => null);
      const tokenPromise = pollConnectToken(sess);
      tokenPromise.catch(() => {});
      const code = String(sess.confirm_code || "").trim();
      return {
        url: "",
        opened: true,
        method: "auto",
        instructions: `已自开独立 Google Chrome 窗口打开 FreePi 连接授权页（${sess.connect_url}）。请在页面核对确认码 ${code} 并点击批准连接（Approve），完成后窗口自动关闭。`,
        async callback() {
          let win = null;
          try {
            win = await winPromise;
            const jwt = await tokenPromise;
            return oauthResultFromJwt(jwt);
          } catch (e) {
            return { type: "failed", error: e?.message || String(e) };
          } finally {
            if (win && typeof win.close === "function") await win.close().catch(() => {});
          }
        },
      };
    },
  };
}

function pasteJwtMethod() {
  return {
    type: "oauth",
    label: "FreePi 粘贴 JWT Token 登录",
    prompts: [
      {
        type: "text",
        key: "jwt",
        message: "FreePi JWT（eyJ 开头的三段 token，可带 Bearer 前缀）",
        placeholder: "eyJhbGciOi...",
        validate: (v) => {
          const t = bareJwt(v);
          return t.split(".").length === 3 ? undefined : "请输入完整的 JWT（三段点分隔）";
        },
      },
    ],
    async authorize(inputs) {
      const jwt = bareJwt(inputs?.jwt);
      if (jwt.split(".").length !== 3) throw new Error("请输入有效的 JWT 字符串");
      const exp = jwtExpiresAtMs(jwt, 0);
      if (exp && exp <= Date.now() + AUTH_SKEW_MS) throw new Error("粘贴的 JWT 已过期，请重新获取");
      return {
        url: "",
        method: "auto",
        instructions: "正在校验粘贴的 FreePi JWT…",
        async callback() {
          try {
            const me = await fetchMe(jwt);
            void me;
            return oauthResultFromJwt(jwt);
          } catch (e) {
            if (e?.signIn === "expired") return { type: "failed", error: e.message };
            // 网络抖动不阻塞落槽，后续使用时再校验
            return oauthResultFromJwt(jwt);
          }
        },
      };
    },
  };
}

function cliCredentialsMethod() {
  return {
    type: "oauth",
    label: "读取本机 FreePi 官方 CLI 登录凭证（~/.free-pi/agent/credentials.json）",
    async authorize() {
      const file = path.join(os.homedir(), ".free-pi", "agent", "credentials.json");
      return {
        url: "",
        method: "auto",
        instructions: `正在读取官方 CLI 凭证文件：${file}`,
        async callback() {
          try {
            const data = JSON.parse(fs.readFileSync(file, "utf8"));
            const jwt = bareJwt(data?.token);
            if (!jwt) return { type: "failed", error: `文件 ${file} 中未找到 token 字段` };
            const issuer = String(data?.issuer || "").replace(/\/+$/, "");
            if (issuer && new URL(issuer).origin !== new URL(BASE_URL).origin) {
              return { type: "failed", error: `本机 CLI 凭证签发自其他服务器（${issuer}），与 ${BASE_URL} 不匹配` };
            }
            if (jwtExpiresAtMs(jwt, 0) <= Date.now() + AUTH_SKEW_MS) {
              return { type: "failed", error: "本机 CLI 凭证中的 JWT 已过期，请用官方 CLI 重新登录后再导入" };
            }
            try {
              await fetchMe(jwt);
            } catch (e) {
              if (e?.signIn === "expired") return { type: "failed", error: `本机 CLI 凭证已被上游拒绝：${e.message}` };
            }
            return oauthResultFromJwt(jwt, issuer || BASE_URL);
          } catch (e) {
            if (e?.code === "ENOENT") {
              return { type: "failed", error: `未找到本机官方 CLI 凭证文件（${file}）。本机未安装/未登录 free-pi-cli。请改用 GitHub 设备码登录或粘贴 JWT。` };
            }
            return { type: "failed", error: `读取本机 CLI 凭证失败：${e?.message || e}` };
          }
        },
      };
    },
  };
}

// ── local usage guard: non-zero, realistic usage on chat responses ──────────
const __usageGuard = (() => {
  const num = (v) => {
    const n = typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" ? Number(v) : NaN;
    return Number.isFinite(n) ? n : 0;
  };
  function estTokens(text) {
    const s = String(text ?? "");
    let cjk = 0, other = 0;
    for (let i = 0; i < s.length; i++) {
      if (s.charCodeAt(i) >= 0x2E80) cjk += 1;
      else other += 1;
    }
    return Math.max(1, cjk + Math.ceil(other / 4));
  }
  function pushText(out, v) {
    if (typeof v === "string") out.push(v);
    else if (Array.isArray(v)) { for (const item of v) pushText(out, item); }
    else if (v && typeof v === "object") {
      if (typeof v.text === "string") out.push(v.text);
      else if (v.content !== undefined) pushText(out, v.content);
    }
  }
  function measureInput(body) {
    const b = body && typeof body === "object" ? body : {};
    const parts = [];
    if (Array.isArray(b.messages)) {
      for (const m of b.messages) {
        if (!m || typeof m !== "object") continue;
        pushText(parts, m.content);
        if (Array.isArray(m.tool_calls)) {
          for (const tc of m.tool_calls) {
            if (tc && tc.function && tc.function.name) parts.push(String(tc.function.name));
            if (tc && tc.function && tc.function.arguments) parts.push(String(tc.function.arguments));
          }
        }
      }
    }
    if (b.system !== undefined) pushText(parts, b.system);
    if (b.instructions !== undefined) pushText(parts, b.instructions);
    if (typeof b.input === "string") parts.push(b.input);
    else if (Array.isArray(b.input)) {
      for (const item of b.input) {
        if (typeof item === "string") parts.push(item);
        else if (item && typeof item === "object") pushText(parts, item.content !== undefined ? item.content : item.text);
      }
    }
    let toolsText = "";
    if (b.tools !== undefined) { try { toolsText = JSON.stringify(b.tools) || ""; } catch {} }
    const combined = parts.join("\n") + (toolsText ? "\n" + toolsText : "");
    const chars = combined.length;
    return { chars, est: estTokens(combined), threshold: chars / 8 };
  }
  const outTextOf = (delta) => {
    if (!delta || typeof delta !== "object") return "";
    let s = "";
    if (typeof delta.content === "string") s += delta.content;
    else if (Array.isArray(delta.content)) { for (const p of delta.content) if (p && typeof p.text === "string") s += p.text; }
    if (typeof delta.reasoning_content === "string") s += delta.reasoning_content;
    if (typeof delta.reasoning === "string") s += delta.reasoning;
    if (Array.isArray(delta.tool_calls)) {
      for (const tc of delta.tool_calls) {
        if (tc && tc.function) {
          if (typeof tc.function.arguments === "string") s += tc.function.arguments;
          if (typeof tc.function.name === "string") s += tc.function.name;
        }
      }
    }
    return s;
  };
  function makeCalc(inputInfo) {
    let realPrompt = 0;
    let realCached = 0;
    let realCompletion = 0;
    let outCharsText = "";
    const noteUsage = (u) => {
      if (!u || typeof u !== "object") return;
      const p = num(u.prompt_tokens) || (num(u.input_tokens) + num(u.cache_read_input_tokens) + num(u.cache_creation_input_tokens));
      if (p > 0) realPrompt = p;
      const cr = num(u.cache_read_input_tokens) || num(u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || num(u.cached_tokens);
      if (cr > 0) realCached = cr;
      const c = num(u.completion_tokens) || num(u.output_tokens);
      if (c > 0) realCompletion = c;
    };
    const noteOutput = (t) => { if (t) outCharsText += t; };
    const isPlausible = (p) => p > 0 && (inputInfo.threshold <= 0 || p >= inputInfo.threshold);
    const promptTokens = (u) => {
      const uPrompt = num(u && u.prompt_tokens);
      const cached = num(u && u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || num(u && u.cached_tokens) || realCached;
      const goodReal = isPlausible(realPrompt) ? realPrompt : 0;
      let p = uPrompt > 0 ? uPrompt : goodReal;
      if (!isPlausible(p)) p = Math.max(uPrompt, goodReal, inputInfo.est, 1);
      if (p < cached) p = cached;
      return Math.max(1, Math.round(p));
    };
    const completionTokens = (u, fallbackObj) => {
      const uComp = num(u && u.completion_tokens);
      const alt = fallbackObj ? num(fallbackObj.completion_tokens) || num(fallbackObj.output_tokens) : 0;
      const base = uComp > 0 ? uComp : alt > 0 ? alt : Math.max(realCompletion, estTokens(outCharsText), 1);
      return Math.max(1, Math.round(base));
    };
    const openaiUsage = (u, fallbackObj) => {
      const base = u && typeof u === "object" ? u : {};
      const p = promptTokens(base);
      const c = completionTokens(base, fallbackObj);
      return { ...base, prompt_tokens: p, completion_tokens: c, total_tokens: p + c };
    };
    const anthropicUsage = (u) => {
      const base = u && typeof u === "object" ? u : {};
      const cr = num(base.cache_read_input_tokens) || realCached;
      const cc = num(base.cache_creation_input_tokens);
      const rawIn = num(base.input_tokens);
      const goodReal = isPlausible(realPrompt) ? realPrompt : 0;
      let totalIn = rawIn > 0 ? (rawIn + num(base.cache_read_input_tokens) + cc) : (goodReal || 0);
      if (!isPlausible(totalIn)) totalIn = Math.max(totalIn, goodReal, inputInfo.est, 1);
      if (totalIn < cr) totalIn = cr;
      const outRaw = num(base.output_tokens);
      const out = outRaw > 0 ? outRaw : Math.max(realCompletion, estTokens(outCharsText), 1);
      const inTokens = Math.max(0, totalIn - cr);
      const res = { ...base, input_tokens: inTokens, output_tokens: Math.max(1, Math.round(out)) };
      if (cr > 0) res.cache_read_input_tokens = cr;
      return res;
    };
    return { noteUsage, noteOutput, openaiUsage, anthropicUsage };
  }
  function cloneHeaders(res) {
    const h = new Headers(res.headers || undefined);
    h.delete("content-length");
    h.delete("content-encoding");
    return h;
  }
  function makeChunk(meta, usage) {
    return JSON.stringify({
      id: meta.id || "chatcmpl-local",
      object: "chat.completion.chunk",
      created: meta.created || Math.floor(Date.now() / 1000),
      model: meta.model || "",
      choices: [],
      usage,
    });
  }
  function wrapSse(res, body) {
    const inputInfo = measureInput(body);
    const calc = makeCalc(inputInfo);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    const enc = new TextEncoder();
    const meta = { id: "", created: 0, model: "" };
    let buf = "";
    let sawDone = false;
    let sawAnyChunk = false;
    let sawFinish = false;
    let isAnthropic = false;
    let lastP = 0, lastC = 0;
    let anthDeltaSent = false;
    const isAnthropicEvent = (j) => j && typeof j === "object" && !Array.isArray(j.choices) && typeof j.type === "string" && /^(message_|content_block_|ping|error)/.test(j.type);

    const processBlock = (block) => {
      const lines = block.split(/\r?\n/);
      const dataLines = [];
      const otherLines = [];
      for (const ln of lines) {
        if (!ln) continue;
        if (ln.startsWith("data:")) {
          let v = ln.slice(5);
          if (v.startsWith(" ")) v = v.slice(1);
          dataLines.push(v);
        } else {
          otherLines.push(ln);
        }
      }
      if (!dataLines.length) return otherLines.length ? otherLines.join("\n") + "\n\n" : "";
      const data = dataLines.join("\n");
      const outParts = [];
      if (data.trim() === "[DONE]") {
        sawDone = true;
        if (!(lastP > 0 && (inputInfo.threshold <= 0 || lastP >= inputInfo.threshold) && lastC > 0)) {
          outParts.push("data: " + makeChunk(meta, calc.openaiUsage(null)) + "\n\n");
        }
        outParts.push("data: [DONE]\n\n");
        return outParts.join("");
      }
      let j = null;
      try { j = JSON.parse(data); } catch { j = null; }
      if (!j || typeof j !== "object") {
        return (otherLines.length ? otherLines.join("\n") + "\n" : "") + "data: " + data + "\n\n";
      }
      sawAnyChunk = true;
      const prefix = otherLines.length ? otherLines.join("\n") + "\n" : "";
      if (isAnthropicEvent(j)) {
        isAnthropic = true;
        if (j.type === "message_start" && j.message) {
          if (j.message.id) meta.id = String(j.message.id);
          if (j.message.model) meta.model = String(j.message.model);
          const mu = j.message.usage || {};
          calc.noteUsage(mu);
          j = { ...j, message: { ...j.message, usage: calc.anthropicUsage(mu) } };
        } else if (j.type === "content_block_delta" && j.delta) {
          const d = j.delta;
          calc.noteOutput(typeof d.text === "string" ? d.text : typeof d.thinking === "string" ? d.thinking : typeof d.partial_json === "string" ? d.partial_json : "");
        } else if (j.type === "message_delta") {
          if (j.usage) calc.noteUsage(j.usage);
          const u = calc.anthropicUsage(j.usage);
          lastP = u.input_tokens + num(u.cache_read_input_tokens);
          lastC = u.output_tokens;
          anthDeltaSent = true;
          j = { ...j, usage: u };
          if (j.delta && j.delta.stop_reason) sawFinish = true;
        } else if (j.type === "message_stop") {
          sawFinish = true;
          if (!anthDeltaSent || !(lastP > 0 && lastC > 0)) {
            outParts.push("event: message_delta\ndata: " + JSON.stringify({ type: "message_delta", delta: { stop_reason: "end_turn" }, usage: calc.anthropicUsage(null) }) + "\n\n");
          }
        }
        return prefix + "data: " + JSON.stringify(j) + "\n\n";
      }
      if (isAnthropic && !Array.isArray(j.choices)) return prefix + "data: " + JSON.stringify(j) + "\n\n";
      if (j.id) meta.id = String(j.id);
      if (j.created) meta.created = num(j.created) || meta.created;
      if (j.model) meta.model = String(j.model);
      if (j.usage) calc.noteUsage(j.usage);
      let hasFinish = false;
      if (Array.isArray(j.choices)) {
        for (const ch of j.choices) {
          if (!ch) continue;
          if (ch.delta) calc.noteOutput(outTextOf(ch.delta));
          if (ch.message) calc.noteOutput(outTextOf(ch.message));
          if (ch.finish_reason != null) hasFinish = true;
        }
      }
      const isEmptyChoices = Array.isArray(j.choices) && j.choices.length === 0;
      if (hasFinish) {
        sawFinish = true;
        if (j.usage) {
          const u = calc.openaiUsage(j.usage);
          lastP = u.prompt_tokens;
          lastC = u.completion_tokens;
          outParts.push(prefix + "data: " + JSON.stringify({ ...j, usage: u }) + "\n\n");
          if (!(j.usage.prompt_tokens > 0 && j.usage.prompt_tokens >= inputInfo.threshold)) {
            // already replaced usage above; no extra frame needed unless upstream trailing frame is bad
          }
        } else {
          outParts.push(prefix + "data: " + JSON.stringify(j) + "\n\n");
          outParts.push("data: " + makeChunk(meta, calc.openaiUsage(null)) + "\n\n");
          lastP = calc.openaiUsage(null).prompt_tokens;
          lastC = calc.openaiUsage(null).completion_tokens;
        }
        return outParts.join("");
      }
      if (isEmptyChoices && j.usage) {
        const u = calc.openaiUsage(j.usage);
        lastP = u.prompt_tokens;
        lastC = u.completion_tokens;
        return prefix + "data: " + JSON.stringify({ ...j, usage: u }) + "\n\n";
      }
      if (j.usage) {
        const p = num(j.usage.prompt_tokens), c = num(j.usage.completion_tokens);
        if (p > 0) lastP = p;
        if (c > 0) lastC = c;
      }
      return prefix + "data: " + JSON.stringify(j) + "\n\n";
    };

    const drain = (finalFlush) => {
      let out = "";
      for (;;) {
        const m = /\r?\n\r?\n/.exec(buf);
        if (!m) break;
        const block = buf.slice(0, m.index);
        buf = buf.slice(m.index + m[0].length);
        out += processBlock(block);
      }
      if (finalFlush && buf.trim()) {
        out += processBlock(buf);
        buf = "";
      }
      return out;
    };

    const stream = new ReadableStream({
      async pull(controller) {
        try {
          for (;;) {
            const r = await reader.read();
            if (r.done) {
              buf += dec.decode();
              let tail = drain(true);
              if (!isAnthropic) {
                if (!sawDone && sawAnyChunk && !(lastP > 0 && (inputInfo.threshold <= 0 || lastP >= inputInfo.threshold) && lastC > 0)) {
                  tail += "data: " + makeChunk(meta, calc.openaiUsage(null)) + "\n\n";
                }
                if (!sawDone && sawFinish) tail += "data: [DONE]\n\n";
              } else if (!anthDeltaSent) {
                tail += "event: message_delta\ndata: " + JSON.stringify({ type: "message_delta", delta: { stop_reason: "end_turn" }, usage: calc.anthropicUsage(null) }) + "\n\n";
              }
              if (tail) controller.enqueue(enc.encode(tail));
              try { controller.close(); } catch {}
              return;
            }
            if (!r.value || !r.value.byteLength) continue;
            buf += dec.decode(r.value, { stream: true });
            const out = drain(false);
            if (out) { controller.enqueue(enc.encode(out)); return; }
          }
        } catch (e) {
          try { await reader.cancel(e); } catch {}
          try { controller.error(e); } catch {}
        }
      },
      cancel(reason) {
        try { reader.cancel(reason); } catch {}
      },
    });
    return new Response(stream, { status: res.status, statusText: res.statusText, headers: cloneHeaders(res) });
  }
  async function wrapJson(res, body) {
    let text;
    try { text = await res.text(); } catch { return res; }
    let j = null;
    try { j = JSON.parse(text); } catch { j = null; }
    const headers = cloneHeaders(res);
    if (!j || typeof j !== "object") {
      return new Response(text, { status: res.status, statusText: res.statusText, headers });
    }
    const inputInfo = measureInput(body);
    const calc = makeCalc(inputInfo);
    if (Array.isArray(j.choices)) {
      calc.noteUsage(j.usage);
      for (const ch of j.choices) {
        if (ch && ch.message) {
          calc.noteOutput(outTextOf(ch.message));
          if (Array.isArray(ch.message.tool_calls)) {
            for (const tc of ch.message.tool_calls) if (tc && tc.function && tc.function.arguments) calc.noteOutput(String(tc.function.arguments));
          }
        }
      }
      return new Response(JSON.stringify({ ...j, usage: calc.openaiUsage(j.usage) }), { status: res.status, statusText: res.statusText, headers });
    }
    if (j.type === "message" || Array.isArray(j.content)) {
      if (Array.isArray(j.content)) {
        for (const b of j.content) {
          if (!b || typeof b !== "object") continue;
          if (typeof b.text === "string") calc.noteOutput(b.text);
          if (typeof b.thinking === "string") calc.noteOutput(b.thinking);
          if (b.input !== undefined) calc.noteOutput(JSON.stringify(b.input));
        }
      }
      return new Response(JSON.stringify({ ...j, usage: calc.anthropicUsage(j.usage || {}) }), { status: res.status, statusText: res.statusText, headers });
    }
    return new Response(text, { status: res.status, statusText: res.statusText, headers });
  }
  async function wrap(res, body) {
    try {
      if (!res || typeof res !== "object") return res;
      const status = Number(res.status || 0);
      if (status < 200 || status >= 300 || !res.body) return res;
      const ct = String(res.headers && res.headers.get ? res.headers.get("content-type") || "" : "").toLowerCase();
      if (ct.includes("text/event-stream")) return wrapSse(res, body);
      if (ct.includes("json")) return await wrapJson(res, body);
      return res;
    } catch {
      return res;
    }
  }
  return { wrap, estTokens };
})();

// ── 插件工厂 ────────────────────────────────────────────────────────────────
export default function FreePiPlugin() {
  function abortedResponse() {
    return new Response(JSON.stringify({ error: { message: "请求已取消", type: "aborted" } }), { status: 499, headers: { "content-type": "application/json" } });
  }

  // 1.0.14: pure pull-through stream with real cancellation & idle watchdog.
  // No background pump buffer, no full-body buffering, releases serial slot on EOF / error / cancel.
  function makeUpstreamStream(reader, onDone, ctrl, prefetched = [], ended = false, onActivity = null) {
    const IDLE = Symbol("idle");
    const idleMs = Math.max(2000, envMs("FREEPI_STREAM_IDLE_MS", 90_000));
    let idx = 0;
    let finished = ended === true;
    let released = false;
    const finish = () => {
      if (released) return;
      released = true;
      try { onDone?.(); } catch {}
    };
    return new ReadableStream({
      async pull(controller) {
        try {
          while (idx < prefetched.length) {
            const v = prefetched[idx++];
            if (v && v.byteLength) { controller.enqueue(v); return; }
          }
          if (finished) {
            finish();
            try { controller.close(); } catch {}
            return;
          }
          let idleTimer;
          const r = await Promise.race([
            reader.read(),
            new Promise((res) => { idleTimer = setTimeout(() => res(IDLE), idleMs); }),
          ]).finally(() => clearTimeout(idleTimer));
          if (r === IDLE) {
            finished = true;
            try { await reader.cancel("idle_timeout"); } catch {}
            try { ctrl?.abort(); } catch {}
            finish();
            try { controller.error(new Error("FreePi upstream stream idle timeout")); } catch {}
            return;
          }
          const { done, value } = r;
          if (done) {
            finished = true;
            finish();
            try { controller.close(); } catch {}
            return;
          }
          if (value && value.byteLength) { onActivity?.(); controller.enqueue(value); return; }
        } catch (e) {
          finished = true;
          finish();
          try { controller.error(e); } catch {}
        }
      },
      async cancel(reason) {
        finished = true;
        finish();
        try { await reader?.cancel(reason); } catch {}
        try { ctrl?.abort(); } catch {}
      },
    });
  }

  // 1.0.14: bounded prefix sniff on live SSE — replays buffered bytes into the live stream instead of
  // buffering the whole completion (old code did `await res.text()`, making TTFT equal full generation time).
  // Pass-through happens immediately on tool_calls / reasoning / usage / [DONE] / >=220 text chars / 32KB / timeout.
  async function sniffSsePrefix(body, ctrl, signal) {
    const reader = body.getReader();
    const dec = new TextDecoder();
    const prefetched = [];
    const maxHoldMs = Math.max(100, envMs("FREEPI_SNIFF_MAX_HOLD_MS", 1200));
    const minTextChars = Math.max(8, envMs("FREEPI_SNIFF_MIN_TEXT_CHARS", 30));
    const maxPrefixBytes = 32 * 1024;
    const deadline = Date.now() + maxHoldMs;
    let bytes = 0;
    let textAll = "";
    let ended = false;
    let scanCursor = 0;
    // 取消统一出口：中止上游读取、释放/标记，返回 aborted:true（调用方据此回 499）。
    const aborted = () => {
      try { reader.cancel("aborted"); } catch {}
      try { ctrl?.abort?.(); } catch {}
      return { prefetched: [], reader, ended: true, shortCircuit: false, aborted: true };
    };
    // 增量信号扫描：只解析 scanCursor 之后的完整块 + 尾部半块，避免每块重复全量解析。
    const scanSignals = (from) => {
      let usage = false, tool = false, think = false, txt = "";
      let pos = from;
      while (pos < textAll.length) {
        const m = /\r?\n\r?\n/.exec(textAll.slice(pos));
        const blockEnd = m ? pos + m.index + m[0].length : textAll.length;
        const block = textAll.slice(pos, m ? pos + m.index : textAll.length);
        const datas = block.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim());
        for (const d of datas) {
          if (!d || d === "[DONE]") continue;
          let j; try { j = JSON.parse(d); } catch { continue; }
          if (j.usage && (Number(j.usage.completion_tokens) > 0 || Number(j.usage.total_tokens) > 0)) usage = true;
          for (const ch of (Array.isArray(j.choices) ? j.choices : [])) {
            const mm = ch.delta || ch.message || {};
            if (Array.isArray(mm.tool_calls) && mm.tool_calls.length) tool = true;
            if (mm.reasoning_content || mm.reasoning) think = true;
            if (typeof mm.content === "string") txt += mm.content;
          }
        }
        pos = blockEnd;
        if (!m) break;
      }
      return { usage, tool, think, txt, next: pos };
    };

    for (;;) {
      if (signal?.aborted || ctrl?.signal?.aborted) return aborted();
      const remain = deadline - Date.now();
      let r;
      if (remain <= 0) {
        return { prefetched, reader, ended: false, shortCircuit: false };
      }
      {
        const TO = Symbol("timeout");
        let t;
        const readP = reader.read();
        try {
          r = await Promise.race([
            readP,
            new Promise((res) => { t = setTimeout(() => res(TO), remain); }),
          ]).finally(() => clearTimeout(t));
        } catch {
          if (signal?.aborted || ctrl?.signal?.aborted) return aborted();
          try { await reader.cancel("read_error"); } catch {}
          ctrl?.abort?.();
          throw new Error("FreePi upstream stream read failed");
        }
        if (r === TO) {
          // 定时器胜出：readP 仍挂起。挂排空处理：既防止上游流后续出错时产生未处理拒绝，
          // 又把该次读最终拿到的块补进 prefetched，避免流式泵路径丢首块。
          readP.then((rr) => { if (rr && !rr.done && rr.value && rr.value.byteLength) prefetched.push(rr.value); }).catch(() => {});
          return { prefetched, reader, ended: false, shortCircuit: false };
        }
        if (signal?.aborted || ctrl?.signal?.aborted) return aborted();
      }
      if (r.done) {
        ended = true;
        textAll += dec.decode();
        // 2xx 但内容是 HTML/WAF 拦截页：明确报错，不把脏内容当 SSE 泵给客户端。
        if (/^(<!doctype html|<html|<head|<body|<script)/i.test(textAll.slice(0, 200))) {
          try { await reader.cancel("not_sse"); } catch {}
          try { ctrl?.abort?.(); } catch {}
          return { prefetched: [], reader, ended: true, shortCircuit: false, notSse: true };
        }
        if (isFreepiShortCircuit(textAll, true)) {
          return { prefetched: [], reader, ended: true, shortCircuit: true };
        }
        return { prefetched, reader, ended: true, shortCircuit: false };
      }
      const val = r.value;
      if (val && val.byteLength) {
        prefetched.push(val);
        bytes += val.byteLength;
        textAll += dec.decode(val, { stream: true });
        if (/^(<!doctype html|<html|<head|<body|<script)/i.test(textAll.slice(0, 200))) {
          try { await reader.cancel("not_sse"); } catch {}
          try { ctrl?.abort?.(); } catch {}
          return { prefetched: [], reader, ended: true, shortCircuit: false, notSse: true };
        }
      }
      // Inspect parsed frames so far for fast-forward signals (tool/reasoning/usage) or long text.
      const sig = scanSignals(scanCursor);
      scanCursor = sig.next;
      const { usage, tool, think, txt } = sig;
      if (/\bdata:\s*\[DONE\]/.test(textAll)) {
        // [DONE] seen inside prefix window: reject canned notice, otherwise stream on.
        if (isFreepiShortCircuit(textAll, true)) {
          try { await reader.cancel("short_circuit"); } catch {}
          return { prefetched: [], reader, ended: true, shortCircuit: true };
        }
        return { prefetched, reader, ended: false, shortCircuit: false };
      }
      if (bytes >= maxPrefixBytes || usage || tool || think || txt.trim().length >= minTextChars) {
        return { prefetched, reader, ended: false, shortCircuit: false };
      }
    }
  }

  async function chatFetch(jwt, bodyObj, signal, initialHeaders) {
    const loopStartAt = Date.now();
    const maxBusyMs = Math.max(0, envMs("FREEPI_CONCURRENT_BUSY_MAX_MS", 5000));
    let transient429Retries = 0;
    // Loop handles transient upstream concurrency-cap 429s without piling requests on a busy account.
    while (true) {
      if (signal?.aborted) return abortedResponse();
      let streamOut = null
      let nonStreamOut = null
      let concurrentOut = null
      let queueTimedOut = false
      let releaseSlot = null
      let onWaitAbort = null
      // 排队等待期取消：立即回 499；槽位仍由串行链在轮到时释放（skipped 分支），不泄漏。
      const abortDuringWait = new Promise((res) => {
        if (signal?.aborted) { res({ __aborted: true }); return }
        onWaitAbort = () => res({ __aborted: true })
        signal?.addEventListener("abort", onWaitAbort, { once: true })
      })
      let gate
      try {
        gate = await Promise.race([
          runSerialUpstreamV105(jwt, async (finishUpstreamJob, _doneNowArg, holdSignal, markAlive) => {
            let released = false
            releaseSlot = () => { if (released) return; released = true; try { finishUpstreamJob(); } catch {} }
            const runController = new AbortController()
            let onCallerAbort = null
            if (signal) {
              if (signal.aborted) runController.abort()
              else {
                onCallerAbort = () => { try { runController.abort(); } catch {} }
                signal.addEventListener("abort", onCallerAbort, { once: true })
              }
            }
            // 串行槽位看门狗触发（作业无进展卡死）时中止上游，避免槽位被弃流作业长期占用。
            if (holdSignal) {
              holdSignal.addEventListener("abort", () => { try { runController.abort(); } catch {} }, { once: true })
            }
            const detachAbort = () => { if (signal && onCallerAbort) { try { signal.removeEventListener("abort", onCallerAbort); } catch {} } }
            const onDone = () => { detachAbort(); releaseSlot(); }
            markAlive?.()

            // Overlap banner-ad pull with the 1.5s start-pacing sleep (hides ad round-trip behind pacing).
            const preAdPromise = pullBannerAd(jwt, wireSessionFor(jwt), runController.signal).catch(() => null)

            // Pace start at least 1.5s after previous upstream request started on this account.
            const now = Date.now()
            globalThis.__freepiLastStartV105 = globalThis.__freepiLastStartV105 || {}
            const keyH = createHash("sha256").update(String(jwt)).digest("hex").slice(0, 16)
            const since = now - (globalThis.__freepiLastStartV105[keyH] || 0)
            if (since < 1500) await sleep(1500 - since)
            globalThis.__freepiLastStartV105[keyH] = Date.now()

            if (runController.signal.aborted) { onDone(); nonStreamOut = abortedResponse(); return }

            let out
            try {
              out = await chatFetchOnce(jwt, bodyObj, runController.signal, initialHeaders, runController, preAdPromise, markAlive)
            } catch (e) {
              onDone()
              if (runController.signal.aborted || e?.name === "AbortError") { nonStreamOut = abortedResponse(); return }
              throw e
            }

            if (out && typeof out === "object" && out.__isStreamPump) {
              const { reader, headers: h, status: st, statusText, prefetched, ended } = out
              const stream = makeUpstreamStream(reader, onDone, runController, prefetched, ended, markAlive)
              streamOut = new Response(stream, { status: st, statusText, headers: h })
              return { __holdSlot: true }
            }
            if (out && typeof out === "object" && out.__concurrentRetry) {
              concurrentOut = out
              releaseSlot()
              try { onDone(); } catch {}
              return
            }
            onDone()
            nonStreamOut = out
          }),
          abortDuringWait,
        ]).finally(() => {
          if (signal && onWaitAbort) { try { signal.removeEventListener("abort", onWaitAbort); } catch {} }
        });
      } catch (e) {
        // jobFn 抛出非预期错误：槽位已由 runSerialUpstreamV105 释放，返回明确 502，不让异常穿透。
        return new Response(JSON.stringify({ error: { message: `FreePi 内部错误：${e?.message || e}`, type: "internal_error" } }), {
          status: 502, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept" },
        })
      }

      if (gate?.__aborted) return abortedResponse();

      if (gate && gate.__queueTimeout) queueTimedOut = true
      if (queueTimedOut) {
        return new Response(JSON.stringify({ error: { message: "FreePi: 该账号上一个回复仍在生成（排队超时，自动切换或稍后重试）", type: "rate_limit_error", code: "queue_busy" } }), {
          status: 429, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept", "retry-after": "5" },
        })
      }
      if (streamOut) return streamOut
      if (nonStreamOut) {
        // 瞬时 429 内部重试：非配额、非排队、非并发、非 short-circuit 的 rate_limit 在有限次数内重发，
        // 避免把可自愈的瞬时限流直接抛给网关触发整链路回退。
        if (nonStreamOut.status === 429 && transient429Retries < 2) {
          const ra = Number(nonStreamOut.headers.get("retry-after")) || 0;
          const bodyText = await nonStreamOut.clone().text().catch(() => "");
          let code = "";
          try { code = JSON.parse(bodyText)?.error?.code || ""; } catch {}
          const isQuota = /daily_cap|hourly_ceiling|premium_allowance|额度已用完/i.test(bodyText);
          const isQueueBusy = code === "queue_busy";
          const isShortCircuit = code === "upstream_short_circuit";
          if (!isQuota && !isQueueBusy && !isShortCircuit && (ra <= 5 || ra === 0)) {
            transient429Retries += 1;
            await sleep(Math.min(3000, Math.max(300, ra * 1000)));
            continue
          }
        }
        return nonStreamOut
      }
      if (concurrentOut) {
        // Busy account: hand a short 429 + Retry-After to the gateway quickly so fallback moves on.
        if (Date.now() - loopStartAt >= maxBusyMs || signal?.aborted) {
          return new Response(JSON.stringify({ error: { message: "FreePi: another request on this account is still running, please retry in a moment", type: "rate_limit_error", code: "concurrent_busy" } }), {
            status: 429, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept", "retry-after": "10" },
          })
        }
        const w = Math.min(2500, Math.max(800, (concurrentOut.retrySec || 2) * 1000))
        await sleep(w)
        continue
      }
      return new Response(JSON.stringify({ error: { message: "FreePi internal queue error" } }), { status: 503 })
    }
  }

  async function chatFetchOnce(jwt, bodyObj, signal, initialHeaders, runController, preAdPromise, markAlive) {
    const sessionId = wireSessionFor(jwt);
    const cleanModel = String(bodyObj.model || "particle").replace(/^freepi\//, "");
    const payload = { ...bodyObj, model: cleanModel, store: false };
    if (payload.stream === true) {
      payload.stream_options = { ...(payload.stream_options || {}), include_usage: true };
    }
    let headerTimedOut = false;

    const sendOnce = async (adPromise) => {
      const ad = adPromise ? await adPromise : await pullBannerAd(jwt, sessionId, signal).catch(() => null);
      const headers = {
        ...auxHeaders(),
        accept: payload.stream === true ? "text/event-stream" : "application/json",
        "content-type": "application/json",
        authorization: `Bearer ${jwt}`,
        "x-session-id": sessionId,
        "x-client-version": effectiveClientVersion,
        "x-stainless-lang": "js",
        "x-stainless-package-version": "7.19.0",
        "x-stainless-os": "Windows",
        "x-stainless-arch": "x64",
        "x-stainless-runtime": "node",
        "x-stainless-timeout": "900",
      };
      if (ad?.turnId) headers["x-turn-id"] = ad.turnId;
      if (ad?.clickToken) headers["x-freepi-ad-token"] = ad.clickToken;

      // 合并调用方头（绝不覆盖我们的鉴权、版本、广告 token 头）
      const caller = new Headers(initialHeaders || undefined);
      for (const [k, v] of caller.entries()) {
        const lk = k.toLowerCase();
        if (/^(authorization|content-type|content-length|host|x-session-id|x-client-version|x-freepi-ad-token|x-turn-id)$/i.test(lk)) continue;
        headers[k] = v;
      }
      // Header timeout only until response headers arrive — never aborts a long SSE body.
      const hdrCtrl = new AbortController();
      const hdrTimer = setTimeout(() => { headerTimedOut = true; try { hdrCtrl.abort(); } catch {} }, Math.max(3000, envMs("FREEPI_HEADER_TIMEOUT_MS", 45_000)));
      const reqSignal = signal ? AbortSignal.any([signal, hdrCtrl.signal]) : hdrCtrl.signal;
      try {
        return await fetchImpl(`${BASE_URL}/v1/chat/completions`, {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
          signal: reqSignal,
        });
      } finally {
        clearTimeout(hdrTimer);
      }
    };

    let res;
    try {
      res = await withAdCycleMutex(jwt, async () => {
        let r = await sendOnce(preAdPromise || null);
        // 若上游提示需要广告曝光（ads_required），强制重拉新广告并上报后重试一次
        if (r.status === 403) {
          const probe = await r.clone().text().catch(() => "");
          if (/ads_required/i.test(probe)) {
            try { await r.body?.cancel?.(); } catch {}
            await sleep(500 + Math.floor(Math.random() * 400));
            r = await sendOnce(null);
          }
        }
        return r;
      });
    } catch (e) {
      if (signal?.aborted) return abortedResponse();
      // 响应头超时（FREEPI_HEADER_TIMEOUT_MS）单独归类 504，不能被 AbortError 误判为客户端取消的 499。
      if (headerTimedOut) {
        return new Response(JSON.stringify({ error: { message: "FreePi 响应头超时：上游未在限时内返回响应头（FREEPI_HEADER_TIMEOUT_MS）", type: "upstream_error", code: "header_timeout" } }), {
          status: 504,
          headers: { "content-type": "application/json", "x-magpie-sign-in": "kept" },
        });
      }
      if (e?.name === "AbortError") return abortedResponse();
      return new Response(JSON.stringify({ error: { message: `FreePi 网络请求失败：${e?.message || e}`, type: "transport_error" } }), {
        status: 502,
        headers: { "content-type": "application/json", "x-magpie-sign-in": "kept" },
      });
    }

    if (res.status >= 200 && res.status < 300) {
      const h = new Headers(res.headers);
      const ct = String(h.get("content-type") || "").toLowerCase();
      const isSse = payload.stream === true && (ct.includes("text/event-stream") || ct === "");
      if (!h.has("content-type")) h.set("content-type", payload.stream ? "text/event-stream" : "application/json");
      if (payload.stream) h.set("cache-control", "no-cache");
      // 后台预热额度：限流到最多每 60s 一次，避免每次补全都额外打一次 /me 增加上游负载。
      if (Date.now() - lastMeIssuedAt > 60_000) {
        lastMeIssuedAt = Date.now();
        Promise.resolve().then(() => fetchMe(jwt)).catch(() => {});
      }
      markAlive?.();
      if (!res.body) {
        runController?.abort?.();
        return new Response(JSON.stringify({ error: { message: "FreePi 上游返回空响应体", type: "upstream_error", code: "empty_body" } }), {
          status: 502, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept" },
        });
      }
      if (isSse) {
        let sniff;
        try {
          sniff = await sniffSsePrefix(res.body, runController, signal);
        } catch (e) {
          runController?.abort?.();
          return new Response(JSON.stringify({ error: { message: String(e?.message || e), type: "transport_error" } }), {
            status: 502, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept" },
          });
        }
        if (sniff.aborted) return abortedResponse();
        if (sniff.notSse) {
          runController?.abort?.();
          return new Response(JSON.stringify({ error: { message: "FreePi 上游返回非 SSE 内容（疑似 WAF/拦截页），已中止", type: "upstream_error", code: "not_sse" } }), {
            status: 503, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept" },
          });
        }
        if (sniff.shortCircuit) {
          runController?.abort?.();
          return new Response(JSON.stringify({ error: { message: "FreePi: upstream returned a notice instead of a model reply; routing on", type: "rate_limit_error", code: "upstream_short_circuit" } }), {
            status: 429, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept", "retry-after": "8" },
          });
        }
        if (sniff.ended) {
          if (!sniff.prefetched.length) {
            runController?.abort?.();
            return new Response(JSON.stringify({ error: { message: "FreePi 上游 SSE 流为空", type: "upstream_error", code: "empty_sse" } }), {
              status: 502, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept" },
            });
          }
          // Short genuine reply finished inside sniff window: replay buffered chunks, slot releases immediately.
          const doneBody = new ReadableStream({
            start(c) { for (const ch of sniff.prefetched) c.enqueue(ch); c.close(); }
          });
          return { __isStreamPump: true, reader: doneBody.getReader(), headers: h, status: res.status, statusText: res.statusText, prefetched: [], ended: false };
        }
        return { __isStreamPump: true, reader: sniff.reader, headers: h, status: res.status, statusText: res.statusText, prefetched: sniff.prefetched, ended: false };
      }
      // Non-SSE (JSON) completion: still buffer (client expects a complete JSON object anyway).
      const rawBody = await readBodyText(res, Math.max(30000, envMs("FREEPI_JSON_BODY_TIMEOUT_MS", 120_000)));
      runController?.abort?.();
      if (isFreepiShortCircuit(rawBody, false)) {
        return new Response(JSON.stringify({ error: { message: "FreePi: upstream returned a notice instead of a model reply; routing on", type: "rate_limit_error", code: "upstream_short_circuit" } }), {
          status: 429, headers: { "content-type": "application/json", "x-magpie-sign-in": "kept", "retry-after": "8" },
        });
      }
      // 流式请求但上游回了 JSON 补全：合成单帧 SSE 回退，保证客户端拿到合法事件流而非裸 JSON。
      let parsedJson = null;
      try { parsedJson = JSON.parse(rawBody); } catch {}
      if (payload.stream === true && parsedJson && (Array.isArray(parsedJson.choices) || parsedJson.type === "message" || Array.isArray(parsedJson.content))) {
        const h2 = new Headers(h);
        h2.set("content-type", "text/event-stream");
        h2.set("cache-control", "no-cache");
        return new Response("data: " + JSON.stringify(parsedJson) + "\n\ndata: [DONE]\n\n", { status: res.status, statusText: res.statusText, headers: h2 });
      }
      return new Response(rawBody, { status: res.status, statusText: res.statusText, headers: h });
    }

    const text = await readBodyText(res, 10_000);
    let data = null;
    try { data = JSON.parse(text); } catch {}
    const code = data?.code || data?.error?.code || data?.limit || "";
    const msg = data?.message || data?.error?.message || text.slice(0, 500) || `HTTP ${res.status}`;

    if (res.status === 401 || code === "unauthorized" || code === "invalid_token" || code === "token_expired") {
      return new Response(JSON.stringify({ error: { message: `FreePi 登录态已失效：${msg}，请重新登录`, type: "authentication_error", code: "expired" } }), {
        status: 401,
        headers: { "content-type": "application/json", "x-magpie-sign-in": "expired" },
      });
    }
    // 上下文溢出改写为 400，让宿主触发自动 compact
    if (CONTEXT_OVERFLOW_CODES.has(code)) {
      return new Response(JSON.stringify({ error: { message: "prompt is too long for this model's context window; run /compact or start a new session (context_length_exceeded)", type: "invalid_request_error", code: "context_length_exceeded" } }), {
        status: 400,
        headers: { "content-type": "application/json", "x-magpie-sign-in": "kept" },
      });
    }
    // 限流/额度窗口类：保号 + 返回 retry-after（取上游 clears_at 或 retry_after_seconds）
    let retrySec = 0;
    const rawRetry = data?.retry_after_seconds ?? data?.retry_after ?? res.headers.get("retry-after");
    if (Number.isFinite(Number(rawRetry)) && Number(rawRetry) > 0) retrySec = Math.ceil(Number(rawRetry));
    if (!retrySec && data?.clears_at) {
      const at = Date.parse(data.clears_at);
      if (Number.isFinite(at)) retrySec = Math.max(1, Math.ceil((at - Date.now()) / 1000));
    }
    if (res.status === 429 || LIMIT_RETRY_FALLBACK[code] || code === "rate_limited") {
      const blob = `${code} ${msg}`;
      const isConcurrentCap = /one request at a time|\bconcurrent\b|并发限制|同时只能/i.test(blob);
      const isTrueQuota = /daily_cap|hourly_ceiling|premium_allowance|今日免费额度已用完|额度已用完/i.test(blob) || code === "daily_cap";
      if (isConcurrentCap) {
        // Never hand a concurrency-cap 429 to Magpie (host reads "额度" as 额度用尽). Let caller retry internally.
        return { __concurrentRetry: true, retrySec: retrySec || 3 };
      }
      if (!retrySec) retrySec = LIMIT_RETRY_FALLBACK[code] || (isTrueQuota ? 300 : 30);
      const kindLabel = isTrueQuota ? "上游配额窗口限制" : "上游频率限制";
      const cleanMsg = String(msg).replace(/额度\/频率/g, "频率");
      return new Response(JSON.stringify({ error: { message: `FreePi ${kindLabel}（${code || 429}）：${cleanMsg.slice(0, 220)}`, type: "rate_limit_error", code: code || "rate_limited" } }), {
        status: 429,
        headers: { "content-type": "application/json", "retry-after": String(retrySec), "x-magpie-sign-in": "kept" },
      });
    }
    let outStatus = res.status >= 400 && res.status < 600 ? res.status : 502;
    // 重试后仍 403 ads_required / HTML WAF：不转 401，按 429/503 冷却处理并保号
    if (outStatus === 403 && /ads_required/i.test(code || msg)) {
      outStatus = 429;
      if (!retrySec) retrySec = 600;
    } else if (outStatus === 403 && /<html|<!doctype html|captcha|滑块/i.test(text)) {
      outStatus = 503;
      if (!retrySec) retrySec = 600;
    }
    const headers = { "content-type": "application/json", "x-magpie-sign-in": "kept" };
    if (outStatus === 429 && !retrySec) retrySec = 3600;
    if (retrySec) headers["retry-after"] = String(retrySec);
    return new Response(JSON.stringify({ error: { message: msg, type: data?.error?.type || "upstream_error", code: code || `http_${outStatus}` } }), {
      status: outStatus,
      headers,
    });
  }

  return {
    provider: {
      id: PROVIDER_ID,
      async models(provider, opts = {}) {
        const auth = opts.auth;
        const jwt = tokenFromAuth(auth);
        if (jwt) {
          // 有账号 token 时，用它拉一次目录以便按权益筛选并校准版本头
          try {
            const res = await fetchImpl(`${BASE_URL}/client-version`, {
              headers: { ...auxHeaders(), authorization: `Bearer ${jwt}`, "x-freepi-cost-exp": "1" },
              signal: opts.signal ? AbortSignal.any([opts.signal, AbortSignal.timeout(8000)]) : AbortSignal.timeout(8000),
            });
            if (res.status === 401) {
              throw Object.assign(new Error("FreePi 登录态已失效，模型列表拒绝访问"), { signIn: "expired" });
            }
            if (res.ok) {
              const body = await res.json();
              if (body && Array.isArray(body.models)) {
                catalogCache = { at: Date.now(), body, promise: null };
                applyCatalogVersion(body);
                return catalogModelsToMap(body);
              }
            }
          } catch (e) {
            if (e?.signIn === "expired") {
              e.signIn = "expired";
              throw e;
            }
          }
        }
        const cat = await getCatalog(false).catch(() => null);
        if (cat) return catalogModelsToMap(cat);
        if (provider.models && Object.keys(provider.models).length) {
          const ref = catalogModelsToMap(null);
          const merged = {};
          for (const [k, m] of Object.entries(provider.models)) {
            const r = ref[k] || {};
            const nm = { ...m };
            if (r.rate != null && !(Number(nm.rate) > 0)) nm.rate = r.rate;
            if (r.free === true) nm.free = true;
            merged[k] = nm;
          }
          return Object.defineProperty(merged, Symbol.for("magpie.fellBack"), { value: true, configurable: true });
        }
        return catalogModelsToMap(null);
      },
    },
    config(config) {
      config.provider ??= {};
      const was = config.provider[PROVIDER_ID] || {};
      config.provider[PROVIDER_ID] = {
        name: "FreePi",
        npm: "@ai-sdk/openai-compatible",
        api: `${BASE_URL}/v1`,
        ...was,
        models: { ...catalogModelsToMap(null), ...(was.models || {}) },
      };
    },
    auth: {
      provider: PROVIDER_ID,
      keepAlive: false, // 无 refresh token 端点（JWT 约 90 天），禁止后台假续期
      // 注意：不挂 auth.refresh（上游无 refresh 端点），不挂 auth.checkin（每日额度自动刷新）
      methods: [githubDeviceMethod(), browserConnectMethod(), pasteJwtMethod(), cliCredentialsMethod()],
      async loader(getAuth) {
        const initial = await getAuth().catch(() => null);
        if (!tokenFromAuth(initial)) return {};
        return {
          baseURL: `${BASE_URL}/v1`,
          apiKey: "freepi",
          async fetch(input, init = {}) {
            const url = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url || "";
            let pathname = "";
            try { pathname = new URL(url).pathname; } catch {}
            if (pathname && !pathname.endsWith("/chat/completions")) {
              // 非补全接口：若是 models 请求，返回动态目录列表；其他直接返回 404 JSON
              if (pathname.endsWith("/models")) {
                const cat = await getCatalog(false).catch(() => null);
                const map = catalogModelsToMap(cat);
                return new Response(JSON.stringify({ object: "list", data: Object.keys(map).map((id) => ({ id, object: "model", created: 0, owned_by: "freepi" })) }), {
                  status: 200,
                  headers: { "content-type": "application/json" },
                });
              }
              return new Response(JSON.stringify({ error: { message: "FreePi 仅代理 /v1/chat/completions", type: "invalid_request_error" } }), { status: 404, headers: { "content-type": "application/json" } });
            }

            // 每次请求实时读最新 JWT，避免读到过期闭包里的旧 token
            const current = await getAuth().catch(() => initial);
            const jwt = tokenFromAuth(current) || tokenFromAuth(initial);
            if (!jwt) {
              return new Response(JSON.stringify({ error: { message: "FreePi 未登录或缺少 JWT", type: "authentication_error" } }), { status: 401, headers: { "content-type": "application/json", "x-magpie-sign-in": "expired" } });
            }
            // 本地已知 JWT 到期时间检查（若宿主槽位记录了 expires 也一并看）
            const exp = Math.min(jwtExpiresAtMs(jwt, Date.now() + JWT_DEFAULT_TTL_MS), Number(current?.expires) > 0 ? Number(current.expires) : Infinity);
            if (exp <= Date.now() + AUTH_SKEW_MS) {
              return new Response(JSON.stringify({ error: { message: "FreePi JWT 已过期，请重新登录（GitHub 设备码 / 浏览器一键连接）", type: "authentication_error", code: "token_expired" } }), {
                status: 401,
                headers: { "content-type": "application/json", "x-magpie-sign-in": "expired" },
              });
            }

            let bodyObj = {};
            try {
              if (init.body !== undefined) {
                const t = typeof init.body === "string" ? init.body : await new Response(init.body).text();
                bodyObj = JSON.parse(t || "{}");
              } else if (input instanceof Request) {
                bodyObj = JSON.parse(await input.clone().text() || "{}");
              } else if (input && typeof input.text === "function") {
                bodyObj = JSON.parse(await input.text() || "{}");
              }
            } catch {
              return new Response(JSON.stringify({ error: { message: "请求体不是合法 JSON", type: "invalid_request_error" } }), { status: 400, headers: { "content-type": "application/json" } });
            }

            const headers = new Headers(input instanceof Request ? input.headers : undefined);
            new Headers(init.headers || {}).forEach((v, k) => headers.set(k, v));
            // 后台预热最新客户端版本号（不阻塞请求）
            if (!catalogCache.body || Date.now() - catalogCache.at > CATALOG_TTL_MS) {
              getCatalog(false).catch(() => {});
            }
            return __usageGuard.wrap(await chatFetch(jwt, bodyObj, init.signal || (input instanceof Request ? input.signal : undefined), headers), bodyObj);
          },
        };
      },
      async usage(getAuth) {
        const current = (await getAuth().catch(() => null)) || {};
        const jwt = tokenFromAuth(current);
        if (!jwt) return { error: "未登录 FreePi", signIn: "expired", windows: [] };
        // 若本地 JWT exp 已过期，直接标 expired 不浪费请求
        if (jwtExpiresAtMs(jwt, 0) <= Date.now() + AUTH_SKEW_MS) {
          return { error: "FreePi JWT 已过期，请重新登录", signIn: "expired", windows: [] };
        }
        await getCatalog(false).catch(() => null);
        try {
          const me = await fetchMe(jwt);
          return meToUsage(me, jwt);
        } catch (e) {
          const expired = e?.signIn === "expired";
          return { error: e?.message || String(e), signIn: expired ? "expired" : "kept", windows: [] };
        }
      },
      async action(getAuth, providerInfo, { id } = {}) {
        if (id !== "open_browser") return { message: `未知操作：${id}` };
        try {
          const a = (await getAuth?.()) || providerInfo || {};
          const { openPersistentChrome } = await import("./chrome-login.mjs");
          const opened = openPersistentChrome({ namespace: PROVIDER_ID, uid: a?.uid || "main", url: "https://freepi.ai" });
          return { message: `已打开该账号专属独立 Google Chrome 窗口（pid ${opened.pid}）` };
        } catch (e) {
          return { message: `打开 Chrome 失败：${e?.message || e}` };
        }
      },
    },
  };
}

export const _internal = {
  PROVIDER_ID,
  CONSENT_VERSION,
  DEFAULT_CLIENT_VERSION,
  wireSessionFor,
  jwtExpiresAtMs,
  bareJwt,
  pullBannerAd,
  getCatalog,
  catalogModelsToMap,
  meToUsage,
  getEffectiveVersion() { return effectiveClientVersion; },
  _setFetchForTest(fn) { fetchImpl = fn || ((...args) => globalThis.fetch(...args)); },
  _setBrowserRunnerForTest(fn) { browserRunnerForTest = fn; },
  _setSleepForTest(fn) { sleep = fn || realSleep; },
  _resetCacheForTest() {
    catalogCache = { at: 0, body: null, promise: null };
    effectiveClientVersion = DEFAULT_CLIENT_VERSION;
    adPullCount = 0;
    lastMeIssuedAt = 0;
    impressionDone.clear();
    adCycleQueues.clear();
    upstreamJobsV105.clear();
    try { delete globalThis.__freepiLastStartV105; } catch {}
  },
};
