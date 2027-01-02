# magpie-plugin-freepi

FreePi（`https://api.freepi.ai`）自研 Magpie 1.x 供应商插件，provider id 为 `freepi`。纯 Node 内置模块实现，零第三方运行时依赖。

## 协议要点

- **补全接口**：`POST https://api.freepi.ai/v1/chat/completions`，上游原生兼容 OpenAI Chat Completions，直接透传非流式 JSON 与流式 SSE（含工具调用），并补全 `stream_options.include_usage: true` 与 `store: false`。
- **身份与版本头**：`authorization: Bearer <JWT>`、`x-session-id`（按 JWT `sub` 哈希派生的稳定 UUID，多账号严格隔离）、`x-client-version`（动态取 `/client-version` 返回的 `latest` / `min`，确保满足上游强制最低客户端版本门控，不会写死在旧版本号上）。
- **广告横幅曝光上报（免费补全门控）**：每次补全前拉取 `GET /ads/next?slot=banner`（带 `x-turn-id`、`x-ad-trigger`、`x-ad-layout: 2` 等头），拿到 `click_token` 作为 `x-freepi-ad-token` 附在本次补全请求上，同时向 `POST /ads/impression` 上报 `{ ad_id, click_token, imp_fired: true }`（并请求 `imp_url` 像素兜底）。若上游仍返回 `403 code=ads_required`，重新拉取并上报广告后自动重试一次。
- **模型目录**：动态拉取 `GET /client-version`（带 `x-freepi-cost-exp: 1`）并缓存 10 分钟，失败时回落磁盘缓存与内置种子目录；模型展示上下文窗口、工具调用、推理与免费/高级标签。
- **额度展示（usage）**：查询 `GET /me`，展示每日免费额度（`remaining_usd_today` / `remaining_credits_today`）与下次 UTC 零点重置时间、高级积分/钱包积分余额。FreePi 每日额度自动刷新、没有签到接口，因此**不挂假 `checkin`**。

## 登录方式（均只自开独立 Google Chrome，绝不回退 Edge）

1. **GitHub 设备码登录（首选）**：调 `POST /auth/github/device` 获取 `user_code`，先 `POST /auth/consent`（`consent_version: "4"`）记录同意书，再自开 Chrome 打开 `https://github.com/login/device?user_code=...` 预填验证页，后台按 `retry_after` 轮询 `/auth/token`，`callback` 等轮询结束后关闭窗口。
2. **浏览器一键连接登录（网页确认码）**：调 `POST /auth/connect/start` 拿 `connect_url` 与 `confirm_code`，自开 Chrome 打开连接页，用户核对确认码并批准后由 `/auth/connect/poll` 换取 JWT。
3. **粘贴 JWT Token 登录**：粘贴 `eyJ...` 格式 JWT（或带 `Bearer` 前缀），校验 `/me` 后保存。
4. **读取本机官方 CLI 登录凭证**：只读导入 `~/.free-pi/agent/credentials.json`（校验签发服务器与有效期）。

## 续期与防风控

FreePi 签发的 JWT 寿命约 90 天，上游没有 refresh token 端点，因此插件**不挂假 `refresh`**（并设置 `keepAlive: false`），在 JWT `exp` 到期或上游返回 401 时明确标 `signIn: "expired"` 引导重新登录；`429` 限流、`5xx` 等临时错误一律 `signIn: "kept"` 并按 `retry-after` / `clears_at` 退避。

## 数据目录

默认 `D:/MagpieData/freepi`（临时浏览器 profile 与目录缓存），可用环境变量 `FREEPI_DATA_DIR` 覆盖；上游地址可用 `FREEPI_BASE_URL` 覆盖（测试用）。插件绝不直接修改 `~/.config/magpie` 下的文件。
