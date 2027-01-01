# Reyski ID OIDC 最小示例

零依赖、单文件 `server.mjs`（Node ≥ 22），演示接入 Reyski ID（睿思奇开放平台 / Reyski Open）的完整最小闭环：

1. `GET /`：生成 `state`、`nonce`、PKCE `code_verifier` / `S256` challenge，跳转授权端点（`openid profile email`）。
2. `GET /auth/callback`：用 `code` + `code_verifier` + HTTP Basic 客户端认证换取令牌；用 JWKS 校验 ID Token（`iss`、`aud`、`exp`、`nbf`、`iat`、`nonce`，算法白名单 EdDSA/RS256）；建立本地会话。
3. `POST /logout`：清理本地会话，带 `id_token_hint` 与 `post_logout_redirect_uri` 跳转登出端点。
4. `POST /auth/backchannel-logout`：接收 `logout_token`，校验签名、`typ=logout+jwt`、`events` 含 backchannel-logout、不含 `nonce`、`iss`、`aud`、`exp`/`iat`，按 `sid`（优先）或 `sub` 清理本地会话，按 `jti` 去重；非法令牌返回 `400`。
5. `POST /webhooks/reyski`：校验 `x-reyski-signature: t=<ts>,v1=<hex>`（`HMAC-SHA256(secret, "<t>.<rawBody>")`，容差 300s），按 `x-reyski-idempotency-key` 幂等去重；返回 2xx 表示接收成功（非 2xx 平台会指数退避重试）。

> 仅用于联调与文档示例，不是生产模板。会话、state、幂等键都在内存中，未实现持久化、CSRF、限流与安全响应头。

## 要求

- Node.js ≥ 22（使用内置 `fetch`、`node:crypto`、`node:test`，无任何第三方依赖）
- 已在[睿思奇开放平台](https://connect.reyski.com/developer)开通的应用：`client_id`（`app_...`）与 `client_secret`（一次性展示）

## 快速开始

```bash
git clone https://github.com/Reyski-Dev/reyski-id-example.git
cd reyski-id-example
cp .env.example .env
# 编辑 .env：填入 CLIENT_ID / CLIENT_SECRET / APP_BASE_URL / WEBHOOK_SECRET
node --env-file=.env server.mjs
```

或自己导出环境变量后执行 `npm start`（`npm start` 本身不会读取 `.env`）：

```bash
export CLIENT_ID=app_xxx
export CLIENT_SECRET=...
export APP_BASE_URL=http://127.0.0.1:8099
export WEBHOOK_SECRET=whsec_xxx
npm start
```

启动后打开 `http://127.0.0.1:8099/` 开始登录；`GET /healthz` 返回 `{"status":"ok"}` 用于健康检查。

## 在开放平台登记

在应用详情页登记以下 URI（`${APP_BASE_URL}` 替换为你的应用公网地址）：

| 平台字段 | 值 |
|---|---|
| Redirect URI / 回调 URI | `${APP_BASE_URL}/auth/callback` |
| Post Logout URI | `${APP_BASE_URL}` |
| Backchannel Logout URI | `${APP_BASE_URL}/auth/backchannel-logout` |
| Webhook URL | `${APP_BASE_URL}/webhooks/reyski` |

说明：

- 回调 URI 精确匹配（协议/主机/端口/路径/末尾斜杠），禁止通配符；生产必须 HTTPS。本地联调可用回环地址 `http://127.0.0.1:8099/auth/callback`。
- Post Logout URI 必须与 `client_uri` 同源且在客户端登记。
- Backchannel Logout URI 必须公网可达 HTTPS；平台不会向 `127.0.0.1` 投递。
- Webhook URL 生产必须 HTTPS；本地联调允许 `http://127.0.0.1` / `http://localhost`，平台拒绝解析到内网/保留地址与重定向。
- 申请 scope 仅 `openid`、`profile`、`email` 子集（`openid` 必选）；不提供 `groups`。

## 环境变量

| 变量 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `CLIENT_ID` | 是 | — | 应用 ID（`app_...`） |
| `CLIENT_SECRET` | 是 | — | 应用密钥，仅保存在服务端 |
| `ISSUER` | 否 | `https://connect.reyski.com/auth/v1/` | 必须以 `/` 结尾 |
| `APP_BASE_URL` | 否 | `http://127.0.0.1:8099` | 用于推导回调与 Post Logout URI |
| `WEBHOOK_SECRET` | 接收 Webhook 时必填 | — | 订阅创建/轮换时一次性展示的 `whsec_...` |
| `PORT` | 否 | `8099` | 监听端口 |
| `HOST` | 否 | `127.0.0.1` | 监听地址 |

如需单独覆盖地址，可设置 `REDIRECT_URI` 与 `POST_LOGOUT_REDIRECT_URI`（必须与平台登记值完全一致）。

## 路由

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/healthz` | 健康检查 |
| GET | `/` | 发起登录（302 到授权端点） |
| GET | `/auth/callback` | 回调：校验 state、换令牌、验签 ID Token、建立会话 |
| POST | `/logout` | 清理本地会话并跳转登出端点 |
| POST | `/auth/backchannel-logout` | 接收 `logout_token` 并清理会话 |
| POST | `/webhooks/reyski` | 校验 Webhook 签名并按幂等键去重 |

## 运行与测试

```bash
npm start   # 启动示例服务（需先导出环境变量，或使用 node --env-file=.env server.mjs）
npm test    # 运行 node:test，全部使用本地生成的密钥，无需网络
```

测试覆盖：

- Webhook 签名：合法签名、篡改 body、时间戳超出 300s 容差、密钥不匹配、缺少 `t`/`v1`。
- ID Token / logout token 验签：合法令牌、错误 `nonce`/`iss`/`aud`、过期、`nbf` 未到、篡改载荷、`alg: none`/`HS256`、未知 `kid`、结构损坏、数组 `aud`、backchannel 事件与 `typ=logout+jwt`、logout token 携带 `nonce`、缺少 `sid`/`sub`、RS256 客户端。

`server.mjs` 导出以下函数供测试复用：

- `verifyWebhookSignature(secret, header, rawBody, nowSec?, toleranceSec?)`
- `verifyJwt(token, jwks, opts?)`
- `createMinimalApp(env?, deps?)`

## 安全注意事项

- **仅用于演示**：state、会话、Webhook 幂等键与 `jti` 去重都在内存中，重启即丢失；未实现持久会话、CSRF 防护、速率限制、安全响应头与多实例共享。生产请使用成熟 Web 框架，并按[接入文档](https://connect.reyski.com/developer/docs)补齐。
- `client_secret` 与 `WEBHOOK_SECRET` 只能放在服务端环境变量或密钥管理系统，**不要写入前端、日志或仓库**；泄露时在开放平台轮换 `client_secret`（可选 1–24 小时旧密钥缓存）或执行泄露应急。
- 始终校验 `state`、`nonce`、`iss`、`aud`、`exp`/`nbf`，算法白名单只允许 `EdDSA`/`RS256`。
- 以 `sub` 作为用户唯一标识；`email` 只有 `email_verified === true` 时才可用于账号绑定。
- Webhook 必须使用原始请求体验签、常量时间比较，并校验 300s 时间容差。
- 示例未实现 refresh token 与 UserInfo；refresh 只能在 access token 到期前 ≤5 分钟或过期后进行（提前刷新会导致 400 并作废 refresh token 与会话）。
- Cookie 在生产环境应加 `Secure`；示例为本地 HTTP 联调仅设置了 `HttpOnly; SameSite=Lax`。

## 相关资源

- 接入文档：https://connect.reyski.com/developer/docs
- Agent Skill：https://github.com/Reyski-Dev/reyski-id-skill
- Harbor 目录条目：https://harbor.reyski.com/skill/reyski-id-oidc
- 开发者协议：https://connect.reyski.com/developer/agreement
- 发现文档：https://connect.reyski.com/auth/v1/.well-known/openid-configuration

## 许可

MIT，见 [LICENSE](./LICENSE)。
