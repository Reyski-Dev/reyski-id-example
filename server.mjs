#!/usr/bin/env node
// Reyski ID OIDC 最小示例服务端（零第三方依赖，Node >= 22）
// 覆盖：授权跳转（授权码 + PKCE S256）→ 回调换取令牌 → ID Token 验签（JWKS）→ 本地会话
//       → RP-Initiated Logout → Backchannel Logout 接收 → Webhook 验签与幂等去重。
// 仅用于联调与文档示例；生产请使用成熟框架并补充持久会话、CSRF、限流与安全响应头。
import { createServer } from "node:http";
import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify as cryptoVerify } from "node:crypto";
import { pathToFileURL } from "node:url";

const ALLOWED_ALGS = new Set(["EdDSA", "RS256"]);
const BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout";

function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function fromB64url(str) {
  return Buffer.from(str, "base64url");
}

function algMatches(keyAlg, headerAlg) {
  if (!keyAlg) return true;
  if (keyAlg === headerAlg) return true;
  // JWKS 里 Ed25519 公钥的 alg 可能标为 "Ed25519"，令牌头部通常声明 "EdDSA"
  return headerAlg === "EdDSA" && keyAlg === "Ed25519";
}

/** 校验平台 Webhook 签名：x-reyski-signature: t=<秒>,v1=<hex>，消息为 "<t>.<rawBody>"。 */
export function verifyWebhookSignature(secret, header, rawBody, nowSec = Math.floor(Date.now() / 1000), toleranceSec = 300) {
  const parts = String(header || "").split(",").map((s) => s.trim());
  let t = NaN;
  let v1 = "";
  for (const p of parts) {
    const i = p.indexOf("=");
    if (i <= 0) continue;
    const k = p.slice(0, i);
    const v = p.slice(i + 1);
    if (k === "t") t = Number.parseInt(v, 10);
    if (k === "v1") v1 = v;
  }
  if (!Number.isFinite(t) || !v1) return false;
  if (Math.abs(nowSec - t) > toleranceSec) return false;
  const expected = createHmac("sha256", secret).update(`${t}.${rawBody}`, "utf8").digest("hex");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(v1, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * 用 JWKS 校验 JWT 签名与标准声明（iss / aud / exp / iat / nbf / nonce / events）。
 * Backchannel logout token 额外要求：typ=logout+jwt、无 nonce、events 含 backchannel-logout、sid/sub 至少其一。
 * 返回 claims，失败抛错（错误消息可用于测试断言）。
 */
export function verifyJwt(token, jwks, opts = {}) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) throw new Error("jwt_malformed");
  const [h, p, s] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(fromB64url(h).toString("utf8"));
    payload = JSON.parse(fromB64url(p).toString("utf8"));
  } catch {
    throw new Error("jwt_malformed");
  }
  if (!header || typeof header !== "object" || !ALLOWED_ALGS.has(header.alg)) {
    throw new Error(`jwt_alg_not_allowed:${header?.alg}`);
  }
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => (header.kid ? k.kid === header.kid : true) && algMatches(k.alg, header.alg));
  if (!jwk) throw new Error("jwt_key_not_found");
  const key = createPublicKey({ key: jwk, format: "jwk" });
  const data = Buffer.from(`${h}.${p}`, "ascii");
  const sig = fromB64url(s);
  const ok = header.alg === "EdDSA" ? cryptoVerify(null, data, key, sig) : cryptoVerify("sha256", data, key, sig);
  if (!ok) throw new Error("jwt_bad_signature");
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  if (opts.issuer && payload.iss !== opts.issuer) throw new Error("jwt_bad_issuer");
  if (opts.audience) {
    const aud = payload.aud;
    const match = typeof aud === "string" ? aud === opts.audience : Array.isArray(aud) && aud.includes(opts.audience);
    if (!match) throw new Error("jwt_bad_audience");
  }
  if (typeof payload.exp !== "number" || payload.exp <= now - 30) throw new Error("jwt_expired");
  if (typeof payload.iat !== "number") throw new Error("jwt_missing_iat");
  if (typeof payload.nbf === "number" && payload.nbf > now + 30) throw new Error("jwt_not_yet_valid");
  if (opts.nonce && payload.nonce !== opts.nonce) throw new Error("jwt_bad_nonce");
  if (opts.requireBackchannelEvent) {
    if (header.typ !== "logout+jwt") throw new Error("jwt_bad_typ");
    if (payload.nonce !== undefined) throw new Error("jwt_unexpected_nonce");
    const ev = payload.events;
    if (!ev || typeof ev !== "object" || !Object.prototype.hasOwnProperty.call(ev, BACKCHANNEL_EVENT)) {
      throw new Error("jwt_missing_logout_event");
    }
    if (!payload.sid && !payload.sub) throw new Error("jwt_missing_sid_or_sub");
  }
  return payload;
}

async function fetchJson(url, init) {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`http_${res.status}`);
  return res.json();
}

export function createMinimalApp(env = process.env, deps = {}) {
  const config = {
    issuer: (env.ISSUER || "https://connect.reyski.com/auth/v1/").replace(/\/?$/, "/"),
    clientId: env.CLIENT_ID || "",
    clientSecret: env.CLIENT_SECRET || "",
    baseUrl: (env.APP_BASE_URL || "http://127.0.0.1:8099").replace(/\/+$/, ""),
    redirectUri: env.REDIRECT_URI || `${(env.APP_BASE_URL || "http://127.0.0.1:8099").replace(/\/+$/, "")}/auth/callback`,
    postLogoutRedirectUri: env.POST_LOGOUT_REDIRECT_URI || (env.APP_BASE_URL || "http://127.0.0.1:8099").replace(/\/+$/, ""),
    webhookSecret: env.WEBHOOK_SECRET || "",
  };
  const fetchImpl = deps.fetchImpl ?? fetch;
  const now = deps.now ?? (() => Math.floor(Date.now() / 1000));
  const states = new Map(); // state -> { nonce, verifier, expiresAt }
  const sessions = new Map(); // sid -> { claims, idToken }
  const seenWebhookKeys = new Set();
  const logoutJtis = new Set();
  let discoveryCache = null;
  let jwksCache = null;

  async function discovery() {
    if (discoveryCache) return discoveryCache;
    discoveryCache = await fetchJson(`${config.issuer}.well-known/openid-configuration`, {});
    return discoveryCache;
  }
  async function jwks() {
    if (jwksCache) return jwksCache;
    const d = await discovery();
    jwksCache = await fetchJson(d.jwks_uri, {});
    return jwksCache;
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url || "/", config.baseUrl);
    const method = (req.method || "GET").toUpperCase();
    const send = (status, body, headers = {}) => {
      const isString = typeof body === "string";
      const buf = Buffer.from(isString ? body : JSON.stringify(body), "utf8");
      res.writeHead(status, {
        "content-type": isString ? "text/plain; charset=utf-8" : "application/json; charset=utf-8",
        "cache-control": "no-store",
        ...headers,
      });
      res.end(buf);
    };
    try {
      if (method === "GET" && url.pathname === "/healthz") return send(200, { status: "ok" });
      if (method === "GET" && url.pathname === "/") {
        const d = await discovery();
        const state = b64url(randomBytes(24));
        const nonce = b64url(randomBytes(24));
        const verifier = b64url(randomBytes(32));
        const challenge = b64url(createHash("sha256").update(verifier, "ascii").digest());
        states.set(state, { nonce, verifier, expiresAt: now() + 600 });
        const u = new URL(d.authorization_endpoint);
        u.searchParams.set("response_type", "code");
        u.searchParams.set("client_id", config.clientId);
        u.searchParams.set("redirect_uri", config.redirectUri);
        u.searchParams.set("scope", "openid profile email");
        u.searchParams.set("state", state);
        u.searchParams.set("nonce", nonce);
        u.searchParams.set("code_challenge", challenge);
        u.searchParams.set("code_challenge_method", "S256");
        res.writeHead(302, { location: u.toString(), "cache-control": "no-store" });
        return res.end();
      }
      if (method === "GET" && url.pathname === "/auth/callback") {
        const err = url.searchParams.get("error");
        if (err) return send(400, `login failed: ${err}`);
        const state = url.searchParams.get("state") || "";
        const code = url.searchParams.get("code") || "";
        const st = states.get(state);
        states.delete(state);
        if (!st || st.expiresAt <= now()) return send(400, "login state invalid or expired");
        const d = await discovery();
        const basic = Buffer.from(`${encodeURIComponent(config.clientId)}:${encodeURIComponent(config.clientSecret)}`, "utf8").toString("base64");
        const tok = await fetchJson(d.token_endpoint, {
          method: "POST",
          headers: { authorization: `Basic ${basic}`, "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code,
            redirect_uri: config.redirectUri,
            code_verifier: st.verifier,
          }).toString(),
        });
        const claims = verifyJwt(tok.id_token, await jwks(), {
          issuer: config.issuer,
          audience: config.clientId,
          nonce: st.nonce,
          now: now(),
        });
        const sid = claims.sid || b64url(randomBytes(16));
        sessions.set(sid, { claims, idToken: tok.id_token });
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "set-cookie": `minimal_app_sid=${encodeURIComponent(sid)}; Path=/; HttpOnly; SameSite=Lax`,
          "cache-control": "no-store",
        });
        return res.end(
          `<h1>已登录</h1><p>sub: ${String(claims.sub)}</p><p>email: ${String(claims.email ?? "")}</p><form method="post" action="/logout"><button>退出</button></form>`,
        );
      }
      if (method === "POST" && url.pathname === "/logout") {
        const cookie = req.headers.cookie || "";
        const m = /minimal_app_sid=([^;]+)/.exec(cookie);
        let idToken = null;
        if (m) {
          const sid = decodeURIComponent(m[1]);
          idToken = sessions.get(sid)?.idToken ?? null;
          sessions.delete(sid);
        }
        const d = await discovery();
        const u = new URL(d.end_session_endpoint);
        if (idToken) u.searchParams.set("id_token_hint", idToken);
        u.searchParams.set("post_logout_redirect_uri", config.postLogoutRedirectUri);
        res.writeHead(302, {
          location: u.toString(),
          "set-cookie": "minimal_app_sid=; Path=/; HttpOnly; Max-Age=0; SameSite=Lax",
          "cache-control": "no-store",
        });
        return res.end();
      }
      if (method === "POST" && url.pathname === "/auth/backchannel-logout") {
        const raw = await readBody(req, 64 * 1024);
        const form = new URLSearchParams(raw);
        const token = form.get("logout_token") || "";
        try {
          const claims = verifyJwt(token, await jwks(), {
            issuer: config.issuer,
            audience: config.clientId,
            requireBackchannelEvent: true,
            now: now(),
          });
          // jti 去重：平台可能重复投递同一 logout token，重复请求直接 200
          const jti = typeof claims.jti === "string" ? claims.jti : "";
          if (jti) {
            if (logoutJtis.has(jti)) return send(200, { ok: true, duplicate: true });
            logoutJtis.add(jti);
            if (logoutJtis.size > 5000) logoutJtis.delete(logoutJtis.values().next().value);
          }
          if (claims.sid) sessions.delete(claims.sid);
          if (claims.sub) {
            for (const [sid, s] of sessions) if (s.claims.sub === claims.sub) sessions.delete(sid);
          }
          return send(200, { ok: true });
        } catch {
          return send(400, { error: "invalid_request" });
        }
      }
      if (method === "POST" && url.pathname === "/webhooks/reyski") {
        const raw = (await readBody(req, 256 * 1024)).toString("utf8");
        const sig = req.headers["x-reyski-signature"];
        if (!config.webhookSecret || typeof sig !== "string" || !verifyWebhookSignature(config.webhookSecret, sig, raw, now())) {
          return send(401, { error: "bad_signature" });
        }
        const key = req.headers["x-reyski-idempotency-key"];
        if (typeof key === "string" && key && seenWebhookKeys.has(key)) return send(200, { ok: true, duplicate: true });
        let event;
        try {
          event = JSON.parse(raw);
        } catch {
          return send(400, { error: "invalid_json" });
        }
        if (typeof key === "string" && key) {
          seenWebhookKeys.add(key);
          if (seenWebhookKeys.size > 5000) seenWebhookKeys.delete(seenWebhookKeys.values().next().value);
        }
        // 事件处理：client.disabled → 清理本地会话与数据；grant.revoked → 清理授权缓存；user.updated → 刷新资料
        return send(200, { ok: true, type: event?.type });
      }
      return send(404, { error: "not_found" });
    } catch (e) {
      return send(500, { error: "internal_error", message: e instanceof Error ? e.message : "unknown" });
    }
  });

  return { server, config, states, sessions };
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total > limit) {
        reject(new Error("payload_too_large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const isEntry = process.argv[1] ? pathToFileURL(process.argv[1]).href === import.meta.url : false;
if (isEntry) {
  const { server, config } = createMinimalApp(process.env);
  if (!config.clientId || !config.clientSecret) {
    process.stderr.write("CLIENT_ID / CLIENT_SECRET 未配置\n");
    process.exit(1);
  }
  const port = Number.parseInt(process.env.PORT || "8099", 10);
  const host = process.env.HOST || "127.0.0.1";
  server.listen(port, host, () => {
    process.stdout.write(`reyski-id-example listening on http://${host}:${port} (redirect_uri=${config.redirectUri})\n`);
  });
}
