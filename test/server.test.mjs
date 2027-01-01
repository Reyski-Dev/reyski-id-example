import test from "node:test";
import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, sign } from "node:crypto";
import { verifyJwt, verifyWebhookSignature } from "../server.mjs";

const ISSUER = "https://connect.reyski.com/auth/v1/";
const BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout";

function b64url(input) {
  return Buffer.from(input).toString("base64url");
}

function makeEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  return { privateKey, jwks: { keys: [{ ...jwk, kid: "k1", alg: "EdDSA" }] } };
}

function signJwt(privateKey, payload, header = { alg: "EdDSA", kid: "k1" }) {
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const data = Buffer.from(`${h}.${p}`, "ascii");
  const sig = header.alg === "RS256" ? sign("sha256", data, privateKey) : sign(null, data, privateKey);
  return `${h}.${p}.${b64url(sig)}`;
}

test("verifyWebhookSignature accepts platform-format signatures and rejects tampering", () => {
  const secret = "whsec_example_secret";
  const now = 1_800_000_000;
  const body = JSON.stringify({ id: "evt_1", type: "grant.revoked", data: { user_ref: "u_abc" } });

  // 独立计算期望的 HMAC，确认与平台签名格式一致
  const expected = createHmac("sha256", secret).update(`${now}.${body}`, "utf8").digest("hex");
  const header = `t=${now},v1=${expected}`;

  assert.equal(verifyWebhookSignature(secret, header, body, now), true);
  // 头部片段顺序与空白不影响解析
  assert.equal(verifyWebhookSignature(secret, `v1=${expected}, t=${now}`, body, now), true);
  // 时间容差：300s 内通过，超过拒绝（前后都检查）
  assert.equal(verifyWebhookSignature(secret, header, body, now + 300), true);
  assert.equal(verifyWebhookSignature(secret, header, body, now + 301), false);
  assert.equal(verifyWebhookSignature(secret, header, body, now - 301), false);
  // 篡改请求体 / 密钥不匹配
  assert.equal(verifyWebhookSignature(secret, header, `${body} `, now), false);
  assert.equal(verifyWebhookSignature("other", header, body, now), false);
  // 缺少 t / v1 或空头
  assert.equal(verifyWebhookSignature(secret, `v1=${expected}`, body, now), false);
  assert.equal(verifyWebhookSignature(secret, `t=${now}`, body, now), false);
  assert.equal(verifyWebhookSignature(secret, "", body, now), false);
});

test("verifyJwt verifies ID tokens via JWKS", () => {
  const { privateKey, jwks } = makeEd25519();
  const now = 1_800_000_000;
  const base = {
    iss: ISSUER,
    aud: "pilot-app",
    sub: "u_1",
    exp: now + 300,
    iat: now,
    email: "user@example.com",
  };
  const token = signJwt(privateKey, { ...base, nonce: "n1" });

  const claims = verifyJwt(token, jwks, { issuer: ISSUER, audience: "pilot-app", nonce: "n1", now });
  assert.equal(claims.sub, "u_1");
  assert.equal(claims.email, "user@example.com");

  assert.throws(
    () => verifyJwt(token, jwks, { issuer: ISSUER, audience: "pilot-app", nonce: "wrong", now }),
    /jwt_bad_nonce/,
  );
  assert.throws(
    () => verifyJwt(token, jwks, { issuer: "https://evil.example/", audience: "pilot-app", now }),
    /jwt_bad_issuer/,
  );
  assert.throws(
    () => verifyJwt(token, jwks, { issuer: ISSUER, audience: "other-app", now }),
    /jwt_bad_audience/,
  );
  assert.throws(
    () => verifyJwt(signJwt(privateKey, { ...base, exp: now - 60 }), jwks, { issuer: ISSUER, audience: "pilot-app", now }),
    /jwt_expired/,
  );
  assert.throws(
    () => verifyJwt(signJwt(privateKey, { ...base, nbf: now + 300 }), jwks, { issuer: ISSUER, audience: "pilot-app", now }),
    /jwt_not_yet_valid/,
  );
  assert.throws(
    () => verifyJwt(signJwt(privateKey, { ...base, iat: undefined }), jwks, { issuer: ISSUER, audience: "pilot-app", now }),
    /jwt_missing_iat/,
  );

  // aud 为数组时匹配任一
  const multi = signJwt(privateKey, { ...base, aud: ["other", "pilot-app"] });
  assert.equal(verifyJwt(multi, jwks, { issuer: ISSUER, audience: "pilot-app", now }).sub, "u_1");

  // 篡改载荷 -> 验签失败
  const parts = token.split(".");
  const tampered = `${parts[0]}.${b64url(JSON.stringify({ ...base, sub: "u_admin", nonce: "n1" }))}.${parts[2]}`;
  assert.throws(
    () => verifyJwt(tampered, jwks, { issuer: ISSUER, audience: "pilot-app", nonce: "n1", now }),
    /jwt_bad_signature/,
  );

  // 非允许算法：none / HS256
  assert.throws(() => verifyJwt(signJwt(privateKey, base, { alg: "none", kid: "k1" }), jwks, { now }), /jwt_alg_not_allowed/);
  assert.throws(() => verifyJwt(signJwt(privateKey, base, { alg: "HS256", kid: "k1" }), jwks, { now }), /jwt_alg_not_allowed/);

  // 不存在的 kid / 结构损坏
  assert.throws(() => verifyJwt(signJwt(privateKey, base, { alg: "EdDSA", kid: "unknown" }), jwks, { now }), /jwt_key_not_found/);
  assert.throws(() => verifyJwt("not.a.jwt", jwks, { now }), /jwt_malformed/);
});

test("verifyJwt enforces backchannel logout token rules", () => {
  const { privateKey, jwks } = makeEd25519();
  const now = 1_800_000_000;
  const base = { iss: ISSUER, aud: "pilot-app", sub: "u_1", exp: now + 300, iat: now };
  const logoutHeader = { alg: "EdDSA", kid: "k1", typ: "logout+jwt" };
  const logoutClaims = {
    ...base,
    sid: "sess-1",
    jti: "jti-1",
    events: { [BACKCHANNEL_EVENT]: {} },
  };
  const opts = { issuer: ISSUER, audience: "pilot-app", requireBackchannelEvent: true, now };

  const parsed = verifyJwt(signJwt(privateKey, logoutClaims, logoutHeader), jwks, opts);
  assert.equal(parsed.sid, "sess-1");
  assert.equal(parsed.jti, "jti-1");

  // 缺少 backchannel-logout 事件
  const noEvents = { ...logoutClaims };
  delete noEvents.events;
  assert.throws(() => verifyJwt(signJwt(privateKey, noEvents, logoutHeader), jwks, opts), /jwt_missing_logout_event/);

  // typ 不是 logout+jwt
  assert.throws(
    () => verifyJwt(signJwt(privateKey, logoutClaims, { alg: "EdDSA", kid: "k1" }), jwks, opts),
    /jwt_bad_typ/,
  );

  // logout token 不允许携带 nonce
  assert.throws(
    () => verifyJwt(signJwt(privateKey, { ...logoutClaims, nonce: "n1" }, logoutHeader), jwks, opts),
    /jwt_unexpected_nonce/,
  );

  // sid 与 sub 至少存在其一
  const noSubject = { ...logoutClaims };
  delete noSubject.sid;
  delete noSubject.sub;
  assert.throws(() => verifyJwt(signJwt(privateKey, noSubject, logoutHeader), jwks, opts), /jwt_missing_sid_or_sub/);

  // 仅带 sub 时可回退按 sub 匹配
  const subOnly = { ...logoutClaims };
  delete subOnly.sid;
  const parsedSubOnly = verifyJwt(signJwt(privateKey, subOnly, logoutHeader), jwks, opts);
  assert.equal(parsedSubOnly.sub, "u_1");
  assert.equal(parsedSubOnly.sid, undefined);
});

test("verifyJwt supports RS256 clients", () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" });
  const jwks = { keys: [{ ...jwk, kid: "r1", alg: "RS256" }] };
  const now = 1_800_000_000;
  const payload = { iss: ISSUER, aud: "pilot-app", sub: "u_1", exp: now + 300, iat: now, nonce: "n1" };
  const token = signJwt(privateKey, payload, { alg: "RS256", kid: "r1" });

  const claims = verifyJwt(token, jwks, { issuer: ISSUER, audience: "pilot-app", nonce: "n1", now });
  assert.equal(claims.sub, "u_1");
});
