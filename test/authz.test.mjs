// The gate on third-party checks (src/worker.js): the shell's page token and Cloudflare's Turnstile. Both are checked
// before the cache and every source, so a refused request costs nothing.
import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { tokenOK, uaClass, thirdPartyGate, exitsOf, MAX_EXITS } from "../src/worker.js";

const SECRET = "test-secret";
const TS = { TURNSTILE_SITEKEY: "key", TURNSTILE_SECRET: "secret" };
// A passed human check's cookie: HMAC-SHA-256 hex over "ipqs-h|<address>|<exp>", as src/worker.js signs it.
const clearance = (ip, exp, secret = TS.TURNSTILE_SECRET) =>
  `ipqs_h=${exp}.${createHmac("sha256", secret).update(`ipqs-h|${ip}|${exp}`).digest("hex")}`;
const goodExp = () => Math.floor(Date.now() / 1000) + 600;
const now = 1_700_000_000;
const sign = (exp, scope, nonce = "n0nce", secret = SECRET) => {
  const mac = createHmac("sha256", secret).update(`v1|${exp}|${nonce}|${scope}`).digest("base64url");
  return `v1.${exp}.${nonce}.${scope}.${mac}`;
};
const req = (headers = {}) => new Request("https://ipqs.example/api/check?ip=8.8.8.8", {
  headers: { "CF-Connecting-IP": "9.9.9.9", ...headers },
});
const ctx = { waitUntil() {} };

test("a page token is the shell's v1 five-part HMAC with scope ipqs", async () => {
  assert.equal(await tokenOK(sign(now + 300, "ipqs"), SECRET, "ipqs", now), true);
  assert.equal(await tokenOK(sign(now + 300, "dns,ipqs"), SECRET, "ipqs", now), true);
  assert.equal(await tokenOK(sign(now + 300, "*"), SECRET, "ipqs", now), true, "the service token");
  assert.equal(await tokenOK(sign(now + 300, "dns"), SECRET, "ipqs", now), false, "another tool's token");
  assert.equal(await tokenOK(sign(now - 1, "ipqs"), SECRET, "ipqs", now), false, "expired");
  assert.equal(await tokenOK(sign(now + 300, "ipqs", "n0nce", "other"), SECRET, "ipqs", now), false, "wrong secret");
  assert.equal(await tokenOK(sign(now + 300, "ipqs").replace(".ipqs.", ".dns."), SECRET, "ipqs", now), false, "tampered scope");
  assert.equal(await tokenOK("v1.1.n.scope", SECRET, "ipqs", now), false);
});

test("a hex signature verifies too (a small script's signer)", async () => {
  const mac = createHmac("sha256", SECRET).update(`v1|${now + 300}|n0nce|ipqs`).digest("hex");
  assert.equal(await tokenOK(`v1.${now + 300}.n0nce.ipqs.${mac}`, SECRET, "ipqs", now), true);
});

test("a deployment that configures neither gate asks nothing", async () => {
  assert.equal(await thirdPartyGate(req(), {}, ctx), null);
});

test("MS_AUTH_SECRET: a third-party check without or with a bad token is 401", async () => {
  const a = await thirdPartyGate(req(), { MS_AUTH_SECRET: SECRET }, ctx);
  assert.equal(a.status, 401);
  assert.equal((await a.json()).error, "no_token");
  const b = await thirdPartyGate(req({ Authorization: "Bearer v1.1.n.ipqs.bad" }), { MS_AUTH_SECRET: SECRET }, ctx);
  assert.equal(b.status, 401);
  assert.equal((await b.json()).error, "bad_token");
});

test("MS_AUTH_SECRET: a valid token goes through", async () => {
  const tok = sign(Math.floor(Date.now() / 1000) + 300, "ipqs");
  assert.equal(await thirdPartyGate(req({ Authorization: "Bearer " + tok }), { MS_AUTH_SECRET: SECRET }, ctx), null);
});

test("Turnstile configured: no token is 403 before siteverify is asked", async () => {
  // no network stub is provided: reaching siteverify would throw and fail the test
  const r = await thirdPartyGate(req(), { TURNSTILE_SITEKEY: "key", TURNSTILE_SECRET: "secret" }, ctx);
  assert.equal(r.status, 403);
  assert.equal((await r.json()).error, "turnstile");
});

test("Turnstile configured: a passed human check's cookie stands in for a token, for thirty minutes and only here", async () => {
  const exp = goodExp();
  const rec = {};
  assert.equal(await thirdPartyGate(req({ Cookie: clearance("9.9.9.9", exp) }), TS, ctx, { rec }), null);
  const m = /^ipqs_h=(\d{10})\.([0-9a-f]{64}); Path=\/; Max-Age=1800; HttpOnly; Secure; SameSite=Lax$/.exec(rec.humanCookie);
  assert.ok(m, "the pass is slid forward");
  const slid = +m[1], t = Math.floor(Date.now() / 1000);
  assert.ok(slid >= t + 1690 && slid <= t + 1810);
  assert.equal((await thirdPartyGate(req({ Cookie: clearance("8.8.8.8", exp) }), TS, ctx)).status, 403, "another connection");
  assert.equal((await thirdPartyGate(req({ Cookie: clearance("9.9.9.9", exp - 3600) }), TS, ctx)).status, 403, "expired");
  assert.equal((await thirdPartyGate(req({ Cookie: clearance("9.9.9.9", goodExp() + 3600) }), TS, ctx)).status, 403, "far future");
  assert.equal((await thirdPartyGate(req({ Cookie: clearance("9.9.9.9", exp, "other") }), TS, ctx)).status, 403, "another signer");
  assert.equal((await thirdPartyGate(req({ Cookie: "ipqs_h=9.9.9.9.abc" }), TS, ctx)).status, 403);
});

test("X-MS-Exits: a page-named exit skips Turnstile but not the page token", async () => {
  assert.equal(await thirdPartyGate(req(), { ...TS, MS_AUTH_SECRET: SECRET }, ctx, { exitClaim: true }).then(r => r && r.status), 401);
  const tok = sign(Math.floor(Date.now() / 1000) + 300, "ipqs");
  assert.equal(await thirdPartyGate(req({ Authorization: "Bearer " + tok }), { ...TS, MS_AUTH_SECRET: SECRET }, ctx, { exitClaim: true }), null);
  // a claim does not leave a clearance cookie: it covers this page's own exits, nothing else
  const rec = {};
  await thirdPartyGate(req(), TS, ctx, { exitClaim: true, rec });
  assert.equal(rec.humanCookie, undefined);
});

test("exitsOf keeps a short list of public addresses", () => {
  assert.deepEqual(exitsOf("8.8.8.8, 8.8.4.4,8.8.8.8,10.0.0.1,nonsense"), ["8.8.8.8", "8.8.4.4"]);
  assert.equal(exitsOf(null).length, 0);
  assert.equal(exitsOf("").length, 0);
  assert.equal(exitsOf("x".repeat(1025)).length, 0);
  const many = Array.from({ length: 20 }, (_, i) => `1.1.1.${i + 1}`).join(",");
  assert.equal(exitsOf(many).length, MAX_EXITS);
});

test("the user-agent class never keeps the string", () => {
  assert.equal(uaClass("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"), "browser");
  assert.equal(uaClass("curl/8.5.0"), "script");
  assert.equal(uaClass("python-requests/2.31"), "script");
  assert.equal(uaClass("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0 Safari/537.36"), "script");
  assert.equal(uaClass(""), "unknown");
  assert.equal(uaClass("Some Appliance"), "unknown");
});
