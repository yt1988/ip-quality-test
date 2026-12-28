// ipqs Worker. Pages and assets are static files (public/, served without running this script); this script answers
//   GET /api/check            the visitor's own address
//   GET /api/check?ip=<addr>  any public IPv4 or IPv6 address
//   GET /api/check?format=json  the same answers and score as one JSON document (instead of the NDJSON stream)
// by asking every source in src/sources.mjs and the DNS blocklists at once, streaming each answer as it arrives, then
// scoring them all (src/score.mjs), and
//
// A check of an address that isn't the caller's own is the expensive kind, and the sources are free services: when the
// deployment configures them, it asks for the shell's page token (Authorization: Bearer v1…, scope ipqs) and a
// Cloudflare Turnstile token (X-Turnstile-Token) BEFORE any source is asked. A check of the caller's own address is
// free of both. A passed human check leaves a signed cookie for thirty minutes (bound to the connection), and the
// page may name its other exits in X-MS-Exits to skip only the Turnstile half; see the gate below. Both checks are off
// until MS_AUTH_SECRET / TURNSTILE_SITEKEY+TURNSTILE_SECRET are set, which is the self-hosted default. Each request
// also writes one Analytics Engine point (country, ASN, user-agent class, referer domain, cache hit, status,
// third-party or not), never the address.
//   GET /api/resolve?host=<name>  the first public address a hostname resolves to (Cloudflare's DoH)
//   GET [/<lang>]/r/<code>    a shared result (src/share.mjs): the language page with the grade in its link preview
//   GET  /api/turnstile       the Turnstile site key for the page's human-check test
//   POST /api/turnstile       {token}: verifies a token the page's Turnstile widget handed back (siteverify)
// Answers are cached per address for CACHE_TTL seconds, so a busy address costs the sources one lookup.
import { family, canon, isPublic, reverse } from "./ip.mjs";
import { SOURCES, DNSBL, ELSEWHERE, radarShare, firstAsn } from "./sources.mjs";
import { assess } from "./score.mjs";
import { kindOf } from "./seg.mjs";
import { decode, unpackResults, SHARE_PATH } from "./share.mjs";
import * as I18N from "./langs.mjs";
import { fromEntries } from "./compat.mjs";

const CACHE_TTL = 6 * 3600;
const CACHE_VER = "v1";
// Cloudflare Radar is AS-level: cached by ASN (not by address), for 12 hours; a missing answer is kept briefly so an
// AS without data is not asked again on every check. A check waits at most this long for an ASN from the other sources.
const RADAR_TTL = 12 * 3600, RADAR_FAIL_TTL = 600, RADAR_WAIT = 3500;
// The fresh-lookup limit the LIMIT binding enforces (wrangler.toml): said in the headers and the JSON, so scripts
// can read the policy instead of guessing. Keep the two in step when the binding changes.
const RATE_LIMIT = 20, RATE_WINDOW = 60;
const rateLimit = env => env.LIMIT ? { limit: RATE_LIMIT, window: RATE_WINDOW, fresh_only: true } : null;
const rateHeaders = env => env.LIMIT ? { "X-RateLimit-Limit": String(RATE_LIMIT), "X-RateLimit-Window": String(RATE_WINDOW) } : {};

const json = (body, status = 200, extra = {}) => new Response(JSON.stringify(body), {
  status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra },
});

/* ---------- the gate on third-party checks: the page token, then Cloudflare's human check ---------- */
// The shell signs v1.<exp>.<nonce>.<scope>.<hmac> (docs/tool-contract.md "端点鉴权"): the HMAC-SHA256 covers
// "v1|exp|nonce|scope" and the base64url signature; the scope is a comma list of capabilities, and this tool is "ipqs".
// A token is bound to the visitor by its short life, not by an address field. Exported for the tests.
const b64url = s => {
  const t = String(s).replace(/-/g, "+").replace(/_/g, "/"), pad = t + "=".repeat((4 - t.length % 4) % 4);
  try { return Uint8Array.from(atob(pad), c => c.charCodeAt(0)); } catch (e) { return null; }
};
export async function tokenOK(tok, secret, scope = "ipqs", now = Date.now() / 1000) {
  const p = String(tok || "").split(".");
  if (p.length !== 5 || p[0] !== "v1" || !p[2] || !p[3]) return false;
  const exp = Number(p[1]);
  if (!Number.isFinite(exp) || exp <= now) return false;
  const sig = /^[0-9a-f]{64}$/i.test(p[4]) ? Uint8Array.from(p[4].match(/../g), h => parseInt(h, 16)) : b64url(p[4]);
  if (!sig || sig.length !== 32) return false;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  if (!await crypto.subtle.verify("HMAC", key, sig, enc.encode(`v1|${p[1]}|${p[2]}|${p[3]}`))) return false;
  return p[3].split(",").some(s => { s = s.trim(); return s === "*" || s === scope; });
}

/* ---------- remembering a passed human check, and the visitor's own exits ---------- */
// A passed human check leaves a signed cookie for thirty minutes, bound to the connection's address: a reload or the
// next lookup of another address does not ask again. It is signed with the Turnstile secret under its own message
// prefix, so the same secret verifies Turnstile and this cookie without one being usable as the other.
const HUMAN_TTL = 1800, HUMAN_COOKIE = "ipqs_h", HUMAN_MSG = "ipqs-h";
function cookieOf(request, name) {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
}
async function hmacSign(secret, msg) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg)));
  return [...sig].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function hmacVerify(secret, msg, hex) {
  if (!/^[0-9a-f]{64}$/i.test(hex)) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const sig = Uint8Array.from(hex.match(/../g), h => parseInt(h, 16));
  return crypto.subtle.verify("HMAC", key, sig, new TextEncoder().encode(msg));
}
async function humanCookie(env, ip) {
  if (!env.TURNSTILE_SECRET || !ip) return "";
  const exp = Math.floor(Date.now() / 1000) + HUMAN_TTL;
  const sig = await hmacSign(env.TURNSTILE_SECRET, `${HUMAN_MSG}|${ip}|${exp}`);
  return `${HUMAN_COOKIE}=${exp}.${sig}; Path=/; Max-Age=${HUMAN_TTL}; HttpOnly; Secure; SameSite=Lax`;
}
async function humanCleared(request, env, now = Date.now() / 1000) {
  if (!env.TURNSTILE_SECRET) return false;
  const m = /^(\d{10})\.([0-9a-f]{64})$/i.exec(cookieOf(request, HUMAN_COOKIE));
  if (!m) return false;
  const exp = +m[1], ip = request.headers.get("CF-Connecting-IP") || "";
  if (!ip || exp <= now || exp > now + HUMAN_TTL + 60) return false;
  return hmacVerify(env.TURNSTILE_SECRET, `${HUMAN_MSG}|${ip}|${exp}`, m[2]).catch(() => false);
}
// The page names the visitor's other exits in X-MS-Exits: the addresses its own probes saw the visitor arrive from.
// A same-origin page request for one of them skips the human check (the page token still applies). This is a
// convenience for the page, not a security boundary: a script can send the header too. The list is capped and kept to
// public addresses; anything else in it is ignored.
export const MAX_EXITS = 8;
export function exitsOf(header) {
  if (!header || header.length > 1024) return [];
  const out = [];
  for (const raw of String(header).split(",")) {
    const ip = canon(raw.trim());
    if (ip && isPublic(ip) && !out.includes(ip)) out.push(ip);
    if (out.length >= MAX_EXITS) break;
  }
  return out;
}
function withCookie(res, cookie) {
  if (!cookie) return res;
  const h = new Headers(res.headers);
  h.append("Set-Cookie", cookie);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

// Turnstile, verified once per token and kept for the token's five minutes: the page reuses one token for several
// third-party checks (the batch page for up to 20), and a token is single-use at Cloudflare. The cache key is a digest
// of token and address, so a token copied to another connection is not accepted and no address is stored in the clear.
async function digest(s) {
  const b = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
  return [...b].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function humanOK(request, env, ctx) {
  const tok = (request.headers.get("X-Turnstile-Token") || "").trim();
  if (!tok || tok.length > 4096) return false;
  const ip = request.headers.get("CF-Connecting-IP") || "";
  const key = new Request("https://ipqs.cache/ts/" + await digest(tok + "|" + ip));
  if (await caches.default.match(key).catch(() => null)) return true;
  const body = new FormData();
  body.set("secret", env.TURNSTILE_SECRET); body.set("response", tok);
  if (ip) body.set("remoteip", ip);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body, signal: AbortSignal.timeout(8000) }).catch(() => null);
  const j = r && r.ok ? await r.json().catch(() => null) : null;
  if (!j || j.success !== true) return false;
  ctx.waitUntil(caches.default.put(key, new Response("1", { headers: { "Cache-Control": "public, max-age=300" } })).catch(() => {}));
  return true;
}

// null when a third-party check may go ahead; the 401/403 otherwise. Called before the cache lookup, the rate limit and
// every source, so a refused request costs nothing. Both checks are off when the deployment has no such configuration.
// opts.exitClaim (the requested address is in the page's X-MS-Exits) skips the human check but not the page token;
// opts.rec receives the Set-Cookie that remembers a passed human check, for the caller to put on its response.
export async function thirdPartyGate(request, env, ctx, opts = {}) {
  if (env.MS_AUTH_SECRET) {
    const m = /^Bearer\s+(.+)$/i.exec((request.headers.get("Authorization") || "").trim());
    const tok = m ? m[1].trim() : "";
    const www = { "WWW-Authenticate": 'Bearer scope="ipqs"', "Access-Control-Allow-Origin": "*" };
    if (!tok) return json({ error: "no_token", message: "Checking another address on this deployment needs the page's token (Authorization: Bearer …). Checking your own address does not." }, 401, www);
    if (!await tokenOK(tok, env.MS_AUTH_SECRET)) return json({ error: "bad_token", message: "The page token is missing, expired or for another tool; reload the page." }, 401, www);
  }
  if (env.TURNSTILE_SITEKEY && env.TURNSTILE_SECRET) {
    if (opts.exitClaim) return null;
    const ip = request.headers.get("CF-Connecting-IP") || "";
    if (!await humanCleared(request, env)) {
      if (!await humanOK(request, env, ctx)) return json({ error: "turnstile", message: "Checking another address needs a Cloudflare Turnstile token (X-Turnstile-Token) or a recent human-check cookie; the page gets one itself. The developer tools can render a widget with the site key from /api/turnstile." }, 403, { "Access-Control-Allow-Origin": "*" });
    }
    // remembered, and slid forward on every allowed check while the visitor stays active
    if (opts.rec) opts.rec.humanCookie = await humanCookie(env, ip);
  }
  return null;
}

/* ---------- what the deployment sees, for its own measurements: never the address ---------- */
// One Analytics Engine point per /api/check: country, ASN, user-agent class (browser / script / unknown), referer
// domain, status, cache hit and third-party or not. The user-agent string itself and the address are not written.
export function uaClass(ua) {
  if (!ua) return "unknown";
  if (/headless/i.test(ua)) return "script";
  if (/mozilla\/5\.0 \(/i.test(ua) && /\b(chrome|firefox|safari|edg|opr|version)\//i.test(ua)) return "browser";
  if (/^(curl|wget|python|node|deno|bun|go-http-client|undici|java|libwww|httpie|powershell|axios|okhttp|postman|scrapy|aiohttp|httpx|ruby|perl|php)/i.test(ua) || /\b(bot|spider|crawl|scan)/i.test(ua)) return "script";
  return "unknown";
}
function refererHost(h) {
  try { const u = new URL(h); return u.hostname.toLowerCase().slice(0, 96); } catch (e) { return ""; }
}
// Analytics Engine records a point only when it has exactly ONE index: with two or more the point is silently dropped
// (Cloudflare's docs, "If you attempt to provide multiple indexes, your data point will not be recorded"). That is why
// every point went missing from 2026-11-09 to 2026-12-08 while this call passed five (#171). The status is the index,
// because it is what a query filters on most; the rest are blobs. test/ae.test.mjs pins the count.
export function aePoint(cf, request, rec) {
  return {
    indexes: [String(rec.status || 200)],
    blobs: [String(cf.country || ""), cf.asn ? "AS" + cf.asn : "", uaClass(request.headers.get("User-Agent") || ""),
      refererHost(request.headers.get("Referer") || "")],
    doubles: [rec.third ? 1 : 0, rec.cached ? 1 : 0],
  };
}
function logCheck(env, request, rec) {
  if (!env.AE) return;
  try { env.AE.writeDataPoint(aePoint(request.cf || {}, request, rec)); } catch (e) {}
}

// The Tor Project's exit list, kept per isolate for an hour (and in Cloudflare's cache between isolates)
let TOR = { at: 0, set: null };
async function torList() {
  if (TOR.set && Date.now() - TOR.at < 3600e3) return TOR.set;
  const r = await fetch("https://check.torproject.org/torbulkexitlist", { cf: { cacheTtl: 3600, cacheEverything: true }, signal: AbortSignal.timeout(4500) });
  if (!r.ok) throw new Error("HTTP " + r.status);
  TOR = { at: Date.now(), set: new Set((await r.text()).split(/\s+/).filter(Boolean)) };
  return TOR.set;
}

async function dnsbl(ip, each = () => {}) {
  if (family(ip) !== 4) return [];          // the lists here only carry IPv4
  const rev = reverse(ip);
  return Promise.all(DNSBL.map(b => (async () => {
    let listed = null, codes;
    try {
      const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${rev}.${b.zone}&type=A`, { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(3500) });
      const j = await r.json();
      if (j.Status === 3) listed = false;
      else if (j.Status === 0) {
        const a = (j.Answer || []).filter(x => x.type === 1).map(x => x.data);
        if (!a.length) listed = false;
        else if (a.some(x => /^127\.255\.255\./.test(x))) listed = null;     // the list refused the resolver
        else { listed = a.some(x => /^127\./.test(x)); if (listed) codes = a.filter(x => /^127\./.test(x)); }
      }
    } catch (e) {}
    return { id: b.id, name: b.name, site: b.site(ip), listed, codes };
  })().then(r => { each(r); return r; })));
}

// The /24 portrait for the score (src/score.mjs): what the lists service's sweep of the neighbours' reverse names says,
// a fact no source gives the Worker. Asked once per /24 and cached six hours, in parallel with the sources. A slow or
// absent service leaves the score what the sources alone say; an answer is cached with the address's own, so the same
// address does not swing between checks.
const SEG_TIMEOUT = 2500;
async function segNear(env, ip, v, ctx) {
  if (!env.SEG_URL || v !== 4) return null;
  const base = ip.split(".").slice(0, 3).join(".") + ".0";
  const key = new Request(`https://ipqs.cache/${CACHE_VER}/seg/${base}`);
  const hit = await caches.default.match(key).catch(() => null);
  if (hit) return hit.json().catch(() => null);
  let near = null;
  try {
    const r = await fetch(env.SEG_URL.replace(/\/+$/, "") + "/v1/seg?ip=" + ip, { signal: AbortSignal.timeout(SEG_TIMEOUT) });
    if (r.ok) {
      const j = await r.json(), k = kindOf(j.rdns || {}, (j.lists || {}).dc || 0);
      near = { kind: k.kind, named: (j.rdns || {}).named || 0, of: 256 };
    }
  } catch (e) {}
  // only an answer is kept at the /24: after a timeout the next address of the range asks again
  if (near) ctx.waitUntil(caches.default.put(key, new Response(JSON.stringify(near), {
    headers: { "Content-Type": "application/json", "Cache-Control": `public, max-age=${CACHE_TTL}` },
  })).catch(() => {}));
  return near;
}

// Cloudflare Radar: share of the AS's HTTP requests in the last 7 days that Cloudflare classified as likely human vs
// likely automated. Only the ASN goes to Cloudflare, never the checked or visitor address; answers (and failures) are
// cached by ASN in Cloudflare's cache. Absent RADAR_TOKEN turns it off. A top-level supplement, not a source row.
async function radarBot(env, asn, ctx) {
  if (!env.RADAR_TOKEN || !asn) return null;
  const key = new Request(`https://ipqs.cache/${CACHE_VER}/radar/${asn}`);
  const hit = await caches.default.match(key).catch(() => null);
  if (hit) {
    const j = await hit.json().catch(() => null);
    return j && j.ok ? j.d : null;
  }
  let d = null;
  try {
    const r = await fetch(`https://api.cloudflare.com/client/v4/radar/http/summary/BOT_CLASS?asn=${encodeURIComponent(asn)}&dateRange=7d&format=json`, {
      headers: { Authorization: `Bearer ${env.RADAR_TOKEN}`, Accept: "application/json" },
      signal: AbortSignal.timeout(4000),
    });
    if (r.ok) {
      const j = await r.json();
      if (j && j.success === true) d = radarShare(j);
    }
  } catch (e) {}
  if (ctx && ctx.waitUntil) ctx.waitUntil(caches.default.put(key, new Response(JSON.stringify({ ok: !!d, d }), {
    headers: { "Content-Type": "application/json", "Cache-Control": `public, max-age=${d ? RADAR_TTL : RADAR_FAIL_TTL}` },
  })).catch(() => {}));
  return d;
}

// A promise for the first ASN the running sources report: resolves as soon as one answers, or null when they are all
// done or after RADAR_WAIT, so a check with no ASN never waits on Radar instead of finishing.
function asnGate() {
  let resolve, finished = false;
  const timer = setTimeout(() => finish(null), RADAR_WAIT);
  const p = new Promise(r => { resolve = r; });
  function finish(v) {
    if (finished) return;
    finished = true; clearTimeout(timer); resolve(v);
  }
  return { p, see(v) { if (v != null && Number.isFinite(+v) && +v > 0) finish(+v); }, done() { finish(null); } };
}

// keyed: does this deployment have the secrets a source needs?
const enabled = (s, env) => !s.key || s.key.every(k => env[k]);

async function runSource(s, ip, ctx) {
  const t0 = Date.now();
  try {
    const d = await s.run(ip, ctx);
    for (const k in d) if (d[k] === undefined || d[k] === null || d[k] === "") delete d[k];
    return { id: s.id, name: s.name, site: s.site(ip), ok: true, ms: Date.now() - t0, d };
  } catch (e) {
    return { id: s.id, name: s.name, site: s.site(ip), ok: false, ms: Date.now() - t0, err: String(e && e.message || e).slice(0, 80) };
  }
}

// Why a source is skipped for this address: needs secrets this deployment lacks, IPv4 only, or the visitor's own address only.
// The IPv4 check comes before "asked by the page": a browser-only source that refuses IPv6 (SANS ISC) must be skipped as
// IPv4-only, or the page asks it on an IPv6 address and shows its error.
export function skipOf(s, ip, self, env) {
  if (s.id === "lists" && !env.SEG_URL) return "off";
  if (!enabled(s, env)) return "key";
  if (family(ip) === 6 && s.v6 === false) return "v4";
  if (s.browser === "only" && !(s.opt || []).some(k => env[k])) return "browser";   // asked by the page itself
  if (s.own && !self) return "own";
  return null;
}

// The answer is NDJSON, one line per event, so the page fills each source's row the moment it answers:
//   {"t":"start", ip, v, self, skip: {id: why}, bl: [ids], n}  what will answer (n sources), before any answer
//   {"t":"src", id, ok, ms, d | err}                          one source
//   {"t":"bl", id, listed, codes?}                            one blocklist
//   {"t":"done", score, grade, parts, notes, uses, summary, seg, at, cached, elsewhere}
//
// One round of answers, shared by the stream and by ?format=json: the cache, the sources, the blocklists and the score.
// send() is the stream's writer, or a no-op for JSON.
async function collect({ request, env, ctx, ip, self, v, hit, skip, send }) {
  const cache = caches.default, key = new Request(`https://ipqs.cache/${CACHE_VER}/${ip}`);
  let raw, cached = false, radar = null;
  // what Cloudflare sees for this very request: the visitor's own address only, never cached
  const own = !skip.cloudflare ? runSource(SOURCES.find(s => s.own), ip, { env, cf: request.cf }).then(r => { send({ t: "src", ...r }); return r; }) : null;
  const sendRadar = async r => {
    radar = r && typeof r.human === "number" ? r : null;
    await send({ t: "radar", ok: !!radar, d: radar || undefined });
    return radar;
  };
  if (hit) {
    raw = await hit.json(); cached = true;
    // A cached answer is served as it was read: a source that failed last time is not asked again on every hit.
    // Retrying those (SANS ISC, OTX, an RIR that refuses Cloudflare) on each hit is what made a cached answer cost
    // subrequests and seconds; the page still asks its own browser-retry sources after the result.
    // Sources added since the answer was cached are asked now, and ones no longer used are dropped.
    const ctx2 = { env, torList };
    const kept = raw.sources.filter(r => SOURCES.some(s => s.id === r.id && !skip[s.id]));
    const missing = SOURCES.filter(s => !s.own && !skip[s.id] && !kept.some(r => r.id === s.id));
    raw.sources = missing.length ? [...kept, ...await Promise.all(missing.map(s => runSource(s, ip, ctx2)))] : kept;
    for (const r of raw.sources) await send({ t: "src", ...r });
    for (const b of raw.dnsbl) await send({ t: "bl", ...b });
    // Radar is not a source row: serve the cached result, or (for an answer cached before it moved out) ask by ASN
    if (env.RADAR_TOKEN) {
      let r = raw.radar && typeof raw.radar.human === "number" ? raw.radar : null;
      if (!r) {
        const asn = firstAsn(raw.sources);
        const d = asn ? await radarBot(env, asn, ctx) : null;
        r = d ? { asn, human: d.human, bot: d.bot, days: 7 } : null;
      }
      await sendRadar(r);
    }
  } else {
    const ctx2 = { env, torList };
    const list = SOURCES.filter(s => !s.own && !skip[s.id]);
    // Radar needs the ASN another source reports: it waits on the first one, while every source still runs at once
    const gate = env.RADAR_TOKEN ? asnGate() : null;
    const jobs = list.map(s => runSource(s, ip, ctx2).then(r => {
      if (gate && r.ok && r.d) gate.see(r.d.asn);
      send({ t: "src", ...r });
      return r;
    }));
    if (gate) Promise.all(jobs).then(() => gate.done());
    const radarP = gate ? (async () => {
      const asn = await gate.p;
      const d = asn ? await radarBot(env, asn, ctx) : null;
      return sendRadar(d ? { asn, human: d.human, bot: d.bot, days: 7 } : null);
    })() : Promise.resolve(null);
    // the /24 portrait is asked beside the sources, never after them
    const [sources, bl, seg] = await Promise.all([
      Promise.all(jobs),
      dnsbl(ip, b => send({ t: "bl", ...b })),
      segNear(env, ip, v, ctx),
    ]);
    const r = await radarP;
    raw = { at: new Date().toISOString(), sources, dnsbl: bl, seg, ...(r ? { radar: r } : {}) };
    ctx.waitUntil(cache.put(key, new Response(JSON.stringify(raw), { headers: { "Content-Type": "application/json", "Cache-Control": `public, max-age=${CACHE_TTL}` } })));
  }
  const sources = own ? [await own, ...raw.sources] : raw.sources;
  // an answer cached before /24 portraits were read has none: it scores as it did until its six hours are up
  const seg = raw.seg || null;
  const result = assess(sources.filter(s => s.ok).map(s => ({ id: s.id, data: s.d })), raw.dnsbl, seg);
  return { sources, dnsbl: raw.dnsbl, at: raw.at, cached, result, seg, radar };
}

async function check(request, env, ctx, rec = {}) {
  const url = new URL(request.url);
  const me = canon(request.headers.get("CF-Connecting-IP") || "");
  const asked = (url.searchParams.get("ip") || "").trim();
  const ip = asked ? canon(asked) : me;
  if (!ip) return json({ error: "bad_ip" }, 400);
  if (!isPublic(ip)) return json({ error: "private", ip }, 400);
  const self = ip === me, v = family(ip);
  // another address is a third-party check: the expensive kind, and gated before anything is cached or asked.
  // An address the page names as one of the visitor's own exits skips the human check, not the page token.
  const third = !self;
  const claimed = third && exitsOf(request.headers.get("X-MS-Exits")).includes(ip);
  rec.third = third;
  if (third) {
    const no = await thirdPartyGate(request, env, ctx, { exitClaim: claimed, rec });
    if (no) return no;
  }
  const seal = res => withCookie(res, rec.humanCookie);
  // ?fresh=1 skips the cached answer: the page's own "check fresh" button, for when the visitor wants a new reading
  const fresh = url.searchParams.get("fresh") === "1";

  const cache = caches.default, key = new Request(`https://ipqs.cache/${CACHE_VER}/${ip}`);
  const hit = fresh ? null : await cache.match(key);
  rec.cached = !!hit;
  // a fresh lookup spends the sources' free quotas: limited per visitor when the binding exists
  if (!hit && env.LIMIT && me) {
    const { success } = await env.LIMIT.limit({ key: me });
    if (!success) return seal(json({ error: "rate", limit: RATE_LIMIT, window: RATE_WINDOW }, 429, { "Retry-After": String(RATE_WINDOW), ...rateHeaders(env) }));
  }
  const skip = fromEntries(SOURCES.map(s => [s.id, skipOf(s, ip, self, env)]).filter(([, why]) => why));
  const blIds = v === 4 ? DNSBL.map(b => b.id) : [];

  // ?format=json: the same answers and score as one JSON document, for scripts (no stream, so it waits for the slowest
  // source). CORS is open: there is nothing to authenticate and the answer is public.
  if (url.searchParams.get("format") === "json") {
    const { sources, dnsbl: bl, at, cached, result, seg, radar } = await collect({ request, env, ctx, ip, self, v, hit, skip, send: async () => {} });
    return seal(json({ ip, version: v, self, at, cached, seg, radar, rate_limit: rateLimit(env), elsewhere: ELSEWHERE.map(([name, f]) => [name, f(ip)]), sources, dnsbl: bl, ...result },
      200, { "Access-Control-Allow-Origin": "*", ...rateHeaders(env) }));
  }

  const { readable, writable } = new TransformStream();
  const w = writable.getWriter(), enc = new TextEncoder();
  const send = o => w.write(enc.encode(JSON.stringify(o) + "\n")).catch(() => {});

  ctx.waitUntil((async () => {
    try {
      await send({ t: "start", ip, v, self, skip, bl: blIds, n: SOURCES.filter(s => !skip[s.id]).length, radar: !!env.RADAR_TOKEN });
      const { at, cached, result, seg, radar } = await collect({ request, env, ctx, ip, self, v, hit, skip, send });
      await send({ t: "done", ...result, seg, at, cached, radar, elsewhere: ELSEWHERE.map(([name, f]) => [name, f(ip)]) });
    } catch (e) {
      await send({ t: "error", error: "internal" });
    } finally {
      await w.close().catch(() => {});
    }
  })());
  return seal(new Response(readable, { headers: { "Content-Type": "application/x-ndjson; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...rateHeaders(env) } }));
}

// A hostname the visitor typed: Cloudflare's DoH (A, else AAAA), the first public address, cached for six hours.
// Only names are accepted, and only public answers come back: this never reaches a private address.
const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$/i;
async function resolveHost(host, ctx) {
  const key = new Request("https://ipqs.cache/host/" + host);
  const hit = await caches.default.match(key);
  if (hit) { const j = await hit.json(); return j.ip || null; }
  const put = (body, ms) => ctx.waitUntil(caches.default.put(key, new Response(JSON.stringify(body), {
    headers: { "Content-Type": "application/json", "Cache-Control": `public, max-age=${ms}` },
  })));
  for (const type of ["A", "AAAA"]) {
    const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`, {
      headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(4000),
    }).catch(() => null);
    if (!r || !r.ok) continue;
    const j = await r.json().catch(() => null);
    const ips = ((j && j.Answer) || []).filter(x => x.type === 1 || x.type === 28).map(x => canon(x.data)).filter(x => x && isPublic(x));
    if (ips.length) { put({ ip: ips[0] }, 21600); return ips[0]; }
  }
  // a name with no public address is not asked again and again; five minutes, so a name that starts resolving is seen
  put({}, 300);
  return null;
}

// A shared result: the language page as it is, with its link preview naming the grade and score (the page itself
// reads the result from its address). A link this code can't read gets the plain page.
async function shared(request, env, m) {
  const url = new URL(request.url), slug = m[1] || "", lang = I18N.BY_SLUG[slug];
  if (lang === undefined || !env.ASSETS) return null;
  // a result code that can't be read is a dead link: 404, as any unknown path (the shell shows the site's page)
  // (the Worker can decompress any link; should that ever fail, the page is served as it is, without the preview)
  let P;
  try { P = await decode(m[2]); } catch (e) { return null; }
  const d = I18N.LANG[lang];
  if (!P) return new Response("Not found", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  const page = await env.ASSETS.fetch(new Request(new URL("/" + (slug ? slug + "/" : ""), url), { headers: request.headers }));
  if (!page.ok) return page;
  const res = new Response(page.body, page);
  res.headers.set("Cache-Control", "public, max-age=0, must-revalidate");
  res.headers.delete("ETag");
  const { res: results, bl, seg } = unpackResults(P), r = assess(results, bl, seg);
  const fill = (s, v) => { for (const k in v) s = s.split("{" + k + "}").join(v[k]); return s; };
  // a shared result is someone else's result (or a link opened later): never "my IP quality"
  const title = fill(d.og_r_title_other, { g: r.grade, s: r.score, v: d["g_" + r.grade] }), desc = d["d_" + r.grade];
  const image = url.origin + "/og/" + (slug || "en") + "-" + r.grade.toLowerCase() + ".png";
  const set = v => ({ element(e) { e.setAttribute("content", v); } });
  return new HTMLRewriter()
    .on("html", { element(e) { e.setAttribute("data-shared", ""); } })
    .on("title", { element(e) { e.setInnerContent(title + " · " + d.app_name); } })
    .on('meta[name="description"]', set(desc))
    .on('meta[name="robots"]', set("noindex, follow"))
    .on('meta[property="og:title"], meta[name="twitter:title"]', set(title))
    .on('meta[property="og:description"], meta[name="twitter:description"]', set(desc))
    .on('meta[property="og:url"]', set(url.origin + url.pathname))
    .on('meta[property="og:image"], meta[name="twitter:image"]', set(image))
    .transform(res);
}

// Cloudflare's human check (Turnstile), measured on the page: GET names the site key, POST verifies the token the
// widget handed back. Both are 404 until TURNSTILE_SITEKEY and TURNSTILE_SECRET are set; the page then leaves the test out.
async function turnstile(request, env) {
  if (!env.TURNSTILE_SITEKEY || !env.TURNSTILE_SECRET) return json({ error: "not_found" }, 404);
  if (request.method === "GET") return json({ sitekey: env.TURNSTILE_SITEKEY });
  if (request.method !== "POST") return json({ error: "method" }, 405, { Allow: "GET, POST" });
  let token = "";
  try { token = String((await request.json()).token || ""); } catch (e) {}
  if (!token || token.length > 4096) return json({ error: "bad_token" }, 400);
  const body = new FormData();
  body.set("secret", env.TURNSTILE_SECRET); body.set("response", token);
  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) body.set("remoteip", ip);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body, signal: AbortSignal.timeout(8000) });
  const j = await r.json();
  // the card's test is a real human check too: a pass remembers itself for the third-party lookups as well
  const cookie = j.success === true ? await humanCookie(env, ip || "") : "";
  return json({ success: j.success === true, codes: j["error-codes"] || [] }, 200, cookie ? { "Set-Cookie": cookie } : {});
}

// The API's own description, for scripts: GET /api lists the endpoints and GET /openapi.json is the OpenAPI document.
// Both are static, CORS-open and cached: API documentation is in English, as OpenAPI documents are.
const API_VERSION = "1.0";
function apiIndex() {
  return {
    name: "IPQS IP quality check", version: API_VERSION, openapi: "/openapi.json",
    about: "Your own address needs no key, token or human check. Checking another address needs the page token (Authorization: Bearer v1…) and a Turnstile token (X-Turnstile-Token) on a deployment that configures them; the page does both itself. A passed human check also leaves a signed cookie (ipqs_h) for thirty minutes, bound to the caller's address, so a reload or the next lookup does not ask again. A fresh check is limited per visitor address per minute; a cached answer (six hours) does not count.",
    endpoints: [
      { method: "GET", path: "/api/check", format: "application/x-ndjson", params: ["ip", "fresh"],
        about: "One address, every source, streamed as it answers, then scored. No ip: the caller's own address. Another address on a configured deployment: the page token and the Turnstile token in the headers." },
      { method: "GET", path: "/api/check", format: "application/json", params: ["ip", "fresh", "format=json"],
        about: "The same answers and score as one document, after every source has answered." },
      { method: "GET", path: "/api/resolve", format: "application/json", params: ["host"], about: "The first public address a hostname resolves to." },
      { method: "GET", path: "/api/turnstile", format: "application/json", about: "The Turnstile site key, when this deployment has one (404 otherwise)." },
      { method: "POST", path: "/api/turnstile", format: "application/json", about: "Verifies a Turnstile token: body {token}." },
      { method: "GET", path: "/r/{code}", format: "text/html", about: "A shared result page, with the grade in its link preview." },
    ],
  };
}
const ipParam = { name: "ip", in: "query", required: false, schema: { type: "string" }, description: "An IPv4 or IPv6 address. Left out, the caller's own address." };
const noteSchema = { type: "object", properties: { lv: { enum: ["good", "info", "warn", "bad"] }, k: { type: "string", description: "i18n key" }, p: { type: "object" } } };
const OPENAPI = {
  openapi: "3.1.0",
  info: { title: "IPQS IP quality check", version: API_VERSION, description: apiIndex().about },
  servers: [{ url: "/", description: "This deployment. The 1ms.dog instance is a demo: rate-limited, challenging third-party lookups, and may refuse automated clients." }],
  paths: {
    "/api/check": {
      get: {
        summary: "Check one address",
        parameters: [ipParam, { name: "fresh", in: "query", schema: { enum: ["1"] }, description: "Skip the six-hour cache." },
          { name: "format", in: "query", schema: { enum: ["json"] }, description: "Return one JSON document instead of the NDJSON stream." },
          { name: "Authorization", in: "header", schema: { type: "string" }, description: "Bearer v1.<exp>.<nonce>.<scope>.<hmac>; needed for another address on a deployment with MS_AUTH_SECRET, scope ipqs." },
          { name: "X-Turnstile-Token", in: "header", schema: { type: "string" }, description: "A Turnstile token; needed for another address on a deployment with TURNSTILE_SITEKEY and TURNSTILE_SECRET, unless the ipqs_h cookie covers it." },
          { name: "ipqs_h", in: "cookie", schema: { type: "string" }, description: "Set on a passed human check (and by POST /api/turnstile): signed, valid for thirty minutes, and bound to the caller's address. It replaces X-Turnstile-Token for another address and is slid forward while it is used." },
          { name: "X-MS-Exits", in: "header", schema: { type: "string" }, description: "The page's own exits (comma-separated public addresses, at most 8): a check of one of them skips the Turnstile requirement but not the page token. A convenience for the page, not authentication: anyone can send this header, and the address is still checked in full." }],
        responses: {
          200: { description: "The stream (start, src and bl lines, then done) or the JSON document; when it follows a passed human check it also sets the ipqs_h cookie", content: { "application/json": { schema: { $ref: "#/components/schemas/Result" } } } },
          400: { description: "bad_ip or private", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          401: { description: "no_token or bad_token: another address on a deployment with MS_AUTH_SECRET, without a valid page token", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          403: { description: "turnstile: another address on a deployment with Turnstile, without a valid token or recent human-check cookie", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          429: { description: "Too many fresh checks from this address in a minute; X-RateLimit-Limit and X-RateLimit-Window say the policy, Retry-After when to try again", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          500: { description: "internal", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
        },
      },
    },
    "/api/resolve": {
      get: { summary: "Resolve a hostname to its first public address", parameters: [{ name: "host", in: "query", required: true, schema: { type: "string" } }],
        responses: { 200: { description: "{ip, version}" }, 400: { description: "bad_host" }, 404: { description: "no_host" }, 502: { description: "internal" } } },
    },
    "/api/turnstile": {
      get: { summary: "The site key", responses: { 200: { description: "{sitekey}" }, 404: { description: "not configured" } } },
      post: { summary: "Verify a token", requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["token"], properties: { token: { type: "string" } } } } } },
        responses: { 200: { description: "{success, codes}; a success also sets the ipqs_h cookie, so the next third-party lookups do not need a token" }, 404: { description: "not configured" } } },
    },
  },
  components: {
    schemas: {
      Error: { type: "object", properties: { error: { type: "string", enum: ["bad_ip", "private", "rate", "internal", "not_found", "bad_host", "no_host", "method", "bad_token", "no_token", "turnstile"] }, message: { type: "string", description: "A sentence for a person; the error code is what scripts should read." } } },
      Result: { type: "object", properties: {
        ip: { type: "string" }, version: { type: "integer", enum: [4, 6] }, self: { type: "boolean" },
        at: { type: "string", format: "date-time" }, cached: { type: "boolean" },
        rate_limit: { type: ["object", "null"], properties: { limit: { type: "integer" }, window: { type: "integer", description: "seconds" }, fresh_only: { type: "boolean" } } },
        score: { type: "integer", minimum: 0, maximum: 100 }, grade: { enum: ["A", "B", "C", "D", "F"] },
        parts: { type: "array", items: { type: "object", properties: { k: { type: "string" }, pts: { type: "integer" }, p: { type: "object" } } } },
        notes: { type: "array", items: noteSchema },
        uses: { type: "object", additionalProperties: { type: "object", properties: { lv: { enum: ["good", "warn", "bad"] }, why: { type: "string" } } } },
        confidence: { type: "object", properties: { level: { enum: ["low", "mid", "high"] }, sources: { type: "integer" }, riskSources: { type: "integer" } } },
        seg: { type: ["object", "null"], description: "The /24's own conclusion from the lists service, when it answered: kind, names that named the range, and whether the score used it",
          properties: { kind: { type: "string" }, named: { type: "integer" }, of: { type: "integer" }, applied: { type: "boolean" } } },
        radar: { type: ["object", "null"], description: "Cloudflare Radar's 7-day HTTP human/bot classification share for the address's network (AS), when RADAR_TOKEN is set; a display-only top-level supplement, never scored",
          properties: { asn: { type: "integer" }, human: { type: "integer" }, bot: { type: "integer" }, days: { type: "integer" } } },
        summary: { type: "object", description: "What was found: location, network, flags, lists, cloud, /24 neighbours, routing, OTX, DNSBL counts" },
        sources: { type: "array", items: { type: "object", properties: { id: { type: "string" }, ok: { type: "boolean" }, ms: { type: "integer" }, d: { type: "object" }, err: { type: "string" } } } },
        dnsbl: { type: "array", items: { type: "object", properties: { id: { type: "string" }, name: { type: "string" }, listed: { type: ["boolean", "null"] }, codes: { type: "array", items: { type: "string" } } } } },
        elsewhere: { type: "array", description: "[name, url] pairs for looking the address up by hand" },
      } },
    },
  },
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/api" || url.pathname === "/openapi.json") {
      if (request.method !== "GET") return json({ error: "method" }, 405, { Allow: "GET" });
      const body = url.pathname === "/api" ? apiIndex() : OPENAPI;
      const r = json(body, 200, { "Access-Control-Allow-Origin": "*" });
      r.headers.set("Cache-Control", "public, max-age=3600");
      return r;
    }
    if (url.pathname === "/api/check") {
      // a cross-origin script that sends the token or the human-check header preflights first
      if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: {
        "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET",
        "Access-Control-Allow-Headers": "Authorization, X-Turnstile-Token", "Access-Control-Max-Age": "86400",
      } });
      if (request.method !== "GET") return json({ error: "method" }, 405, { Allow: "GET, OPTIONS" });
      const rec = { status: 200, third: false, cached: false };
      let res;
      try { res = await check(request, env, ctx, rec); }
      catch (e) { res = json({ error: "internal" }, 500); }
      rec.status = res.status;
      logCheck(env, request, rec);
      return res;
    }
    if (url.pathname === "/api/turnstile") {
      try { return await turnstile(request, env); }
      catch (e) { return json({ error: "internal" }, 502); }
    }
    // a hostname the page's box accepts: resolved here (Cloudflare's DoH), never in the visitor's browser
    if (url.pathname === "/api/resolve") {
      if (request.method !== "GET") return json({ error: "method" }, 405, { Allow: "GET" });
      const host = (url.searchParams.get("host") || "").trim().toLowerCase().replace(/\.$/, "");
      if (!HOST_RE.test(host)) return json({ error: "bad_host" }, 400);
      try {
        const ip = await resolveHost(host, ctx);
        if (!ip) return json({ error: "no_host" }, 404);
        return json({ ip, version: family(ip) }, 200, { "Access-Control-Allow-Origin": "*" });
      } catch (e) { return json({ error: "internal" }, 502); }
    }
    if (url.pathname.startsWith("/api/")) return json({ error: "not_found" }, 404);
    const m = SHARE_PATH.exec(url.pathname);
    if (m && request.method === "GET") { const r = await shared(request, env, m); if (r) return r; }
    // anything else is a static file; an unknown path is a plain 404 (the site's shell shows its own page for it)
    if (env.ASSETS) {
      const r = await env.ASSETS.fetch(request);
      if (r.status !== 404) return r;
    }
    return new Response("Not found", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  },
};
