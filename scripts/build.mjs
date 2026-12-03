#!/usr/bin/env node
// Builds the static site in public/ from src/:
//   index.html, <lang>/index.html              the page per language
//   assets/app.<hash>.js, assets/app.<hash>.css the page's code and styles, shared by every language
//   assets/l.<lang>.<hash>.js                    the strings the browser code needs, per language
//   batch/, <lang>/batch/, assets/batch.<hash>.js the batch page (src/batch.html, src/batch.js)
//   sitemap.xml, robots.txt, llms.txt, _headers  SEO and security headers (CSP)
// The link-preview images in public/og/ come from scripts/og.mjs (run it when the strings or the look change).
// The Worker (src/worker.js) is deployed from source by wrangler; it isn't built here.
// Usage: node scripts/build.mjs          write the files
//        node scripts/build.mjs --check  exit 1 if anything in public/ is out of date (CI)
import { mkdir, readFile, readdir, writeFile, rm } from "node:fs/promises";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { build as bundle, transform } from "esbuild";
import { SOURCES, DNSBL } from "../src/sources.mjs";
import { LANGS } from "../src/langs.mjs";

const SITE = (process.env.SITE_URL || "https://ipqs.1ms.dog").replace(/\/+$/, "");
const pub = new URL("../public/", import.meta.url), src = new URL("../src/", import.meta.url);
export { LANGS };
// the questions the sources table answers, one row each (src/app.js fills them)
// the findings column: what the address is, then what it is good for (src/score.mjs decides each)
export const PROFILE = ["type", "native", "geo", "anon", "tor", "risk", "abuse", "dnsbl"];
export const USES = ["stream", "ai", "captcha", "account", "mail"];
export const FINDS = [...PROFILE, ...USES];
// the source groups of the second card, in the order the rows are drawn
const nameOf = id => (SOURCES.find(s => s.id === id) || DNSBL.find(s => s.id === id)).name;
export const GROUPS = [
  ["intel", ["lists", "cloudflare", "ipapi", "ipquery", "ipapiis", "ipinfo", "ipwho", "ipsb", "iplocation", "geojs", "isc", "otx", "proxycheck", "ip2location", "ipqs", "abuseipdb", "scamalytics", "ipdata"]],
  ["reg", ["rdap", "ipguide", "routing", "ptr", "shodan", "tor"]],
  ["dnsbl", DNSBL.map(x => x.id)],
].map(([g, ids]) => [g, ids.map(id => [id, nameOf(id)])]);

// Runs before first paint: apply the saved theme. On the English root, send visitors to their language's page
// (a saved choice first, then the browser languages); crawlers and English readers stay. Keeps ?ip= and a shared
// result's r/<code>.
// (a page framed by the line check stays in the language it was asked in: the check picks it, and a redirect would
// make the page itself the referrer the embed mode checks)
const PREPAINT = `(function(){var d=document.documentElement,th=null,s=null;try{th=localStorage.getItem("ipqs:theme");s=localStorage.getItem("ipqs:lang")}catch(e){}if(th==="light"||th==="dark")d.setAttribute("data-theme",th);if(!/[?&](ip|embed)=/.test(location.search)&&location.pathname.indexOf("/r/")<0)d.setAttribute("data-own","");if(!d.hasAttribute("data-root")||/[?&]embed=/.test(location.search))return;var P=JSON.parse(d.getAttribute("data-paths")||"{}"),l=null;try{var q=new URLSearchParams(location.search).get("lang");if(P[q])l=q}catch(e){}if(!l&&P[s])l=s;for(var ls=navigator.languages||[navigator.language||"en"],i=0;!l&&!s&&i<ls.length;i++){var x=String(ls[i]).toLowerCase(),b=x.split("-")[0];l=b==="zh"?(/tw|hk|mo|hant/.test(x)?"zh-TW":"zh-CN"):P[b]?b:null}if(l&&l!=="en")location.replace(P[l]+location.pathname.slice(1)+location.search+location.hash)})();`;

const esc = s => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const fill = (s, v) => { for (const k in v) s = s.split("{" + k + "}").join(v[k]); return s; };
const hash = s => createHash("sha256").update(s).digest("hex").slice(0, 10);
const sha = s => createHash("sha256").update(s).digest("base64");

async function loadI18n() {
  const out = {};
  for (const f of (await readdir(new URL("i18n/", src))).filter(f => f.endsWith(".mjs")))
    out[f.slice(0, -4)] = (await import(new URL("i18n/" + f, src).href + "?" + Date.now())).default;
  return out;
}

// Strings only the build uses (the page already shows them); everything else goes to the browser
const BUILD_ONLY = new Set(["name", "seo_title", "seo_desc", "seo_kw", "og_sub", "h1", "docs", "lang_label", "faq_h", "b_seo_title", "b_seo_desc"]);

export async function build({ check = false } = {}) {
  const I = await loadI18n(), en = I.en;
  const langs = LANGS.filter(([l]) => I[l]);
  for (const [l] of langs) for (const k of Object.keys(en)) if (!(k in I[l])) throw new Error(`i18n/${l}.mjs is missing "${k}"`);
  const tpl = await readFile(new URL("page.html", src), "utf8"), btpl = await readFile(new URL("batch.html", src), "utf8");

  const root = fileURLToPath(new URL("..", import.meta.url));
  const js = (await bundle({ entryPoints: [fileURLToPath(new URL("app.js", src))], bundle: true, minify: true, format: "iife", target: ["es2019", "chrome70", "safari12", "firefox68", "edge79"],
    // the share dialog stays its own file, loaded from /assets/share/ when someone shares (copied from 1ms-shell)
    external: ["/assets/share/*"], legalComments: "none", write: false, absWorkingDir: root })).outputFiles[0].text;
  const cssFull = (await Promise.all(["fonts.css", "base.css", "style.css"].map(f => readFile(new URL(f, src), "utf8")))).join("\n");
  const css = (await transform(cssFull, { loader: "css", minify: true, legalComments: "none" })).code;
  const bjs = (await bundle({ entryPoints: [fileURLToPath(new URL("batch.js", src))], bundle: true, minify: true, format: "iife", target: ["es2019", "chrome70", "safari12", "firefox68", "edge79"],
    external: ["/assets/share/*"], legalComments: "none", write: false, absWorkingDir: root })).outputFiles[0].text;
  const jsName = `app.${hash(js)}.js`, cssName = `app.${hash(css)}.css`, bjsName = `batch.${hash(bjs)}.js`;
  const files = { ["assets/" + jsName]: js, ["assets/" + cssName]: css, ["assets/" + bjsName]: bjs };

  const path = slug => "/" + (slug ? slug + "/" : "");
  // The shell appends the deploy's anchor origins to connect-src at the edge; the built policy names no probe host.
  const csp = ["default-src 'self'", `script-src 'self' 'sha256-${sha(PREPAINT)}' https://challenges.cloudflare.com`,
    // Cloudflare's human check (Turnstile): its script and its frame
    "frame-src https://challenges.cloudflare.com", "style-src 'self' 'unsafe-inline'", "font-src 'self'", "img-src 'self' data: blob:",
    "connect-src 'self' https://ipv4-check-perf.radar.cloudflare.com https://ipv6-check-perf.radar.cloudflare.com https://myip.ipip.net https://api.ipify.cn https://api.ip.sb https://ipinfo.io https://chatgpt.com https://claude.ai " +
      // sources the page asks itself (src/sources.mjs, browser: "only" or "retry"), RDAP with every registry it redirects to
      "https://ipwho.is https://get.geojs.io https://api.ipapi.is https://api.ipquery.io https://isc.sans.edu https://otx.alienvault.com https://rdap.arin.net https://rdap.org https://rdap.apnic.net https://rdap.db.ripe.net https://rdap.lacnic.net https://rdap.afrinic.net " +
      // the DNS helper on the site's own domain (a wildcard, so no exact host is in the repository), and the shell's
      // analytics and short links; the /24 portrait host comes from the shell's ms-seg meta at runtime
      "https://*.1ms.dog:2053 https://s.1ms.dog https://cloudflareinsights.com https://*.google-analytics.com https://*.analytics.google.com https://*.googletagmanager.com",
    "manifest-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"].join("; ");
  for (const [lang, slug, locale] of langs) {
    const d = I[lang], T = k => { if (!(k in d)) throw new Error(`i18n/${lang}.mjs has no "${k}"`); return d[k]; };
    const strings = Object.fromEntries(Object.keys(en).filter(k => !BUILD_ONLY.has(k)).map(k => [k, T(k)]));
    const sjs = `window.L1MS=${JSON.stringify(strings).replace(/</g, "\\u003c")};\n`;
    const sName = `l.${lang.toLowerCase()}.${hash(sjs)}.js`;
    files["assets/" + sName] = sjs;

    const url = SITE + path(slug), docs = T("docs");
    const alts = langs.map(([l, sl]) => `<link rel="alternate" hreflang="${l}" href="${SITE + path(sl)}">`).join("\n") + `\n<link rel="alternate" hreflang="x-default" href="${SITE}/">`;
    const graph = [
      { "@type": "WebApplication", name: T("app_name") + " · 1ms.dog", url, image: `${SITE}/og/${slug || "en"}.png`, applicationCategory: "UtilitiesApplication", operatingSystem: "Any",
        browserRequirements: "Requires JavaScript", description: T("seo_desc"), inLanguage: lang, isAccessibleForFree: true,
        offers: { "@type": "Offer", price: "0", priceCurrency: "USD" } },
      { "@type": "FAQPage", mainEntity: docs.map(([q, a]) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a.replace(/\n+/g, " ") } })) },
    ];
    const head = [
      `<title>${esc(T("seo_title"))}</title>`,
      `<meta name="description" content="${esc(T("seo_desc"))}">`,
      `<meta name="keywords" content="${esc(T("seo_kw"))}">`,
      ...(lang === "zh-CN" ? [`<meta http-equiv="Cache-Control" content="no-transform">`, `<meta http-equiv="Cache-Control" content="no-siteapp">`, `<meta name="applicable-device" content="pc,mobile">`] : []),
      `<meta name="robots" content="index, follow, max-image-preview:large">`,
      `<meta name="application-name" content="${esc(T("app_name"))}">`,
      `<meta name="theme-color" content="#f6f6f7" media="(prefers-color-scheme: light)">`,
      `<meta name="theme-color" content="#1c1c1c" media="(prefers-color-scheme: dark)">`,
      `<link rel="canonical" href="${url}">`, alts,
      `<link rel="icon" href="/favicon.ico" sizes="any">`, `<link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png">`, `<link rel="apple-touch-icon" href="/apple-touch-icon.png">`,
      `<meta property="og:type" content="website">`, `<meta property="og:site_name" content="1ms.dog">`,
      `<meta property="og:title" content="${esc(T("seo_title"))}">`, `<meta property="og:description" content="${esc(T("og_sub"))}">`, `<meta property="og:url" content="${url}">`,
      `<meta property="og:locale" content="${locale}">`, `<meta property="og:image" content="${SITE}/og/${slug || "en"}.png">`,
      `<meta property="og:image:width" content="1200">`, `<meta property="og:image:height" content="630">`, `<meta property="og:image:alt" content="${esc(T("app_name"))}">`,
      `<meta name="twitter:card" content="summary_large_image">`, `<meta name="twitter:image" content="${SITE}/og/${slug || "en"}.png">`,
      `<meta name="twitter:title" content="${esc(T("seo_title"))}">`, `<meta name="twitter:description" content="${esc(T("og_sub"))}">`,
      `<script type="application/ld+json">${JSON.stringify({ "@context": "https://schema.org", "@graph": graph }).replace(/</g, "\\u003c")}</script>`,
    ].join("\n");

    // every source and blocklist has its row from the start; answers fill them in place
    const skel = '<span class="sk-l" style="display:inline-block;width:38px;min-height:12px"></span>';
    // the findings, drawn now and filled when every source is in: what the address is, then how others read it, each
    // cell with a status word beside its label; then five uses (a verdict each, the reason on hover)
    // four cards each, so both groups fill whole rows: the address (type, native, location, mail lists) and the
    // reputation it carries (proxy, Tor, fraud, abuse). The two former full-width cards are what left a row half empty
    const FWHAT = ["type", "native", "geo", "dnsbl"], FREP = ["anon", "tor", "risk", "abuse"];
    const cell = f => `<li class="fc" data-f="${f}"><span class="fc-l"><i class="st"></i><span class="fc-n">${esc(T("fl_" + f))}</span><span class="fc-s"></span></span><b class="fc-v"><span class="skl"></span></b><span class="fr-p"></span></li>`;
    const finds = `<div class="fgroup"><div class="fg-h"><span>${esc(T("fg_what"))}</span></div><ul class="fgrid fwhat">${FWHAT.map(cell).join("")}</ul></div>` +
      `<div class="fgroup"><div class="fg-h"><span>${esc(T("fg_rep"))}</span></div><ul class="fgrid">${FREP.map(cell).join("")}</ul></div>` +
      `<div class="sec-h"><span>${esc(T("h_uses"))}</span></div><ul class="ugrid" id="uses">` + USES.map(f => `<li class="uc" data-f="${f}"><span class="uc-l">${esc(T("fl_" + f))}</span><b class="uc-v"><span class="skl"></span></b></li>`).join("") + "</ul>";
    // every source has its row from the start, grouped as on EgressLens; answers fill them as they arrive
    // one column per group at wide widths (IP intelligence, registry and scans, mail blocklists), so no column is
    // left half empty; narrower screens fold to two columns and then one
    const group = ([g, ids]) => `<div class="pg" data-g="${g}"><h3>${esc(T("g_" + g))}<span class="pg-n" id="n-${g}"></span></h3>` +
      ids.map(([id, name]) => `<div class="pr wait" data-s="${id}"><span class="pn">${esc(name)}</span><span class="pa">…</span><span class="pk"></span><span class="pms"></span></div>`).join("") + "</div>";
    const groups = GROUPS.map(g => `<div class="pcol">${group(g)}</div>`).join("");
    const helpNav = docs.map(([q], i) => `<button type="button" role="tab" data-hq="${i}" aria-selected="${i === 0}">${esc(q)}</button>`).join("");
    const helpC = docs.map(([q, a], i) => `<article data-hqb="${i}"${i ? " hidden" : ""}><h3>${esc(q)}</h3>${a.split(/\n+/).map(p => `<p>${esc(p)}</p>`).join("")}</article>`).join("");
    const langOpts = langs.map(([l]) => `<option value="${l}"${l === lang ? " selected" : ""}>${esc(I[l].name)}</option>`).join("");
    const paths = Object.fromEntries(langs.map(([l, sl]) => [l, path(sl)]));
    const data = { lang, paths };

    const html = tpl
      .replace(/(<(\w+)\b[^>]*\sdata-i="(\w+)"[^>]*>)([^<]*)(<\/\2>)/g, (m, open, tag, k, inner, close) => open + esc(T(k)) + close)
      .replace(/\{\{a:(\w+)\}\}/g, (m, k) => esc(T(k)))   // translated attribute values (aria-label)
      .replace("{{lang}}", lang).replace("{{pathsAttr}}", esc(JSON.stringify(paths))).replace("{{rootAttr}}", slug ? "" : " data-root")
      .replace("{{prepaint}}", PREPAINT).replace("{{head}}", head).replace("{{css}}", cssName).replace("{{js}}", jsName).replace("{{strings}}", sName)
      .split("{{homeHref}}").join(path(slug)).replace("{{langOpts}}", langOpts).replace("{{h1}}", esc(T("h1")))
      .replace("{{finds}}", finds).replace("{{groups}}", groups)
      .replace("{{helpNav}}", helpNav).replace("{{helpC}}", helpC).replace("{{data}}", JSON.stringify(data).replace(/</g, "\\u003c"));
    if (/\{\{\w+\}\}/.test(html)) throw new Error("unfilled placeholder in " + path(slug) + ": " + /\{\{\w+\}\}/.exec(html)[0]);
    files[(slug ? slug + "/" : "") + "index.html"] = html;

    // the batch page: its own title and description, the same header, the main page's strings and styles
    const burl = url + "batch/";
    const balts = langs.map(([l, sl]) => `<link rel="alternate" hreflang="${l}" href="${SITE + path(sl)}batch/">`).join("\n") + `\n<link rel="alternate" hreflang="x-default" href="${SITE}/batch/">`;
    const bld = { "@context": "https://schema.org", "@type": "WebApplication", name: T("b_h1") + " · 1ms.dog", url: burl, applicationCategory: "UtilitiesApplication",
      operatingSystem: "Any", browserRequirements: "Requires JavaScript", description: T("b_seo_desc"), inLanguage: lang, isAccessibleForFree: true,
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" } };
    const og = `${SITE}/og/${slug || "en"}.png`;
    const bhead = [
      `<title>${esc(T("b_seo_title"))}</title>`, `<meta name="description" content="${esc(T("b_seo_desc"))}">`,
      `<meta name="robots" content="index, follow, max-image-preview:large">`, `<meta name="application-name" content="${esc(T("app_name"))}">`,
      `<meta name="theme-color" content="#f6f6f7" media="(prefers-color-scheme: light)">`, `<meta name="theme-color" content="#1c1c1c" media="(prefers-color-scheme: dark)">`,
      `<link rel="canonical" href="${burl}">`, balts,
      `<link rel="icon" href="/favicon.ico" sizes="any">`, `<link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png">`, `<link rel="apple-touch-icon" href="/apple-touch-icon.png">`,
      `<meta property="og:type" content="website">`, `<meta property="og:site_name" content="1ms.dog">`,
      `<meta property="og:title" content="${esc(T("b_seo_title"))}">`, `<meta property="og:description" content="${esc(T("b_seo_desc"))}">`, `<meta property="og:url" content="${burl}">`,
      `<meta property="og:locale" content="${locale}">`, `<meta property="og:image" content="${og}">`, `<meta property="og:image:width" content="1200">`, `<meta property="og:image:height" content="630">`,
      `<meta name="twitter:card" content="summary_large_image">`, `<meta name="twitter:image" content="${og}">`,
      `<script type="application/ld+json">${JSON.stringify(bld).replace(/</g, "\\u003c")}</script>`,
    ].join("\n");
    const bhtml = btpl
      .replace(/(<(\w+)\b[^>]*\sdata-i="(\w+)"[^>]*>)([^<]*)(<\/\2>)/g, (m, open, tag, k, inner, close) => open + esc(T(k)) + close)
      .replace(/\{\{a:(\w+)\}\}/g, (m, k) => esc(T(k)))
      .replace("{{lang}}", lang).replace("{{pathsAttr}}", esc(JSON.stringify(paths))).replace("{{rootAttr}}", slug ? "" : " data-root")
      .replace("{{prepaint}}", PREPAINT).replace("{{head}}", bhead).replace("{{css}}", cssName).replace("{{js}}", bjsName).replace("{{strings}}", sName)
      .split("{{homeHref}}").join(path(slug)).replace("{{langOpts}}", langOpts).replace("{{h1}}", esc(T("b_h1")))
      .replace("{{data}}", JSON.stringify({ lang, paths }).replace(/</g, "\\u003c"));
    if (/\{\{\w+\}\}/.test(bhtml)) throw new Error("unfilled placeholder in batch " + path(slug) + ": " + /\{\{\w+\}\}/.exec(bhtml)[0]);
    files[(slug ? slug + "/" : "") + "batch/index.html"] = bhtml;
  }

  files["sitemap.xml"] = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n` +
    ["", "batch/"].flatMap(p => langs.map(([, s]) => `  <url>\n    <loc>${SITE + path(s) + p}</loc>\n` + langs.map(([l, s2]) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${SITE + path(s2) + p}"/>`).join("\n") +
      `\n    <xhtml:link rel="alternate" hreflang="x-default" href="${SITE}/${p}"/>\n  </url>`)).join("\n") + "\n</urlset>\n";
  files["robots.txt"] = `User-agent: *\nAllow: /\nDisallow: /api/\n\nSitemap: ${SITE}/sitemap.xml\n`;
  const liveSources = SOURCES.filter(s => !s.key), keyedSources = SOURCES.filter(s => s.key);
  files["llms.txt"] = `# IP Quality Test · 1ms.dog

> Free IP quality check. Asks ${liveSources.length} keyless IP intelligence sources (${liveSources.map(s => s.name).join(", ")}) and
> ${DNSBL.length} DNS blocklists about an address, then gives a 0–100 score (A–F), whether it is residential or data
> center, native or broadcast (registered country vs. location), VPN/proxy/Tor flags, and what that means for
> streaming, AI services, CAPTCHAs, sign-ups and sending mail. Each source's answer is shown with a link to check it.
> ${keyedSources.length} more sources need an API key (${keyedSources.map(s => s.name).join(", ")}); the live 1ms.dog site does not enable them.

- Page: ${SITE}/ (also ${langs.slice(1).map(([, s]) => "/" + s + "/").join(", ")})
- Any address or hostname: ${SITE}/?ip=8.8.8.8
- Up to 20 addresses at once, as one table: ${SITE}/batch/
- API (this project, self-hosted: NDJSON stream, one line per source, then the score; add &format=json for one
  document): /api/check?ip=8.8.8.8 — a check of your own address (no ip) needs no key or token; on a deployment that
  configures them, a third-party lookup needs the page token and a Turnstile token.
- OpenAPI: /openapi.json
- Source code: https://github.com/yt1988/ip-quality-test
- This 1ms.dog instance is a demo, not a public API service: rate-limited, Turnstile-checked on third-party lookups,
  may refuse automated clients, and promises no availability or quota.

- More 1ms.dog tools: https://1ms.dog/
`;
  files["_headers"] = `# Generated by scripts/build.mjs
/*
  Content-Security-Policy: ${csp}
  Referrer-Policy: strict-origin-when-cross-origin
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Cross-Origin-Opener-Policy: same-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()
/assets/*
  Cache-Control: public, max-age=604800
/assets/app.*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable
/assets/l.*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable
/assets/share/*
  ! Cache-Control
  Cache-Control: public, max-age=0, must-revalidate
/assets/fonts/*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable
/og/*
  Cache-Control: public, max-age=86400
/flags/*
  Cache-Control: public, max-age=2592000
/llms.txt
  Access-Control-Allow-Origin: *
  Content-Type: text/plain; charset=utf-8
`;

  // generated files that are no longer produced (old hashes) are stale too
  const gen = async () => (await readdir(new URL("assets/", pub))).filter(f => /^(app|l|batch)\..+\.(js|css)$/.test(f)).map(f => "assets/" + f);
  const stale = [];
  for (const [f, body] of Object.entries(files)) {
    let cur = null; try { cur = await readFile(new URL(f, pub), "utf8"); } catch (e) {}
    if (cur !== body) stale.push(f);
  }
  const orphans = (await gen()).filter(f => !(f in files));
  if (check) return [...stale, ...orphans];
  for (const f of stale) { await mkdir(new URL(".", new URL(f, pub)), { recursive: true }); await writeFile(new URL(f, pub), files[f]); }
  for (const f of orphans) await rm(new URL(f, pub));
  return [...stale, ...orphans];
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const check = process.argv.includes("--check");
  const changed = await build({ check });
  if (check && changed.length) { console.error("public/ is out of date: " + changed.join(", ") + "\nRun npm run build and commit public/."); process.exit(1); }
  console.log(check ? "public/ is up to date" : changed.length ? "wrote " + changed.join(", ") : "nothing to do");
}
