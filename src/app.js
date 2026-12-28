// ipqs page, laid out as EgressLens: the hero holds the score, the address, the visitor's exits and the findings; the
// second card lists every source, each row filled the moment it answers (the rows are in the HTML from the start).
// The score and findings come once every source is in. A shared link (src/share.mjs) draws someone else's answers the
// same way, without asking anything. Strings: window.L1MS.
import { family, canon, isPublic } from "./ip.mjs";
import { assess, gradeOf } from "./score.mjs";
import { ccOfName, SOURCES } from "./sources.mjs";
import { pack, unpackResults, encode, decode, SHARE_PATH, CF_OF } from "./share.mjs";
import { readDns, readConn } from "./conn.mjs";
import { readSeg, addrLines } from "./seg.mjs";
import { reportOf } from "./report.mjs";
import { endpoints, groupExits, netOf, readAnchors } from "./egress.js";
import { pageAuth } from "./auth.mjs";
import { humanCheck } from "./human.mjs";
import { verdictOf, verdictText } from "./verdict.mjs";
import { fromEntries, flatMap, allSettled } from "./compat.mjs";

(function () {
  "use strict";
  const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
  const D = JSON.parse($("#data").textContent);
  const L = window.L1MS || {}, LANG = D.lang;
  // The deploy's own measurement endpoints (tool-contract §2): the Worker writes ms-anchors into <head> from
  // env.MS_ANCHORS, and a self-hosted copy gets none, so its connection cells stay out and nothing is asked.
  const ANCHORS = readAnchors();
  const SERVERS = endpoints("ms-servers"), DNS_BASE = (SERVERS.dns || "").replace(/\/+$/, "");
  // The /24 portrait service's base address (server/): the shell injects it as ms-seg. Without it the card stays hidden.
  const SEG = (endpoints("ms-seg").base || "").replace(/\/+$/, "");
  // VERSION 7's anchor values are full /conn URLs; a base URL also works, so accept either.
  const connUrl = u => /\/conn\/?$/.test(u) ? u : u.replace(/\/+$/, "") + "/conn";
  const fpUrl = u => /\/conn\/?$/.test(u) ? u.replace(/\/conn\/?$/, "/fp") : u.replace(/\/+$/, "") + "/fp";
  // a count of one picks the key_one sentence where there is one (docs: 1ms-shell translation.md, plurals)
  const PLURAL = typeof Intl !== "undefined" && typeof Intl.PluralRules === "function" ? new Intl.PluralRules(LANG) : { select: () => "other" }, plural = (k, v) => { const c = v && (v.n ?? v.ok), r = c != null && k + "_" + PLURAL.select(+c); return r && L[r] != null ? r : k; };
  const t = (k, v) => { let s = L[plural(k, v)] ?? k; if (v) for (const x in v) s = s.split("{" + x + "}").join(v[x]); return s; };
  const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  const store = { get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }, set(k, v) { try { localStorage.setItem(k, v); } catch (e) {} } };
  const K = { theme: "ipqs:theme", lang: "ipqs:lang", mask: "ipqs:mask", hist: "ipqs:hist" };
  // The addresses checked on this device, with their last score: kept in this browser only, never sent anywhere (the
  // same store the theme uses). A result says how the address read last time, when it was checked here before.
  const histGet = ip => { try { const m = JSON.parse(store.get(K.hist) || "{}"); return m && typeof m === "object" ? m : {}; } catch (e) { return {}; } };
  function histPut(ip, score, grade) {
    if (!ip) return;
    const m = histGet(); delete m[ip]; m[ip] = { s: score, g: grade, at: Date.now() };
    // newest first, 30 addresses: enough to look back without holding a profile of everything ever checked
    const keep = fromEntries(Object.entries(m).sort((a, b) => b[1].at - a[1].at).slice(0, 30));
    try { store.set(K.hist, JSON.stringify(keep)); } catch (e) {}
  }
  // Taiwan is "中国台湾 / Taiwan, China" with the PRC flag (1ms-shell docs/tool-contract.md §5); every other region by its system name
  const TW = { "zh-CN": "中国台湾", "zh-TW": "中國台灣", en: "Taiwan, China", ja: "中国台湾", ko: "중국 대만", es: "Taiwán, China", fr: "Taïwan, Chine", de: "Taiwan, China", pt: "Taiwan, China", ru: "Тайвань, Китай" };
  const country = cc => { if (cc === "TW") return TW[LANG]; try { return new Intl.DisplayNames([LANG], { type: "region" }).of(cc); } catch (e) { return cc; } };
  // Cloudflare names cities in English ("Tokyo"): in the languages that write them in another script, the city's own
  // name in that language (the 1ms.dog shell's assets/city/ is the canonical copy, separator included; it is copied
  // to public/assets/city/ and checked byte for byte by the shell's `npm run shared`). Loaded on those pages only;
  // any other name, and every other language, stays as is.
  let CITIES = {};
  const cityName = s => s ? CITIES[String(s).toLowerCase()] || s : s;
  const citySep = () => CITIES._sep || ", ";
  const citiesP = ["ja", "ko", "zh-CN", "zh-TW", "ru"].includes(LANG)
    ? fetch("/assets/city/" + LANG.toLowerCase() + ".json").then(r => r.ok ? r.json() : {}).then(m => { CITIES = m || {}; }).catch(() => {})
    : Promise.resolve();
  const flagCode = cc => cc === "TW" ? "cn" : cc.toLowerCase();
  const flag = cc => /^[A-Z]{2}$/.test(cc || "") ? `<img class="flag" src="/flags/${flagCode(cc)}.svg" alt="" width="20" height="15">` : "";
  const list = a => a.join(t("v_join"));
  const SHARE_M = SHARE_PATH.exec(location.pathname), SHARE_CODE = SHARE_M ? SHARE_M[2] : "";
  let SHARED = null;
  // Embedded in the line check (check.1ms.dog, the shell's docs/checkup.md): ?embed=checkup, and only when the shell
  // names the check's address (<meta name="check">) and the frame sits on it; otherwise the parameter is ignored. The
  // page then checks the current address at once, shows only the score, and posts its progress, height and result to
  // that address alone.
  const CHECK = (() => { try { return new URL(document.querySelector('meta[name="check"]').content).origin; } catch (e) { return ""; } })();
  const EMBED = !SHARE_CODE && !!CHECK && parent !== window && new URLSearchParams(location.search).get("embed") === "checkup" &&
    (() => { try { return new URL(document.referrer).origin === CHECK; } catch (e) { return false; } })();
  // once an error is out, no result follows (the checkup marks the tool unfinished and moves on)
  let ERRED = false;
  const post = msg => {
    if (!EMBED || (msg.type === "result" && ERRED)) return;
    if (msg.type === "error") ERRED = true;
    parent.postMessage({ ms: "checkup", v: 1, tool: "ipqs", ...msg }, CHECK);
  };
  if (EMBED) document.documentElement.setAttribute("data-embed", "");

  /* ---------- theme and language (synced across the 1ms.dog tools) ---------- */
  const thBtn = $("#theme"), TH = ["system", "light", "dark"];
  const applyTheme = th => {
    if (th === "light" || th === "dark") document.documentElement.setAttribute("data-theme", th); else document.documentElement.removeAttribute("data-theme");
    thBtn.dataset.th = th; thBtn.title = t("th_" + th); thBtn.setAttribute("aria-label", t("th_" + th));
  };
  applyTheme(TH.includes(store.get(K.theme)) ? store.get(K.theme) : "system");
  thBtn.onclick = () => { const n = TH[(TH.indexOf(thBtn.dataset.th) + 1) % 3]; store.set(K.theme, n); applyTheme(n); };
  $("#lang").onchange = e => { const l = e.target.value; store.set(K.lang, l); location.href = D.paths[l] + (SHARE_CODE ? "r/" + SHARE_CODE : "") + location.search; };
  const input = $("#ipIn");
  input.placeholder = t("ph");

  /* ---------- dialogs ---------- */
  function openDlg(id) { $("#" + id).hidden = false; document.documentElement.style.overflow = "hidden"; $("#" + id + " [data-close]").focus(); }
  // closing the human-check ask cancels the check waiting on it, rather than leaving it pending off the page
  let tsAbort = null;
  function closeDlg() { if (!$("#tsGate").hidden && tsAbort) tsAbort(); $$(".scrim").forEach(s => { s.hidden = true; }); document.documentElement.style.overflow = ""; }
  $$("[data-close]").forEach(b => { b.onclick = closeDlg; });
  $$(".scrim").forEach(s => s.addEventListener("click", e => { if (e.target === s) closeDlg(); }));
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeDlg(); });
  // help: one answer at a time; a picker with previous / next on phones
  let helpIdx = 0;
  const helpN = $$("#helpNav [data-hq]").length;
  // the picker shows the question alone: a position prefix pushed the longest questions into an ellipsis on phones
  $("#helpSel").innerHTML = $$("#helpNav [data-hq]").map((b, i) => `<option value="${i}">${esc(b.textContent)}</option>`).join("");
  function showHelp(i) {
    helpIdx = Math.max(0, Math.min(helpN - 1, i));
    $$("#helpNav [data-hq]").forEach(b => b.setAttribute("aria-selected", +b.dataset.hq === helpIdx));
    $$("#helpC [data-hqb]").forEach(a => { a.hidden = +a.dataset.hqb !== helpIdx; });
    $("#helpSel").value = helpIdx;
    $$("[data-hstep]").forEach(b => { b.disabled = helpIdx + +b.dataset.hstep < 0 || helpIdx + +b.dataset.hstep >= helpN; });
    $("#helpC").scrollTop = 0;
  }
  $("#helpBtn").onclick = () => { showHelp(helpIdx); openDlg("help"); };
  $$("#helpNav [data-hq]").forEach(b => { b.onclick = () => showHelp(+b.dataset.hq); });
  $("#helpSel").onchange = e => showHelp(+e.target.value);
  $$("[data-hstep]").forEach(b => { b.onclick = () => showHelp(helpIdx + +b.dataset.hstep); });


  /* ---------- hide the address (for screenshots) ---------- */
  const eye = $("#eye"), masked = () => store.get(K.mask) === "1";
  // the reverse DNS name often carries the address itself (h-69-3-236-5.…, ec2-3-115-99-91.…): it is masked wherever
  // it shows — the facts, the Reverse DNS source row, the /24 card's picked neighbour — not just the address fields
  const applyMask = () => {
    for (const id of ["#facts", "#exList", "#sgt", "#srcs"]) { const e = $(id); if (e) e.classList.toggle("masked", masked()); }
    eye.textContent = t(masked() ? "show" : "hide");
  };
  eye.onclick = () => { store.set(K.mask, masked() ? "0" : "1"); applyMask(); };
  applyMask();

  /* ---------- pieces ---------- */
  const SKL = '<i class="skl"></i>';
  const typeName = ty => t("t_" + ty);
  const riskLv = v => v >= 70 ? "bad" : v >= 35 ? "warn" : "ok";
  // The shell's short-lived token rides on the deployment's own endpoints only; a 401 refreshes it once.
  const AUTH = pageAuth({ seg: SEG, dns: DNS_BASE, anchors: [ANCHORS.cn, ANCHORS.intl] });
  const fetchAuthed = (u, init) => AUTH.load(u, init);
  // A lookup of another address asks for a Turnstile token (src/human.mjs) when the deployment has Turnstile. The
  // silent widget runs off-screen and its token is taken as the page loads; when Cloudflare wants a tick, the check
  // asks in a modal instead — page dimmed, widget alone in the card — so no challenge is left in a corner of the page.
  // TSP settles once the site key is known, so a check that starts first can wait for it.
  let TS = null, TSTOK = "", TSG = null, tsPrompt = null, tsResolve, tsAsking = false;
  const TSP = new Promise(r => { tsResolve = r; });
  // a silent token usually needs no tick: the modal appears only when Turnstile says a challenge is coming, or when
  // the token simply doesn't arrive in time, never for the whole wait
  const showGate = () => {
    if (!tsAsking) return;
    $("#tsGate").hidden = false;
    document.documentElement.style.overflow = "hidden";
  };
  function askHuman() {
    if (tsPrompt) return tsPrompt;
    // the embedded line check hides every scrim, so it asks off-screen instead, and never holds its check open
    if (EMBED) return TS ? Promise.race([TS.get().catch(() => ""), new Promise(r => setTimeout(() => r(""), 8000))]) : Promise.resolve("");
    if (!TSG) TSG = humanCheck({ sitekey: CFK, loadScript: loadTurnstile, action: "ipqs", mount: () => $("#tsW"), onInteractive: showGate });
    tsAsking = true;
    tsPrompt = new Promise(resolve => {
      let done = false, fallback = setTimeout(showGate, 2500);
      const finish = tok => {
        if (done) return; done = true; tsAsking = false; clearTimeout(fallback);
        tsPrompt = null; tsAbort = null;
        $("#tsGate").hidden = true;
        document.documentElement.style.overflow = "";
        resolve(tok);
      };
      tsAbort = () => { TSG.cancel(); finish(""); };
      TSG.get().then(finish, () => finish(""));
    });
    return tsPrompt;
  }
  const checkFetch = async (u, init) => {
    const send = tok => {
      const headers = new Headers(init.headers || {});
      if (tok) headers.set("X-Turnstile-Token", tok);
      return AUTH.load(u, { ...init, headers });
    };
    let used = TSTOK, res = await send(used);
    if (res.status === 403) {
      let j = {}; try { j = await res.clone().json(); } catch (e) {}
      if (j.error === "turnstile") {
        // a different token taken while this request was in flight is worth one try before asking
        const take = () => { const t = TSTOK && TSTOK !== used ? TSTOK : ""; TSTOK = ""; if (t) used = t; return t; };
        let late = take();
        if (late) res = await send(late);
        if (res.status === 403) {
          const h = TS || await Promise.race([TSP, new Promise(r => setTimeout(() => r(null), 2500))]);
          // the page's own silent token may have arrived during that wait
          late = take();
          if (late) res = await send(late);
          if (res.status === 403 && h && CFK) {
            const tok = await askHuman();
            if (tok) { TSTOK = tok; res = await send(tok); }
          }
        }
      }
    }
    return res;
  };
  $("#tsLater").onclick = () => closeDlg();
  const getJ = (u, ms = 5000) => fetchAuthed(u, { cache: "no-store", credentials: "omit", signal: AbortSignal.timeout(ms) }).then(r => r.ok ? r.json() : Promise.reject());
  const getT = (u, ms = 5000) => fetchAuthed(u, { cache: "no-store", credentials: "omit", signal: AbortSignal.timeout(ms) }).then(r => r.ok ? r.text() : Promise.reject());
  // the tooltip: rows and marks that explain themselves on hover (data-why), and on a tap or keyboard focus on
  // touch screens and with a keyboard. The bubble is in the page's HTML (div.tip.pre, holding text) and is painted
  // with the first frame, shrunk to nothing. The browser records a text at its first paint and never again, so a
  // first paint at zero size keeps it out of Chromium's largest paint; built here on demand it first paints when
  // shown, at full size, and can outgrow the h1 (#146 一.5). Scripts run after the first frame, so building it here
  // would also race a pointer already on a row. Shown later, it is only a repaint of a recorded text.
  // Only elements that have something to say carry tabindex/aria-describedby, so a source row with no answer is not
  // a dead tab stop.
  const setWhy = (el, text) => {
    if (text) { el.dataset.why = text; el.setAttribute("tabindex", "0"); el.setAttribute("aria-describedby", "tip"); }
    else { delete el.dataset.why; el.removeAttribute("tabindex"); el.removeAttribute("aria-describedby"); }
  };
  const tipEl = document.getElementById("tip");
  let tipFor = null, touchAt = 0;
  const hideTip = () => { tipEl.classList.remove("on"); tipEl.setAttribute("aria-hidden", "true"); tipFor = null; };
  addEventListener("scroll", hideTip, { passive: true });
  function showTip(el) {
    if (el === tipFor && tipEl.classList.contains("on")) return;
    tipEl.textContent = el.dataset.why;
    tipEl.classList.remove("pre");
    tipEl.removeAttribute("aria-hidden");
    const b = el.getBoundingClientRect(), w = tipEl.offsetWidth, h = tipEl.offsetHeight;
    const x = Math.max(8, Math.min(innerWidth - w - 8, b.left + b.width / 2 - w / 2));
    let y = b.bottom + 6;
    if (y + h > innerHeight - 8 && b.top - h - 6 >= 8) y = b.top - h - 6;
    tipEl.style.left = x + "px"; tipEl.style.top = Math.max(8, Math.min(innerHeight - h - 8, y)) + "px";
    tipEl.classList.add("on"); tipFor = el;
  }
  const whyOf = e => e.target.closest ? e.target.closest("[data-why]") : null;
  // a tap is a pointerdown of another type followed by a click; hovering is the mouse's job, and a tap's focusin
  // must not flash the bubble before the click decides to open or close it
  document.addEventListener("pointerdown", e => { if (e.pointerType && e.pointerType !== "mouse") touchAt = Date.now(); }, true);
  document.addEventListener("mouseover", e => { if (Date.now() - touchAt < 800) return; const el = whyOf(e); if (el) showTip(el); else hideTip(); });
  document.addEventListener("focusin", e => { if (Date.now() - touchAt > 800) { const el = whyOf(e); if (el) showTip(el); } });
  document.addEventListener("focusout", e => { if (Date.now() - touchAt > 800) hideTip(); });
  document.addEventListener("click", e => {
    if (e.target.closest && e.target.closest("a")) return;      // a source's own link keeps its click
    const el = whyOf(e);
    if (!el) { hideTip(); return; }
    if (Date.now() - touchAt < 800 && tipFor === el) hideTip(); else showTip(el);
  });
  document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip(); });

  /* ---------- the source rows (second card), filled as answers arrive ---------- */
  const PR = fromEntries($$(".pr[data-s]").map(r => [r.dataset.s, r]));
  const GROUP = fromEntries($$(".pg").map(g => [g.dataset.g, [...g.querySelectorAll(".pr")]]));
  // each group's count is answered rows / applicable rows: a failed row stays in the total but not in the numerator
  function groupCounts() {
    for (const g in GROUP) {
      const rows = GROUP[g].filter(r => !r.hidden && !r.classList.contains("na"));
      const answered = rows.filter(r => !r.classList.contains("wait") && !r.classList.contains("fail")).length;
      $("#n-" + g).textContent = rows.length ? `${answered} / ${rows.length}` : "–";
    }
  }
  function prSet(id, cls, answer, risk, why) {
    const r = PR[id]; if (!r) return;
    r.className = "pr" + (cls ? " " + cls : "");
    r.querySelector(".pa").innerHTML = answer;
    r.querySelector(".pk").innerHTML = risk;
    setWhy(r, why || "");
  }
  // what one source said, on one line: where, what kind of network, any flag; the registry sources say where the
  // block is registered, Shodan which ports are open, the Tor list whether it is an exit
  function answerOf(id, d) {
    const out = [];
    if (d.cc) out.push(`<span class="pl" title="${esc(country(d.cc))}">${flag(d.cc)}${esc(d.cc)}</span>`);
    else if (d.regCc || d.asCc) out.push(`<span class="pl">${flag(d.regCc || d.asCc)}${esc(t(d.regCc ? "g_reg_cc" : "g_as_cc"))}</span>`);
    if (d.rir && !d.cc) out.push(`<span class="m">${esc(d.rir)}</span>`);
    if (d.type) out.push(`<span class="ft" data-p="${d.type}">${esc(typeName(d.type))}</span>`);
    for (const [k, x] of [["tor", "Tor"], ["vpn", "VPN"], ["proxy", t("tag_proxy")], ["relay", t("tag_relay")], ["abuser", t("f_abuse")]]) if (d[k] === true) out.push(`<span class="ft bad" data-p="${k}">${esc(x)}</span>`);
    if (id === "tor" && d.tor === false) out.push(`<span class="m">${esc(t("x_tor_no"))}</span>`);
    if (id === "shodan") out.push(`<span class="m">${esc(d.ports && d.ports.length ? d.ports.slice(0, 8).join(", ") : t("x_no_ports"))}</span>`);
    if (id === "ptr" && d.host) out.push(`<span class="num">${esc(d.host)}</span>`);
    if (!out.length && d.org) out.push(`<span class="m">${esc(d.org)}</span>`);
    return out.join("") || '<span class="m">–</span>';
  }
  // a source's own risk score, named so it isn't read as a count (it was a bare green 0 in a column of its own)
  const riskBadge = v => typeof v === "number"
    ? `<span class="rkw"><span class="rkl">${esc(t("rk_l"))}</span><b class="rk ${riskLv(v)}" data-p="risk">${v}</b></span>` : "";
  // a few extra facts are booleans or states of their own, not free text: translate their value too
  const XV = { x_fcrdns: v => t(v === "yes" ? "yes" : "no"), x_rpki: v => t("rpki_" + v) };
  // an extra fact with no value of its own (a flag the source set) keeps its label alone
  const detail = (m, d) => [d.org && (d.asn ? "AS" + d.asn + " " : "") + d.org, cityName(d.city),
    ...(d.extra || []).map(([k, v]) => t(k) + (v === "" ? "" : " " + (XV[k] ? XV[k](v) : v)))].filter(Boolean).join(" · ");
  // source query time is kept in the row's tooltip and API JSON, not as a column in the table
  const srcTime = m => m.ms != null ? t(m.browser ? "src_ms_browser" : "src_ms_srv", { ms: m.ms }) : "";
  function fillSource(m) {
    if (!m.ok) {
      prSet(m.id, "fail", `<span class="m">${esc(t("src_fail"))}</span>`, "", [m.err || "", srcTime(m)].filter(Boolean).join("\n"));
      return;
    }
    prSet(m.id, "", answerOf(m.id, m.d) + riskBadge(m.d.risk), "", [detail(m, m.d), srcTime(m)].filter(Boolean).join("\n"));
    // the row's link follows the address being checked: a second check in the same page must not keep the old href
    const a = PR[m.id] && PR[m.id].querySelector(".pn"), link = a && a.querySelector("a");
    if (link && m.site) link.href = m.site;
    else if (a && m.site) a.innerHTML = `<a href="${esc(m.site)}" target="_blank" rel="noopener noreferrer">${esc(a.textContent)}</a>`;
  }

  /* ---------- the check ---------- */
  let RUN = null, total = 0, got = 0, CUR = null, RES = [], BLR = [], PEND = [], FAILS = [], SKIP = {}, SNAP = null, lastIp = null, RADAR = null;
  const gauge = $("#gauge");
  // a rate-limited check says when it can try again, counted down where the other notes sit
  let errTimer = null;
  function stopErr() { if (errTimer) { clearInterval(errTimer); errTimer = null; } }
  function retryIn(s) {
    stopErr();
    const el = $("#errWait"); let left = Math.round(s);
    const tick = () => {
      if (left <= 0) { stopErr(); el.hidden = true; $("#rerun").disabled = false; return; }
      el.hidden = false; el.textContent = t("err_retry", { s: left });
      $("#rerun").disabled = true; left--;
    };
    tick(); errTimer = setInterval(tick, 1000);
  }
  function progress() {
    $("#prog i").style.transform = `scaleX(${total ? got / total : 0})`;
    $("#progTxt").textContent = t("progress", { n: got, of: total });
    // once a live score is in the ring, the count no longer takes its place: the answers that keep coming change it
    if (!gauge.classList.contains("live")) $("#gNum").textContent = `${got}/${total}`;
    groupCounts();
    post({ type: "progress", done: got, total, text: $("#progTxt").textContent });
  }
  function reset(ip) {
    FINAL = false; gauge.classList.remove("live"); $("#facts").classList.remove("live");
    gauge.classList.add("busy"); gauge.dataset.g = ""; $("#gArc").style.strokeDashoffset = 100; $("#gSeg").innerHTML = "";
    $("#gNext").style.strokeDasharray = "0 100"; document.body.classList.remove("failed"); stopErr();
    $("#gNum").textContent = "–"; $("#gGrade").innerHTML = "&nbsp;";
    $("#vHead").textContent = t("checking"); const vt = $("#vText"); vt.classList.remove("err"); vt.innerHTML = '<span class="skl"></span>';
    $("#parts").innerHTML = "&nbsp;";
    $$("#facts > li > b").forEach((b, i) => { b.className = i ? "" : "ipv"; b.innerHTML = SKL; });
    $$(".fc, .uc").forEach(c => { c.className = c.classList.contains("uc") ? "uc" : "fc"; c.style.removeProperty("--pc"); setWhy(c, ""); c.querySelector(".fc-v, .uc-v").innerHTML = '<span class="skl"></span>'; const p = c.querySelector(".fr-p"); if (p) p.textContent = ""; const st = c.querySelector(".st"); if (st) st.textContent = ""; const w = c.querySelector(".fc-s"); if (w) { w.textContent = ""; w.className = "fc-s"; } });
    for (const id in PR) { const r = PR[id]; r.hidden = false; r.className = "pr wait"; setWhy(r, ""); r.querySelector(".pa").textContent = "…"; r.querySelector(".pk").innerHTML = ""; }
    radarReset(!SHARED);
    $("#prog").classList.remove("end"); $("#rerun").disabled = true; $("#shareBtn").hidden = true; SNAP = null; $("#ulLink").hidden = true; $("#ckLink").hidden = true;
    // a line from the first frame, before the connection is known (15 KB of answers can arrive before one progress tick)
    progState(t("checking"));
    const ex = $("#exList"); if (ex) ex.hidden = false;
    $("#fresh").hidden = true;
    // the three notes under the verdict keep their lines from the start and fill in place, so nothing below them (the
    // facts, the exits, the whole page) moves when the answer is in; a note that doesn't apply keeps its line empty
    for (const id of ["#conf", "#hist", "#nextG"]) { const e = $(id); e.hidden = false; e.innerHTML = "&nbsp;"; }
    $("#appealBtn").hidden = true;
    // every block takes its place and its height as the check starts (contract §4「多路查询」): the /24 card and the
    // two cards of the visitor's own connection are drawn here as skeletons, so nothing below them moves when the
    // answers come in. A shared result draws from the packed answer instead (right after this call).
    if (!SHARED) segStart(ip, ip ? family(ip) : 4);
    cnShow(); cfShow();
    markExit(ip || selfIp);
  }
  // an input that never reaches the API (a bad address, a private address, a name that doesn't resolve) never goes
  // through reset(); without this, the last result's grade, deductions, source count and facts stayed on screen
  // under the error. Clear every result area to "–" and hide the result actions; the layout keeps its lines.
  function clearResult() {
    FINAL = false;
    gauge.classList.remove("busy", "live"); gauge.dataset.g = "";
    $("#gNext").style.strokeDasharray = "0 100"; $("#errWait").hidden = true; stopErr();
    $("#gArc").style.strokeDashoffset = 100; $("#gSeg").innerHTML = "";
    $("#gNum").textContent = "–"; $("#gGrade").innerHTML = "&nbsp;";
    $("#parts").innerHTML = "&nbsp;";
    $$("#facts > li > b").forEach((b, i) => { b.className = i ? "" : "ipv"; b.textContent = "–"; });
    $$(".fc, .uc").forEach(c => {
      c.className = c.classList.contains("uc") ? "uc" : "fc";
      c.style.removeProperty("--pc"); setWhy(c, "");
      const v = c.querySelector(".fc-v, .uc-v"); if (v) v.textContent = "–";
      const p = c.querySelector(".fr-p"); if (p) p.textContent = "";
      const st = c.querySelector(".st"); if (st) st.textContent = "";
      const w = c.querySelector(".fc-s"); if (w) { w.textContent = ""; w.className = "fc-s"; }
    });
    for (const id in PR) {
      const r = PR[id];
      r.hidden = false; r.className = "pr wait"; setWhy(r, "");
      const pa = r.querySelector(".pa"); if (pa) pa.textContent = "–";
      const pk = r.querySelector(".pk"); if (pk) pk.innerHTML = "";
    }
    radarReset();
    for (const id of ["#conf", "#hist", "#nextG"]) { const e = $(id); e.hidden = false; e.innerHTML = "&nbsp;"; }
    for (const id of ["#shareBtn", "#fresh", "#appealBtn", "#ulLink", "#ckLink", "#whoLink", "#egLink", "#v6Link", "#sgt", "#cnt", "#cft"]) {
      const e = $(id); if (e) e.hidden = true;
    }
    const ex = $("#exList"); if (ex) ex.hidden = true;
    $("#prog").classList.add("end"); $("#prog i").style.transform = "scaleX(0)"; $("#progTxt").innerHTML = "&nbsp;";
    $("#rerun").disabled = false;
    SNAP = null;
  }
  // The progress line never goes blank for long: it states what the check is doing (starting, answering, done, failed),
  // so a visitor and a watcher both see it move, and a check that fails or ends before its first answer is counted still
  // leaves a line, not an empty slot (the weekly smoke test read that slot as "stuck" on 2026-12-07, #171).
  function progState(s) { $("#progTxt").textContent = s; }
  function fail(key, wait = 0) {
    clearResult();
    document.body.classList.add("failed");
    gauge.classList.remove("busy", "live"); $("#gNum").textContent = "–"; $("#sgt").hidden = true;
    $("#vHead").textContent = t("err_h");
    const vt = $("#vText"); vt.textContent = t(key); vt.classList.add("err");
    $("#rerun").disabled = false; $("#prog").classList.add("end");
    progState(t("err_h"));
    if (wait > 0) retryIn(wait);
    post({ type: "error", text: t(key) });
  }

  async function run(ip, push, fresh) {
    // a shared result's page checks nothing itself: a check starts on the language page
    if (SHARE_CODE) { location.href = D.paths[LANG] + (ip ? "?ip=" + encodeURIComponent(ip) : ""); return; }
    if (RUN) RUN.abort();
    // a check that starts (a new address, or the address dropped and the home shown again) ends an open ask, even one
    // still waiting silently for a token before its modal was shown
    if (tsAbort) tsAbort();
    const ctl = RUN = new AbortController();
    lastIp = ip;
    if (push) {
      const u = new URL(location.href);
      if (ip) u.searchParams.set("ip", ip); else u.searchParams.delete("ip");
      history.pushState(null, "", u);
    }
    reset(ip); got = 0; total = 0;
    // the visitor's own address comes from the shell first (/_ms/me: Cloudflare's view of this connection, no third
    // party), with its place and network shown at once; a page without the shell (404) lets the API take the
    // connection's address as before
    let ask = ip;
    if (!ip) {
      const me = await getJ("/_ms/me", 3000).catch(() => null);
      if (ctl !== RUN) return;
      if (me && me.ip && canon(me.ip) && isPublic(canon(me.ip))) { ask = canon(me.ip); showMe(me, ask); }
    }
    // A check that stops answering fails within seconds, not never: the deadline moves on every byte the stream
    // delivers, so a slow but working connection (a cold data centre, a busy source) is not cut off mid-answer. While
    // the human check is up, the visitor is the one deciding, so the deadline waits for their answer.
    let slow = null;
    const armSlow = () => {
      clearTimeout(slow);
      slow = setTimeout(function slowTick() {
        if (tsAsking) { slow = setTimeout(slowTick, 5000); return; }
        ctl.abort();
      }, 20000);
    };
    armSlow();
    let res;
    const q = new URLSearchParams(); if (ask) q.set("ip", ask); if (fresh) q.set("fresh", "1");
    // one of the visitor's own exits is not someone else's address: name the exits so the Worker can skip the human
    // check for it (the page token still rides along). Only for an address this page found as an exit.
    const headers = {};
    if (ask && !SHARE_CODE && !EMBED) {
      const known = knownExits();
      if (known.includes(canon(ask))) headers["X-MS-Exits"] = known.join(",");
    }
    try { res = await checkFetch("/api/check" + (q.toString() ? "?" + q : ""), { cache: "no-store", headers, signal: ctl.signal }); }
    catch (e) { if (ctl === RUN) fail("err_net"); return; }
    finally { clearTimeout(slow); }
    if (!res.ok) {
      let j = {}; try { j = await res.clone().json(); } catch (e) {}
      // A refusal that isn't this API's own JSON (a network's challenge or block page, a 5xx) would otherwise show the
      // same "no answer" for every cause, and a watcher of the page (the weekly smoke test, #171) would have nothing to
      // read: leave one line of console with the status, the content type and the first bytes of the body.
      if (!j.error) {
        const body = await res.clone().text().catch(() => "");
        console.error(`[ipqs] /api/check ${res.status} ${res.headers.get("content-type") || "no type"}: ${body.replace(/\s+/g, " ").slice(0, 120)}`);
      }
      const key = { bad_ip: "err_bad_ip", private: "err_private", rate: "err_rate", no_token: "err_auth", bad_token: "err_auth", turnstile: "err_human" }[j.error] || "err_net";
      const wait = j.error === "rate" ? Math.max(1, Math.min(120, +res.headers.get("Retry-After") || 60)) : 0;
      if (ctl === RUN) fail(key, wait);
      return;
    }
    const reader = res.body.getReader(), dec = new TextDecoder();
    let buf = "", done = false;
    try {
      while (true) {
        const { value, done: end } = await reader.read();
        if (end) break;
        buf += dec.decode(value, { stream: true });
        armSlow();          // a stream is still delivering: the deadline starts over
        let i;
        while ((i = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, i); buf = buf.slice(i + 1);
          if (!line.trim() || ctl !== RUN) continue;
          const m = JSON.parse(line);
          if (m.t === "done") done = true;
          handle(m);
        }
      }
    } catch (e) {
      // a stream that stops mid-answer without this API's own error line: name why, for the visitor's next try and for
      // a watcher reading the console
      if (ctl === RUN) console.error(`[ipqs] check stream ended early: ${String(e && e.message || e).slice(0, 120)}`);
      if (ctl !== RUN) return;
    }
    if (ctl === RUN && !done) fail("err_net");
  }

  let LAST_ME = null;
  function showMe(me, ip) {
    LAST_ME = { me, ip };
    const fb = $$("#facts > li > b");
    fb[0].className = "ipv"; fb[0].innerHTML = ipHtml(ip, family(ip));
    paintMeWhere(fb);
    if (me.asn || me.org) { fb[2].className = ""; fb[2].innerHTML = `${me.asn ? "AS" + me.asn + " " : ""}<span class="m">${esc(me.org || "")}</span>`; }
    noteMine(ip, /^[A-Z]{2}$/.test(me.country || "") ? me.country : "");
  }
  // the place cell alone, so the city table can name it again after it arrives without touching the other cells
  function paintMeWhere(fb = $$("#facts > li > b")) {
    if (!LAST_ME) return;
    const me = LAST_ME.me, cc = /^[A-Z]{2}$/.test(me.country || "") ? me.country : "";
    const where = [cityName(me.city), cc && country(cc)].filter(Boolean).join(citySep());
    if (where) { fb[1].className = ""; fb[1].innerHTML = `${flag(cc)} ${esc(where)}`; }
  }

  // Some sources limit Cloudflare's shared addresses: the page asks those from the visitor's own browser (on the
  // visitor's quota), and asks again from here any source the server got no answer from, when it answers CORS
  const SRCDEF = fromEntries(SOURCES.map(s => [s.id, s]));
  function inBrowser(id, ip) {
    const s = SRCDEF[id], t0 = Date.now(), base = { t: "src", id, name: s.name, site: s.site(ip), browser: true };
    return s.run(ip, { env: {} }).then(d => {
      for (const k in d) if (d[k] === undefined || d[k] === null || d[k] === "") delete d[k];
      return { ...base, ok: true, ms: Date.now() - t0, d };
    }, e => ({ ...base, ok: false, ms: Date.now() - t0, err: String(e && e.message || e).slice(0, 80) }));
  }
  // Cloudflare Radar's AS-level human/bot HTTP request share: a display-only sub-line under the network fact,
  // never scored. It reserves its slot from the check start when RADAR_TOKEN is configured, and says when there is
  // no answer instead of disappearing after the layout has painted.
  function radarSkeleton() {
    $("#radarV").innerHTML = '<span class="nb-sk"><i class="skl"></i></span><span class="nb-sk"><i class="skl"></i></span>';
    $("#radarLink").href = "https://radar.cloudflare.com/";
  }
  function radarReset(show = false) {
    RADAR = null;
    const box = $("#radarBox"); if (!box) return;
    box.hidden = !show;
    box.classList.remove("none");
    radarSkeleton();
    setWhy(box, "");
  }
  function radarPaint(m) {
    const box = $("#radarBox"); if (!box) return;
    const link = $("#radarLink");
    if (!m || !m.ok || !m.d || typeof m.d.human !== "number") {
      RADAR = null; box.hidden = false; box.classList.add("none");
      $("#radarV").innerHTML = `<span class="nb-none">${esc(t("radar_none"))}</span>`;
      if (link) link.href = "https://radar.cloudflare.com/";
      setWhy(box, t("radar_tip"));
      return;
    }
    const d = m.d, asn = Number.isFinite(+d.asn) && +d.asn > 0 ? +d.asn : null;
    RADAR = { asn, human: d.human, bot: d.bot };
    box.hidden = false; box.classList.remove("none");
    $("#radarV").innerHTML = `<span class="nb-p nb-a"><b>${d.bot}%</b> ${esc(t("radar_bot"))}</span><span class="nb-sep" aria-hidden="true">·</span><span class="nb-p nb-hp"><b>${d.human}%</b> ${esc(t("radar_human"))}</span>`;
    if (link) link.href = asn ? "https://radar.cloudflare.com/as" + asn : "https://radar.cloudflare.com/";
    setWhy(box, t("radar_tip"));
  }
  function accept(m) {
    if (m.ok && !m.d.cc && m.d.cname) { m.d.cc = ccOfName(m.d.cname); delete m.d.cname; }
    if (m.ok) RES.push({ id: m.id, data: m.d }); else FAILS.push(m.id);
    fillSource(m); got++; progress(); livePaint();
  }
  function handle(m) {
    if (m.t === "start") {
      CUR = m; RES = []; BLR = []; PEND = []; FAILS = []; SKIP = {};
      segStart(m.ip, m.v);
      const b = $("#facts > li > b"); b.className = "ipv"; b.innerHTML = ipHtml(m.ip, m.v);
      // sources this deployment has no keys for stay out of the list (the same for every address); the ones that don't apply to this address (IPv4-only lists, the visitor's own address) keep their row
      const cur = m, browserIds = Object.keys(m.skip).filter(id => m.skip[id] === "browser");
      const mine = browserIds;
      for (const id in m.skip) {
        if (!PR[id] || m.skip[id] === "browser") continue;
        if (m.skip[id] === "key") PR[id].hidden = true;
        else { SKIP[id] = m.skip[id]; prSet(id, "na", `<span class="m">${esc(t("skip_" + m.skip[id]))}</span>`, "", ""); }
      }
      if (!m.bl.length) for (const id in PR) if (PR[id].closest('[data-g="dnsbl"]')) prSet(id, "na", `<span class="m">${esc(t("skip_v4"))}</span>`, "", "");
      total = m.n + m.bl.length + mine.length;
      for (const id of mine) { PEND.push(inBrowser(id, m.ip).then(r => { if (CUR === cur) accept(r); })); }
      if (m.self) noteMine(m.ip);
      radarReset(!!m.radar);
      progress();
    } else if (m.t === "src") {
      if (!m.ok && SRCDEF[m.id] && SRCDEF[m.id].browser) {
        const cur = CUR;
        PEND.push(inBrowser(m.id, cur.ip).then(r => { if (CUR === cur) accept(r.ok ? r : m); }));
        return;
      }
      accept(m);
    } else if (m.t === "bl") {
      blRow(m); got++; progress();
    } else if (m.t === "radar") {
      radarPaint(m);
    } else if (m.t === "done") {
      // scored here, once the browser's own lookups are in too (same rules as the API: src/score.mjs)
      // no source answering at all is a failed check, not a clean address
      const cur = CUR;
      // m.seg is the Worker's /24 conclusion (src/score.mjs takes it; absent when the lists service was slow or is not
      // configured, and then the score is what the sources alone say)
      allSettled(PEND).then(() => { if (CUR !== cur) return; if (RES.length) finish({ ...m, ...assess(RES, BLR, m.seg) }); else fail("err_net"); });
    } else if (m.t === "error") fail("err_net");
  }

  function blRow(m) {
    BLR.push(m);
    const hit = m.site ? `<a class="ft bad" data-p="dnsbl" href="${esc(m.site)}" target="_blank" rel="noopener noreferrer">${esc(t("bl_in"))}</a>` : `<span class="ft bad" data-p="dnsbl">${esc(t("bl_in"))}</span>`;
    // a list that answers with a reason code says so on hover: the codes DroneBL and blocklist.de publish are read as
    // words, any other code stays as the number the list gave (a wrong guess would be worse than the number)
    const BLC = { dronebl: { 2: "spam", 3: "bot", 5: "bot", 6: "proxy" }, blocklistde: { 2: "attack", 3: "attack", 4: "spam", 5: "attack", 6: "spam" } };
    const codeMap = BLC[m.id] || {};
    const why = m.listed === true && m.codes && m.codes.length
      ? t("bl_codes", { list: [...new Set(m.codes.map(c => { const k = codeMap[+String(c).split(".").pop()]; return k ? t("blc_" + k) : c; }))].join(", ") })
      : "";
    prSet(m.id, m.listed === true ? "hit-row" : m.listed === null ? "fail" : "", m.listed === true ? hit : `<span class="m">${esc(t(m.listed === false ? "bl_clean" : "src_fail"))}</span>`, "", why);
    livePaint();
  }

  /* ---------- the result ---------- */
  // each finding cell and the deductions that belong to it
  // (a Private Relay exit is an anonymizer like a VPN, so it sits in the same cell and shares its finding)
  const PARTS_OF = { type: ["hosting", "business"], anon: ["vpn", "proxy", "relay"], tor: ["tor"], risk: ["risk"], abuse: ["abuser"], dnsbl: ["dnsbl"] };
  const CELL_OF = fromEntries(flatMap(Object.entries(PARTS_OF), ([f, ps]) => ps.map(p => [p, f])));
  const ICON = { ok: "✓", warn: "!", bad: "✕", info: "i", none: "–" };
  // a finding says its state in a word as well as in the dot, so the colour is not the only carrier
  const FW = { ok: "fw_ok", warn: "fw_warn", bad: "fw_bad", info: "fw_info", none: "fw_none" };
  const nodata = () => `<span class="m">${esc(t("q_nodata"))}</span>`;
  // a finding: its status, a short answer, and the whole sentence on hover
  function finding(f, lv, html, why) {
    const c = $(`[data-f="${f}"]`); if (!c) return;
    c.className = (c.classList.contains("uc") ? "uc" : "fc") + " st-" + lv;
    const st = c.querySelector(".st"); if (st) st.textContent = ICON[lv];
    const w = c.querySelector(".fc-s"); if (w) { w.textContent = t(FW[lv]); w.className = "fc-s s-" + lv; }
    c.querySelector(".fc-v, .uc-v").innerHTML = html;
    setWhy(c, why || "");
  }
  // hovering a deduction under the score flashes the finding it came from
  $("#parts").addEventListener("mouseover", e => {
    const sp = e.target.closest("[data-k]"); if (!sp) return;
    const c = $(`[data-f="${CELL_OF[sp.dataset.k]}"]`); if (!c) return;
    c.classList.remove("flash"); void c.offsetWidth; c.classList.add("flash");
  });
  // What can be drawn before every source has answered: the running score, the address facts and the findings. A
  // live paint is dimmed, because more answers can still change it; finish() draws the same parts undimmed and then
  // the final-only ones (history, links, the list of deductions).
  let FINAL = false;
  // the providers whose published ranges the lists server reads (proper names: no translation)
  const CLOUD = { aws: "AWS", gcp: "Google Cloud", azure: "Azure", cloudflare: "Cloudflare", fastly: "Fastly" };
  function paintScore(r) {
    gauge.classList.remove("busy"); gauge.dataset.g = r.grade;
    $("#gNum").textContent = r.score; $("#gGrade").textContent = t("grade", { g: r.grade });
    requestAnimationFrame(() => { $("#gArc").style.strokeDashoffset = 100 - r.score; });
  }
  function paintFacts(r) {
    const s = r.summary;
    // the address and the reverse DNS name are what "hide" blurs (style.css), so their cells keep their class
    const CLS = ["ipv", "", "", "host", ""], fb = $$("#facts > li > b"), set = (i, h) => { fb[i].className = CLS[i] || ""; fb[i].innerHTML = h; };
    // the databases can put the address in different cities: show the two most agreed on, the rest on hover
    const main = cityName(s.city);
    const cs = (s.cities || []).map(c => ({ ...c, city: cityName(c.city) }));
    const shown = cs.length > 1 ? [main, ...cs.filter(c => c.city !== main).map(c => c.city)].filter(Boolean) : [main];
    const cityTxt = shown.slice(0, 2).join(" / ");
    const where = [cityTxt, s.cc && country(s.cc)].filter(Boolean).join(citySep());
    const srcName = id => (PR[id] && PR[id].querySelector(".pn") ? PR[id].querySelector(".pn").textContent : id);
    const cityMore = cs.length > 2 ? ` <span class="m" tabindex="0" aria-describedby="tip" data-why="${esc(cs.map(c => c.city + " · " + c.by.map(srcName).join(", ")).join("\n"))}">+${cs.length - 2}</span>` : "";
    // a shared result without the address has no network or reverse DNS name either
    const hid = `<span class="m">${esc(t("r_hidden"))}</span>`, open = !SHARED || SHARED.i;
    set(1, s.cc ? `${flag(s.cc)} ${esc(where)}${cityMore}` : "–");
    // the AS number opens the ASN lookup when the shell names it; the provider's own range says which cloud it is
    const asTxt = s.asn ? (asnHost ? `<a class="asl" href="${esc(asnHost + D.paths[LANG] + "AS" + s.asn)}" title="${esc(t("asn_go"))}" target="_blank" rel="noopener">AS${s.asn}</a> ` : "AS" + s.asn + " ") : "";
    const cloudTxt = s.cloud ? ` <span class="m" title="${esc(t(s.edge ? "v_edge" : "v_cloud", { p: CLOUD[s.cloud] || s.cloud, region: s.region || "" }))}">${esc(CLOUD[s.cloud] || s.cloud)}${s.region ? " · " + esc(s.region) : ""}${s.edge ? " · " + esc(t("v_edge_l")) : ""}</span>` : "";
    set(2, !open ? hid : s.asn || s.org || s.cloud ? `${asTxt}${esc(s.org || "")}${cloudTxt}` : "–");
    set(3, !open ? (s.host ? hid : "–") : s.host ? `<span class="num">${esc(s.host)}</span>` : "–");
    // the /24's own counts: how many of its addresses the public lists name (the rest of the picture is the card below).
    // A whole hosting/proxy range is not a whole malicious range: 8.8.8.8's /24 is 256/256 only because it is a
    // data-centre range, and showing "256/256" alone reads as "all 256 are bad".
    const nr = s.near, nOf = nr ? (nr.of || 256) : 0, nBad = nr ? (nr.bad || 0) : 0, nDc = nr ? (nr.dc || 0) : 0;
    const nearWhy = !nr ? "" : nBad ? t("v_near", { n: nr.listed, of: nOf, bad: nBad }) + " · " + t("v_near_bad", { n: nBad })
      : nDc >= nOf * 0.9 ? t("v_near_dc", { dc: nDc, of: nOf })
      : t("v_near", { n: nr.listed, of: nOf, bad: 0 });
    const nearVal = !nr ? "–" : nDc >= nOf * 0.9
      ? `${nDc}/${nOf} <span class="m">${esc(t("v_near_dc_short"))}</span>`
      : `${nr.listed}/${nOf}` + (nBad ? ` <span class="m">${nBad}</span>` : "");
    set(4, !nr ? "–" : `<span tabindex="0" aria-describedby="tip" data-why="${esc(nearWhy)}">${nearVal}</span>`);
  }
  // the city table arrives after the first paint: name the place again when it does
  citiesP.then(() => {
    if (FINAL && SNAP) paintFacts(SNAP.r);
    else if (LAST_ME && (!CUR || CUR.ip === LAST_ME.ip)) paintMeWhere();
  });
  function paintFindings(r) {
    const s = r.summary;
    // what the address is: a short answer per cell, the sentence behind it on hover
    const F = s.flags, tv = RES.filter(x => x.data.type), geoN = s.ccs.reduce((a, c) => a + c.by.length, 0);
    // a CDN edge is shared infrastructure, not a rented host: it says so, and takes the hosting cell's warning off
    if (s.edge) finding("type", "info", `${esc(t("t_edge"))} <span class="m">${s.cloud ? esc(CLOUD[s.cloud] || s.cloud) : ""}</span>`, t("n_edge", { p: s.cloud || "" }));
    // a type a source asserts, with how many of those that typed said it; or the "not hosting" fallback, labelled a guess
    else if (s.typeInferred) finding("type", "info", `${esc(typeName(s.type))} <span class="m">${esc(t("fs_guess"))}</span>`,
      t("n_type_guess", { n: s.typeVotes }));
    else if (s.type) finding("type", s.type === "hosting" ? "warn" : s.type === "residential" || s.type === "mobile" ? "ok" : "info",
      `${esc(typeName(s.type))} <span class="m">${tv.filter(x => x.data.type === s.type).length}/${tv.length}</span>`, t("n_type_" + s.type) + (s.type === "mobile" ? " " + t("n_cgnat") : ""));
    else finding("type", "none", nodata());
    if (s.native === null) finding("native", "none", nodata());
    else finding("native", s.native ? "ok" : "warn", `${flag(s.regCc)} ${esc(t(s.native ? "fs_native" : "fs_broadcast"))}`,
      t(s.native ? "fv_native" : s.regFrom === "rir" ? "fv_broadcast" : "fv_broadcast_as", { reg: country(s.regCc), cc: country(s.cc) }));
    if (!s.ccs.length) finding("geo", "none", nodata());
    else if (s.ccs.length === 1) finding("geo", "ok", `${flag(s.cc)} ${esc(t("fs_geo_ok", { n: geoN }))}`, s.ccs[0].by.map(id => PR[id] ? PR[id].querySelector(".pn").textContent : id).join(" · "));
    else finding("geo", "warn", s.ccs.map(c => `${flag(c.cc)} <span class="m">${c.by.length}</span>`).join(" "),
      t("n_geo_split", { list: list(s.ccs.map(c => country(c.cc))) }));
    if (!F.vpn.of && !F.proxy.of && !F.relay.of) finding("anon", "none", nodata());
    else if (F.vpn.yes || F.proxy.yes || F.relay.yes) finding("anon", F.vpn.yes + F.proxy.yes + F.relay.yes > 1 ? "bad" : "warn",
      [F.vpn.yes && `VPN ${F.vpn.yes}/${F.vpn.of}`, F.proxy.yes && `${t("tag_proxy")} ${F.proxy.yes}/${F.proxy.of}`,
        F.relay.yes && `${t("tag_relay")} ${F.relay.yes}/${F.relay.of}`].filter(Boolean).map(esc).join(" · "),
      F.relay.yes && !F.vpn.yes && !F.proxy.yes ? t("n_relay") : t("n_anon", { n: new Set([...F.vpn.by, ...F.proxy.by, ...F.relay.by]).size }));
    else finding("anon", "ok", `${esc(t("fs_clean"))} <span class="m">${Math.max(F.vpn.of, F.proxy.of, F.relay.of)}</span>`, t("q_clean", { n: Math.max(F.vpn.of, F.proxy.of, F.relay.of) }));
    if (s.torListed || F.tor.yes) finding("tor", "bad", esc(t("q_tor_yes")), t("n_tor"));
    else if (F.tor.of) finding("tor", "ok", `${esc(t("fs_no"))} <span class="m">${F.tor.of}</span>`, t("q_tor_no", { n: F.tor.of }));
    else finding("tor", "none", nodata());
    if (s.risk === null) finding("risk", "none", nodata());
    else finding("risk", riskLv(s.risk), `${s.risk} <span class="m">${esc(t("fs_avg", { n: s.risks.length }))}</span>`,
      s.risks.map(x => (PR[x.id] ? PR[x.id].querySelector(".pn").textContent : x.id) + " " + x.v).join(" · "));
    if (!F.abuser.of) finding("abuse", "none", nodata());
    else finding("abuse", F.abuser.yes ? "bad" : "ok", esc(F.abuser.yes ? `${F.abuser.yes}/${F.abuser.of}` : t("q_abuse_no")) + ` <span class="m">${F.abuser.of}</span>`,
      F.abuser.yes ? t("fv_abuse_yes", { n: F.abuser.yes, of: F.abuser.of }) : "");
    const hits = BLR.filter(b => b.listed === true);
    if (!s.dnsbl.checked) finding("dnsbl", "none", `<span class="m">${esc(t(CUR.v === 6 ? "skip_v4" : "q_nodata"))}</span>`);
    // a single minor listing is a caution, not "bad": the mail verdict above decides which, so the two agree
    else finding("dnsbl", hits.length ? (r.uses.mail.lv === "bad" ? "bad" : "warn") : "ok", hits.length ? esc(t("fs_listed", { n: hits.length, of: s.dnsbl.checked })) : `${esc(t("bl_clean"))} <span class="m">${s.dnsbl.checked}</span>`,
      hits.length ? t("bl_listed", { list: list(hits.map(b => b.name)) }) : t("q_bl_clean", { n: s.dnsbl.checked }));
    // what it is good for: a verdict each, the reason on hover
    for (const u of ["stream", "ai", "captcha", "account", "mail"]) { const x = r.uses[u], lv = x.lv === "good" ? "ok" : x.lv; finding(u, lv, `<span class="tag ${x.lv}">${esc(t("lv_" + x.lv))}</span>`, t(x.why)); }
  }
  // the answers so far, drawn while the rest are still coming; a slower source must not hold the whole result back
  function livePaint() {
    if (FINAL || !CUR || (!RES.length && !BLR.length)) return;
    let r; try { r = assess(RES, BLR); } catch (e) { return; }
    // A partial assess starts at 100, so painting the number now shows a made-up grade that then drops (8.8.8.8
    // flashed 100/B before becoming 70/B). The score waits for finish(); the facts and findings fill in live.
    paintFacts(r); paintFindings(r);
    gauge.classList.add("live"); $("#facts").classList.add("live");
    for (const c of $$(".fc, .uc")) c.classList.add("live");
  }
  // a note from src/score.mjs as the page's words, with its country/list parameters read by the page's helpers
  const noteText = n => {
    const p = { ...n.p };
    for (const k of ["reg", "cc"]) if (p[k]) p[k] = country(p[k]);
    if (Array.isArray(p.list)) p.list = list(n.k === "n_geo_split" ? p.list.map(country) : p.list);
    return t(n.k, p);
  };
  function finish(r) {
    FINAL = true;
    gauge.classList.remove("live"); $("#facts").classList.remove("live");
    for (const c of $$(".fc, .uc")) c.classList.remove("live");
    const s = r.summary, part = k => r.parts.find(p => p.k === "p_" + k);
    const why = p => t("p_why", { why: t(p.k, p.p), n: p.pts });
    paintScore(r);
    $("#vHead").textContent = t("g_" + r.grade);
    // the grade can stop below what the score alone would give (blocklists, too few risk sources): say why
    const capN = (r.notes || []).find(n => n.k === "n_cap_bl" || n.k === "n_cap_lists" || n.k === "n_cap_conf");
    $("#vText").textContent = verdictText(r, t, /^(zh|ja)/.test(LANG)) + (capN ? " " + t(capN.k, capN.p) : "");
    // how much the verdict rests on: the sources that answered, the ones with risk data, and any disagreement
    const cfd = r.confidence || { level: "low", sources: RES.length, riskSources: 0 };
    const cfEl = $("#conf");
    cfEl.textContent = t("conf", { lv: t("conf_" + cfd.level), n: cfd.sources, r: cfd.riskSources, v: cfd.riskScores ?? 0 });
    cfEl.hidden = false;
    // how this address read the last time it was checked on this device (local only; a shared result writes nothing),
    // and which way the score has moved since
    const prev = !SHARED && CUR && CUR.ip ? histGet(CUR.ip)[CUR.ip] : null;
    const hEl = $("#hist"), nEl = $("#nextG");
    if (prev) {
      const d = r.score - prev.s;
      hEl.textContent = t("hist_prev", { date: new Date(prev.at).toLocaleString(LANG), g: prev.g, s: prev.s }) + " " +
        t(d > 0 ? "hist_delta_up" : d < 0 ? "hist_delta_down" : "hist_delta_same", { n: Math.abs(d) });
      hEl.hidden = false;
    } else hEl.innerHTML = "&nbsp;";
    // what it would take to reach the next grade (the cap notes above already say why the grade can stop short)
    const up = [[85, "A"], [70, "B"], [50, "C"], [30, "D"]].find(([s]) => s > r.score);
    if (up && r.grade === gradeOf(r.score)) nEl.textContent = t("next_grade", { n: up[0] - r.score, s: up[0], g: up[1] });
    else if (!up && r.grade === "A") nEl.textContent = t("next_top");
    else nEl.innerHTML = "&nbsp;";
    // the same sentence on the dial: a thin arc from the score to the next grade's threshold, and notches at the
    // thresholds themselves (30, 50, 70, 85), so "5 more points to A" is something to see
    const gn = $("#gNext"), toNext = up && r.grade === gradeOf(r.score) ? up[0] : 0;
    gn.style.strokeDasharray = toNext > r.score ? `${Math.max(0, toNext - r.score - .6)} 100` : "0 100";
    gn.style.strokeDashoffset = String(-r.score);
    if (!SHARED) histPut(CUR.ip, r.score, r.grade);
    // where the points went: one colored line per deduction, the same color as its segment of the ring
    $("#parts").innerHTML = r.parts.map(p => `<span style="--pc:var(--p-${p.k.slice(2)})" data-k="${p.k.slice(2)}" data-why="${esc(why(p))}" tabindex="0" aria-describedby="tip"><i></i><b>−${p.pts}</b>${esc(t("pp_" + p.k.slice(2)))}</span>`).join("") || "&nbsp;";
    let at = r.score;
    $("#gSeg").innerHTML = r.parts.map(p => { const len = Math.min(p.pts, 100 - at); if (len <= 0) return ""; const c = `<circle class="g-seg" cx="60" cy="60" r="52" pathLength="100" stroke="var(--p-${p.k.slice(2)})" stroke-dasharray="${Math.max(0, len - .8)} 100" stroke-dashoffset="${-(at + .4)}"/>`; at += len; return c; }).join("");

    paintFacts(r);

    paintFindings(r);

    // every deduction: its finding tinted in its color with the points, and every source mark that caused it
    for (const f in PARTS_OF) {
      const ps = PARTS_OF[f].map(part).filter(Boolean); if (!ps.length) continue;
      const c = $(`[data-f="${f}"]`);
      c.classList.add("hit"); c.style.setProperty("--pc", `var(--p-${ps[0].k.slice(2)})`);
      c.querySelector(".fr-p").textContent = "−" + ps.reduce((a, p) => a + p.pts, 0);
      setWhy(c, [c.dataset.why, ...ps.map(why)].filter(Boolean).join("\n"));
    }
    for (const p of r.parts) for (const el of $$(`.pr [data-p="${p.k.slice(2)}"]`)) {
      el.classList.add("hit"); el.style.setProperty("--pc", `var(--p-${p.k.slice(2)})`); setWhy(el, why(p));
    }
    // notes the score computed that the cells above do not already say: attach them to the source row whose answer
    // explains them, so hover or tap on that row reaches the sentence (no extra block, no layout move)
    const NOTE_ROW = { n_bogon: "lists", n_unannounced: "routing", n_rpki_invalid: "routing", n_route_low: "routing", n_route_moas: "routing",
      n_anycast: "ipinfo", n_torrelay: "lists", n_risky_ports: "shodan", n_scan_tags: "shodan" };
    for (const n of r.notes || []) {
      const row = PR[NOTE_ROW[n.k]];
      if (!row || row.hidden || row.classList.contains("na")) continue;
      setWhy(row, [row.dataset.why, noteText(n)].filter(Boolean).join("\n"));
    }
    // the registry facts the score already carries (the RIR, the registration date, the country it was registered in)
    // sit on the RDAP row's explanation when the row answered
    const rd = PR.rdap;
    if (rd && !rd.hidden && !rd.classList.contains("na") && (s.regDate || s.rir)) {
      const bits = [s.rir, s.regDate, s.regCc && t(s.regFrom === "rir" ? "x_reg" : "x_as_cc", { c: country(s.regCc) })].filter(Boolean).join(" · ");
      if (bits) setWhy(rd, [rd.dataset.why, bits].filter(Boolean).join("\n"));
    }

    const ex = exitFor(CUR.ip); if (ex && !ex.cc && s.cc) { ex.cc = s.cc; if (exFinished) renderExits(); }
    const sg = s.seg;
    SNAP = { at: r.at, v: CUR.v, ip: CUR.ip, res: RES.slice(), fails: FAILS.slice(), skip: { ...SKIP }, bl: BLR.map(b => ({ id: b.id, listed: b.listed })), seg: sg ? { kind: sg.kind, named: sg.named, of: sg.of } : null, radar: RADAR ? { ...RADAR } : null, r };
    abBtn.hidden = !appealOf();
    showLinks(); segShow(); cnShow(); cfShow();
    $("#prog").classList.add("end"); $("#rerun").disabled = false; $("#shareBtn").hidden = false;
    const ageH = r.cached ? Math.max(1, Math.round((Date.now() - Date.parse(r.at)) / 3600e3)) : 0;
    const cacheTxt = !r.cached ? "" : Date.now() - Date.parse(r.at) < 3600e3 ? t("cached") : t("cached_age", { h: ageH });
    $("#progTxt").textContent = t("src_n", { ok: RES.length, at: new Date(r.at).toLocaleString(LANG) }) + (cacheTxt ? " · " + cacheTxt : "");
    $("#fresh").hidden = !r.cached;
    groupCounts();
    if (EMBED && !SHARED) postResult(SNAP);
  }
  // the result for the line check: the verdict as on the page, a few numbers, the notes that matter most, the facts
  // its cross-tool rules read, and a link that replays it (without the address, city or network, as sharing defaults)
  async function postResult(snap) {
    const r = snap.r, s = r.summary, F = s.flags, hits = snap.bl.filter(b => b.listed === true).length;
    const stats = [
      s.cc && { label: t("r_loc"), value: country(s.cc) },
      s.type && { label: t("fl_type"), value: typeName(s.type) },
      s.dnsbl.checked && { label: t("fl_dnsbl"), value: `${hits}/${s.dnsbl.checked}` },
      s.risk !== null && { label: t("fl_risk"), value: String(s.risk) },
      (F.vpn.of || F.proxy.of) && { label: t("fl_anon"), value: F.vpn.yes || F.proxy.yes ? `${Math.max(F.vpn.yes, F.proxy.yes)}/${Math.max(F.vpn.of, F.proxy.of)}` : t("fs_clean") },
    ].filter(Boolean).slice(0, 4);
    const RANK = { bad: 0, warn: 1, good: 2 };
    const findings = r.notes.filter(n => n.lv in RANK).sort((a, b) => RANK[a.lv] - RANK[b.lv]).slice(0, 4)
      .map(n => ({ level: n.lv === "good" ? "ok" : n.lv, text: noteText(n) }));
    const facts = { score: r.score, grade: r.grade };
    if (s.cc) facts.country = s.cc;
    if (s.type) facts.type = s.type;
    facts.native = s.native;
    if (F.vpn.of || F.proxy.of) facts.proxy = !!(F.vpn.yes || F.proxy.yes);
    if (s.dnsbl.checked) facts.blacklists = hits;
    const path = D.paths[LANG] + "r/" + await encode(pack({ ...snap, details: false }));
    post({ type: "result", lang: LANG, path, grade: r.grade, score: r.score, headline: t("g_" + r.grade), stats, findings, facts });
  }
  // the frame's height follows the content. The measurement waits for the next frame: reading layout inside the
  // observer's own callback is what browsers report as "ResizeObserver loop" when the page has just changed (every
  // source that answers changes the height), and one read per frame is enough for a frame that only reports its size.
  if (EMBED) {
    const app = $(".app");
    let lastH = 0, queued = false;
    new ResizeObserver(() => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => {
        queued = false;
        const h = Math.ceil(app.getBoundingClientRect().height);
        if (h !== lastH) post({ type: "size", height: lastH = h });
      });
    }).observe(app);
  }
  $("#rerun").onclick = () => { findExits(); run(lastIp, false); };
  // the cached answer says how old it is; this asks the sources again (the Worker's rate limit still applies)
  $("#fresh").onclick = () => run(lastIp, false, true);

  /* ---------- the visitor's exits ---------- */
  // A rule-based proxy picks the route by destination, so one "what is my IP" only shows one exit. As on EgressLens,
  // the browser asks checks at different kinds of destination at once (sites in mainland China, IP services abroad, AI
  // services, IPv4-only and IPv6-only hosts) and lists every address they saw with its country; each one can be checked.
  // The list draws once every check is in (two placeholder rows hold its place until then).
  const trace = host => () => getT(`https://${host}/cdn-cgi/trace`).then(x => ({ ip: (/^ip=(.+)$/m.exec(x) || [])[1], cc: (/^loc=(\w\w)$/m.exec(x) || [])[1] }));
  // the shared egress contract's two anchors: our own probes, grey-cloud, answering GET /conn with the caller's address
  const PROBES = [
    { id: "ipip", group: "cn", run: () => getJ("https://myip.ipip.net/json").then(j => ({ ip: j.data && j.data.ip })) },
    { id: "ipify-cn", group: "cn", run: () => getT("https://api.ipify.cn").then(x => ({ ip: x.trim() })) },
    { id: "ipsb", group: "web", run: () => getJ("https://api.ip.sb/geoip").then(j => ({ ip: j.ip, cc: j.country_code })) },
    { id: "ipinfo", group: "web", run: () => getJ("https://ipinfo.io/json").then(j => ({ ip: j.ip, cc: j.country })) },
    { id: "chatgpt", group: "ai", run: trace("chatgpt.com") },
    { id: "claude", group: "ai", run: trace("claude.ai") },
    { id: "radar4", group: "web", run: () => getJ("https://ipv4-check-perf.radar.cloudflare.com/").then(j => ({ ip: j.ip_address })) },
    { id: "radar6", group: "web", run: () => getJ("https://ipv6-check-perf.radar.cloudflare.com/").then(j => ({ ip: j.ip_address })) },
    ...(ANCHORS.cn ? [{ id: "anchor-cn", group: "cn", run: () => getJ(connUrl(ANCHORS.cn)).then(j => ({ ip: j.ip })) }] : []),
    ...(ANCHORS.intl ? [{ id: "anchor-intl", group: "intl", run: () => getJ(connUrl(ANCHORS.intl)).then(j => ({ ip: j.ip })) }] : []),
  ];
  let EX = new Map(), EX_OF = new Map(), exFinished = false, selfIp = null, selfCc = null, exGen = 0;
  const exitFor = ip => EX_OF.get(canon(ip || "")) || null;
  const hasExit = ip => !!exitFor(ip);
  // The exits the probes found, kept for this tab: a reload of ?ip=<exit> starts before the probes answer, and the
  // Worker should still see the address as one of the visitor's own (X-MS-Exits) rather than ask for a human check.
  const EXITS_K = "ipqs:exits";
  function cachedExits() {
    try { const a = JSON.parse(sessionStorage.getItem(EXITS_K) || "[]"); return Array.isArray(a) ? a : []; } catch (e) { return []; }
  }
  function rememberExits(ips) {
    try { sessionStorage.setItem(EXITS_K, JSON.stringify([...new Set(ips.map(x => canon(x || "")).filter(x => x && isPublic(x)))].slice(0, 8))); } catch (e) {}
  }
  function knownExits() {
    const out = [];
    const add = x => { const c = canon(x || ""); if (c && isPublic(c) && !out.includes(c)) out.push(c); };
    add(selfIp);
    for (const x of EX.values()) { add(x.ip); for (const y of x.ips || []) add(y); }
    for (const x of cachedExits()) add(x);
    return out.slice(0, 8);
  }
  const egress = (document.querySelector('meta[name="egress"]') || {}).content || "";
  if (egress) { const a = $("#egLink"); a.href = egress + D.paths[LANG]; a.hidden = false; }
  // links to the other tools, each only when the shell names its host (<meta name="...">)
  const meta = n => (document.querySelector(`meta[name="${n}"]`) || {}).content || "";
  // the address and the AS number open the ASN lookup: values themselves, so a dotted underline and a title instead of
  // the external-link mark (tool contract, rule 4)
  const asnHost = meta("asn"), who = meta("who"), v6 = meta("ipv6");
  // the browser check: an address that scores clean can still be told apart by the browser (fingerprint, time zone),
  // so its link sits under a clean verdict for the visitor's own exit
  if (who) $("#whoLink").href = who + D.paths[LANG];
  // the checkup runs this check with the others (the visitor's whole connection): one contextual entry at the right of
  // the connection header, shown when this result is in and hidden inside the checkup itself
  if (CHECK && !EMBED) $("#ckLink").href = CHECK + D.paths[LANG];
  // the IPv6 test: under the exits when the address checked is IPv6, or when no check found an IPv6 exit
  if (v6) $("#v6Link").href = v6 + D.paths[LANG];
  // the unlock check tests the visitor's own route, so its link sits under the verdict only when the address checked is one of their exits
  const unlock = meta("unlock");
  if (unlock) $("#ulLink").href = unlock + D.paths[LANG];
  // the address opens its page in the ASN lookup (public addresses only)
  const ipHtml = (ip, v) => (asnHost && isPublic(ip) ? `<a class="asl" href="${esc(asnHost + D.paths[LANG] + "ip/" + ip)}" title="${esc(t("asn_go"))}" target="_blank" rel="noopener">${esc(ip)}</a>` : esc(ip)) + ` <span class="m">IPv${v}</span>`;
  function showLinks() {
    const mine = SNAP && hasExit(SNAP.ip);
    $("#whoLink").hidden = !(who && mine && /^[AB]$/.test(SNAP.r.grade));
    $("#ulLink").hidden = !(unlock && mine);
    const ck = $("#ckLink"); if (ck) ck.hidden = !(SNAP && !SHARED && (!lastIp || hasExit(lastIp)) && CHECK && !EMBED);
    const checked = SNAP && SNAP.v === 6, none = exFinished && ![...EX.values()].some(x => x.ips.some(ip => family(ip) === 6));
    const l = $("#v6Link"); l.hidden = !(v6 && (checked || none));
    if (!l.hidden) $("#v6T").textContent = t(checked ? "v6_more" : "v6_none");
  }
  // multiple exits -> the batch page compares them in one table; the addresses travel in sessionStorage (this tab
  // only), never in the URL, and the batch page sends them as X-MS-Exits so a check of one's own exit skips Turnstile
  const EX_BATCH_K = "ipqs:batch";
  const exBatch = $("#exBatch");
  if (exBatch) exBatch.onclick = e => {
    const ips = [...EX.values()].map(x => x.ip).filter(x => x && isPublic(x)).slice(0, 20);
    if (ips.length < 2) return;
    e.preventDefault();
    try { sessionStorage.setItem(EX_BATCH_K, JSON.stringify(ips)); } catch (err) {}
    location.href = exBatch.href;
  };
  function markExit(ip) {
    const x = exitFor(ip);
    $$("#exList .xr").forEach(li => li.classList.toggle("on", !!x && li.dataset.ip === x.ip));
  }
  function renderExits() {
    // one row per exit (an ASN, or a /16 or /64 when no ASN): the countries by how many checks saw them, the
    // visitor's own country first; IPv4 before IPv6 within a country
    const all = [...EX.values()], selfCc = (exitFor(selfIp) || {}).cc;
    const weight = cc => all.filter(x => x.cc === cc).reduce((a, x) => a + x.n, 0);
    const list = all.sort((a, b) => (b.cc === selfCc) - (a.cc === selfCc) || weight(b.cc) - weight(a.cc) || String(a.cc).localeCompare(String(b.cc)) || family(a.ip) - family(b.ip) || b.n - a.n);
    rememberExits([selfIp, ...flatMap(list, x => [x.ip, ...(x.ips || [])])]);
    $("#exList").innerHTML = list.length ? list.map(x => `<li class="xr" data-ip="${esc(x.ip)}" tabindex="0" role="button">${flag(x.cc)}<b>${esc(x.ip)}</b><span class="m">${esc(x.cc ? country(x.cc) : "")}</span></li>`).join("")
      : `<li class="xr none"><span class="m">${esc(t("none"))}</span></li>`;
    const eb = $("#exBatch"); if (eb) eb.hidden = list.length < 2;
    $$("#exList .xr[data-ip]").forEach(li => {
      const go = () => { input.value = ""; run(li.dataset.ip === selfIp ? null : li.dataset.ip, true); };
      li.onclick = go; li.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } };
    });
    markExit(CUR ? CUR.ip : null); showLinks();
    if (SNAP && SNAP.v === 6) segShow();
  }
  // the visitor's own address, with its country when the shell gave one (no lookup needed for it then)
  function noteMine(ip, cc) {
    if (ip !== selfIp) selfCc = null;
    if (cc) selfCc = cc;
    selfIp = ip;
    const x = exitFor(ip);
    if (!x) {
      const key = netOf(ip);
      const e = { key, ip, cc: selfCc, n: 1, ips: [ip] };
      EX.set(key, e); EX_OF.set(ip, e);
    } else {
      if (!x.cc) x.cc = selfCc;
      if (!x.ips.includes(ip)) x.ips.push(ip);
      EX_OF.set(ip, x);
    }
    if (exFinished) renderExits();
  }
  async function findExits() {
    const gen = ++exGen; exFinished = false;
    const answers = [];
    if (selfIp && isPublic(selfIp)) answers.push({ id: "self", group: "self", ip: selfIp, cc: selfCc });
    await allSettled(PROBES.map(p => p.run().then(r => {
      const ip = canon(r.ip || "");
      if (!ip || !isPublic(ip)) return;
      const cc = /^[A-Z]{2}$/i.test(r.cc || "") && r.cc.toUpperCase() !== "XX" ? r.cc.toUpperCase() : null;
      answers.push({ id: p.id, group: p.group, ip, cc });
    })));
    if (gen !== exGen) return;
    // the shared egress contract's grouping: one exit per ASN, else one per /16 (IPv4) or /64 (IPv6)
    EX = new Map(); EX_OF = new Map();
    for (const e of groupExits(answers)) {
      const seen = answers.filter(a => e.seenBy.includes(a.id));
      const ips = [...new Set(seen.map(a => a.ip))];
      const x = { key: e.key, ip: e.ip, cc: (seen.find(a => a.cc) || {}).cc || null, n: e.seenBy.length, ips, v4: e.v4, v6: e.v6 };
      EX.set(e.key, x);
      for (const ip of ips) EX_OF.set(ip, x);
    }
    // an exit no check placed gets its country from ip.sb
    await allSettled([...EX.values()].filter(x => !x.cc).slice(0, 6).map(x =>
      getJ("https://api.ip.sb/geoip/" + encodeURIComponent(x.ip)).then(j => { if (j.country_code) x.cc = j.country_code.toUpperCase(); })));
    if (gen !== exGen) return;
    exFinished = true; renderExits(); applyMask();
  }
  // (the exits aren't shown in the line check: egress lists them there)
  if (!SHARE_CODE && !EMBED) findExits();

  /* ---------- a shared result ---------- */
  // the answers in the link fill the rows and the findings as a check would; the address only when it was shared
  async function replay(code) {
    let P;
    // a compressed link a browser this old can't open (DecompressionStream's deflate-raw: Chrome 103, Safari 16.4): say so, not an empty result
    try { P = await decode(code); }
    catch (e) { toast(t("shared_old"), 6000); history.replaceState(null, "", D.paths[LANG]); setTimeout(() => location.reload(), 6000); return; }
    if (!P) { toast(t("shared_bad")); history.replaceState(null, "", D.paths[LANG]); setTimeout(() => location.reload(), 1500); return; }
    SHARED = P;
    document.documentElement.setAttribute("data-shared", "");
    // the shared banner: whose result this is, and a button that checks the visitor's own address on the language page
    if (!EMBED) import("/assets/share/share.js?v=12").then(({ received }) =>
      received({ lang: LANG, ts: P.t * 60000, at: $(".hero"), test: () => { location.href = D.paths[LANG]; } }), () => {});
    reset(P.i || null);
    const { res, bl, seg } = unpackResults(P);
    CUR = { ip: P.i || null, v: P.f }; RES = []; BLR = []; FAILS = (P.x || []).slice(); SKIP = { ...(P.k || {}) };
    // a shared result with its address can show that address's /24 (public facts about the /24, read now)
    segStart(P.i, P.f);
    const b = $("#facts > li > b"); b.className = "ipv";
    b.innerHTML = P.i ? ipHtml(P.i, P.f) : `<span class="m">${esc(t("r_hidden"))} · IPv${P.f}</span>`;
    for (const id in PR) {
      if (PR[id].closest('[data-g="dnsbl"]')) {
        const m = bl.find(x => x.id === id);
        if (m) blRow(m); else prSet(id, "na", `<span class="m">${esc(t(P.f === 6 ? "skip_v4" : "q_nodata"))}</span>`, "", "");
      } else if (P.s[id]) {
        const def = SRCDEF[id], m = { id, ok: true, d: P.s[id], site: P.i && def ? def.site(P.i) : "", ms: null };
        RES.push({ id, data: m.d }); fillSource(m);
      } else if (FAILS.includes(id)) prSet(id, "fail", `<span class="m">${esc(t("src_fail"))}</span>`, "", "");
      else if (SKIP[id]) prSet(id, "na", `<span class="m">${esc(t("skip_" + SKIP[id]))}</span>`, "", "");
      else PR[id].hidden = true;
    }
    // Cloudflare Radar's share travels only with an address-bearing link (its network facts are hidden by default;
    // the payload carries the percentages, never the ASN). Older links kept it in a source answer.
    const oldRadar = P.s && P.s.radar && typeof P.s.radar.human === "number" ? P.s.radar : null;
    const radar = P.i ? (P.r && typeof P.r.h === "number" ? { human: P.r.h, bot: P.r.b } : oldRadar ? { human: oldRadar.human, bot: oldRadar.bot } : null) : null;
    $("#radarBox").hidden = !radar;
    if (radar) radarPaint({ ok: true, d: radar });
    total = got = RES.length + BLR.length; progress();
    finish({ ...assess(res, bl, seg), at: P.t * 60000, cached: false });
    if (CF_OF[P.c]) { SNAP.cf = CF_OF[P.c]; cfShow(); }
    $("#rerun").hidden = true;
  }

  /* ---------- the /24 portrait: what the 1ms.dog server finds for the address's /24 ---------- */
  // Asked as soon as the check knows the address (IPv4 only), drawn when the check is in (src/seg.mjs reads it). The
  // server (server/) reads the /24's 256 reverse names and a few public lists, daily; it contacts no address of the
  // /24. Not in the line check and absent without the service (no ms-seg meta, so SEG is empty).
  // The card takes its place as soon as the check knows the address, as it will look (a grey grid of 256 squares, the
  // checked one ringed, the legend, the lists' credit), and fills in when the answer comes, so nothing around it moves.
  let segP = null, segKey = null;
  // ip null: the card is drawn as it will look, with the grid waiting, for a check whose address is not known yet
  // (a self check learns it from the shell a moment later) — the card is in place before the address is
  function segStart(ip, v) {
    if (!SEG || EMBED) { segP = null; segKey = null; $("#sgt").hidden = true; return; }
    if (ip && v === 6) { segV6({ r: { summary: {} } }); return; }
    const base = ip ? ip.split(".").slice(0, 3).join(".") : "", me = ip ? +ip.split(".")[3] : -1;
    $("#sgV6").hidden = true; $("#sgBody").hidden = false;
    $("#sgN").textContent = ip ? `${base}.0 – ${base}.255` : "–";
    const vd = $("#sgVerdict"); vd.className = "sg-verdict wait"; vd.textContent = t("sg_v_wait");
    $("#sgMeta").innerHTML = "&nbsp;"; $("#sgVs").hidden = true;
    sgCells = []; sgPick = -1;
    sgMap.innerHTML = Array.from({ length: 256 }, (_, i) => `<i class="s-wait${i === me ? " me" : ""}"></i>`).join("");
    $("#sgInfo").textContent = t("sg_hint");
    $("#sgLeg").innerHTML = sgLegend(null);
    $("#sgNote").innerHTML = "&nbsp;";
    $("#sgSrc").innerHTML = sgCredit(null);
    $("#sgt").hidden = false;
    if (!ip) { segP = null; segKey = null; return; }
    // the same /24 is asked once: a second call for it (the server's start message after reset already drew it)
    // keeps the request that is in flight
    if (segKey !== ip) { segKey = ip; segP = getJ(SEG + "/v1/seg?ip=" + encodeURIComponent(ip), 12000).catch(() => null); }
  }
  // the lists' credit (IP2Proxy LITE and Spamhaus ask for it), with the oldest list's date
  const SG_SRC = [["proxy", "IP2Proxy LITE", "https://lite.ip2location.com"], ["bad", "IPsum", "https://github.com/stamparm/ipsum"],
    ["vpn", "X4BNet", "https://github.com/X4BNet/lists_vpn"], ["drop", "Spamhaus DROP", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/"],
    ["tor", "Tor Project", "https://www.torproject.org/"]];
  // the same credit under the sources card, where it is visible for IPv6 too (the /24 card is IPv4 only)
  const CREDIT = [["IPsum", "https://github.com/stamparm/ipsum"], ["X4BNet", "https://github.com/X4BNet/lists_vpn"],
    ["Spamhaus DROP / ASN-DROP", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/"],
    ["Apple Private Relay", "https://support.apple.com/en-us/102602"], ["Tor Project", "https://www.torproject.org/"],
    ["IP2Proxy LITE", "https://lite.ip2location.com"]];
  const srcCredit = $("#srcCredit");
  if (srcCredit) srcCredit.innerHTML = esc(t("src_credit")) + " " +
    CREDIT.map(([n, u]) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${esc(n)}</a>`).join(esc(t("v_join")));
  // the legend: each colour, when its list was read
  const SG_LEG = { bad: "bad", proxy: "proxy", tor: "tor", vpn: "vpn", ok: null };
  const TAG = { ok: "good", warn: "warn", bad: "bad" };
  // list parameters read as a list in the page's language; a network type by its name
  const say = (k, v) => { const q = { ...v }; for (const x in q) if (Array.isArray(q[x])) q[x] = list(q[x]); if (q.type) q.type = typeName(q.type); return t(k, q); };
  // An IPv6 address has no portrait: a /64 alone is 2^64 addresses, too many to name one by one, and the lists are
  // IPv4 only. The card says so, and for the visitor's own check offers their IPv4 exit (the one in the address's
  // country first), whose check then shows its /24.
  function segV6(snap) {
    const box = $("#sgt"), v4s = mine() ? [...EX.values()].map(x => ({ ip: x.v4 || (family(x.ip) === 4 ? x.ip : null), cc: x.cc })).filter(x => x.ip) : [];
    const v4 = (v4s.find(x => x.cc && x.cc === snap.r.summary.cc) || v4s[0] || {}).ip;
    $("#sgN").textContent = ""; $("#sgBody").hidden = true;
    $("#sgV6T").textContent = t("sg_v6");
    const go = $("#sgGo"); go.hidden = !v4;
    if (v4) {
      go.innerHTML = esc(t("sg_v6_go", { ip: "\u0000" })).replace("\u0000", `<span class="num">${esc(v4)}</span>`) + " →";
      go.onclick = () => { input.value = ""; run(v4, true); };
    }
    $("#sgV6").hidden = false; box.hidden = false;
  }
  // the legend: each colour (with its count once the answer is in; while it's on its way, a dash), then the ring of the
  // checked address
  const sgLegend = r => Object.entries(SG_LEG).filter(([, l]) => !r || !l || r.lists[l])
    .map(([st]) => `<li${r && !r.count[st] ? ' class="z"' : ""}><i class="dot s-${st}"></i>${esc(t("sg_l_" + st))} <b>${r ? r.count[st] : "–"}</b></li>`).join("") +
    `<li><i class="dot me"></i>${esc(t("sg_l_me"))}</li>`;
  // the lists' credit: the lists read (all of them while the answer is on its way), and the oldest one's date
  const sgCredit = L => {
    const src = SG_SRC.filter(([k]) => !L || L[k] != null).map(([, n, u]) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${esc(n)}</a>`);
    return src.length ? esc(t("sg_src", { at: L && L.at ? new Date(L.at).toLocaleDateString(LANG) : "…" })) + (CJK ? "" : " ") + src.join(esc(t("v_join"))) : "";
  };
  // the map: one square per address; the one under the pointer (or the last one tapped, or the checked one) is told
  // under it
  let sgCells = [], sgPick = -1;
  const sgSay = i => {
    const c = sgCells[i], box = $("#sgInfo");
    if (!c) { box.textContent = t("sg_hint"); const pg = $("#sgPickGo"); if (pg) pg.hidden = true; return; }
    box.innerHTML = `<span class="ip">${esc(c.ip)}</span>${c.me ? `<span class="tag">${esc(t("sg_me"))}</span>` : ""}` +
      `<span class="st2"><i class="dot s-${c.st}"></i>${esc(addrLines(c).map(([k, q]) => say(k, q)).join(t("v_join")))}</span>` +
      `<span class="nm" title="${esc(c.name)}">${esc(c.name || t("sg_a_noname"))}</span>`;
    // the neighbour under the pointer can be checked like any address (a shared result only shows the portrait)
    const pg = $("#sgPickGo");
    if (pg) { pg.hidden = SHARED; pg.onclick = () => { input.value = ""; run(c.ip, true); }; }
  };
  const sgRest = () => sgSay(sgPick >= 0 ? sgPick : sgCells.findIndex(c => c.me));
  const sgMap = $("#sgMap");
  sgMap.addEventListener("mouseover", e => { const n = e.target.dataset && e.target.dataset.n; if (n != null) sgSay(+n); });
  sgMap.addEventListener("mouseleave", sgRest);
  sgMap.addEventListener("click", e => {
    const n = e.target.dataset && e.target.dataset.n; if (n == null) return;
    const old = sgMap.querySelector(".on"); if (old) old.classList.remove("on");
    sgPick = +n; e.target.classList.add("on"); sgSay(sgPick);
  });
  async function segShow() {
    const box = $("#sgt"), snap = SNAP, p = segP;
    if (snap && snap.v === 6 && SEG && !EMBED) { segV6(snap); return; }
    $("#sgV6").hidden = true; $("#sgBody").hidden = false;
    if (!snap || !p) { box.hidden = true; return; }
    const j = await p;
    if (snap !== SNAP || p !== segP) return;
    if (!j || !j.rdns) { box.hidden = true; return; }
    const r = readSeg(j, snap.r.summary.type, snap.ip, snap.r.summary.typeInferred), L = j.lists || {};
    $("#sgN").textContent = `${r.base}.0 – ${r.base}.255`;
    // the verdict: how many neighbours the lists name; then the /24's kind, prefix and main domain on one line
    const vd = $("#sgVerdict"), v = r.verdict;
    vd.className = "sg-verdict " + v.lv; vd.textContent = v.listed ? t("sg_v_n", { n: v.listed }) : t("sg_v_0");
    const px = r.prefix, d0 = r.domains[0];
    $("#sgMeta").innerHTML = [`<span class="tag ${TAG[r.kind.lv] || ""}">${esc(t("sg_k_" + r.kind.kind))}</span>`,
      px && (px.none ? esc(t("sg_m_noprefix")) : `<span class="num">${esc(px.prefix)}</span>`),
      px && !px.none && px.asns.length && px.asns.map(a => "AS" + a).join(" "),
      d0 && `${esc(d0.d)} (${d0.n})`].filter(Boolean).join(`<span aria-hidden="true">·</span>`);
    const vs = $("#sgVs"); vs.hidden = !r.vs; vs.textContent = r.vs ? say(...r.vs) : "";
    // the kind's sentence, and anything odd about the names (servers that don't answer, a sweep cut short)
    $("#sgNote").textContent = r.sum.map(([k, q]) => say(k, q)).join(gap) || "\u00a0";
    sgCells = r.cells; sgPick = -1;
    sgMap.innerHTML = r.cells.map((c, i) => `<i class="s-${c.st}${c.me ? " me" : ""}" data-n="${i}"></i>`).join("");
    sgRest();
    $("#sgLeg").innerHTML = sgLegend(r);
    $("#sgSrc").innerHTML = sgCredit(L);
    box.hidden = false;
  }
  // the visitor's own connection: their own check, or a check of one of the exits found for them (the connection
  // tests below and the IPv6 card's IPv4 exit are for them, not for someone else's address)
  function mine() { return !SHARED && (!lastIp || hasExit(lastIp)); }

  /* ---------- the connection, measured on the 1ms.dog server: the DNS resolver and the TCP handshake ---------- */
  // What the sources above can't see, because it isn't in the address: which DNS resolvers look names up for the
  // visitor (dns's authoritative server records who asks for a random name, its port 2053 answers with
  // them), and how the visitor's TCP connection looks on arrival (who's probe /fp: MSS, MTU and the system it came from). Both are read against the
  // exit the check scored (src/conn.mjs). Only for the visitor's own check; started once at load (each lookup is a new
  // random name), drawn when the check is in. The servers keep nothing beyond two minutes in memory.
  const CN_ON = !EMBED && !SHARE_CODE && !!(ANCHORS.cn || ANCHORS.intl);
  $("#cnxGo").onclick = () => { input.value = ""; run(null, true); };
  let cnDns = null, cnTcp = null;
  // the DNS half is optional: the shell's ms-servers.dns names the result API, and the random names live on its zone
  const DNS_U = (() => { try { return DNS_BASE ? new URL(DNS_BASE) : null; } catch (e) { return null; } })();
  const dnsZone = DNS_U ? DNS_U.hostname.replace(/^api\./, "") : "", dnsPort = DNS_U ? DNS_U.port || "2053" : "";
  if (CN_ON) {
    const tok = Array.from(crypto.getRandomValues(new Uint8Array(20)), b => "abcdefghijklmnopqrstuvwxyz0123456789"[b % 36]).join("");
    if (dnsZone) {
      const look = tag => getJ(`https://${tok}-${tag}.${dnsZone}:${dnsPort}/`, 5000).catch(() => null);
      // three names: a resolver pool may send each through another of its addresses
      cnDns = Promise.all(["a", "b", "c"].map(look)).then(() => getJ(`${DNS_BASE}/t/${tok}?wait=1500`, 5000))
        .then(j => Array.isArray(j && j.hits) ? j.hits : null).catch(() => null);
    }
    cnTcp = ANCHORS.intl ? getJ(fpUrl(ANCHORS.intl), 5000).catch(() => null) : null;
  }
  // without ms-servers.dns the DNS-leak cell is unavailable, not "failed": hide it and ask nothing
  const dnsCell = document.querySelector('#cnt .fc[data-f="dns"]');
  if (dnsCell) dnsCell.hidden = !dnsZone;
  // the dns server places resolvers with DB-IP, whose licence asks for this line wherever its data shows
  const DBIP = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0";
  const SYS = { windows: "Windows", apple: "macOS / iOS", linux: "Linux / Android" };
  const DNS_V = { own: "cn_d_own", same: "cn_d_same", public: "cn_d_pub", leak: "cn_d_leak", unknown: "cn_d_unknown" };
  // Chinese and Japanese run sentences together and bracket full-width
  const CJK = /^(zh|ja)/.test(LANG), gap = CJK ? "" : " ";
  // a group's networks (two names at most) and its country
  const where = r => {
    const o = (r.orgs || [r.org]).filter(Boolean), org = o.slice(0, 2).join(t("v_join")) + (o.length > 2 ? "…" : "");
    return (org && r.cc ? org + (CJK ? "（" + country(r.cc) + "）" : " (" + country(r.cc) + ")") : org || (r.cc && country(r.cc))) || r.ip;
  };
  async function cnShow() {
    const box = $("#cnt"), snap = SNAP;
    // someone else's address: say why the tests aren't here, with the way back to the visitor's own check
    $("#cnx").hidden = !(CN_ON && snap && !SHARED && !mine());
    // the visitor's own check is known before the answers: the card is there from the start, its two cells waiting
    // (reset drew them), so the page never moves when they come in. A shared result and someone else's address have
    // no card, and both are known before the check starts
    const own = CN_ON && !SHARED && (!lastIp || hasExit(lastIp));
    if (!CN_ON || (!own && (!snap || !mine()))) { box.hidden = true; return; }
    // the head script leaves the card out on a page that isn't the visitor's own check; a check of one of the
    // visitor's exits is theirs, so the page says so here (the same switch the first paint was drawn with)
    document.documentElement.setAttribute("data-own", "");
    box.hidden = false;
    if (!snap) return;
    const [hits, tcp] = await Promise.all([cnDns, cnTcp]);
    if (snap !== SNAP) return;
    const s = snap.r.summary, exit = { ip: snap.ip, asn: s.asn, cc: s.cc, type: s.type, ips: [...EX_OF.keys()] };
    const d = hits && readDns(hits, exit), c = readConn(tcp, exit, navigator.userAgent);
    const off = `<span class="m">${esc(t("cn_none"))}</span>`;
    if (!d) finding("dns", "none", off, t(hits ? "cn_d_none" : "cn_d_down"));
    else {
      // the worst network on the cell (and how many others there are); each network, its addresses and why, on hover
      const g = d.groups, m = g[0], v = m.ecsOff && m.kind !== "leak" ? "cn_d_leak" : DNS_V[m.kind];
      const tail = m.kind === "public" ? esc(m.pub) : `${flag(m.cc)} ${esc(m.org || m.ip)}`;
      // the count of the other networks rides in the name's own span, so it never sits on a line of its own
      const more = g.length > 1 ? ` +${g.length - 1}` : "";
      const ips = r => r.ips.slice(0, 3).join(", ") + (r.ips.length > 3 ? ` … (${r.ips.length})` : "");
      const line = r => (ips(r) + " · " + t("cn_dw_" + r.kind, { at: where(r), pub: r.pub, exit: s.cc ? country(s.cc) : "" }) + (r.ecsOff ? gap + t("cn_dw_ecs", { ecs: r.ecs }) : "")).replace(/） /g, "）");
      finding("dns", d.lv, `${esc(t(v))} <span class="m">${tail}${more}</span>`, [...g.map(line), DBIP].join("\n"));
    }
    if (!c) finding("tcp", "none", off, t("cn_t_down"));
    else {
      const p = { mss: c.mss, mtu: c.mtu, ip: c.ip, sys: SYS[c.os] || t("cn_sys_other"), ua: SYS[c.ua] };
      const why = [t("cn_tw_" + c.kind, p)];
      if (c.kind === "proxy" && c.mtu < 1480) why.push(t("cn_tw_tunnel", p));
      if (c.other) why.push(t("cn_tw_other", p));
      finding("tcp", c.lv, `${esc(t("cn_t_" + c.kind))} <span class="m">MSS ${c.mss}</span>`, why.join("\n"));
    }
  }

  /* ---------- Cloudflare's human check, measured: Turnstile on this exit and browser ---------- */
  // The uses above guess from the address whether Cloudflare will challenge it; this runs the real thing once, for the
  // visitor's own address, when they press the button (the widget runs in Cloudflare's frame and reads the browser).
  // The Worker names the site key (GET /api/turnstile; 404 without one, and the card stays hidden) and verifies the
  // token (POST). "pass": no tick needed; "click": Turnstile asked for one first (before-interactive-callback) and
  // then passed; "fail": refused. The answer is then read against the guess, which says where the trouble likely is.
  let CFK = null, cfId = null, cfP = null, cfKeyDead = false;
  // a Worker without a key (404) has no card at all: the card drawn at the start of the check goes away
  const cfKey = () => { cfKeyDead = !CFK; cfShow(); };
  if (!EMBED && !SHARE_CODE) getJ("/api/turnstile", 4000)
    .then(j => {
      if (j && j.sitekey) {
        CFK = j.sitekey;
        // the same site key serves the card's test and the silent token a third-party check needs
        TS = humanCheck({ sitekey: CFK, loadScript: loadTurnstile, action: "ipqs" });
        TS.warm().then(tok => { if (tok) TSTOK = tok; });
      }
      tsResolve(TS); cfKey();
    }).catch(() => { tsResolve(null); cfKey(); });
  else tsResolve(null);
  const CF_LV = { pass: "ok", click: "warn", fail: "bad" };
  // state: idle | run | ask | err | pass | click | fail. Until the answer the card keeps its question, icon and colour
  // (only the line under it and the button change), so the one big change on the card is the answer itself
  // the card only grows while a test runs (the tallest state it has shown sets its height), so moving from one state
  // to the next never makes the page below it jump up and back down. Held right before each change (each new state,
  // and the widget leaving): no ResizeObserver, whose callback writing a size it just read sets off another round in
  // the same frame. The exact height (not offsetHeight, which rounds 109.5 up to 110), so holding never resizes it.
  const cfBox = $("#cfc");
  const cfHold = () => { const h = cfBox.getBoundingClientRect().height; if (h > (cfBox._h || 0)) { cfBox._h = h; cfBox.style.minHeight = h + "px"; } };
  const cfUnhold = () => { cfBox._h = 0; cfBox.style.minHeight = ""; };
  function cfCard(state, lv, v, d, x) {
    if (state !== "idle") cfHold();
    const c = cfBox; c.dataset.s = state; c.className = "cfc st-" + lv;
    c.querySelector(".st").textContent = ICON[lv];
    $("#cfV").textContent = v; $("#cfD").textContent = d;
    const xe = $("#cfX"); xe.hidden = !x; xe.innerHTML = x || "";
  }
  // the button stays put through the test: busy, it shows a spinner and waits
  function cfGo(label, busy) {
    const b = $("#cfGo"); b.hidden = !label; if (!label) return;
    b.disabled = !!busy; b.classList.toggle("pri", label === "cf_go" && !busy);
    b.innerHTML = (busy ? '<i class="spin"></i>' : "") + esc(t(label));
  }
  // what the answer says next to the guess: the address's reputation, or the browser
  function cfRead(res) {
    const guess = SNAP.r.uses && SNAP.r.uses.captcha ? SNAP.r.uses.captcha.lv : "good";
    if (res === "pass") return esc(t(guess === "good" ? "cf_x_same_ok" : "cf_x_lucky"));
    if (guess !== "good") return esc(t("cf_x_ip"));
    const link = who && !SHARED ? ` <a href="${esc(who + D.paths[LANG])}" target="_blank" rel="noopener">${esc(t("cf_who"))} →</a>` : "";
    return esc(t("cf_x_browser")) + link;
  }
  function cfShow() {
    const box = $("#cft"), res = SNAP && SNAP.cf;
    // a shared result shows the sender's answer when it holds one; a check of another address has nothing to test
    const can = !!(CFK && SNAP && mine());
    // the visitor's own check draws the card as the check starts — the question is the card's own state — so the
    // answer never moves the page. A page whose Worker names no key, or a check of someone else, has no card
    const wait = !SNAP && !EMBED && !SHARE_CODE && !cfKeyDead && (!lastIp || hasExit(lastIp));
    box.hidden = !(res || can || wait);
    if (box.hidden) { $("#cfW").textContent = ""; cfUnhold(); return; }
    document.documentElement.setAttribute("data-own", "");
    if (res) cfCard(res, CF_LV[res], t("cf_v_" + res), t("cf_" + res), cfRead(res));
    else cfCard("idle", "info", t("cf_q"), t("cf_idle"), esc(t("cf_priv")));
    // the button is part of the card's question: it is drawn with the card, not a moment later (the press before the
    // key is in is ignored by the click handler, and the card is gone if there is no key at all)
    cfGo(res || can || wait ? (res ? "cf_again" : "cf_go") : "");
  }
  const loadTurnstile = () => cfP ||= new Promise((ok, no) => {
    const s = document.createElement("script");
    s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    s.onload = () => window.turnstile ? ok(window.turnstile) : no(); s.onerror = () => { cfP = null; no(); };
    document.head.appendChild(s);
  });
  $("#cfGo").onclick = async () => {
    const snap = SNAP; if (!CFK || !snap) return;
    cfCard("run", "info", t("cf_q"), t("cf_wait_d"), ""); cfGo("cf_busy", true);
    let ts = null, asked = false, over = false;
    function end(v) {
      if (over) return; over = true;
      // held with the widget still in it: the answer then starts at least as tall as the tick box made the card
      cfHold();
      if (ts && cfId !== null) { try { ts.remove(cfId); } catch (e) {} cfId = null; }
      if (snap !== SNAP) return;
      if (v) { snap.cf = v; cfShow(); }
      else { cfCard("err", "none", t("cf_err_v"), t("cf_err"), ""); cfGo("cf_retry"); }
    }
    try { ts = await loadTurnstile(); } catch (e) { return end(null); }
    if (cfId !== null) { try { ts.remove(cfId); } catch (e) {} cfId = null; }
    cfId = ts.render("#cfW", {
      sitekey: CFK, action: "ipqs", theme: "auto", appearance: "interaction-only", retry: "never",
      language: LANG === "pt" ? "pt-br" : LANG.toLowerCase(),
      "before-interactive-callback": () => { asked = true; cfCard("ask", "info", t("cf_q"), "", ""); cfGo("cf_wait_tick", true); },
      callback: async token => {
        cfGo("cf_busy", true);
        const j = await fetch("/api/turnstile", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token }), cache: "no-store" })
          .then(r => r.ok ? r.json() : null).catch(() => null);
        end(!j ? null : j.success ? (asked ? "click" : "pass") : "fail");
      },
      // 3xxxxx and 6xxxxx: the challenge itself failed; anything else (setup, network, a blocked frame) is no answer
      "error-callback": code => { end(/^[36]/.test(String(code)) ? "fail" : null); return true; },
      "unsupported-callback": () => end(null),
    });
  };

  /* ---------- share: the 1ms.dog dialog (/assets/share/, copied from 1ms-shell) with this result's card and link ---------- */
  const shareLink = async withLoc => location.origin + D.paths[LANG] + "r/" + await encode(pack({ ...SNAP, details: withLoc }));
  // "My IP quality" is only true for the visitor's own check; a shared or looked-up address is "IP quality result"
  const isSelfCheck = () => !!(CUR && CUR.self);
  const shareTitle = () => t(isSelfCheck() ? "og_r_title" : "og_r_title_other", { g: SNAP.r.grade, s: SNAP.r.score, v: t("g_" + SNAP.r.grade) });
  const stamp = () => new Date(SNAP.at).toISOString().slice(0, 16).replace(/[-:T]/g, "");
  const cssVar = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const loadImg = src => new Promise(res => { const img = new Image(); img.onload = () => res(img); img.onerror = () => res(null); img.src = src; });
  // where the card's parts sit, from kit.top: the title and where the address is (with the address and network when
  // the box is ticked), the score ring beside the verdict, the findings in two columns, the five uses
  const R = 130, CELLS = ["type", "native", "anon", "tor", "risk", "abuse", "dnsbl", "geo"];
  function layout(kit) {
    const my = kit.top + 94 + (kit.show ? 42 : 0), cy = my + 40 + R, cells = cy + R + 96;
    const uses = cells + Math.ceil(CELLS.length / 2) * 58 - 10;
    // Cloudflare's human check, when it was run, gets a line under the uses
    return { my, cy, cells, uses, end: uses + 108 + 36 + (SNAP && SNAP.cf ? 56 : 0) };
  }
  // the result between kit.top and kit.bottom, in the page's theme; the findings and uses are read off the page's cells
  async function drawCard(g, kit) {
    const { W, P } = kit, r = SNAP.r, s = r.summary, L = layout(kit), withLoc = kit.show;
    const C = { fg: cssVar("--fg"), mu: cssVar("--muted"), line: cssVar("--line"), soft: cssVar("--soft"), ok: cssVar("--t1"), warn: cssVar("--t3"), bad: cssVar("--t5") };
    const GC = { A: cssVar("--t1"), B: cssVar("--t2"), C: cssVar("--t3"), D: cssVar("--t4"), F: cssVar("--t5") }[r.grade];
    const FF = cssVar("--f-ui") || kit.F, FN = cssVar("--f-num") || kit.M;
    const font = (wt, sz, mono) => { g.font = `${wt} ${sz}px ${mono ? FN : FF}`; };
    const text = (str, x, y, color, align) => { g.fillStyle = color; g.textAlign = align || "left"; g.fillText(str, x, y); };
    const fit = (str, max) => kit.clip(g, str, max);
    // wraps at spaces, or anywhere in scripts written without them
    const wrap = (str, max, lines) => {
      const out = []; let cur = "";
      for (const tok of str.match(/\S+\s*|\s+/g) || []) {
        for (const piece of g.measureText(tok).width > max ? [...tok] : [tok]) {
          if (g.measureText(cur + piece).width > max && cur.trim()) { out.push(cur.trim()); cur = piece.trimStart(); } else cur += piece;
        }
      }
      if (cur.trim()) out.push(cur.trim());
      return out.length > lines ? [...out.slice(0, lines - 1), fit(out.slice(lines - 1).join(" "), max)] : out;
    };
    const pc = k => cssVar("--p-" + k.slice(2));
    try { await document.fonts.ready; } catch (e) {}
    g.textBaseline = "alphabetic";

    // title, then the country (and, when asked, the city, address and network)
    font(700, 50); text(fit(t(isSelfCheck() ? "card_title" : "card_title_other"), W - 2 * P), P, kit.top + 44, C.fg);
    let my = kit.top + 94;
    const fl = s.cc ? await loadImg(`/flags/${flagCode(s.cc)}.svg`) : null;
    font(500, 28);
    const where = [withLoc && cityName(s.city), s.cc && country(s.cc)].filter(Boolean).join(citySep()) + "  ·  IPv" + SNAP.v;
    if (fl) { g.drawImage(fl, P, my - 23, 36, 27); text(fit(where, W - 2 * P - 50), P + 50, my, C.mu); } else text(fit(where, W - 2 * P), P, my, C.mu);
    if (withLoc) { my += 42; text(fit([SNAP.ip, s.asn && "AS" + s.asn, s.org].filter(Boolean).join("  ·  "), W - 2 * P), P, my, C.mu); }

    // the ring: the score in the grade's color, each deduction after it in its own color, as on the page
    const cx = P + R + 10, cy = L.cy;
    const arc = (from, len, color) => { g.beginPath(); g.arc(cx, cy, R, -Math.PI / 2 + from / 50 * Math.PI, -Math.PI / 2 + (from + len) / 50 * Math.PI); g.strokeStyle = color; g.stroke(); };
    g.lineWidth = 26; g.lineCap = "butt"; arc(0, 100, C.soft);
    let at = r.score;
    for (const p of r.parts) { const len = Math.min(p.pts, 100 - at); if (len <= 0) continue; arc(at + .6, Math.max(0, len - 1.2), pc(p.k)); at += len; }
    if (r.score > 0) arc(0, r.score, GC);
    // the card is also the link's preview, shrunk to about half: the score, grade and verdict are drawn large
    g.textBaseline = "middle"; font(700, 112, true); text(String(r.score), cx, cy - 16, C.fg, "center");
    font(800, 40); text(fit(t("grade", { g: r.grade }), 2 * R - 70), cx, cy + 64, GC, "center"); g.textBaseline = "alphabetic";

    // the verdict and where the points went (the card draws the main issue alone; the grade's own sentence when there
    // are no deductions)
    const vx = cx + R + 64, vw = W - P - vx;
    font(800, 62); text(fit(t("g_" + r.grade), vw), vx, cy - 70, GC);
    font(500, 26); const dl = wrap(verdictOf(r, t).issue || t("d_" + r.grade), vw, 3); dl.forEach((l, i) => text(l, vx, cy - 22 + i * 38, C.mu));
    let px = vx, py = cy - 22 + dl.length * 38 + 30;
    font(600, 24);
    for (const p of r.parts) {
      const label = "−" + p.pts + " " + t("pp_" + p.k.slice(2)), w = g.measureText(label).width + 28;
      if (px + w > W - P && px > vx) { px = vx; py += 44; }
      if (py > cy + R + 10) break;
      g.fillStyle = pc(p.k); g.beginPath(); g.arc(px + 9, py - 8, 8, 0, Math.PI * 2); g.fill();
      text(label, px + 26, py, C.fg); px += w + 22;
    }

    // what the address is and what it is good for, read off the page's cells
    const LV = { "st-ok": C.ok, "st-warn": C.warn, "st-bad": C.bad };
    const lvOf = el => LV[[...el.classList].find(c => c in LV)] || C.mu;
    const y = L.cells;
    g.strokeStyle = C.line; g.lineWidth = 2; g.beginPath(); g.moveTo(P, y - 48); g.lineTo(W - P, y - 48); g.stroke();
    const cells = CELLS.map(f => $(`.fc[data-f="${f}"]`)).filter(Boolean);
    const colW = (W - 2 * P - 48) / 2;
    cells.forEach((c, i) => {
      const x = P + (i % 2) * (colW + 48), yy = y + Math.floor(i / 2) * 58, col = lvOf(c);
      g.fillStyle = col; g.beginPath(); g.arc(x + 9, yy - 9, 8, 0, Math.PI * 2); g.fill();
      font(500, 25); const lab = fit(c.querySelector(".fc-n").textContent.trim(), colW * .5); text(lab, x + 28, yy, C.mu);
      font(600, 25); text(fit(c.querySelector(".fc-v").textContent.replace(/\s+/g, " ").trim(), colW - 48 - g.measureText(lab).width), x + colW, yy, col === C.mu ? C.fg : col, "right");
    });
    // the uses: one soft strip, five columns divided by hairlines, as on the page
    const uses = $$(".uc[data-f]"), uw = (W - 2 * P) / 5;
    kit.roundRect(g, P, L.uses, W - 2 * P, 108, 16); g.fillStyle = C.soft; g.fill();
    uses.forEach((u, i) => {
      const x = P + i * uw, col = lvOf(u);
      if (i) { g.strokeStyle = C.line; g.lineWidth = 2; g.beginPath(); g.moveTo(x, L.uses + 16); g.lineTo(x, L.uses + 92); g.stroke(); }
      const ul = u.querySelector(".uc-l").textContent.trim(), uv = u.querySelector(".uc-v").textContent.trim();
      font(500, kit.fit(g, ul, uw - 36, 22, 16, 500)); text(ul, x + 18, L.uses + 58, C.mu);
      font(700, kit.fit(g, uv, uw - 36, 26, 16, 700)); text(uv, x + 18, L.uses + 92, col);
    });
    if (SNAP.cf) {
      const col = { pass: C.ok, click: C.warn, fail: C.bad }[SNAP.cf], yy = L.uses + 108 + 62;
      g.fillStyle = col; g.beginPath(); g.arc(P + 9, yy - 9, 8, 0, Math.PI * 2); g.fill();
      font(500, 25); const lab = t("cf_l"), lw = g.measureText(lab).width; text(lab, P + 28, yy, C.mu);
      font(700, 25); text(fit(t("cf_v_" + SNAP.cf), W - 2 * P - 60 - lw), P + 44 + lw, yy, col);
    }
  }
  $("#shareBtn").onclick = async () => {
    if (!SNAP) return;
    const snap = SNAP;
    const shareMod = await import("/assets/share/share.js?v=12").catch(() => null);
    if (!shareMod) { window.msShareDown && window.msShareDown(); return; }
    const { share } = shareMod;
    // the link is packed (deflated) ahead, both ways, as the dialog asks for it without waiting
    const can = !SHARED || !!SHARED.i, links = { false: await shareLink(false), true: can ? await shareLink(true) : "" };
    if (snap !== SNAP) return;
    share({
      lang: LANG, name: t("app_name"), file: `ipqs-${stamp()}`,
      // the address, city and network stay out unless asked for; a shared result without them can't add them
      show: ["ip", "city", "isp"], canShow: can,
      link: show => links[show && can], home: location.origin + D.paths[LANG],
      text: () => shareTitle(),
      height: (m, kit) => layout(kit).end + 70,
      draw: drawCard,
      foot: () => [t("card_cta")],
      ts: Date.parse(snap.at),
    }).open();
  };
  /* ---------- reporting a problem (the shell's dialog) ---------- */
  // The shell puts a "report a problem" button in its bar and in the footer; when the dialog opens it asks this page
  // what the visitor saw (window.msReport, docs/tool-contract.md section 4). The line, the JSON behind the score (the
  // address as its /24, nothing a shared link hides by default) and the readings a visitor most often says are wrong
  // are built in src/report.mjs, so the privacy scope is a shared link's and the tests can check the dialog's limits.
  // No result yet, or the check failed: nothing to say (the dialog then lists only what the page tells about itself).
  window.msReport = () => (SNAP ? reportOf({ snap: SNAP, lang: LANG, t, country }) : null);
  // beside the findings there is an entry of our own: it opens the same dialog with a line already saying the result
  // looks wrong, so the dialog asks which part and offers the picks as one-tap answers. The bar and footer buttons have
  // no words of their own, and the dialog only offers picks when it started from [data-ms-report] (the entry in the
  // head, src/report.js in 1ms-shell). No shell (a fork serving the page itself): no entry.
  const rpBtn = $("#rpBtn");
  if (!EMBED && typeof window.msOpenReport === "function") {
    rpBtn.setAttribute("data-ms-report", t("rp_wrong") + (CJK ? "：" : ": "));
    rpBtn.hidden = false;
  }

  /* ---------- appealing a listing: who to write to, and where each list takes a correction ---------- */
  // The sources say what is wrong; this says what can be done about it. The network's abuse contact comes from the RIR's
  // public registry (RIPEstat), the delist pages from each blocklist, and Spamhaus's page for a DROP range. Shown only
  // when there is something to appeal; someone else's clean result gets nothing.
  const abBtn = $("#appealBtn");
  const appealOf = () => {
    const r = SNAP && SNAP.r; if (!r) return null;
    const s = r.summary, listed = BLR.filter(b => b.listed === true), drop = !!(s.lists && (s.lists.drop || s.lists.asndrop));
    return listed.length || drop || s.abuse ? { s, listed, drop } : null;
  };
  function appealBody({ s, listed, drop }) {
    const sec = (h, body) => `<div class="ab-sec"><h3>${esc(h)}</h3>${body}</div>`;
    const out = [
      sec(t("ab_reg"), s.abuse ? `<p><a href="mailto:${esc(s.abuse)}">${esc(s.abuse)}</a></p>` : `<p class="m">${esc(t("ab_no_contact"))}</p>`),
      sec(t("ab_lists"), listed.length ? `<ul>${listed.map(b => `<li>${b.site ? `<a href="${esc(b.site)}" target="_blank" rel="noopener noreferrer">${esc(b.name)}</a>` : esc(b.name)}</li>`).join("")}</ul>` : `<p class="m">${esc(t("ab_none"))}</p>`),
    ];
    if (drop) out.push(sec(t("ab_drop"), `<p><a href="https://check.spamhaus.org/" target="_blank" rel="noopener noreferrer">check.spamhaus.org</a></p>`));
    out.push(`<p class="m ab-tip">${esc(t("ab_tip"))}</p>`);
    return out.join("");
  }
  abBtn.onclick = () => { const a = appealOf(); if (!a) return; $("#abBody").innerHTML = appealBody(a); openDlg("appeal"); };

  let toastEl, toastT = 0;
  function toast(msg, ms = 1800) {
    if (!toastEl) toastEl = document.body.appendChild(Object.assign(document.createElement("div"), { className: "toast", role: "status" }));
    toastEl.textContent = msg; toastEl.classList.add("on");
    clearTimeout(toastT); toastT = setTimeout(() => toastEl.classList.remove("on"), ms);
  }

  /* ---------- the form ---------- */
  // a hostname is looked up by the Worker (Cloudflare's DoH; a name that resolves to a private address is refused)
  const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$/i;
  const resolveHost = v => getJ("/api/resolve?host=" + encodeURIComponent(v), 6000).then(j => {
    const ip = j && canon(j.ip || "");
    return ip && isPublic(ip) ? ip : null;
  }).catch(() => null);
  async function askAddress(v) {
    const ip = canon(v);
    if (ip) {
      if (!isPublic(ip)) { input.classList.add("bad"); fail("err_private"); return null; }
      input.classList.remove("bad"); return ip;
    }
    if (!HOST_RE.test(v)) { input.classList.add("bad"); fail("err_bad_ip"); return null; }
    const r = await resolveHost(v);
    if (!r) { input.classList.add("bad"); fail("err_host"); return null; }
    input.classList.remove("bad");
    return r;
  }
  $("#ask").onsubmit = async e => {
    e.preventDefault();
    const v = input.value.trim();
    if (!v) { run(null, true); return; }
    const btn = $("#go"); btn.disabled = true;
    const ip = await askAddress(v);
    btn.disabled = false;
    if (!ip) return;
    // the address the name resolved to stays in the box (and in the link), so a rerun doesn't ask again
    if (ip !== canon(v)) input.value = ip;
    run(ip, true);
  };
  input.oninput = () => input.classList.remove("bad");
  const start = async () => {
    const q = (new URL(location.href).searchParams.get("ip") || "").trim();
    input.value = q;
    if (!q) { run(null, false); return; }
    const ip = await askAddress(q);
    if (ip) run(ip, false);
  };
  if (SHARE_CODE) replay(SHARE_CODE);
  else { addEventListener("popstate", start); start(); }
})();
