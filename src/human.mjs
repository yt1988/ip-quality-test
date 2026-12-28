// Cloudflare Turnstile for a lookup of someone else's address. The deployment asks for a token before it spends its
// sources on a third-party check (src/worker.js); this page gets one itself, silently: a widget rendered once in
// execute mode with interaction-only appearance, so nothing shows unless Cloudflare wants a tick.
//
// A token lives five minutes and the Worker verifies one once and accepts it for that long, so one token covers
// several checks (the batch page's up to 20). A 403 with error "turnstile" means it is gone: take a new one and retry
// that request once. A deployment without Turnstile answers /api/turnstile with 404 and never asks for a token.
import { root } from "./compat.mjs";

const SRC = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
let scriptP = null;

// The widget script, once per page: a failed load is forgotten, so a retry can try again.
export function loadTurnstile(doc = root.document) {
  return scriptP ||= new Promise((ok, no) => {
    if (root.turnstile) return ok(root.turnstile);
    const s = doc.createElement("script");
    s.src = SRC;
    s.onload = () => root.turnstile ? ok(root.turnstile) : no();
    s.onerror = () => { scriptP = null; no(); };
    doc.head.appendChild(s);
  });
}

// get() resolves to a fresh token, or "" when the widget is unavailable or refused; tokens are taken one at a time.
// `mount` names the element the widget is rendered into (the modal's #tsW); left out, it renders off-screen, where it
// can pass silently but a challenge that needs a tick is never shown — the caller asks for that one in the modal.
// `onInteractive` runs when Cloudflare is about to show a challenge, so the caller can reveal the modal only then.
export function humanCheck({ sitekey, loadScript = loadTurnstile, doc = root.document, action = "ipqs", mount, onInteractive }) {
  let ready = null, id = null, pending = null, queue = Promise.resolve();
  const ensure = () => ready ||= loadScript(doc).then(ts => {
    const box = (mount && mount()) || (() => { const b = doc.createElement("div"); b.className = "tsbox"; doc.body.appendChild(b); return b; })();
    id = ts.render(box, {
      sitekey, action, theme: "auto", appearance: "interaction-only", execution: "execute", retry: "never",
      callback: tok => { const p = pending; pending = null; if (p) p.ok(tok); },
      // the widget is about to need a tick: show it before the challenge paints
      "before-interactive-callback": () => { try { onInteractive && onInteractive(); } catch (e) {} },
      // a challenge that failed or is unsupported is no token; the caller then reports the check as refused
      "error-callback": () => { const p = pending; pending = null; if (p) p.ok(""); return true; },
      "unsupported-callback": () => { const p = pending; pending = null; if (p) p.ok(""); },
    });
    return ts;
  });
  const once = () => ensure().then(ts => new Promise(ok => {
    pending = { ok };
    try { ts.execute(id); } catch (e) { pending = null; ok(""); }
  }));
  return {
    get() { const p = queue.then(once); queue = p.catch(() => ""); return p; },
    // taken as the page loads, so the first lookup of another address does not wait for a challenge
    warm() { return this.get().catch(() => ""); },
    // the visitor closed the ask: the pending get() answers "" and the next one starts a new challenge
    cancel() { const p = pending; pending = null; if (p) p.ok(""); },
  };
}
