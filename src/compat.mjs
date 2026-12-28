// Call-site fallbacks for browser APIs that old kernels (Chrome 70 / Safari 12 and older App WebViews) lack.
// Native paths stay untouched; nothing is installed globally, and the shared share dialog keeps its own fallbacks.
// Import these helpers where the API is used (docs/decisions.md: call-site fallbacks, no global polyfill).

// The global object without `globalThis` (Safari 12.1 / Chrome 71): window is always there in a browser, globalThis in
// Node and Workers.
export const root = typeof globalThis !== "undefined" ? globalThis : window;

export function fromEntries(entries) {
  if (typeof Object.fromEntries === "function") return Object.fromEntries(entries);
  const out = {};
  for (const e of entries) out[e[0]] = e[1];
  return out;
}

export function flatMap(list, fn) {
  if (list && typeof list.flatMap === "function") return list.flatMap(fn);
  const out = [];
  for (let i = 0; i < list.length; i++) {
    const r = fn(list[i], i, list);
    if (Array.isArray(r)) for (const x of r) out.push(x);
    else out.push(r);
  }
  return out;
}

// Promise.allSettled (Safari 13 / Chrome 76): wait for every promise, fulfilling with the same { status, value/reason }
// records instead of rejecting at the first failure.
export function allSettled(list) {
  if (typeof Promise.allSettled === "function") return Promise.allSettled(list);
  return Promise.all(Array.prototype.map.call(list, p => Promise.resolve(p).then(
    value => ({ status: "fulfilled", value }),
    reason => ({ status: "rejected", reason })
  )));
}
