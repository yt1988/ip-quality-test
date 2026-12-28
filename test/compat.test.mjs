// The old-kernel call-site fallbacks: with the APIs removed, the helpers and the modules that use them must still
// produce the real values, not merely throw no error (docs/decisions.md "旧浏览器和 App 内置浏览器").
import test from "node:test";
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { fromEntries, flatMap, allSettled } from "../src/compat.mjs";
import { assess } from "../src/score.mjs";
import { pack } from "../src/share.mjs";
import { readSeg } from "../src/seg.mjs";

test("with Promise.allSettled, Object.fromEntries and Array.prototype.flatMap removed, results are still produced", async () => {
  const desc = (o, k) => Object.getOwnPropertyDescriptor(o, k);
  const saved = [desc(Object, "fromEntries"), desc(Array.prototype, "flatMap"), desc(Promise, "allSettled")];
  try {
    delete Object.fromEntries;
    delete Array.prototype.flatMap;
    delete Promise.allSettled;
    assert.equal(typeof Object.fromEntries, "undefined");
    assert.equal(typeof Array.prototype.flatMap, "undefined");
    assert.equal(typeof Promise.allSettled, "undefined");

    assert.deepEqual(fromEntries([["a", 1], ["b", 2]]), { a: 1, b: 2 });
    assert.deepEqual(flatMap([1, 2, 3], x => [x, x * 2]), [1, 2, 2, 4, 3, 6]);
    assert.deepEqual(flatMap([1, 2], x => x), [1, 2]);

    let late = false;
    const settled = await allSettled([
      Promise.resolve(1),
      Promise.reject("no"),
      new Promise(r => setTimeout(() => { late = true; r(3); }, 15)),
    ]);
    assert.equal(late, true, "allSettled waits for the slow promise");
    assert.deepEqual(settled.map(x => x.status), ["fulfilled", "rejected", "fulfilled"]);
    assert.equal(settled[0].value, 1);
    assert.equal(settled[1].reason, "no");
    assert.equal(settled[2].value, 3);

    // the modules that use the helpers produce their normal results on the fallback path
    const a = assess([{ id: "ipapi", data: { cc: "US", proxy: false, type: "hosting" } }], []);
    assert.equal(a.score, 90);
    assert.equal(a.grade, "B");
    const P = pack({ at: "2026-12-28T00:00:00Z", v: 4, res: [{ id: "ipapi", data: { cc: "US" } }], bl: [{ id: "spamcop", listed: true }] });
    assert.equal(P.s.ipapi.cc, "US");
    assert.equal(P.b.spamcop, 1);
    const seg = readSeg({
      seg: "1.2.3.0/24", rdns: { named: 0, kinds: {}, answered: 256, domains: [], dead: false },
      lists: { dc: 0 }, names: [], kinds: "", flags: [], score: [],
    }, "hosting", "1.2.3.4", false);
    assert.equal(seg.cells.length, 256);
    assert.equal(seg.count.ok, 256);
  } finally {
    if (saved[0]) Object.defineProperty(Object, "fromEntries", saved[0]);
    if (saved[1]) Object.defineProperty(Array.prototype, "flatMap", saved[1]);
    if (saved[2]) Object.defineProperty(Promise, "allSettled", saved[2]);
  }
});

test("browser sources call the fallbacks instead of the newer APIs directly", async () => {
  const files = (await readdir("src")).filter(f => /\.(?:js|mjs)$/.test(f) && f !== "compat.mjs");
  for (const f of files) {
    const s = await readFile("src/" + f, "utf8");
    assert.doesNotMatch(s, /Object\.fromEntries|\w\.flatMap\(|Promise\.allSettled/, f);
  }
});
