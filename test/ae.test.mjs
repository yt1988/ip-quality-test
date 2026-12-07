// The Analytics Engine point: exactly one index, or Cloudflare drops the point without an error. The Worker sent five
// from 2026-11-09 to 2026-12-08 and the whole dataset stayed empty (#171), with nothing in any log to say so.
import test from "node:test";
import assert from "node:assert/strict";
import { aePoint, uaClass } from "../src/worker.js";

const req = (headers = {}) => new Request("https://ipqs.example/api/check?ip=8.8.8.8", { headers });
const cf = { country: "JP", asn: 16509 };

test("a check's point has one index, the status", () => {
  const p = aePoint(cf, req({ "User-Agent": "curl/8.5.0", Referer: "https://ipqs.example/zh-cn/" }), { status: 200, third: true, cached: false });
  assert.equal(p.indexes.length, 1);
  assert.deepEqual(p.indexes, ["200"]);
  assert.deepEqual(p.blobs, ["JP", "AS16509", "script", "ipqs.example"]);
  assert.deepEqual(p.doubles, [1, 0]);
});

test("a refused check keeps its own status and the third-party flag", () => {
  const p = aePoint({}, req(), { status: 403, third: true, cached: false });
  assert.deepEqual(p.indexes, ["403"]);
  assert.deepEqual(p.doubles, [1, 0]);
  assert.deepEqual(p.blobs, ["", "", "script", ""].map((x, i) => (i === 2 ? uaClass("") : x)), "no connection facts, no address");
});
