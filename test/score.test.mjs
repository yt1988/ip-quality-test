import { test } from "node:test";
import assert from "node:assert/strict";
import { assess, gradeOf } from "../src/score.mjs";
import { mapType } from "../src/sources.mjs";

const r = (id, data) => ({ id, data });
const bl = n => Array.from({ length: 8 }, (_, i) => ({ id: "b" + i, name: "B" + i, listed: i < n }));

test("a clean home connection gets an A", () => {
  const a = assess([
    r("ipapi", { cc: "DE", city: "Berlin", asn: 3320, proxy: false }),
    r("ipquery", { cc: "DE", asn: 3320, proxy: false, vpn: false, tor: false, risk: 0 }),
    r("proxycheck", { cc: "DE", type: "residential", proxy: false, vpn: false, tor: false, risk: 0 }),
    r("rdap", { regCc: "DE", rir: "RIPE" }),
    r("tor", { tor: false }),
  ], bl(0));
  assert.equal(a.grade, "A");
  assert.equal(a.summary.type, "residential");
  assert.equal(a.summary.native, true);
  assert.equal(a.uses.stream.lv, "good");
  assert.equal(a.uses.mail.lv, "warn");          // home connections are refused by mail servers
});

test("a type no source asserts is a guess, not a finding (#149)", () => {
  // the reported address: ip-api and IPQuery only never said "hosting"; no source said "home" (69.3.236.5, a GTT block)
  const a = assess([
    r("ipapi", { cc: "US", city: "Los Angeles", asn: 2914, proxy: false, mobile: false }),
    r("ipquery", { cc: "US", asn: 2914, proxy: false, vpn: false, tor: false, risk: 0 }),
    r("rdap", { regCc: "US", rir: "ARIN" }),
    r("tor", { tor: false }),
  ], bl(0));
  assert.equal(a.summary.type, "residential");
  assert.equal(a.summary.typeInferred, true);
  assert.equal(a.summary.typeVotes, 2);
  assert.equal(a.summary.hostShare, 0);
  const n = a.notes.find(x => x.k === "n_type_guess");
  assert.ok(n && n.lv === "info" && n.p.n === 2, JSON.stringify(a.notes));
  assert.ok(!a.notes.some(x => x.k === "n_type_residential"));
  // asserted by a source: still a finding, not a guess
  const b = assess([r("proxycheck", { cc: "DE", type: "residential", risk: 0 }), r("ipapi", { cc: "DE" })], bl(0));
  assert.equal(b.summary.type, "residential"); assert.equal(b.summary.typeInferred, false);
  assert.ok(b.notes.some(x => x.k === "n_type_residential"));
});

test("a /24 that reads as servers takes a soft 10 when no source says hosting (#150 B)", () => {
  const base = [
    r("ipapi", { cc: "US", city: "Los Angeles", asn: 2914, proxy: false, mobile: false }),
    r("ipquery", { cc: "US", asn: 2914, proxy: false, vpn: false, tor: false, risk: 0 }),
    r("rdap", { regCc: "US", rir: "ARIN" }),
    r("tor", { tor: false }),
  ];
  const none = assess(base, bl(0));
  assert.equal(none.summary.seg, null);
  const withSeg = assess(base, bl(0), { kind: "hosting", named: 254, of: 256 });
  assert.equal(none.score - withSeg.score, 10);
  const p = withSeg.parts.find(x => x.k === "p_seg");
  assert.ok(p && p.pts === 10 && p.p.n === 254, JSON.stringify(withSeg.parts));
  assert.deepEqual(withSeg.summary.seg, { kind: "hosting", named: 254, of: 256, applied: true });
  // not stacked on a source that says hosting, nor on an edge, and a home or mixed range is no evidence
  const dc = assess([...base, r("proxycheck", { cc: "US", type: "hosting", risk: 0 })], bl(0), { kind: "hosting", named: 254, of: 256 });
  assert.equal(dc.parts.some(x => x.k === "p_seg"), false);
  assert.equal(dc.summary.seg.applied, false);
  const edge = assess([...base, r("lists", { edge: true, cloud: "cloudflare" })], bl(0), { kind: "hosting", named: 254, of: 256 });
  assert.equal(edge.parts.some(x => x.k === "p_seg"), false);
  assert.equal(assess(base, bl(0), { kind: "dynamic", named: 254, of: 256 }).parts.some(x => x.k === "p_seg"), false);
});

test("a clean data-center address tops out at B", () => {
  const a = assess([
    r("ipapi", { cc: "US", type: "hosting", proxy: false, host: "x.example" }),
    r("ipquery", { cc: "US", type: "hosting", proxy: false, vpn: false, tor: false, risk: 20 }),
    r("proxycheck", { cc: "US", type: "hosting", risk: 0 }),
  ], bl(0));
  assert.equal(a.summary.type, "hosting");
  assert.ok(a.score < 85 && a.score >= 70, String(a.score));
  assert.equal(a.uses.stream.lv, "warn");
  assert.equal(a.uses.mail.lv, "good");
});

test("a Tor exit fails everything and the breakdown adds up", () => {
  const a = assess([
    r("proxycheck", { cc: "DE", type: "hosting", proxy: true, vpn: false, tor: true, risk: 100, abuser: true }),
    r("ipquery", { cc: "DE", tor: true, risk: 100 }),
    r("tor", { tor: true }),
  ], bl(2));
  assert.equal(a.grade, "F");
  assert.equal(a.score, Math.max(0, 100 - a.parts.reduce((s, p) => s + p.pts, 0)));
  assert.equal(a.notes[0].k, "n_tor");
  for (const k of ["stream", "ai", "captcha", "account", "mail"]) assert.equal(a.uses[k].lv, "bad", k);
});

test("broadcast IP, split geolocation and unsupported AI regions", () => {
  const a = assess([r("ipapi", { cc: "HK" }), r("ipinfo", { cc: "HK" }), r("proxycheck", { cc: "US" }), r("rdap", { regCc: "US" })]);
  assert.equal(a.summary.cc, "HK");
  assert.equal(a.summary.native, false);
  assert.ok(a.notes.some(n => n.k === "n_broadcast"));
  assert.ok(a.notes.some(n => n.k === "n_geo_split"));
  assert.equal(a.uses.ai.lv, "bad");
  // no RIR country: fall back to the network's, and say so
  const b = assess([r("ipapi", { cc: "JP" }), r("ipguide", { asCc: "US" })]);
  assert.ok(b.notes.some(n => n.k === "n_broadcast_as"));
});

test("a single source's proxy/VPN flag is a hint, not a deduction", () => {
  const one = assess([r("a", { vpn: true }), r("b", { vpn: false }), r("c", { vpn: false }), r("d", { vpn: false })]);
  const all = assess([r("a", { vpn: true }), r("b", { vpn: true })]);
  const pts = a => (a.parts.find(p => p.k === "p_vpn") || { pts: 0 }).pts;
  assert.equal(pts(one), 0);                 // one source alone: a warning, not a deduction
  assert.equal(pts(all), 15);
  assert.equal(one.uses.stream.lv, "warn"); // it still affects what the address is good for
});

test("grades and type names", () => {
  assert.deepEqual([100, 85, 84, 70, 50, 30, 29, 0].map(gradeOf), ["A", "A", "B", "B", "C", "D", "F", "F"]);
  assert.equal(mapType("Data Center/Web Hosting/Transit"), "hosting");
  assert.equal(mapType("Fixed Line ISP"), "residential");
  assert.equal(mapType("Mobile ISP"), "mobile");
  assert.equal(mapType("Wireless"), "mobile");
  assert.equal(mapType("University/College/School"), "education");
  assert.equal(mapType("Commercial"), "business");
  assert.equal(mapType(""), undefined);
});

// a clean home connection, and the same with mail blocklists set
const home = () => [
  r("ipapi", { cc: "DE", city: "Berlin", type: "residential", proxy: false }),
  r("ipquery", { cc: "DE", proxy: false, vpn: false, tor: false, risk: 0 }),
  r("tor", { tor: false }),
];
const noBl = () => Array.from({ length: 8 }, (_, i) => ({ id: "b" + i, name: "B" + i, listed: false }));

test("a mail blocklist caps the grade: one list at most B, two at most C; UCEPROTECT counts half", () => {
  const one = noBl(); one[0].listed = true;
  const two = noBl(); two[0].listed = two[1].listed = true;
  const uce = noBl(); uce[4].id = "uceprotect"; uce[4].listed = true;
  const a = assess(home(), noBl()), b = assess(home(), one), c = assess(home(), two), u = assess(home(), uce);
  assert.equal(a.grade, "A");
  assert.equal(b.grade, "B");
  assert.equal(b.summary.cap, "n_cap_bl");
  assert.equal(c.grade, "C");
  assert.ok(c.notes.some(n => n.k === "n_cap_bl" && n.p.g === "C"));
  // UCEPROTECT L1 alone: half a listing — 3 points, no ceiling
  assert.equal(u.grade, "A");
  assert.equal(u.score, a.score - 3);
  assert.equal(u.parts.find(p => p.k === "p_dnsbl").pts, 3);
});

test("one minor mail list is a warning, not a rejection; a major list or two lists is bad (#173)", () => {
  const one = (id) => [{ id, name: id, listed: true }];
  const minor = assess(home(), one("dronebl"));
  assert.equal(minor.uses.mail.lv, "warn");
  assert.equal(minor.uses.mail.why, "u_mail_minor");
  assert.ok(minor.notes.some(n => n.k === "n_dnsbl_minor" && n.lv === "warn"));
  for (const id of ["spamcop", "barracuda", "psbl"]) {
    const major = assess(home(), one(id));
    assert.equal(major.uses.mail.lv, "bad", id);
    assert.equal(major.uses.mail.why, "u_mail_listed");
    assert.ok(major.notes.some(n => n.k === "n_dnsbl" && n.lv === "bad"), id);
  }
  const two = assess(home(), [...one("dronebl"), { id: "gbudb", name: "GBUdb", listed: true }]);
  assert.equal(two.uses.mail.lv, "bad");
});

test("a single-source proxy/VPN flag is a hint; a single abuse report still counts half", () => {
  const one = assess([r("ipapi", { cc: "DE", vpn: true })]);
  const two = assess([r("a", { vpn: true }), r("b", { vpn: true })]);
  const pts = x => (x.parts.find(p => p.k === "p_vpn") || { pts: 0 }).pts;
  assert.equal(pts(two), 15);
  assert.equal(pts(one), 0);          // one source: note and a "warn" use, no points
  // an abuse report from one source is still evidence, at half weight
  const abuse = assess([r("ipapi", { cc: "DE", abuser: true })]);
  assert.equal(abuse.parts.find(p => p.k === "p_abuser").pts, 5);
  // one source only said anything about risk: no A, whatever the score
  const gate = assess([r("ipapi", { cc: "DE", proxy: false })]);
  assert.equal(gate.score, 100);
  assert.equal(gate.grade, "B");
  assert.ok(gate.notes.some(n => n.k === "n_cap_conf"));
});

test("confidence: sources answered, sources with risk data, and disagreement", () => {
  const clean = assess([...home(), r("geojs", { cc: "DE" }), r("rdap", { regCc: "DE" })]);
  assert.equal(clean.confidence.level, "high");
  const split = assess([r("ipapi", { cc: "DE", proxy: true }), r("ipquery", { cc: "DE", proxy: false, risk: 0 }), r("tor", { tor: false }), r("geojs", { cc: "DE" }), r("rdap", { regCc: "DE" })]);
  assert.equal(split.confidence.level, "mid");        // proxy 1 of 2
  const few = assess([r("ipapi", { cc: "DE", proxy: false })]);
  assert.equal(few.confidence.level, "low");           // one source, one risk reading
  assert.equal(few.confidence.sources, 1);
});

test("cities: the city most sources agree on wins; a preferred source only breaks a tie", () => {
  const a = assess([r("ipapi", { cc: "US", city: "Ashburn" }), r("ipquery", { cc: "US", city: "Mountain View" }), r("ipapiis", { cc: "US", city: "Mountain View" })]);
  assert.equal(a.summary.city, "Mountain View");       // 2 sources, not the preferred ip-api alone
  assert.deepEqual(a.summary.cities.map(c => [c.city, c.by.length]), [["Mountain View", 2], ["Ashburn", 1]]);
  // a tie goes to the preferred source
  const tie = assess([r("ipapi", { cc: "US", city: "Ashburn" }), r("ipinfo", { cc: "US", city: "Mountain View" })]);
  assert.equal(tie.summary.city, "Mountain View");     // ipinfo is first in GEO_PREF
});

test("a Tor exit is F by its own points", () => {
  const a = assess([r("tor", { tor: true })], noBl());
  assert.equal(a.grade, "F");
  assert.ok(a.score < 30, String(a.score));
});

test("the public lists: IPsum, DROP, ASN-DROP and Private Relay count, without double counting a flag", () => {
  const clean = assess(home(), noBl());
  const withLists = (L, top = {}) => assess([...home(), r("lists", { lists: L, ...top })], noBl());
  const pts = (x, k) => (x.parts.find(p => p.k === k) || { pts: 0 }).pts;
  const few = withLists({ bad: 2 });
  assert.equal(pts(few, "p_lists"), 4);
  assert.equal(pts(withLists({ bad: 3 }), "p_lists"), 8);
  assert.equal(few.grade, "B");                       // two IPsum lists: no A
  assert.ok(few.notes.some(n => n.k === "n_lists"));
  const drop = withLists({ bad: 0, drop: true });
  assert.equal(pts(drop, "p_drop"), 15);
  assert.ok(drop.notes.some(n => n.k === "n_drop"));
  const asn = withLists({ bad: 0, asndrop: true });
  assert.equal(pts(asn, "p_asndrop"), 3);
  assert.equal(asn.grade, "B");                       // a network on ASN-DROP: no A
  assert.ok(asn.notes.some(n => n.k === "n_asndrop"));
  // a source already flagged it: the lists don't count the same finding twice
  const flagged = assess([...home(), r("lists", { lists: { bad: 2 }, vpn: true }), r("ipqs", { vpn: true })], noBl());
  assert.equal(pts(flagged, "p_lists"), 0);
  assert.equal(pts(flagged, "p_vpn"), 10);            // two of the three sources that say: 15 × 2/3
  // a Private Relay exit is an anonymizer, and a Tor relay is noted but not punished
  const relay = withLists({ bad: 0, relay: true }, { relay: true });
  assert.equal(pts(relay, "p_relay"), 3);
  assert.ok(relay.notes.some(n => n.k === "n_relay"));
  const torrelay = withLists({ bad: 0, torrelay: true });
  assert.equal(pts(torrelay, "p_relay"), 0);
  assert.ok(torrelay.notes.some(n => n.k === "n_torrelay"));
  assert.equal(clean.score, 100);
});

test("routing and reverse DNS findings", () => {
  const a = assess([...home(), r("routing", { announced: false, rpki: "invalid", prefix: "192.0.2.0/24" }), r("ptr", { host: "h.example", fcrdns: false, ptrType: "dynamic" })], noBl());
  assert.ok(a.notes.some(n => n.k === "n_unannounced" && n.p.prefix === "192.0.2.0/24"));
  assert.ok(a.notes.some(n => n.k === "n_rpki_invalid"));
  assert.ok(a.notes.some(n => n.k === "n_fcrdns_no"));
  assert.equal(a.summary.routing.rpki, "invalid");
  assert.equal(a.summary.ptr.fcrdns, false);
  assert.equal(a.summary.ptr.type, "dynamic");
});

test("a CDN edge does not take the data-center deduction, and the cloud is named", () => {
  const a = assess([...home(), r("lists", { type: "hosting", lists: { dc: true }, cloud: "cloudflare", edge: true, near: { of: 256, listed: 3, bad: 0 } })], noBl());
  assert.equal(a.summary.cloud, "cloudflare");
  assert.equal(a.summary.edge, true);
  assert.equal(a.parts.some(p => p.k === "p_hosting"), false);
  assert.ok(a.notes.some(n => n.k === "n_edge" && n.p.p === "cloudflare"));
  assert.ok(a.notes.some(n => n.k === "n_near" && n.p.n === 3 && n.p.bad === 0));
  // a cloud range that is not an edge still says so, and keeps the deduction
  const ec2 = assess([...home(), r("lists", { type: "hosting", lists: { dc: true }, cloud: "aws", region: "eu-central-1" })], noBl());
  assert.ok(ec2.notes.some(n => n.k === "n_cloud" && n.p.p === "aws · eu-central-1"));
  assert.ok(ec2.parts.some(p => p.k === "p_hosting"));
});

test("a /24 that is wholly a hosting/proxy range is not a /24 of malicious addresses", () => {
  const dc = assess([...home(), r("lists", { lists: { dc: true }, near: { of: 256, listed: 256, bad: 0, dc: 256 } })], noBl());
  assert.ok(dc.notes.some(n => n.k === "n_near_dc" && n.p.dc === 256 && n.p.bad === 0));
  const bad = assess([...home(), r("lists", { lists: {}, near: { of: 256, listed: 4, bad: 2, dc: 1 } })], noBl());
  assert.ok(bad.notes.some(n => n.k === "n_near_bad" && n.p.bad === 2));
});

test("a new or barely visible route, and OTX pulses, are said and never scored", () => {
  const a = assess([...home(),
    r("routing", { announced: true, firstSeen: "2026-11-01T00:00:00", seen: 4, of: 300, asns: 2, moas: true, abuse: "abuse@example.net" }),
    r("otx", { otx: { pulses: 5, white: false, names: [] } })], noBl());
  assert.ok(a.notes.some(n => n.k === "n_route_low" && n.p.seen === 4 && n.p.of === 300));
  assert.ok(a.notes.some(n => n.k === "n_route_moas" && n.p.n === 2));
  assert.ok(a.notes.some(n => n.k === "n_otx" && n.p.n === 5));
  assert.equal(a.summary.abuse, "abuse@example.net");
  assert.equal(a.summary.route.firstSeen, "2026-11-01T00:00:00");
  // nothing in the breakdown comes from the routing or the OTX answer
  assert.deepEqual(a.parts.map(p => p.k), home().length && assess(home(), noBl()).parts.map(p => p.k));
});

test("a bogon is said, and a whitelisted OTX reads as good", () => {
  const a = assess([...home(), r("lists", { lists: {}, bogon: true }), r("otx", { otx: { pulses: 0, white: true } })], noBl());
  assert.ok(a.notes.some(n => n.k === "n_bogon"));
  assert.ok(a.notes.some(n => n.k === "n_otx_white"));
});
