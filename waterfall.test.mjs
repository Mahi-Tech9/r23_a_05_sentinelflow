// Run with:  node --test extension/tests
import test from "node:test";
import assert from "node:assert/strict";
import { runWaterfall, chainFor } from "../api/waterfall.js";
import { PROVIDERS, EICAR_SHA256, b64url } from "../api/providers.js";
import { classify, isPrivateHost, normalizeUrl, fileGroup, registeredDomain } from "../lib/indicators.js";
import { DEFAULT_SETTINGS } from "../lib/storage.js";

const settings = (over = {}) => ({ ...structuredClone(DEFAULT_SETTINGS), fallbackOnUnknown: true, ...over });
const keys = (o) => ({ virustotal: "k", urlscan: "k", abusech: "k", otx: "k", opswat: "k", abuseipdb: "k", ...o });
const json = (obj, status = 200, headers = {}) => new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } });
const vtOk = (m, s = 0, h = 60, u = 10) => json({ data: { attributes: { last_analysis_stats: { malicious: m, suspicious: s, harmless: h, undetected: u } } } });

function router(map) { // map: substring of URL -> () => Response  (records the calls)
  const calls = [];
  const fn = async (url) => { calls.push(String(url)); for (const [k, v] of Object.entries(map)) if (String(url).includes(k)) return v(url); throw new TypeError("no route " + url); };
  fn.calls = calls; return fn;
}

test("classify recognises each indicator type and rejects junk", () => {
  assert.deepEqual(classify(EICAR_SHA256.toUpperCase()), { type: "hash", indicator: EICAR_SHA256 });
  assert.equal(classify("8.8.8.8").type, "ip");
  assert.equal(classify("2001:db8::1").type, "ip");
  assert.equal(classify("Example.COM").type, "domain");
  assert.equal(classify("https://example.com/a?b=1").type, "url");
  assert.equal(classify("example.com/path").type, "url");
  for (const bad of ["", "not an indicator", "999.1.1.1", "javascript:alert(1)", "http://", "a".repeat(3000)]) assert.equal(classify(bad), null, bad);
});

test("private hosts are never sent to third parties; urls are sanitised", () => {
  for (const h of ["localhost", "192.168.1.5", "10.0.0.1", "172.20.1.1", "127.0.0.1", "intranet", "printer.local", "::1"]) assert.ok(isPrivateHost(h), h);
  for (const h of ["example.com", "8.8.8.8", "172.32.0.1"]) assert.ok(!isPrivateHost(h), h);
  assert.equal(normalizeUrl("https://u:p@example.com/a?token=SECRET#frag"), "https://example.com/a");
  assert.equal(normalizeUrl("https://example.com/a?x=1#f", false), "https://example.com/a?x=1");
  assert.equal(fileGroup("https://x.com/a/report.PDF?dl=1"), "document");
  assert.equal(fileGroup("https://x.com/pic.jpeg"), "image");
  assert.equal(fileGroup("https://x.com/setup.exe"), "program");
  assert.equal(fileGroup("https://x.com/index.html"), null);
  assert.equal(registeredDomain("a.b.example.co.uk"), "example.co.uk");
});

test("default fallback chains match the specification", () => {
  const s = settings();
  assert.deepEqual(chainFor("url", s).map((p) => p.id), ["virustotal", "urlscan", "urlhaus", "otx"]);
  assert.deepEqual(chainFor("domain", s).map((p) => p.id), ["virustotal", "urlscan", "urlhaus", "otx"]);
  assert.deepEqual(chainFor("hash", s).map((p) => p.id), ["virustotal", "malwarebazaar", "opswat", "otx"]);
  assert.deepEqual(chainFor("ip", s).map((p) => p.id), ["abuseipdb", "virustotal", "otx"]);
});

test("a valid verdict from the first provider stops the chain (no quota burned)", async () => {
  const f = router({ "virustotal.com": () => vtOk(0), "urlscan.io": () => assert.fail("must not be called") });
  const r = await runWaterfall({ indicator: "https://example.com/", type: "url", settings: settings({ keys: keys() }), fetchImpl: f });
  assert.equal(r.status, "resolved"); assert.equal(r.result.verdict, "clean"); assert.equal(r.result.provider, "VirusTotal");
  assert.equal(f.calls.length, 1);
  assert.deepEqual(Object.keys(r.result).sort(), ["detailsUrl", "indicator", "provider", "score", "timestamp", "type", "verdict"]);
});

test("429 and 403 fall through to the next provider", async () => {
  for (const code of [429, 403]) {
    const f = router({ "virustotal.com": () => new Response("x", { status: code }), "urlscan.io/api/v1/search": () => json({ results: [{ _id: "abc", result: "https://urlscan.io/api/v1/result/abc/" }] }), "urlscan.io/api/v1/result": () => json({ verdicts: { overall: { score: 100, malicious: true } } }) });
    const r = await runWaterfall({ indicator: "https://evil.example/", type: "url", settings: settings({ keys: keys() }), fetchImpl: f });
    assert.equal(r.result.provider, "URLScan.io"); assert.equal(r.result.verdict, "malicious");
    assert.equal(r.attempts[0].outcome, code === 429 ? "rate_limited" : "quota_reached");
  }
});

test("5xx and timeouts fall through", async () => {
  const f = router({ "virustotal.com": () => new Response("x", { status: 503 }), "mb-api.abuse.ch": () => json({ query_status: "ok", data: [{ signature: "Emotet" }] }) });
  const r = await runWaterfall({ indicator: EICAR_SHA256, type: "hash", settings: settings({ keys: keys() }), fetchImpl: f });
  assert.equal(r.attempts[0].outcome, "server_error"); assert.equal(r.result.provider, "MalwareBazaar"); assert.match(r.result.score, /Emotet/);

  const slow = (url, init) => new Promise((_, rej) => init.signal.addEventListener("abort", () => rej(Object.assign(new Error("aborted"), { name: "AbortError" }))));
  const f2 = async (url, init) => (String(url).includes("virustotal") ? slow(url, init) : vtOk(0));
  const r2 = await runWaterfall({ indicator: "8.8.8.8", type: "ip", settings: settings({ keys: keys({ abuseipdb: "" }) }), fetchImpl: f2, timeoutMs: 50 });
  assert.equal(r2.attempts[0].outcome, "skipped_no_key");
  assert.equal(r2.attempts[1].outcome, "timeout");
  assert.equal(r2.attempts[1].provider, "VirusTotal");
});

test("blank key skips the provider without any request", async () => {
  const f = router({ "otx.alienvault.com": () => json({ pulse_info: { count: 12 } }) });
  const r = await runWaterfall({ indicator: "evil.example", type: "domain", settings: settings({ keys: keys({ virustotal: "", urlscan: "", abusech: "" }) }), fetchImpl: f });
  assert.deepEqual(r.attempts.map((a) => a.outcome), ["skipped_no_key", "skipped_no_key", "skipped_no_key", "verdict"]);
  assert.equal(r.result.verdict, "malicious"); assert.equal(f.calls.length, 1);
});

test("fallback-on-unknown toggle", async () => {
  const mk = () => router({ "virustotal.com": () => new Response("{}", { status: 404 }), "mb-api.abuse.ch": () => json({ query_status: "ok", data: [{ signature: "X" }] }) });
  const on = await runWaterfall({ indicator: EICAR_SHA256, type: "hash", settings: settings({ keys: keys(), fallbackOnUnknown: true }), fetchImpl: mk() });
  assert.equal(on.result.provider, "MalwareBazaar");
  const off = await runWaterfall({ indicator: EICAR_SHA256, type: "hash", settings: settings({ keys: keys(), fallbackOnUnknown: false }), fetchImpl: mk() });
  assert.equal(off.status, "unknown"); assert.equal(off.result.provider, "VirusTotal"); assert.equal(off.attempts.length, 1);
});

test("all providers unknown -> unknown; all rate-limited -> exhausted; nothing configured -> no_providers; offline", async () => {
  const unknownAll = router({ virustotal: () => new Response("{}", { status: 404 }), "mb-api": () => json({ query_status: "hash_not_found" }), metadefender: () => json({ [EICAR_SHA256]: "Not Found" }), otx: () => json({ pulse_info: { count: 0 } }) });
  const u = await runWaterfall({ indicator: EICAR_SHA256, type: "hash", settings: settings({ keys: keys() }), fetchImpl: unknownAll });
  assert.equal(u.status, "unknown"); assert.equal(u.result.verdict, "unknown");

  const limited = router({ "": () => new Response("slow down", { status: 429 }) });
  const e = await runWaterfall({ indicator: "https://x.example/", type: "url", settings: settings({ keys: keys() }), fetchImpl: limited });
  assert.equal(e.status, "exhausted"); assert.equal(e.result, null); assert.equal(e.attempts.filter((a) => a.outcome === "rate_limited").length, 4);

  const none = await runWaterfall({ indicator: "8.8.8.8", type: "ip", settings: settings({ keys: keys({ abuseipdb: "", virustotal: "", otx: "" }) }), fetchImpl: limited });
  assert.equal(none.status, "no_providers");

  const offline = async () => { throw new TypeError("Failed to fetch"); };
  const o = await runWaterfall({ indicator: "https://x.example/", type: "url", settings: settings({ keys: keys() }), fetchImpl: offline });
  assert.equal(o.status, "offline");
});

test("provider normalizers", async () => {
  const run = (id, type, ind, map, k = "k") => PROVIDERS[id].lookup(ind, type, k, router(map));
  assert.equal((await run("virustotal", "url", "https://a.example/", { virustotal: () => vtOk(5) })).verdict, "malicious");
  assert.equal((await run("virustotal", "url", "https://a.example/", { virustotal: () => vtOk(1) })).verdict, "suspicious");
  assert.equal((await run("virustotal", "domain", "a.example", { virustotal: () => vtOk(0, 0) })).verdict, "clean");
  assert.match((await run("virustotal", "hash", EICAR_SHA256, { virustotal: () => vtOk(41, 0, 20, 9) })).score, /^41\/70 engines$/);
  assert.equal((await run("abuseipdb", "ip", "1.2.3.4", { abuseipdb: () => json({ data: { abuseConfidenceScore: 85, totalReports: 9 } }) })).verdict, "malicious");
  assert.match((await run("abuseipdb", "ip", "1.2.3.4", { abuseipdb: () => json({ data: { abuseConfidenceScore: 85 } }) })).score, /^85% confidence/);
  assert.equal((await run("abuseipdb", "ip", "1.2.3.4", { abuseipdb: () => json({ data: { abuseConfidenceScore: 30 } }) })).verdict, "suspicious");
  assert.equal((await run("urlhaus", "url", "http://x/y.exe", { urlhaus: () => json({ query_status: "ok", url_status: "online", threat: "malware_download" }) })).verdict, "malicious");
  assert.equal((await run("urlhaus", "domain", "x.example", { urlhaus: () => json({ query_status: "no_results" }) })).verdict, "unknown");
  assert.equal((await run("opswat", "hash", EICAR_SHA256, { metadefender: () => json({ scan_results: { scan_all_result_i: 1, total_detected_avs: 30, total_avs: 40 } }) })).verdict, "malicious");
  assert.equal((await run("opswat", "hash", EICAR_SHA256, { metadefender: () => json({ scan_results: { scan_all_result_i: 0, total_detected_avs: 0, total_avs: 40 } }) })).verdict, "clean");
  assert.equal((await run("otx", "domain", "x.example", { otx: () => json({ pulse_info: { count: 3 } }) })).verdict, "suspicious");
  assert.equal((await run("otx", "domain", "google.com", { otx: () => json({ pulse_info: { count: 50 }, validation: [{ source: "whitelist" }] }) })).verdict, "clean");
  assert.equal(b64url("https://a.example/?q=é"), "aHR0cHM6Ly9hLmV4YW1wbGUvP3E9w6k");
  await assert.rejects(run("urlhaus", "url", "http://x", { urlhaus: () => json({ query_status: "unauthorized" }) }), { kind: "auth" });
});

import { unwrapRedirect, matchesMailRequest, filenameFromDisposition, DEFAULT_MAIL_PATTERNS } from "../lib/indicators.js";

test("redirect wrappers are unwrapped so the real destination is scanned", () => {
  assert.equal(unwrapRedirect("https://www.google.com/url?sa=D&q=https%3A%2F%2Fevil.example%2Fpay&usg=x"), "https://evil.example/pay");
  assert.equal(unwrapRedirect("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fa&data=x"), "https://evil.example/a");
  assert.equal(unwrapRedirect("https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.example%2Fb"), "https://evil.example/b");
  assert.equal(unwrapRedirect("https://www.google.com/url?q=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%253A%252F%252Fevil.example%252F"), "https://evil.example/"); // nested
  assert.equal(unwrapRedirect("https://www.google.com/search?q=cats"), "https://www.google.com/search?q=cats");
  assert.equal(unwrapRedirect("https://www.google.com/url?q=javascript:alert(1)"), "https://www.google.com/url?q=javascript:alert(1)"); // only http(s) destinations
  assert.equal(unwrapRedirect("not a url"), "not a url");
});

test("Gmail attachment and preview requests are recognised; ordinary Gmail traffic is not", () => {
  const pats = DEFAULT_MAIL_PATTERNS;
  const yes = [
    "https://mail.google.com/mail/u/0/?ui=2&ik=abc&attid=0.1&permmsgid=msg-f%3A1&th=1&view=att&disp=inline&realattid=f_x",
    "https://mail.google.com/mail/u/1/?ui=2&ik=abc&view=att&th=1&attid=0.1&disp=safe&zw",
    "https://mail.google.com/mail/u/0/?ui=2&ik=abc&view=fimg&th=2&attid=0.2&disp=emb&realattid=ii_y",
    "https://mail-attachment.googleusercontent.com/attachment/u/0/?ui=2&ik=abc&attid=0.1&view=att",
  ];
  const no = [
    "https://mail.google.com/mail/u/0/?ui=2&ik=abc&view=pt&search=inbox",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://mail.google.com/mail/u/0/?ui=2&view=cv&search=inbox",
    "https://www.google.com/search?q=view=att",
    "https://evil.example/mail/?view=att",
  ];
  yes.forEach((u) => assert.ok(matchesMailRequest(u, pats), u));
  no.forEach((u) => assert.ok(!matchesMailRequest(u, pats), u));
  assert.ok(!matchesMailRequest("https://x.example/a", ["(unclosed"])); // invalid user regex is ignored, not fatal
});

test("filename from Content-Disposition", () => {
  assert.equal(filenameFromDisposition('attachment; filename="invoice.pdf"'), "invoice.pdf");
  assert.equal(filenameFromDisposition("inline; filename*=UTF-8''photo%20one.jpg"), "photo one.jpg");
  assert.equal(filenameFromDisposition('attachment; filename="../../evil.exe"'), ".._.._evil.exe");
  assert.equal(filenameFromDisposition(""), "");
});
