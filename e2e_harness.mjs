// Test harness: runs the REAL background.js against mocked chrome.* APIs and a mocked VirusTotal,
// talking to a REAL SentinelFlow server. Driven by tests/test_extension_e2e.py.
//   node e2e_harness.mjs <phase> <stateFile>      env: SF_URL, SF_TOKEN
import fs from "node:fs";
import crypto from "node:crypto";
import zlib from "node:zlib";

const [phase, stateFile] = process.argv.slice(2);
const HASH = "b".repeat(64);
let store = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, "utf8")) : {};
const persist = () => fs.writeFileSync(stateFile, JSON.stringify(store));
const mkArea = (persistent) => {
  const m = persistent ? store : {};
  return {
    async get(keys) { if (keys == null) return { ...m }; return Object.fromEntries([].concat(keys).filter((k) => k in m).map((k) => [k, m[k]])); },
    async set(o) { Object.assign(m, o); if (persistent) persist(); },
    async remove(keys) { for (const k of [].concat(keys)) delete m[k]; if (persistent) persist(); },
  };
};
const ev = () => ({ addListener() {} });
const notes = [];
let messageListener = null, mailListener = null;
const sent = [];
globalThis.chrome = {
  storage: { local: mkArea(true), session: mkArea(false), onChanged: ev() },
  alarms: { get: async () => null, create() {}, onAlarm: ev() },
  contextMenus: { removeAll(cb) { cb && cb(); }, create() {}, onClicked: ev() },
  downloads: { onCreated: ev(), onChanged: ev(), pause: async () => {}, resume: async () => {}, cancel: async () => {}, erase: async () => {}, search: async () => [], removeFile: async () => {} },
  notifications: { create(id, o) { notes.push(o.title); }, onClicked: ev(), clear() {} },
  webNavigation: { onBeforeNavigate: ev(), onCompleted: ev() },
  tabs: { onRemoved: ev(), update: async () => {}, create() {}, get: async () => ({ url: "https://mail.google.com/mail/u/0/?x=1#inbox/FMfcgzGSECRETID" }), sendMessage: async (id, m) => { sent.push({ id, ...m }); } },
  webRequest: { onBeforeRequest: { addListener(fn) { mailListener = fn; } } },
  action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {}, setTitle: async () => {} },
  runtime: { onInstalled: ev(), onStartup: ev(), onMessage: { addListener(fn) { messageListener = fn; } }, getURL: (p) => "chrome-extension://test/" + p, openOptionsPage() {} },
  extension: { isAllowedFileSchemeAccess(cb) { cb(false); } },
};

function crc32(buf) { let c, crc = ~0; for (const b of buf) { c = (crc ^ b) & 0xff; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crc = (crc >>> 8) ^ c; } return ~crc >>> 0; }
function pngBytes() {
  const chunk = (t, d) => { const len = Buffer.alloc(4); len.writeUInt32BE(d.length); const body = Buffer.concat([Buffer.from(t), d]); const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body)); return Buffer.concat([len, body, crc]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(4, 0); ihdr.writeUInt32BE(4, 4); ihdr[8] = 8; ihdr[9] = 2;
  const raw = Buffer.concat(Array.from({ length: 4 }, () => Buffer.concat([Buffer.from([0]), Buffer.alloc(12, 0x80)])));
  return Buffer.concat([Buffer.from("\x89PNG\r\n\x1a\n", "latin1"), chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}
const PNG = pngBytes();
const GMAIL_ATT = "https://mail.google.com/mail/u/0/?ui=2&ik=abc123&attid=0.1&permmsgid=msg-f%3A1&th=1&view=att&disp=inline&realattid=f_x";
const GMAIL_IMG = "https://mail.google.com/mail/u/0/?ui=2&ik=abc123&view=fimg&th=2&attid=0.2&disp=emb&realattid=ii_y";
const GMAIL_OTHER = "https://mail.google.com/mail/u/0/?ui=2&ik=abc123&view=pt&search=inbox";
const EICAR = Buffer.from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
const EICAR_SHA = crypto.createHash("sha256").update(EICAR).digest("hex");
const realFetch = globalThis.fetch;
let vtCalls = 0, externalBodies = 0;
globalThis.fetch = async (url, init) => {
  const u = String(url);
  if (!u.startsWith(process.env.SF_URL) && init && init.body) externalBodies++; // nothing with a body may ever go to a third party
  if (u === "https://files.example/docs/report.pdf") return new Response(EICAR, { status: 200 });
  if (u === GMAIL_ATT) return new Response(Buffer.concat([EICAR, Buffer.from("\n; unique mail test variant")]), { status: 200, headers: { "content-disposition": 'attachment; filename="invoice.pdf"' } });
  if (u === GMAIL_IMG) return new Response(PNG, { status: 200, headers: { "content-disposition": "inline; filename=\"holiday.png\"" } });
  if (u.includes("virustotal.com/api/v3/urls/")) return new Response("{}", { status: 404 }); // a brand-new URL: unknown to VT
  if (u.includes("virustotal.com/api/v3/files/") && !u.includes("b".repeat(64))) return new Response("{}", { status: 404 }); // VT has never seen these files
  if (u.includes("virustotal.com") && u.includes("domains/files.example")) return new Response(JSON.stringify({ data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 70, undetected: 5 } } } }), { status: 200 });
  if (u.includes("virustotal.com")) {
    vtCalls++;
    return new Response(JSON.stringify({ data: { attributes: { last_analysis_stats: { malicious: 41, suspicious: 0, harmless: 20, undetected: 9 } } } }), { status: 200 });
  }
  if (u.startsWith(process.env.SF_URL)) return realFetch(url, init);
  throw new TypeError("network blocked in test: " + u);
};

const bg = await import("../background.js");
const ask = (msg) => new Promise((res) => messageListener(msg, {}, res));
const out = {};

if (phase === "setup") {
  store.settings = { keys: { virustotal: "test-key" }, server: { url: process.env.SF_URL, token: process.env.SF_TOKEN }, notifyClean: false };
  persist();
  out.ok = true;
} else if (phase === "scan") {
  const h = await bg.scanIndicator(HASH, { source: "download", filename: "invoice.exe", size: 4242 });
  const again = await bg.scanIndicator(HASH, { source: "download", filename: "invoice.exe", size: 4242 });
  out.hash = { verdict: h.verdict, provider: h.provider, score: h.score, escalation: h.escalation, cachedSecondTime: again.fromCache, vtCalls };
  const t = await bg.scanTarget("https://evil-example.test/login?token=SECRET", { source: "click", pageUrl: "https://news.example/a?b=1" });
  out.link = { verdict: t.verdict, provider: t.provider, indicator: t.indicator, type: t.type, escalation: t.escalation };
  out.pending = (store.pending || []).map((p) => p.type + ":" + p.indicator);
  out.history = (store.history || []).length;
} else if (phase === "after-decision") {
  const st = await ask({ type: "status", itemType: "hash", indicator: HASH });
  const r = await bg.scanIndicator(HASH, {});
  out.status = st.status; out.note = st.note;
  out.hash = { verdict: r.verdict, provider: r.provider, fromCache: r.fromCache, escalation: r.escalation, vtCalls };
  out.pendingAfterFile = (store.pending || []).map((p) => p.type + ":" + p.indicator);
  const l = await ask({ type: "status", itemType: "domain", indicator: "evil-example.test" }); // admin confirmed it malicious
  out.linkStatus = l.status;
  out.pendingLeft = (store.pending || []).map((p) => p.type + ":" + p.indicator);
  out.notifications = notes;
} else if (phase === "after-block") {
  const l = await ask({ type: "status", itemType: "domain", indicator: "evil-example.test" });
  const r = await bg.scanTarget("https://evil-example.test/anything", { source: "click" });
  out.linkStatus = l.status; out.link = { verdict: r.verdict, provider: r.provider };
}
else if (phase === "deep") {
  const t = await bg.scanTarget("https://files.example/docs/report.pdf", { source: "click" });
  out.deep = { verdict: t.verdict, provider: t.provider, escalation: t.escalation, message: t.message, sha: EICAR_SHA };
  out.externalBodies = externalBodies;
  out.pending = (store.pending || []).map((p) => p.type + ":" + p.indicator);
} else if (phase === "deep-after") {
  const st = await ask({ type: "status", itemType: "hash", indicator: EICAR_SHA });
  const t = await bg.scanTarget("https://files.example/docs/report.pdf", { source: "click" });
  out.status = st.status; out.deep = { verdict: t.verdict, provider: t.provider, escalation: t.escalation };
  out.externalBodies = externalBodies;
}
else if (phase === "mail") {
  const waitFor = async (cond, ms = 8000) => { const t0 = Date.now(); while (!cond() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 25)); };
  await mailListener({ url: GMAIL_OTHER, tabId: 7 });   // ordinary Gmail traffic: ignored
  await mailListener({ url: GMAIL_ATT, tabId: -1 });    // our own background fetch: ignored
  await mailListener({ url: GMAIL_ATT, tabId: 7 });     // user previews a malicious PDF
  await mailListener({ url: GMAIL_IMG, tabId: 7 });     // user previews a normal photo
  await waitFor(() => sent.length >= 2);
  await mailListener({ url: GMAIL_ATT, tabId: 7 });     // preview + download of the same file: scanned once
  await new Promise((r) => setTimeout(r, 300));
  out.messages = sent.map((m) => ({ name: m.name, verdict: m.result.verdict, provider: m.result.provider, escalation: m.result.escalation && m.result.escalation.status }));
  out.externalBodies = externalBodies;
  out.titles = notes;
}
console.log(JSON.stringify(out));
