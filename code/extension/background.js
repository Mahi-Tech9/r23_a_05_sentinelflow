// SentinelFlow Threat Waterfall: service worker (orchestrator).
// Flow for every indicator:  cache -> SentinelFlow admin decision -> provider waterfall -> SentinelFlow engine -> cache
// Malicious verdicts are escalated to the SentinelFlow admin portal; the admin's decision comes back via polling.

import {
  getSettings, saveSettings, DEFAULT_SETTINGS, cacheGet, cachePut, cacheDelete, cacheCleanup, addHistory, updateHistoryEscalation,
  getPending, addPending, removePending, allowTemporarily, isAllowed, wasReported, markReported,
} from "./lib/storage.js";
import { classify, normalizeUrl, isPrivateHost, hostOf, fileGroup, fileExtension, cacheKey, unwrapRedirect, matchesMailRequest, filenameFromDisposition, DEFAULT_MAIL_PATTERNS, MAIL_HOST_FILTER } from "./lib/indicators.js";
import { runWaterfall, STATUS_MESSAGES } from "./api/waterfall.js";
import * as server from "./lib/server.js";

const RANK = { unknown: 0, clean: 1, suspicious: 2, malicious: 3 };
const LABEL = { clean: "Clean", suspicious: "Suspicious", malicious: "MALICIOUS", unknown: "Unknown" };
const MAX_REMOTE_HASH = 32 * 1024 * 1024;   // links clicked in a page
const MAX_DOWNLOAD_HASH = 100 * 1024 * 1024; // finished downloads
const DEEP_MAX = 25 * 1024 * 1024;           // largest file sent to your server for deep analysis
// Types a browser renders in the tab itself: these get a "scanning before opening" page first.
const INLINE_EXT = new Set(["pdf", "png", "jpg", "jpeg", "gif", "bmp", "webp", "svg", "ico", "tif", "tiff", "txt", "csv"]);
const inflight = new Map();
const notifyUrls = new Map();
let warnedNoFileAccess = false;

// ------------------------------------------------------------------------------------------
// result helpers
// ------------------------------------------------------------------------------------------
function makeResult(type, indicator, verdict, score, provider, detailsUrl = "", extra = {}) {
  return { indicator, type, verdict, score, provider, detailsUrl, timestamp: Date.now(), ...extra };
}
const worst = (list) => list.reduce((a, b) => (RANK[b.verdict] > RANK[a.verdict] ? b : a));
const baseName = (s) => (s || "").split(/[\\/]/).pop() || "";

function notify(result, title, opts = {}) {
  const id = "sf-" + Date.now() + Math.random().toString(36).slice(2, 6);
  if (result.detailsUrl) notifyUrls.set(id, result.detailsUrl);
  const icon = { clean: "✓", suspicious: "⚠", malicious: "⛔", unknown: "?" }[result.verdict];
  const short = result.indicator.length > 60 ? result.indicator.slice(0, 57) + "…" : result.indicator;
  chrome.notifications.create(id, {
    type: "basic", iconUrl: chrome.runtime.getURL("icons/icon128.png"),
    title: title || `${icon} ${LABEL[result.verdict]}: ${short}`,
    message: opts.message || `${result.provider}${result.score ? " · " + result.score : ""}${result.fromCache ? " (cached)" : ""}${result.escalation?.status === "PENDING" ? "\nEscalated to the admin portal for review." : ""}`,
    priority: result.verdict === "malicious" ? 2 : 0,
    silent: result.verdict === "clean" || result.verdict === "unknown",
  });
}

// ------------------------------------------------------------------------------------------
// core: scan one indicator
// ------------------------------------------------------------------------------------------
export async function scanIndicator(input, opts = {}) {
  const s = await getSettings();
  const c = classify(input);
  if (!c) return makeResult("url", String(input).slice(0, 200), "unknown", "", "input check", "", { status: "invalid", message: "Not a valid URL, domain, IP address or SHA-256 hash." });
  let { type, indicator } = c;
  if (type === "url") { try { indicator = normalizeUrl(indicator, s.stripQuery); } catch { /* keep as-is */ } }
  const host = type === "url" ? hostOf(indicator) : type === "hash" ? "" : indicator;
  if (type !== "hash" && isPrivateHost(host)) {
    return makeResult(type, indicator, "unknown", "internal address", "local rules", "", { status: "private", message: "Private/internal addresses are never sent to external providers." });
  }
  const key = (opts.localOnly ? "local:" : "") + cacheKey(type, indicator);
  if (!opts.force) {
    const hit = await cacheGet(key);
    if (hit) {
      const r = { ...hit, fromCache: true };
      if ((r.verdict === "malicious" || r.verdict === "suspicious") && !r.escalation) await maybeEscalate(r, key, s, opts); // server connected after the first scan
      if (!opts.localOnly) await addHistory(r);
      return r;
    }
  }
  if (inflight.has(key)) return inflight.get(key);
  const p = doScan(type, indicator, key, s, opts).finally(() => inflight.delete(key));
  inflight.set(key, p);
  return p;
}

async function doScan(type, indicator, key, s, opts) {
  let result = null, attempts = [], status = "resolved", message = "", local = null, admin = false;
  const srv = server.serverConfigured(s);

  if (srv && type !== "ip") { // admin decisions always win, in both directions
    const r = await server.check(s, type, indicator);
    if (r.ok && r.data) {
      local = r.data.local;
      if (r.data.decision === "ALLOW") { admin = true; result = makeResult(type, indicator, "clean", "cleared by admin", "SentinelFlow (admin decision)", "", { escalation: { status: "CLEARED" }, message: r.data.note || "" }); }
      else if (r.data.decision === "BLOCK") { admin = true; result = makeResult(type, indicator, "malicious", "blocked by admin", "SentinelFlow (admin decision)", "", { escalation: { status: "CONFIRMED" }, message: r.data.note || "" }); }
    }
  }
  if (!result && !opts.localOnly) {
    const w = await runWaterfall({ indicator, type, settings: s });
    attempts = w.attempts; status = w.status; result = w.result; message = STATUS_MESSAGES[w.status] || "";
  }
  if ((!result || result.verdict === "unknown") && local) { // SentinelFlow's own offline engine closes the gap
    const v = { SAFE: "clean", SUSPICIOUS: "suspicious", MALICIOUS: "malicious" }[local.verdict] || "unknown";
    result = makeResult(type, indicator, v, `${Math.round(local.risk * 100)}% risk`, "SentinelFlow engine", "", { message: (local.reasons || []).join("; ") });
    status = "resolved";
  }
  if (!result) result = makeResult(type, indicator, "unknown", "", "none", "");
  result.status = status;
  result.message = result.message || message;
  result.attempts = attempts;
  result.fromCache = false;
  if (opts.filename) result.filename = opts.filename;

  if (status === "resolved" || status === "unknown") await cachePut(key, result, s.cacheTtlHours);
  if (!admin) await maybeEscalate(result, key, s, opts);
  if (!opts.localOnly || result.verdict !== "clean") await addHistory(result);
  return result;
}

// ------------------------------------------------------------------------------------------
// escalation to the admin portal
// ------------------------------------------------------------------------------------------
async function maybeEscalate(result, key, s, opts) {
  const flag = result.verdict === "malicious" || (result.verdict === "suspicious" && s.escalateSuspicious);
  if (!flag || !server.serverConfigured(s)) return;
  if (!opts.force && (await wasReported(key))) return;
  const evidence = [{ provider: result.provider, verdict: result.verdict, score: result.score, detailsUrl: result.detailsUrl }];
  const r = await server.report(s, {
    kind: result.type, indicator: result.indicator, verdict: result.verdict, provider: result.provider, score: result.score || "",
    detailsUrl: result.detailsUrl || "", filename: opts.filename || undefined, size: opts.size, pageUrl: opts.pageUrl ? safePageUrl(opts.pageUrl) : undefined,
    event: opts.source || "manual", evidence,
  });
  if (!r.ok || !r.data) { result.escalation = { status: "FAILED", error: r.error || `HTTP ${r.status}` }; return; }
  await markReported(key, s.cacheTtlHours);
  const st = r.data.status;
  result.escalation = { status: st, scanId: r.data.scanId };
  if (st === "PENDING") await addPending({ type: result.type, indicator: result.indicator });
  if (st === "CLEARED") { // an admin had already cleared this exact item
    Object.assign(result, { verdict: "clean", score: "cleared by admin", provider: "SentinelFlow (admin decision)", detailsUrl: "" });
  }
  await cachePut(key, result, s.cacheTtlHours);
}

function safePageUrl(u) { try { const x = new URL(u); return x.origin + x.pathname; } catch { return undefined; } }

// ------------------------------------------------------------------------------------------
// scan a link/page/file target (click, navigation, context menu, popup)
// ------------------------------------------------------------------------------------------
export async function scanTarget(url, opts = {}) {
  const s = await getSettings();
  const c = classify(unwrapRedirect(url)); // scan where the link REALLY goes (e.g. google.com/url?q=... in Gmail)
  if (!c || c.type !== "url") return scanIndicator(url, opts);
  const u = new URL(c.indicator);
  const group = fileGroup(c.indicator);
  const exact = opts.exact || s.granularity === "url" || !!group;
  const results = [];

  if (server.serverConfigured(s) && !isPrivateHost(u.hostname)) { // cheap local check of the exact URL (+ admin decision)
    const loc = await scanIndicator(c.indicator, { ...opts, localOnly: true });
    if (loc.escalation && (loc.escalation.status === "CLEARED" || loc.escalation.status === "CONFIRMED") && loc.provider.startsWith("SentinelFlow (admin")) return loc;
    results.push(loc);
  }
  results.push(await scanIndicator(exact ? c.indicator : u.hostname, opts));

  if (group && s.hashRemoteFiles && !opts.noHash && !isPrivateHost(u.hostname) && worst(results).verdict !== "malicious") {
    const h = await hashRemote(c.indicator, MAX_REMOTE_HASH);
    if (h) {
      const name = baseName(u.pathname);
      results.push(await scanIndicator(h.sha256, { ...opts, filename: name, size: h.size }));
      const deep = await deepScanFile(s, h, name, opts); // contents -> your own server only
      if (deep) results.push(deep);
    }
  }
  return pickFinal(results);
}

/** Combine several verdicts about one target. An administrator's decision outranks every automated verdict. */
function pickFinal(results) {
  const isAdmin = (r) => r.provider.startsWith("SentinelFlow (admin");
  const usable = results.filter((r) => r && r.status !== "private");
  const final = usable.find((r) => isAdmin(r) && r.escalation?.status === "CONFIRMED") || usable.find((r) => isAdmin(r) && r.escalation?.status === "CLEARED") || (usable.length ? worst(usable) : results[results.length - 1]);
  return { ...final, also: results.filter((r) => r && r !== final).map((r) => ({ type: r.type, verdict: r.verdict, provider: r.provider })) };
}


/** One verdict for a file we have the bytes of: provider hash lookups + deep content scan on your server. */
async function scanFileData(s, data, name, opts = {}) {
  const pieces = [await scanIndicator(data.sha256, { ...opts, filename: name, size: data.size })];
  const deep = await deepScanFile(s, data, name, opts);
  if (deep) pieces.push(deep);
  return pickFinal(pieces);
}

/** Static deep analysis of the file's CONTENT by your own SentinelFlow server (PDF/Office/image/script/archive internals). */
async function deepScanFile(s, data, name, opts = {}) {
  if (!s.deepScanFiles || !server.serverConfigured(s) || !data || !data.buf || !data.size || data.size > DEEP_MAX) return null;
  const key = "deep:" + cacheKey("hash", data.sha256);
  const hit = await cacheGet(key);
  if (hit) return { ...hit, fromCache: true };
  const bytes = data.buf instanceof Uint8Array ? data.buf : new Uint8Array(data.buf);
  const r = await server.scanFile(s, bytes, name, { escalateSuspicious: s.escalateSuspicious, pageUrl: opts.pageUrl ? safePageUrl(opts.pageUrl) || "" : "" });
  if (!r.ok || !r.data) return null; // too large for the server, offline, ...: other checks still apply
  const d = r.data;
  let result;
  if (d.decision === "ALLOW") result = makeResult("hash", d.sha256, "clean", "cleared by admin", "SentinelFlow (admin decision)", "", { escalation: { status: "CLEARED" }, message: d.note || "" });
  else if (d.decision === "BLOCK") result = makeResult("hash", d.sha256, "malicious", "blocked by admin", "SentinelFlow (admin decision)", "", { escalation: { status: "CONFIRMED" }, message: d.note || "" });
  else {
    const v = { SAFE: "clean", SUSPICIOUS: "suspicious", MALICIOUS: "malicious" }[d.verdict] || "unknown";
    result = makeResult("hash", d.sha256, v, `${Math.round((d.risk || 0) * 100)}% risk`, "SentinelFlow file engine", "", { message: (d.reasons || []).map((x) => x.title).join("; "), filename: name });
    if (d.status && d.status !== "NONE") result.escalation = { status: d.status, scanId: d.scanId };
  }
  Object.assign(result, { status: "resolved", fromCache: false, attempts: [] });
  if (result.escalation && result.escalation.status === "PENDING") await addPending({ type: "hash", indicator: d.sha256 });
  await cachePut(key, result, s.cacheTtlHours);
  if (result.verdict !== "clean") await addHistory(result);
  return result;
}

async function sha256Hex(buf) {
  const d = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Download a remote file into memory (never uploaded) just to compute its SHA-256. */
async function hashRemote(url, cap) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 25000);
  try {
    const res = await fetch(url, { credentials: "include", cache: "no-store", signal: ctl.signal });
    if (!res.ok || !res.body) return null;
    const len = Number(res.headers.get("content-length") || 0);
    if (len > cap) return null;
    const reader = res.body.getReader();
    const chunks = []; let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > cap) { ctl.abort(); return null; }
      chunks.push(value);
    }
    const all = new Uint8Array(total); let o = 0;
    for (const c of chunks) { all.set(c, o); o += c.length; }
    return { sha256: await sha256Hex(all.buffer), size: total, buf: all, disposition: res.headers.get("content-disposition") || "" };
  } catch { return null; } finally { clearTimeout(timer); }
}

// ------------------------------------------------------------------------------------------
// admin decisions come back (polling)
// ------------------------------------------------------------------------------------------
async function applyDecision(item) {
  const s = await getSettings();
  const key = cacheKey(item.kind, item.indicator);
  const cleared = item.status === "CLEARED";
  const prior = (await cacheGet(key)) || {};
  const updated = makeResult(item.kind, item.indicator, cleared ? "clean" : "malicious", cleared ? "cleared by admin" : "confirmed by admin", "SentinelFlow (admin decision)", prior.detailsUrl || "", { escalation: { status: item.status }, message: item.note || "" });
  await cachePut(key, updated, s.cacheTtlHours);
  await cacheDelete("local:" + key);
  if (item.kind === "hash") await cachePut("deep:" + key, { ...updated, attempts: [], status: "resolved" }, s.cacheTtlHours);
  await updateHistoryEscalation(item.kind, item.indicator, { status: item.status });
  notify(updated, cleared ? "✓ Access granted by admin" : "⛔ Confirmed malicious by admin", { message: `${item.indicator.slice(0, 80)}${item.note ? "\n" + item.note : ""}` });
}

async function pollDecisions() {
  const s = await getSettings();
  if (!server.serverConfigured(s)) return [];
  const pending = await getPending();
  if (!pending.length) return [];
  const r = await server.status(s, pending.slice(0, 100));
  if (!r.ok || !r.data) return [];
  const decided = (r.data.items || []).filter((i) => i.status === "CLEARED" || i.status === "CONFIRMED");
  for (const d of decided) await applyDecision(d);
  if (decided.length) await removePending(decided.map((d) => ({ type: d.kind, indicator: d.indicator })));
  return decided;
}

// ------------------------------------------------------------------------------------------
// navigation protection + per-tab badge
// ------------------------------------------------------------------------------------------
const BADGE = { clean: ["✓", "#16a34a"], suspicious: ["!", "#d97706"], malicious: ["✗", "#dc2626"], unknown: ["?", "#6b7280"] };
const navResults = new Map();

function setBadge(tabId, result) {
  if (tabId == null || tabId < 0 || !result || result.status === "private") { if (tabId >= 0) chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {}); return; }
  const [text, color] = BADGE[result.verdict];
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  chrome.action.setTitle({ tabId, title: `SentinelFlow: ${LABEL[result.verdict]} (${result.provider})` }).catch(() => {});
}

const allowKey = (url) => "host:" + hostOf(url);
const urlKey = (url) => { try { return "url:" + new URL(url).href.split("#")[0]; } catch { return "url:" + url; } };

async function enforce(tabId, url, result, s) {
  if (!result || result.status === "private") return;
  if (result.verdict !== "malicious" && (await isAllowed(allowKey(unwrapRedirect(url))))) return;
  const block = result.verdict === "malicious" || (result.verdict === "suspicious" && s.warnOnSuspicious);
  if (!block) return;
  const q = new URLSearchParams({ u: url, v: result.verdict, p: result.provider, s: result.score || "", d: result.detailsUrl || "", t: result.type, i: result.indicator, e: result.escalation?.status || "", m: (result.message || "").slice(0, 300) });
  try { await chrome.tabs.update(tabId, { url: chrome.runtime.getURL("blocked/blocked.html?" + q) }); } catch { /* tab closed */ }
}

chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0) return;
  const s = await getSettings();
  if (!s.scanNavigations) return;
  if (server.serverConfigured(s) && new URL(d.url).origin === server.serverOrigin(s)) return; // never scan our own portal
  const ext = fileExtension(d.url);
  if (s.interstitialFiles && INLINE_EXT.has(ext) && !isPrivateHost(hostOf(d.url)) && !(await isAllowed(urlKey(d.url)))) {
    // PDFs, photos, text files: show a "scanning before opening" page; it scans the CONTENT and then opens or blocks the file.
    try { await chrome.tabs.update(d.tabId, { url: chrome.runtime.getURL("blocked/blocked.html?" + new URLSearchParams({ mode: "scan", u: d.url })) }); } catch { /* tab closed */ }
    return;
  }
  const p = scanTarget(d.url, { source: "navigation", pageUrl: undefined, noHash: true });
  navResults.set(d.tabId, { url: d.url, p });
  const result = await p;
  await enforce(d.tabId, d.url, result, s);
}, { url: [{ schemes: ["http", "https"] }] });

chrome.webNavigation.onCompleted.addListener(async (d) => {
  if (d.frameId !== 0) return;
  const nav = navResults.get(d.tabId);
  if (nav && nav.url === d.url) setBadge(d.tabId, await nav.p);
  else chrome.action.setBadgeText({ tabId: d.tabId, text: "" }).catch(() => {});
}, { url: [{ schemes: ["http", "https"] }] });

chrome.tabs.onRemoved.addListener((id) => navResults.delete(id));

// ------------------------------------------------------------------------------------------
// downloads: scan the URL before the file arrives, hash the file when it completes
// ------------------------------------------------------------------------------------------
chrome.downloads.onCreated.addListener(async (item) => {
  const s = await getSettings();
  if (!s.autoScanDownloads) return;
  try { await chrome.downloads.pause(item.id); } catch { /* already finished */ }
  let resume = true;
  try {
    const url = item.finalUrl || item.url;
    if (/^https?:/i.test(url) && !(server.serverConfigured(s) && new URL(url).origin === server.serverOrigin(s))) {
      const r = await scanTarget(url, { source: "download", filename: baseName(item.filename) || baseName(new URL(url).pathname), pageUrl: item.referrer, noHash: true, exact: true });
      if (r.verdict === "malicious") {
        resume = false;
        await chrome.downloads.cancel(item.id).catch(() => {});
        await chrome.downloads.erase({ id: item.id }).catch(() => {});
        notify(r, `⛔ Download blocked: ${baseName(url).slice(0, 40) || r.indicator.slice(0, 40)}`);
      }
    }
  } finally {
    if (resume) chrome.downloads.resume(item.id).catch(() => {});
  }
});

async function readDownloadedFile(item) {
  const cap = MAX_DOWNLOAD_HASH;
  if (item.fileSize > cap || item.totalBytes > cap) return null;
  let fileAccess = false;
  try { fileAccess = await new Promise((res) => chrome.extension.isAllowedFileSchemeAccess(res)); } catch { /* not available */ }
  if (fileAccess && item.filename) {
    try {
      const p = item.filename.replace(/\\/g, "/").replace(/%/g, "%25").replace(/#/g, "%23").replace(/\?/g, "%3F").replace(/^\/+/, "");
      const res = await fetch(new URL("file:///" + p).href);
      if (res.ok) { const buf = await res.arrayBuffer(); if (buf.byteLength <= cap) return { buf, via: "disk" }; }
    } catch { /* fall back to the network */ }
  }
  const url = item.finalUrl || item.url;
  if (/^https?:/i.test(url)) {
    const h = await hashRemote(url, cap);
    if (h) return { sha256: h.sha256, size: h.size, via: "network" };
  }
  return null;
}

chrome.downloads.onChanged.addListener(async (delta) => {
  if (delta.state?.current !== "complete") return;
  const s = await getSettings();
  if (!s.autoScanDownloads) return;
  const [item] = await chrome.downloads.search({ id: delta.id });
  if (!item) return;
  const name = baseName(item.filename) || "download";
  const data = await readDownloadedFile(item);
  if (!data) {
    if (!warnedNoFileAccess) {
      warnedNoFileAccess = true;
      chrome.notifications.create({ type: "basic", iconUrl: chrome.runtime.getURL("icons/icon128.png"), title: "Could not hash the download", message: `"${name}" was not hashed. In chrome://extensions → SentinelFlow → Details, enable "Allow access to file URLs".` });
    }
    return;
  }
  const view = data.buf instanceof Uint8Array ? data.buf : data.buf ? new Uint8Array(data.buf) : null;
  const sha256 = data.sha256 || (await sha256Hex(view.buffer));
  const size = data.size ?? view.byteLength;
  const r = await scanFileData(s, { sha256, size, buf: view }, name, { source: "download", pageUrl: item.referrer });
  if (r.verdict === "malicious") {
    if (s.deleteMalicious) { await chrome.downloads.removeFile(item.id).catch(() => {}); }
    notify(r, `⛔ Malicious download${s.deleteMalicious ? " deleted" : ""}: ${name.slice(0, 40)}`);
  } else if (r.verdict === "suspicious") notify(r, `⚠ Suspicious download: ${name.slice(0, 40)}`);
  else if (r.verdict === "clean" && s.notifyClean) notify(r, `✓ Clean download: ${name.slice(0, 40)}`);
});

// ------------------------------------------------------------------------------------------
// webmail (Gmail, Outlook web): scan attachments and previews as the page loads them
// ------------------------------------------------------------------------------------------
const MAIL_MAX = 25 * 1024 * 1024;
const mailSeen = new Map();

async function handleMailRequest(d) {
  if (d.tabId < 0) return; // our own re-fetch / background traffic
  const s = await getSettings();
  if (!s.scanMailAttachments || !matchesMailRequest(d.url, s.mailPatterns || DEFAULT_MAIL_PATTERNS)) return;
  const key = d.url.split("#")[0], now = Date.now();
  if (mailSeen.has(key) && now - mailSeen.get(key) < 5 * 60 * 1000) return; // preview + download hit the same URL
  mailSeen.set(key, now);
  if (mailSeen.size > 300) for (const [k, t] of mailSeen) if (now - t > 5 * 60 * 1000) mailSeen.delete(k);

  const data = await hashRemote(d.url, MAIL_MAX); // same request the page made; we only read it to hash + scan
  if (!data) return;
  const name = filenameFromDisposition(data.disposition) || "attachment";
  let pageUrl; try { pageUrl = (await chrome.tabs.get(d.tabId)).url; } catch { /* tab gone */ }
  const r = await scanFileData(s, data, name, { source: "mail", pageUrl });
  const slim = { verdict: r.verdict, provider: r.provider, score: r.score, message: r.message, escalation: r.escalation, type: r.type, indicator: r.indicator, detailsUrl: r.detailsUrl, fromCache: r.fromCache };
  chrome.tabs.sendMessage(d.tabId, { type: "mailResult", name, result: slim }).catch(() => {});
  if (r.verdict === "malicious") notify(r, `⛔ Malicious attachment: ${name.slice(0, 40)}`);
  else if (r.verdict === "suspicious") notify(r, `⚠ Suspicious attachment: ${name.slice(0, 40)}`);
}

chrome.webRequest.onBeforeRequest.addListener((d) => { handleMailRequest(d).catch(() => {}); }, { urls: MAIL_HOST_FILTER });

// ------------------------------------------------------------------------------------------
// context menu
// ------------------------------------------------------------------------------------------
function createMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "sf-scan", title: "Scan with Threat Waterfall", contexts: ["link", "selection", "image", "page"] });
  });
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "sf-scan") return;
  const text = (info.linkUrl || info.srcUrl || info.selectionText || info.pageUrl || "").trim();
  const c = classify(text);
  if (!c) { chrome.notifications.create({ type: "basic", iconUrl: chrome.runtime.getURL("icons/icon128.png"), title: "Nothing to scan", message: "Select a URL, domain, IP address or SHA-256 hash, or right-click a link or image." }); return; }
  const r = c.type === "url" ? await scanTarget(c.indicator, { source: "context-menu", exact: true, pageUrl: tab?.url }) : await scanIndicator(c.indicator, { source: "context-menu", pageUrl: tab?.url });
  notify(r);
});

chrome.notifications.onClicked.addListener((id) => {
  const url = notifyUrls.get(id);
  if (url) chrome.tabs.create({ url });
  chrome.notifications.clear(id);
});

// ------------------------------------------------------------------------------------------
// messages from popup / content script / blocked page
// ------------------------------------------------------------------------------------------
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    switch (msg && msg.type) {
      case "scan": { // popup / options: exact indicator
        const c = classify(msg.input);
        if (c && c.type === "url") return scanTarget(c.indicator, { source: "popup", exact: true, force: !!msg.force, pageUrl: undefined });
        return scanIndicator(msg.input, { source: "popup", force: !!msg.force });
      }
      case "scanTarget": return scanTarget(msg.url, { source: msg.source || "click", pageUrl: msg.pageUrl });
      case "status": { // fresh admin decision for an escalated item
        const s = await getSettings();
        if (!server.serverConfigured(s)) return { status: "NONE" };
        const r = await server.status(s, [{ type: msg.itemType, indicator: msg.indicator }]);
        const it = r.ok && r.data && r.data.items && r.data.items[0];
        if (it && (it.status === "CLEARED" || it.status === "CONFIRMED")) {
          await applyDecision(it);
          await removePending([{ type: it.kind, indicator: it.indicator }]);
        }
        return it || { status: "NONE" };
      }
      case "allow": await allowTemporarily(msg.scope === "url" ? urlKey(unwrapRedirect(msg.url)) : allowKey(unwrapRedirect(msg.url))); return { ok: true };
      case "ping": { const s = await getSettings(); return server.serverConfigured(s) ? server.ping(s) : { ok: false, status: 0, error: "not configured" }; }
      case "settings": return getSettings();
      default: return { error: "unknown message" };
    }
  })().then(sendResponse, (e) => sendResponse({ error: String((e && e.message) || e) }));
  return true; // async response
});

// ------------------------------------------------------------------------------------------
// lifecycle
// ------------------------------------------------------------------------------------------
async function ensureAlarms() {
  if (!(await chrome.alarms.get("cleanup"))) chrome.alarms.create("cleanup", { periodInMinutes: 60 });
  if (!(await chrome.alarms.get("poll"))) chrome.alarms.create("poll", { periodInMinutes: 1 });
}

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === "cleanup") cacheCleanup();
  if (a.name === "poll") pollDecisions();
});

chrome.runtime.onInstalled.addListener(async (details) => {
  createMenus();
  await ensureAlarms();
  const { settings } = await chrome.storage.local.get("settings");
  if (!settings) await saveSettings(DEFAULT_SETTINGS);
  if (details.reason === "install") chrome.runtime.openOptionsPage();
  cacheCleanup();
});
chrome.runtime.onStartup.addListener(() => { ensureAlarms(); cacheCleanup(); });
ensureAlarms();
