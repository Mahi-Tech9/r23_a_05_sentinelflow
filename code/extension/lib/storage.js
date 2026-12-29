// Settings, 24 h result cache, scan history, pending escalations and temporary allow-list (chrome.storage).

export const PROVIDER_IDS = ["virustotal", "urlscan", "urlhaus", "otx", "malwarebazaar", "opswat", "abuseipdb"];

export const DEFAULT_SETTINGS = {
  keys: { virustotal: "", opswat: "", urlscan: "", abuseipdb: "", otx: "", abusech: "" },
  order: {
    url: ["virustotal", "urlscan", "urlhaus", "otx"],
    hash: ["virustotal", "malwarebazaar", "opswat", "otx"],
    ip: ["abuseipdb", "virustotal", "otx"],
  },
  autoScanDownloads: true,
  cacheTtlHours: 24,
  fallbackOnUnknown: true,
  clickMode: "external",        // off | external | all
  scanNavigations: true,
  granularity: "domain",        // domain (saves quota) | url (exact page)
  stripQuery: true,
  hashRemoteFiles: true,
  scanMailAttachments: true,    // Gmail / webmail: scan attachments and previews as they load
  mailPatterns: null,           // null = built-in patterns (see DEFAULT_MAIL_PATTERNS); editable in Options
  deepScanFiles: true,          // send file contents to YOUR SentinelFlow server for static analysis (never to third parties)
  interstitialFiles: true,      // hold PDFs / images / text files behind a scan page until checked        // fetch document/image/archive links locally to hash them (never uploaded)
  warnOnSuspicious: true,
  notifyClean: true,
  escalateSuspicious: false,
  deleteMalicious: true,
  server: { url: "http://127.0.0.1:8000", token: "" },
};

const HISTORY_MAX = 15;
const CACHE_MAX_ENTRIES = 2000;
const UNKNOWN_TTL_MS = 60 * 60 * 1000;

function merge(base, extra) {
  const out = Array.isArray(base) ? [...base] : { ...base };
  for (const [k, v] of Object.entries(extra || {})) {
    out[k] = v && typeof v === "object" && !Array.isArray(v) && base[k] && typeof base[k] === "object" && !Array.isArray(base[k]) ? merge(base[k], v) : v;
  }
  return out;
}

export async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  const s = merge(DEFAULT_SETTINGS, settings || {});
  for (const t of ["url", "hash", "ip"]) { // make sure every provider appears exactly once in each order
    const seen = new Set(), list = [];
    for (const id of [...s.order[t], ...DEFAULT_SETTINGS.order[t]]) if (!seen.has(id)) { seen.add(id); list.push(id); }
    s.order[t] = list;
  }
  s.cacheTtlHours = Math.min(168, Math.max(1, Number(s.cacheTtlHours) || 24));
  return s;
}

export async function saveSettings(settings) { await chrome.storage.local.set({ settings }); }

// ---- cache ------------------------------------------------------------------------------
export async function cacheGet(key) {
  const k = "c:" + key;
  const got = await chrome.storage.local.get(k);
  const e = got[k];
  if (!e) return null;
  if (e.expires < Date.now()) { chrome.storage.local.remove(k); return null; }
  return e.result;
}

export async function cachePut(key, result, ttlHours) {
  const ttl = result.verdict === "unknown" ? Math.min(UNKNOWN_TTL_MS, ttlHours * 3600e3) : ttlHours * 3600e3;
  await chrome.storage.local.set({ ["c:" + key]: { result, expires: Date.now() + ttl } });
}

export async function cacheDelete(key) { await chrome.storage.local.remove("c:" + key); }

export async function cacheCleanup() {
  const all = await chrome.storage.local.get(null);
  const now = Date.now();
  const live = [];
  const dead = [];
  for (const [k, v] of Object.entries(all)) {
    if (!k.startsWith("c:")) continue;
    (v && v.expires > now ? live : dead).push([k, v]);
  }
  if (live.length > CACHE_MAX_ENTRIES) { // evict the oldest entries beyond the cap
    live.sort((a, b) => a[1].expires - b[1].expires);
    dead.push(...live.slice(0, live.length - CACHE_MAX_ENTRIES));
  }
  if (dead.length) await chrome.storage.local.remove(dead.map(([k]) => k));
  return dead.length;
}

export async function cacheClear() {
  const all = await chrome.storage.local.get(null);
  const keys = Object.keys(all).filter((k) => k.startsWith("c:"));
  if (keys.length) await chrome.storage.local.remove(keys);
  return keys.length;
}

// ---- history (last 15) ------------------------------------------------------------------
export async function getHistory() { return (await chrome.storage.local.get("history")).history || []; }

export async function addHistory(result) {
  const h = await getHistory();
  const entry = { ...result, attempts: undefined, seenAt: Date.now() };
  const next = [entry, ...h.filter((x) => !(x.indicator === entry.indicator && x.type === entry.type))].slice(0, HISTORY_MAX);
  await chrome.storage.local.set({ history: next });
}

export async function updateHistoryEscalation(type, indicator, escalation) {
  const h = await getHistory();
  let changed = false;
  for (const x of h) if (x.type === type && x.indicator === indicator) { x.escalation = escalation; changed = true; }
  if (changed) await chrome.storage.local.set({ history: h });
}

// ---- pending escalations (waiting for an admin decision) ---------------------------------
export async function getPending() { return (await chrome.storage.local.get("pending")).pending || []; }

export async function addPending(item) {
  const p = await getPending();
  if (p.some((x) => x.type === item.type && x.indicator === item.indicator)) return;
  p.push({ ...item, since: Date.now() });
  await chrome.storage.local.set({ pending: p.slice(-200) });
}

export async function removePending(items) {
  const drop = new Set(items.map((x) => x.type + "|" + x.indicator));
  const p = (await getPending()).filter((x) => !drop.has(x.type + "|" + x.indicator));
  await chrome.storage.local.set({ pending: p });
}

// ---- temporary "proceed anyway" allow-list (session storage, auto-expiring) ---------------
const mem = new Map();
const store = () => chrome.storage.session || null;

export async function allowTemporarily(key, ms = 10 * 60 * 1000) {
  const exp = Date.now() + ms;
  mem.set(key, exp);
  if (store()) await store().set({ ["a:" + key]: exp });
}

export async function isAllowed(key) {
  let exp = mem.get(key);
  if (!exp && store()) exp = (await store().get("a:" + key))["a:" + key];
  return !!exp && exp > Date.now();
}

// ---- reported-once tracking (avoid re-escalating the same indicator within the cache window) ----
export async function wasReported(key) {
  const k = "r:" + key;
  const e = (await chrome.storage.local.get(k))[k];
  return !!e && e > Date.now();
}
export async function markReported(key, ttlHours) { await chrome.storage.local.set({ ["r:" + key]: Date.now() + ttlHours * 3600e3 }); }
export async function unmarkReported(key) { await chrome.storage.local.remove("r:" + key); }
