// Provider adapters. Each adapter performs ONE kind of lookup and returns {verdict, score, detailsUrl};
// normalizeResult() turns that into the unified schema. Errors are thrown as ProviderError.
// `f` is a fetch-compatible function supplied by the waterfall (it enforces the 8 s timeout).

export class ProviderError extends Error {
  constructor(kind, message, status = 0) { super(message); this.name = "ProviderError"; this.kind = kind; this.status = status; }
}
// kind: rate (429) | quota (403) | auth (401) | server (5xx) | timeout | network | bad (other 4xx)

export function httpError(res, name) {
  const s = res.status;
  if (s === 429) return new ProviderError("rate", `${name}: rate limit exceeded (429)`, s);
  if (s === 403) return new ProviderError("quota", `${name}: quota or access limit reached (403)`, s);
  if (s === 401) return new ProviderError("auth", `${name}: API key rejected (401)`, s);
  if (s >= 500) return new ProviderError("server", `${name}: server error (${s})`, s);
  return new ProviderError("bad", `${name}: unexpected response (${s})`, s);
}

export const EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

export function normalizeResult(p, indicator, type, provider, now = Date.now()) {
  return { indicator, type, verdict: p.verdict, score: p.score || "", provider, detailsUrl: p.detailsUrl || "", timestamp: now };
}

const unknown = (score, detailsUrl = "") => ({ verdict: "unknown", score, detailsUrl });
const form = (obj) => new URLSearchParams(obj);
const FORM_HEADERS = { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" };

export function b64url(s) {
  const bytes = new TextEncoder().encode(s);
  let bin = ""; for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ---- VirusTotal v3 ------------------------------------------------------------------------
const virustotal = {
  id: "virustotal", name: "VirusTotal", keyField: "virustotal", types: ["url", "domain", "ip", "hash"],
  async lookup(ind, type, key, f) {
    const id = type === "url" ? b64url(ind) : encodeURIComponent(ind);
    const path = { url: `urls/${id}`, domain: `domains/${id}`, ip: `ip_addresses/${id}`, hash: `files/${id}` }[type];
    const gui = { url: `url/${id}`, domain: `domain/${id}`, ip: `ip-address/${id}`, hash: `file/${id}` }[type];
    const detailsUrl = `https://www.virustotal.com/gui/${gui}`;
    const res = await f(`https://www.virustotal.com/api/v3/${path}`, { headers: { "x-apikey": key, Accept: "application/json" } });
    if (res.status === 404) return unknown("not in VirusTotal", detailsUrl);
    if (!res.ok) throw httpError(res, "VirusTotal");
    const st = (await res.json())?.data?.attributes?.last_analysis_stats;
    if (!st) return unknown("no analysis yet", detailsUrl);
    const mal = st.malicious || 0, sus = st.suspicious || 0;
    const total = mal + sus + (st.harmless || 0) + (st.undetected || 0);
    if (!total) return unknown("no analysis yet", detailsUrl);
    const verdict = mal >= 3 ? "malicious" : mal >= 1 || sus >= 1 ? "suspicious" : "clean";
    return { verdict, score: `${mal + (mal ? 0 : sus)}/${total} engines`, detailsUrl };
  },
  test: (key, f) => f(`https://www.virustotal.com/api/v3/files/${EICAR_SHA256}`, { headers: { "x-apikey": key } }),
};

// ---- URLScan.io (search existing public scans; never submits URLs) ---------------------------
const urlscan = {
  id: "urlscan", name: "URLScan.io", keyField: "urlscan", types: ["url", "domain"],
  async lookup(ind, type, key, f) {
    const esc = ind.replace(/(["\\])/g, "\\$1");
    const q = type === "domain" ? `page.domain:"${esc}"` : `page.url:"${esc}"`;
    const headers = { "API-Key": key, Accept: "application/json" };
    const res = await f(`https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=3`, { headers });
    if (!res.ok) throw httpError(res, "URLScan.io");
    const hit = (await res.json())?.results?.[0];
    if (!hit) return unknown("no public scans found");
    const detailsUrl = `https://urlscan.io/result/${hit._id}/`;
    const r2 = await f(hit.result || `https://urlscan.io/api/v1/result/${hit._id}/`, { headers });
    if (r2.status === 404) return unknown("scan result unavailable", detailsUrl);
    if (!r2.ok) throw httpError(r2, "URLScan.io");
    const v = (await r2.json())?.verdicts?.overall;
    if (!v) return unknown("no verdict", detailsUrl);
    const score = Number(v.score) || 0;
    return { verdict: v.malicious ? "malicious" : score > 0 ? "suspicious" : "clean", score: v.malicious ? `flagged malicious (score ${score})` : `score ${score}/100`, detailsUrl };
  },
  test: (key, f) => f("https://urlscan.io/user/quotas/", { headers: { "API-Key": key } }),
};

// ---- URLhaus (abuse.ch) -------------------------------------------------------------------
const urlhaus = {
  id: "urlhaus", name: "URLhaus", keyField: "abusech", types: ["url", "domain"],
  async lookup(ind, type, key, f) {
    const isUrl = type === "url";
    const res = await f(`https://urlhaus-api.abuse.ch/v1/${isUrl ? "url" : "host"}/`, { method: "POST", headers: { ...FORM_HEADERS, "Auth-Key": key }, body: form(isUrl ? { url: ind } : { host: ind }) });
    if (!res.ok) throw httpError(res, "URLhaus");
    const j = await res.json();
    const qs = j.query_status;
    if (qs === "unauthorized" || qs === "unknown_auth_key") throw new ProviderError("auth", "URLhaus: Auth-Key rejected", 401);
    const detailsUrl = j.urlhaus_reference || `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(ind)}`;
    if (qs !== "ok") return unknown("not listed in URLhaus", detailsUrl);
    if (isUrl) return { verdict: "malicious", score: `${j.threat || "malware"} (${j.url_status || "listed"})`, detailsUrl };
    const urls = Array.isArray(j.urls) ? j.urls : [];
    const n = Number(j.url_count) || urls.length;
    if (!n) return unknown("host not listed", detailsUrl);
    return { verdict: urls.some((u) => u.url_status === "online") ? "malicious" : "suspicious", score: `${n} listed URL${n === 1 ? "" : "s"}`, detailsUrl };
  },
  test: (key, f) => f("https://urlhaus-api.abuse.ch/v1/host/", { method: "POST", headers: { ...FORM_HEADERS, "Auth-Key": key }, body: form({ host: "example.com" }) }),
};

// ---- MalwareBazaar (abuse.ch) -----------------------------------------------------------------
const malwarebazaar = {
  id: "malwarebazaar", name: "MalwareBazaar", keyField: "abusech", types: ["hash"],
  async lookup(ind, _type, key, f) {
    const res = await f("https://mb-api.abuse.ch/api/v1/", { method: "POST", headers: { ...FORM_HEADERS, "Auth-Key": key }, body: form({ query: "get_info", hash: ind }) });
    if (!res.ok) throw httpError(res, "MalwareBazaar");
    const j = await res.json();
    const detailsUrl = `https://bazaar.abuse.ch/sample/${ind}/`;
    if (j.query_status === "unauthorized" || j.query_status === "unknown_auth_key") throw new ProviderError("auth", "MalwareBazaar: Auth-Key rejected", 401);
    if (j.query_status !== "ok" || !Array.isArray(j.data) || !j.data.length) return unknown("hash not in MalwareBazaar", detailsUrl);
    const d = j.data[0];
    return { verdict: "malicious", score: `known malware${d.signature ? ": " + d.signature : ""}`, detailsUrl };
  },
  test: (key, f) => f("https://mb-api.abuse.ch/api/v1/", { method: "POST", headers: { ...FORM_HEADERS, "Auth-Key": key }, body: form({ query: "get_info", hash: EICAR_SHA256 }) }),
};

// ---- OPSWAT MetaDefender Cloud (hash lookup only: nothing is uploaded) ----------------------------
const opswat = {
  id: "opswat", name: "OPSWAT MetaDefender", keyField: "opswat", types: ["hash"],
  async lookup(ind, _type, key, f) {
    const detailsUrl = `https://metadefender.opswat.com/results/file/${ind.toUpperCase()}/hash/overview`;
    const res = await f(`https://api.metadefender.com/v4/hash/${ind}`, { headers: { apikey: key, Accept: "application/json" } });
    if (res.status === 404) return unknown("hash not in MetaDefender", detailsUrl);
    if (!res.ok) throw httpError(res, "OPSWAT MetaDefender");
    const j = await res.json();
    if (Object.values(j || {}).some((v) => v === "Not Found") || !j.scan_results) return unknown("hash not in MetaDefender", detailsUrl);
    const sr = j.scan_results, det = Number(sr.total_detected_avs) || 0, tot = Number(sr.total_avs) || 0, code = sr.scan_all_result_i;
    let verdict = "unknown";
    if (code === 1 || det >= 3) verdict = "malicious";
    else if (code === 2 || det >= 1) verdict = "suspicious";
    else if (code === 0 || (tot > 0 && det === 0)) verdict = "clean";
    return { verdict, score: tot ? `${det}/${tot} engines` : "no engine data", detailsUrl };
  },
  test: (key, f) => f(`https://api.metadefender.com/v4/hash/${EICAR_SHA256}`, { headers: { apikey: key } }),
};

// ---- AbuseIPDB ---------------------------------------------------------------------------
const abuseipdb = {
  id: "abuseipdb", name: "AbuseIPDB", keyField: "abuseipdb", types: ["ip"],
  async lookup(ind, _type, key, f) {
    const res = await f(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ind)}&maxAgeInDays=90`, { headers: { Key: key, Accept: "application/json" } });
    if (!res.ok) throw httpError(res, "AbuseIPDB");
    const d = (await res.json())?.data;
    const detailsUrl = `https://www.abuseipdb.com/check/${encodeURIComponent(ind)}`;
    if (!d) return unknown("no data", detailsUrl);
    const c = Number(d.abuseConfidenceScore) || 0;
    const verdict = d.isWhitelisted ? "clean" : c >= 75 ? "malicious" : c >= 25 ? "suspicious" : "clean";
    return { verdict, score: `${c}% confidence${d.totalReports ? ` · ${d.totalReports} reports` : ""}`, detailsUrl };
  },
  test: (key, f) => f("https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=30", { headers: { Key: key, Accept: "application/json" } }),
};

// ---- AlienVault OTX -----------------------------------------------------------------------
const otx = {
  id: "otx", name: "AlienVault OTX", keyField: "otx", types: ["url", "domain", "ip", "hash"],
  async lookup(ind, type, key, f) {
    const seg = { url: "url", domain: "domain", ip: ind.includes(":") ? "IPv6" : "IPv4", hash: "file" }[type];
    const page = { url: "url", domain: "domain", ip: "ip", hash: "file" }[type];
    const detailsUrl = `https://otx.alienvault.com/indicator/${page}/${encodeURIComponent(ind)}`;
    const res = await f(`https://otx.alienvault.com/api/v1/indicators/${seg}/${encodeURIComponent(ind)}/general`, { headers: { "X-OTX-API-KEY": key, Accept: "application/json" } });
    if (res.status === 404) return unknown("not in OTX", detailsUrl);
    if (!res.ok) throw httpError(res, "AlienVault OTX");
    const j = await res.json();
    if ((j.validation || []).some((v) => /whitelist|alexa|majestic|cisco umbrella/i.test(`${v.source || ""} ${v.name || ""}`))) return { verdict: "clean", score: "whitelisted by OTX", detailsUrl };
    const n = Number(j?.pulse_info?.count) || 0;
    if (n >= 10) return { verdict: "malicious", score: `${n} OTX pulses`, detailsUrl };
    if (n >= 2) return { verdict: "suspicious", score: `${n} OTX pulses`, detailsUrl };
    return unknown(n ? "1 OTX pulse" : "no OTX pulses", detailsUrl);
  },
  test: (key, f) => f("https://otx.alienvault.com/api/v1/user/me", { headers: { "X-OTX-API-KEY": key } }),
};

export const PROVIDERS = { virustotal, urlscan, urlhaus, otx, malwarebazaar, opswat, abuseipdb };

/** Used by the options page: lightweight authenticated call + whatever rate-limit info the API exposes. */
export async function testProvider(id, key, f) {
  const p = PROVIDERS[id];
  const res = await p.test(key, f);
  const h = (n) => res.headers.get(n);
  const info = [];
  const remaining = h("x-ratelimit-remaining") ?? h("x-ratelimit-remaining-day") ?? h("x-ratelimit-remaining-minute");
  const limit = h("x-ratelimit-limit") ?? h("x-ratelimit-limit-day");
  if (remaining != null) info.push(`remaining ${remaining}${limit ? " / " + limit : ""}`);
  if (h("retry-after")) info.push(`retry after ${h("retry-after")}s`);
  if (id === "urlscan" && res.ok) {
    try {
      const day = (await res.json())?.limits?.public?.day;
      if (day) info.push(`public scans today: ${day.used}/${day.limit}`);
    } catch { /* quota JSON optional */ }
  }
  let state = res.ok ? "ok" : res.status === 429 ? "rate_limited" : res.status === 401 ? "invalid_key" : res.status === 403 ? "quota_or_forbidden" : "error";
  if (res.ok && (id === "urlhaus" || id === "malwarebazaar")) {
    try { const qs = (await res.clone().json()).query_status; if (qs === "unauthorized" || qs === "unknown_auth_key") state = "invalid_key"; } catch { /* ignore */ }
  }
  return { id, name: p.name, state, status: res.status, info: info.join(" · ") };
}
