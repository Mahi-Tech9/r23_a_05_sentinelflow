// Client for the SentinelFlow server (admin decisions + escalations). All calls are best-effort.

const TIMEOUT_MS = 8000;

export function serverConfigured(settings) {
  const s = settings.server || {};
  return !!(s.url && s.token && /^https?:\/\//i.test(s.url));
}

export function serverOrigin(settings) {
  try { return new URL(settings.server.url).origin; } catch { return ""; }
}

async function call(settings, method, path, body, fetchFn = fetch) {
  const base = settings.server.url.replace(/\/+$/, "");
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
  try {
    const res = await fetchFn(base + path, {
      method,
      headers: { Authorization: "Bearer " + settings.server.token, "Content-Type": "application/json", Accept: "application/json" },
      body: body ? JSON.stringify(body) : undefined,
      signal: ctl.signal,
      cache: "no-store",
    });
    let data = null;
    try { data = await res.json(); } catch { /* non-JSON error page */ }
    return { ok: res.ok, status: res.status, data };
  } catch (e) {
    return { ok: false, status: 0, data: null, error: e && e.name === "AbortError" ? "timeout" : "unreachable" };
  } finally { clearTimeout(timer); }
}

export const ping = (s, f) => call(s, "GET", "/api/ext/ping", null, f);
export const check = (s, type, indicator, f) => call(s, "POST", "/api/ext/check", { kind: type, indicator }, f);
export const report = (s, payload, f) => call(s, "POST", "/api/ext/report", payload, f);
export const status = (s, items, f) => call(s, "POST", "/api/ext/status", { items: items.map((x) => ({ kind: x.type, indicator: x.indicator })) }, f);

/** Deep file scan: raw bytes go to YOUR SentinelFlow server only. */
export async function scanFile(settings, bytes, filename, { escalateSuspicious = false, pageUrl = "" } = {}, fetchFn = fetch) {
  const base = settings.server.url.replace(/\/+$/, "");
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 60000);
  try {
    const res = await fetchFn(base + "/api/ext/scan-file", {
      method: "POST",
      headers: { Authorization: "Bearer " + settings.server.token, "Content-Type": "application/octet-stream", "X-Filename": encodeURIComponent(filename || "file"), "X-Escalate-Suspicious": escalateSuspicious ? "1" : "0", "X-Page-Url": encodeURIComponent(pageUrl || ""), Accept: "application/json" },
      body: bytes, signal: ctl.signal, cache: "no-store",
    });
    let data = null;
    try { data = await res.json(); } catch { /* error page */ }
    return { ok: res.ok, status: res.status, data };
  } catch (e) {
    return { ok: false, status: 0, data: null, error: e && e.name === "AbortError" ? "timeout" : "unreachable" };
  } finally { clearTimeout(timer); }
}
