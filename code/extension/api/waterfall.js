// Fallback orchestrator. Walks the configured provider chain and moves to the next provider ONLY when:
//   1. HTTP 429 (rate limit) or 403 (quota/forbidden)
//   2. HTTP 5xx or a timeout (> 8 s)   (network failures are treated the same way)
//   3. the provider's API key is blank in Options
//   4. (toggle) the provider answered "unknown / not found" and `fallbackOnUnknown` is on
// Also moved past (never a verdict): 401 invalid key, and 400-class "can't handle this indicator".
// A valid verdict (clean | suspicious | malicious) stops the chain immediately, so no further quota is spent.

import { PROVIDERS, ProviderError, normalizeResult } from "./providers.js";

export const TIMEOUT_MS = 8000;

const OUTCOME = { rate: "rate_limited", quota: "quota_reached", auth: "invalid_key", server: "server_error", timeout: "timeout", network: "network_error", bad: "bad_request" };

export const STATUS_MESSAGES = {
  exhausted: "All quotas exhausted: every configured provider is rate-limited or unavailable. Try again later.",
  offline: "You appear to be offline, or the threat-intel providers cannot be reached.",
  no_providers: "No API keys configured for this indicator type. Add keys in Options.",
};

/** Providers (in the user's priority order) that can answer this indicator type. */
export function chainFor(type, settings) {
  const orderKey = type === "domain" ? "url" : type;
  const order = settings.order?.[orderKey] || [];
  return order.map((id) => PROVIDERS[id]).filter((p) => p && p.types.includes(type));
}

export async function runWaterfall({ indicator, type, settings, fetchImpl = globalThis.fetch, timeoutMs = TIMEOUT_MS, clock = Date.now }) {
  const attempts = [];
  let unknownHit = null, keyed = 0, networkFailures = 0;

  for (const p of chainFor(type, settings)) {
    const key = (settings.keys?.[p.keyField] || "").trim();
    if (!key) { attempts.push({ provider: p.name, outcome: "skipped_no_key" }); continue; }
    keyed++;
    const t0 = clock();
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    const f = (url, init = {}) => fetchImpl(url, { ...init, signal: ctl.signal, cache: "no-store" });
    try {
      const partial = await p.lookup(indicator, type, key, f);
      const ms = clock() - t0;
      const result = normalizeResult(partial, indicator, type, p.name);
      if (partial.verdict === "unknown") {
        attempts.push({ provider: p.name, outcome: "unknown", ms });
        unknownHit = unknownHit || result;
        if (settings.fallbackOnUnknown) continue;
        return { result, status: "unknown", attempts };
      }
      attempts.push({ provider: p.name, outcome: "verdict", ms });
      return { result, status: "resolved", attempts }; // valid verdict: stop, don't burn the other quotas
    } catch (e) {
      let kind;
      if (e instanceof ProviderError) kind = e.kind;
      else if (ctl.signal.aborted) kind = "timeout";
      else kind = "network";
      if (kind === "network") networkFailures++;
      attempts.push({ provider: p.name, outcome: OUTCOME[kind] || "error", ms: clock() - t0, message: e && e.message });
    } finally { clearTimeout(timer); }
  }

  if (unknownHit) return { result: unknownHit, status: "unknown", attempts };
  const status = keyed === 0 ? "no_providers" : networkFailures === keyed ? "offline" : "exhausted";
  return { result: null, status, attempts };
}
