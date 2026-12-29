import { getHistory, getPending } from "../lib/storage.js";

const $ = (id) => document.getElementById(id);
const LABEL = { clean: "CLEAN", suspicious: "SUSPICIOUS", malicious: "MALICIOUS", unknown: "UNKNOWN" };
const send = (msg) => chrome.runtime.sendMessage(msg);
let current = null;

function text(el, s) { el.textContent = s == null ? "" : String(s); }

function escalationText(esc) {
  switch (esc && esc.status) {
    case "PENDING": return ["pending", "Escalated to the admin portal · awaiting decision"];
    case "CLEARED": return ["ok", "Cleared by the SOC lead: access granted"];
    case "CONFIRMED": return ["bad", "Confirmed malicious by the SOC lead"];
    case "FAILED": return ["bad", "Could not reach the admin portal to raise a case"];
    default: return null;
  }
}

function renderResult(r) {
  current = r;
  $("result").hidden = false;
  const b = $("badge"); b.className = "badge " + r.verdict; text(b, LABEL[r.verdict]);
  text($("score"), r.score || "");
  text($("indicator"), r.filename ? `${r.filename}  (${r.indicator.slice(0, 16)}…)` : r.indicator);
  text($("provider"), r.provider === "none" ? "No provider answered" : `Answered by ${r.provider}`);
  $("cacheChip").hidden = !r.fromCache;
  const d = $("details"); d.hidden = !r.detailsUrl; if (r.detailsUrl) d.dataset.url = r.detailsUrl;
  $("rescan").hidden = false;
  let msg = r.message || "";
  if (r.status === "exhausted") msg = "All quotas exhausted. Every configured provider is rate-limited or unavailable.";
  else if (r.status === "offline") msg = "You appear to be offline.";
  else if (r.status === "no_providers") msg = r.message || "No API keys configured. Add keys in Options.";
  text($("message"), msg);

  const esc = $("escalation"), e = escalationText(r.escalation);
  esc.hidden = !e;
  if (e) {
    esc.replaceChildren();
    const chip = document.createElement("span"); chip.className = "chip " + e[0]; chip.textContent = e[1]; esc.append(chip);
    if (r.escalation.status === "PENDING") {
      const btn = document.createElement("button"); btn.textContent = "Check now";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        const s = await send({ type: "status", itemType: r.type, indicator: r.indicator });
        if (s && (s.status === "CLEARED" || s.status === "CONFIRMED")) { renderResult(await send({ type: "scan", input: r.indicator })); loadHistory(); }
        else btn.textContent = "Still pending";
        setTimeout(() => (btn.disabled = false), 1500);
      });
      esc.append(btn);
    }
  }

  const box = $("attemptsBox"), ol = $("attempts");
  ol.replaceChildren();
  const names = { skipped_no_key: "skipped (no API key)", unknown: "not found / unknown", verdict: "answered", rate_limited: "rate limited (429)", quota_reached: "quota reached (403)", server_error: "server error", timeout: "timed out (>8 s)", network_error: "network error", invalid_key: "API key rejected", bad_request: "could not handle indicator" };
  for (const a of r.attempts || []) { const li = document.createElement("li"); li.textContent = `${a.provider}: ${names[a.outcome] || a.outcome}${a.ms ? ` (${a.ms} ms)` : ""}`; ol.append(li); }
  box.hidden = !(r.attempts && r.attempts.length);
}

async function loadHistory() {
  const h = await getHistory();
  const ul = $("history"); ul.replaceChildren();
  $("empty").hidden = h.length > 0;
  for (const x of h) {
    const li = document.createElement("li"); li.title = `${x.filename ? x.filename + "\n" : ""}${x.provider}${x.score ? " · " + x.score : ""}`;
    const dot = document.createElement("span"); dot.className = "dot " + x.verdict;
    const t = document.createElement("span"); t.className = "t"; t.textContent = x.filename ? `${x.filename}  ·  ${x.indicator.slice(0, 10)}…` : x.indicator;
    const p = document.createElement("span"); p.className = "p"; p.textContent = x.provider.replace("SentinelFlow ", "SF ");
    li.append(dot, t, p);
    li.addEventListener("click", () => { $("input").value = x.indicator; renderResult({ ...x, fromCache: true }); });
    ul.append(li);
  }
}

async function run(input, force) {
  const buttons = [$("scanTab"), $("manual").querySelector("button")];
  buttons.forEach((b) => (b.disabled = true));
  text($("message"), ""); $("result").hidden = false; $("badge").className = "badge unknown"; text($("badge"), "SCANNING…"); text($("indicator"), input); text($("score"), ""); text($("provider"), "");
  $("escalation").hidden = true; $("attemptsBox").hidden = true; $("cacheChip").hidden = true; $("details").hidden = true;
  try {
    const r = await send({ type: "scan", input, force });
    if (!r || r.error) throw new Error((r && r.error) || "No response from the service worker");
    renderResult(r);
  } catch (e) {
    $("badge").className = "badge unknown"; text($("badge"), "ERROR"); text($("message"), String(e.message || e));
  } finally { buttons.forEach((b) => (b.disabled = false)); loadHistory(); }
}

$("scanTab").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !/^https?:/i.test(tab.url || "")) { $("result").hidden = false; $("badge").className = "badge unknown"; text($("badge"), "N/A"); text($("indicator"), tab && tab.url ? tab.url : ""); text($("message"), "Only http(s) pages can be scanned."); return; }
  $("input").value = tab.url;
  run(tab.url, $("force").checked);
});
$("manual").addEventListener("submit", (e) => { e.preventDefault(); const v = $("input").value.trim(); if (v) run(v, $("force").checked); });
$("rescan").addEventListener("click", () => current && run(current.indicator, true));
$("details").addEventListener("click", (e) => { e.preventDefault(); const u = e.currentTarget.dataset.url; if (u) chrome.tabs.create({ url: u }); });
$("openOptions").addEventListener("click", (e) => { e.preventDefault(); chrome.runtime.openOptionsPage(); });

(async function init() {
  loadHistory();
  const srv = $("srv");
  const r = await send({ type: "ping" });
  if (r && r.ok) {
    const n = (await getPending()).length;
    srv.className = "chip ok"; srv.textContent = `admin portal: ${r.data.username}${n ? ` · ${n} awaiting` : ""}`;
  } else if (r && r.error === "not configured") { srv.className = "chip"; srv.textContent = "admin portal: not connected"; }
  else { srv.className = "chip bad"; srv.textContent = r && r.status === 401 ? "admin portal: token rejected" : "admin portal: unreachable"; }
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && /^https?:/i.test(tab.url || "")) $("input").placeholder = tab.url.slice(0, 60);
})();
