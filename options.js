import { getSettings, saveSettings, DEFAULT_SETTINGS, cacheClear } from "../lib/storage.js";
import { PROVIDERS, testProvider } from "../api/providers.js";
import * as server from "../lib/server.js";
import { DEFAULT_MAIL_PATTERNS } from "../lib/indicators.js";

const $ = (id) => document.getElementById(id);
const KEY_FIELDS = ["virustotal", "opswat", "urlscan", "abuseipdb", "otx", "abusech"];
const TOGGLES = ["autoScanDownloads", "deleteMalicious", "notifyClean", "scanNavigations", "warnOnSuspicious", "hashRemoteFiles", "scanMailAttachments", "deepScanFiles", "interstitialFiles", "fallbackOnUnknown", "escalateSuspicious", "stripQuery"];
const timed = (url, init = {}) => fetch(url, { ...init, signal: AbortSignal.timeout(8000), cache: "no-store" });

function setStatus(el, msg, cls) { el.textContent = msg; el.className = "status" + (cls ? " " + cls : ""); }

// ---------------------------------------------------------------- sortable priority lists
function renderList(ul, ids) {
  ul.replaceChildren();
  ids.forEach((id) => {
    const li = document.createElement("li"); li.draggable = true; li.dataset.id = id;
    const grip = document.createElement("span"); grip.className = "grip"; grip.textContent = "⋮⋮";
    const n = document.createElement("span"); n.className = "n";
    const name = document.createElement("span"); name.className = "name"; name.textContent = PROVIDERS[id].name;
    const up = document.createElement("button"); up.type = "button"; up.textContent = "↑"; up.setAttribute("aria-label", "Move up " + PROVIDERS[id].name);
    const dn = document.createElement("button"); dn.type = "button"; dn.textContent = "↓"; dn.setAttribute("aria-label", "Move down " + PROVIDERS[id].name);
    up.addEventListener("click", () => { if (li.previousElementSibling) ul.insertBefore(li, li.previousElementSibling); number(ul); });
    dn.addEventListener("click", () => { if (li.nextElementSibling) ul.insertBefore(li.nextElementSibling, li); number(ul); });
    li.addEventListener("dragstart", (e) => { li.classList.add("drag"); e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", id); });
    li.addEventListener("dragend", () => { li.classList.remove("drag"); ul.querySelectorAll(".over").forEach((x) => x.classList.remove("over")); number(ul); });
    li.addEventListener("dragover", (e) => { e.preventDefault(); const drag = ul.querySelector(".drag"); if (!drag || drag === li) return; li.classList.add("over"); const r = li.getBoundingClientRect(); ul.insertBefore(drag, e.clientY < r.top + r.height / 2 ? li : li.nextSibling); });
    li.addEventListener("dragleave", () => li.classList.remove("over"));
    li.append(grip, n, name, up, dn); ul.append(li);
  });
  number(ul);
}
const number = (ul) => ul.querySelectorAll("li").forEach((li, i) => (li.querySelector(".n").textContent = i + 1));
const readOrder = (ul) => [...ul.querySelectorAll("li")].map((li) => li.dataset.id);

// ---------------------------------------------------------------- load / save
async function load() {
  const s = await getSettings();
  for (const k of KEY_FIELDS) $("k_" + k).value = s.keys[k] || "";
  for (const t of TOGGLES) $(t).checked = !!s[t];
  $("clickMode").value = s.clickMode; $("granularity").value = s.granularity; $("cacheTtlHours").value = s.cacheTtlHours;
  $("serverUrl").value = s.server.url || ""; $("serverToken").value = s.server.token || "";
  document.querySelectorAll("ul.sortable").forEach((ul) => renderList(ul, s.order[ul.dataset.type]));
  $("mailPatterns").value = (s.mailPatterns || DEFAULT_MAIL_PATTERNS).join("\n");
  updateDeepWarn();
}

function collect() {
  const s = JSON.parse(JSON.stringify(DEFAULT_SETTINGS));
  for (const k of KEY_FIELDS) s.keys[k] = $("k_" + k).value.trim();
  for (const t of TOGGLES) s[t] = $(t).checked;
  s.clickMode = $("clickMode").value; s.granularity = $("granularity").value;
  s.cacheTtlHours = Math.min(168, Math.max(1, parseInt($("cacheTtlHours").value, 10) || 24));
  s.server = { url: $("serverUrl").value.trim().replace(/\/+$/, ""), token: $("serverToken").value.trim() };
  document.querySelectorAll("ul.sortable").forEach((ul) => (s.order[ul.dataset.type] = readOrder(ul)));
  const lines = $("mailPatterns").value.split("\n").map((x) => x.trim()).filter(Boolean);
  s.mailPatterns = JSON.stringify(lines) === JSON.stringify(DEFAULT_MAIL_PATTERNS) ? null : lines; // null = follow the built-in defaults
  return s;
}

async function ensureServerPermission(url) {
  let origin;
  try { origin = new URL(url).origin; } catch { return false; }
  if (/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin)) return true; // bundled host permission
  return chrome.permissions.request({ origins: [origin + "/*"] });
}

$("save").addEventListener("click", async () => {
  const s = collect();
  for (const src of s.mailPatterns || []) { try { new RegExp(src); } catch { return setStatus($("saveStatus"), "Invalid regular expression: " + src.slice(0, 60), "bad"); } }
  if (s.server.url) {
    if (!/^https?:\/\//i.test(s.server.url)) return setStatus($("saveStatus"), "Server URL must start with http:// or https://", "bad");
    if (!(await ensureServerPermission(s.server.url))) return setStatus($("saveStatus"), "Permission for the server address was not granted.", "bad");
  }
  await saveSettings(s);
  setStatus($("saveStatus"), "Saved ✓", "ok");
  setTimeout(() => setStatus($("saveStatus"), ""), 2500);
});

// ---------------------------------------------------------------- warn when deep scans would leave this computer
function updateDeepWarn() {
  let remote = false;
  try { const h = new URL($("serverUrl").value.trim()).hostname; remote = !["127.0.0.1", "localhost", "::1", "[::1]"].includes(h); } catch { remote = false; }
  $("deepWarn").hidden = !(remote && $("deepScanFiles").checked);
}
["serverUrl", "deepScanFiles"].forEach((id) => $(id).addEventListener("input", updateDeepWarn));
$("deepScanFiles").addEventListener("change", updateDeepWarn);

// ---------------------------------------------------------------- show/hide secrets
document.querySelectorAll("button.show").forEach((b) => b.addEventListener("click", () => {
  const i = $(b.dataset.for); const hide = i.type === "text"; i.type = hide ? "password" : "text"; b.textContent = hide ? "Show" : "Hide";
}));

// ---------------------------------------------------------------- tests
$("testServer").addEventListener("click", async () => {
  const s = collect();
  setStatus($("serverStatus"), "Testing…");
  if (!s.server.url || !s.server.token) return setStatus($("serverStatus"), "Enter the server URL and token first.", "bad");
  if (!(await ensureServerPermission(s.server.url))) return setStatus($("serverStatus"), "Permission for the server address was not granted.", "bad");
  const r = await server.ping(s);
  if (r.ok) setStatus($("serverStatus"), `Connected as ${r.data.username} (SentinelFlow ${r.data.version})`, "ok");
  else if (r.status === 401) setStatus($("serverStatus"), "Token rejected. Generate a new one in the portal.", "bad");
  else setStatus($("serverStatus"), r.error === "timeout" ? "Timed out." : "Cannot reach the server. Is it running?", "bad");
});

$("testKeys").addEventListener("click", async () => {
  const s = collect(); const ul = $("testResults"); ul.replaceChildren();
  const btn = $("testKeys"); btn.disabled = true;
  const jobs = Object.values(PROVIDERS).filter((p) => (s.keys[p.keyField] || "").trim());
  if (!jobs.length) { const li = document.createElement("li"); li.textContent = "No API keys entered."; ul.append(li); btn.disabled = false; return; }
  await Promise.all(jobs.map(async (p) => {
    const li = document.createElement("li"); li.textContent = `${p.name}: testing…`; ul.append(li);
    let out;
    try { out = await testProvider(p.id, s.keys[p.keyField].trim(), timed); }
    catch (e) { out = { name: p.name, state: "error", status: 0, info: e && e.name === "TimeoutError" ? "timed out" : "network error" }; }
    const label = { ok: "OK", rate_limited: "Rate limited", invalid_key: "Invalid key", quota_or_forbidden: "Quota / forbidden", error: "Error" }[out.state];
    const cls = out.state === "ok" ? "ok" : out.state === "rate_limited" || out.state === "quota_or_forbidden" ? "warn" : "bad";
    li.replaceChildren();
    const name = document.createElement("strong"); name.textContent = p.name;
    const pill = document.createElement("span"); pill.className = "pill " + cls; pill.textContent = `${label}${out.status ? " (" + out.status + ")" : ""}`;
    const info = document.createElement("span"); info.className = "info"; info.textContent = out.info || "";
    li.append(name, pill, info);
  }));
  btn.disabled = false;
});

$("resetMail").addEventListener("click", () => { $("mailPatterns").value = DEFAULT_MAIL_PATTERNS.join("\n"); $("mailStatus").textContent = "Defaults restored. Press Save."; });
$("clearCache").addEventListener("click", async () => { const n = await cacheClear(); $("cacheStatus").textContent = `Removed ${n} cached result${n === 1 ? "" : "s"}.`; });

load();
