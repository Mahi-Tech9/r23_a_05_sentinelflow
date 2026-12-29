// Shared by two screens: (1) "scanning before opening" for PDFs/photos/text opened in the tab, (2) the block/warning page.
const q = new URLSearchParams(location.search);
const $ = (id) => document.getElementById(id);
const scanMode = q.get("mode") === "scan";
const url = q.get("u") || "";
let phase = scanMode ? "scanning" : "result";
let verdict = q.get("v") || "malicious", type = q.get("t") || "url", indicator = q.get("i") || url;
let esc = q.get("e") || "", provider = q.get("p") || "", score = q.get("s") || "", details = q.get("d") || "", message = q.get("m") || "";
let timer = null;
const send = (m) => chrome.runtime.sendMessage(m);
const safeHttp = (u) => { try { return /^https?:$/.test(new URL(u).protocol) ? u : ""; } catch { return ""; } };
const fileName = () => { try { return decodeURIComponent(new URL(url).pathname.split("/").pop() || url); } catch { return url; } };

function paint() {
  const card = $("card");
  if (phase === "scanning") {
    card.className = "card scanning";
    $("title").textContent = "Scanning before opening…";
    $("lead").textContent = "SentinelFlow is checking the contents of this file for malware, hidden scripts and exploits. It opens automatically if it is clean.";
    $("url").textContent = fileName();
    for (const id of ["provider", "score", "msg"]) $(id).textContent = "";
    $("esc").replaceChildren(); $("esc").hidden = true;
    $("proceed").hidden = $("continue").hidden = $("details").hidden = true;
    return;
  }
  card.className = "card " + (esc === "CLEARED" ? "granted" : verdict);
  $("title").textContent = esc === "CLEARED" ? "Access granted by your SOC lead" : verdict === "malicious" ? (scanMode ? "Malicious file blocked" : "Malicious site blocked") : "Suspicious " + (scanMode ? "file" : "site");
  $("lead").textContent = esc === "CLEARED" ? "The administrator reviewed this case and closed it as a false positive. You may continue." :
    verdict === "malicious" ? "SentinelFlow stopped this from opening because it was flagged as malicious." : "This shows warning signs. Only continue if you trust the source.";
  $("url").textContent = url;
  $("provider").textContent = provider ? "Detected by " + provider : "";
  $("score").textContent = score ? "· " + score : "";
  $("msg").textContent = message;
  const d = safeHttp(details); $("details").hidden = !d; if (d) $("details").href = d;

  const chip = document.createElement("span"); chip.className = "chip";
  if (esc === "PENDING") chip.textContent = "Escalated to the admin portal. Waiting for a decision…";
  else if (esc === "CLEARED") { chip.className = "chip ok"; chip.textContent = "Cleared by the SOC lead"; }
  else if (esc === "CONFIRMED") { chip.className = "chip bad"; chip.textContent = "Confirmed malicious by the SOC lead. Access stays blocked."; }
  else if (esc === "FAILED") { chip.className = "chip bad"; chip.textContent = "Could not reach the admin portal to raise a case."; }
  else if (verdict === "malicious") chip.textContent = "Not connected to the admin portal, so no case was raised.";
  $("esc").replaceChildren(chip); $("esc").hidden = !chip.textContent;
  $("proceed").hidden = verdict !== "suspicious" || esc === "CLEARED";
  $("continue").hidden = esc !== "CLEARED";
}

async function openIt() { await send({ type: "allow", url, scope: scanMode ? "url" : "host" }); location.replace(url); }

async function runScan() {
  const r = await send({ type: "scanTarget", url, source: "navigation" });
  if (!r || r.error || !r.verdict || r.status === "private" || r.verdict === "clean" || r.verdict === "unknown") return openIt(); // fail open on "no verdict"
  verdict = r.verdict; provider = r.provider; score = r.score || ""; details = r.detailsUrl || ""; type = r.type; indicator = r.indicator;
  esc = (r.escalation && r.escalation.status) || ""; message = (r.message || "").slice(0, 400);
  phase = "result"; paint();
  if (esc === "PENDING") timer = setTimeout(poll, 3000);
}

async function poll() {
  if (esc !== "PENDING") return;
  const s = await send({ type: "status", itemType: type, indicator });
  if (s && (s.status === "CLEARED" || s.status === "CONFIRMED")) { esc = s.status; if (s.note) message = "SOC lead note: " + s.note; paint(); return; }
  timer = setTimeout(poll, 4000);
}

$("back").addEventListener("click", () => { if (history.length > 1) history.back(); else window.close(); });
$("proceed").addEventListener("click", openIt);
$("continue").addEventListener("click", openIt);

paint();
if (scanMode) runScan(); else if (esc === "PENDING") timer = setTimeout(poll, 1500);
