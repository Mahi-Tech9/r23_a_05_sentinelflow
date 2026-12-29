// SentinelFlow content script: intercepts link clicks, asks the service worker for a verdict, then lets you through,
// warns you, or blocks the click. Malicious items are escalated to the admin portal by the service worker.
(() => {
  if (window.__sentinelflowInjected) return;
  window.__sentinelflowInjected = true;

  const FILE_RE = /\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|pptm|rtf|odt|ods|odp|csv|hta|png|jpe?g|gif|bmp|webp|svg|ico|tiff?|zip|rar|7z|gz|tgz|tar|bz2|xz|iso|img|cab|exe|msi|dll|scr|com|bat|cmd|ps1|vbs|vbe|wsf|jar|apk|dmg|pkg|deb|rpm|sh|lnk)$/i;
  const SCAN_TIMEOUT_MS = 20000;
  let settings = null;
  const bypass = new WeakSet();

  const alive = () => { try { return !!(chrome.runtime && chrome.runtime.id); } catch { return false; } };
  function ask(msg, ms) {
    return new Promise((resolve) => {
      let done = false;
      const finish = (v) => { if (!done) { done = true; clearTimeout(t); resolve(v); } };
      const t = setTimeout(() => finish(null), ms);
      try { chrome.runtime.sendMessage(msg).then(finish, () => finish(null)); } catch { finish(null); }
    });
  }
  const loadSettings = () => { if (alive()) ask({ type: "settings" }, 5000).then((s) => { if (s && !s.error) settings = s; }); };
  loadSettings();
  try { chrome.storage.onChanged.addListener(loadSettings); } catch { /* extension reloaded */ }

  // ---------------------------------------------------------------- overlay (shadow DOM, CSP-safe styles)
  const CSS = `
  :host{all:initial}
  .wrap{position:fixed;inset:0;z-index:2147483647;display:flex;align-items:center;justify-content:center;background:rgba(5,7,16,.72);backdrop-filter:blur(3px);font:14px/1.5 system-ui,Segoe UI,sans-serif;color:#e8ecff}
  .card{width:min(440px,92vw);background:#0d1226;border:1px solid #2a3360;border-top:4px solid var(--c,#22d3ee);border-radius:10px;padding:20px 22px;box-shadow:0 20px 60px rgba(0,0,0,.6)}
  .card.clean{--c:#16a34a}.card.suspicious{--c:#d97706}.card.malicious{--c:#dc2626}.card.unknown{--c:#6b7280}
  h2{margin:0 0 6px;font-size:18px;display:flex;align-items:center;gap:8px}
  .mono{font:12px ui-monospace,Consolas,monospace;word-break:break-all;color:#9fb0ff;margin:6px 0 10px}
  .muted{color:#8f9ac8;font-size:12.5px}.row{display:flex;gap:10px;justify-content:flex-end;margin-top:16px;flex-wrap:wrap}
  button{font:600 13px system-ui;padding:8px 14px;border-radius:6px;border:1px solid #3a4580;background:#151c3d;color:#e8ecff;cursor:pointer}
  button.primary{background:var(--c,#22d3ee);border-color:transparent;color:#06101a}button:hover{filter:brightness(1.15)}
  .spin{width:18px;height:18px;border:3px solid #2a3360;border-top-color:#22d3ee;border-radius:50%;animation:s .8s linear infinite}@keyframes s{to{transform:rotate(360deg)}}
  .chip{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11.5px;font-weight:700;background:#1c2550;margin-right:6px}
  .chip.pending{background:#1f2a5e;color:#9fb0ff}.chip.ok{background:#12331f;color:#4ade80}.chip.bad{background:#3b1517;color:#f87171}`;

  let host = null, root = null;
  function mount() {
    unmount();
    host = document.createElement("div");
    host.id = "sentinelflow-overlay";
    root = host.attachShadow({ mode: "closed" });
    try { const sh = new CSSStyleSheet(); sh.replaceSync(CSS); root.adoptedStyleSheets = [sh]; }
    catch { const st = document.createElement("style"); st.textContent = CSS; root.appendChild(st); }
    document.documentElement.appendChild(host);
  }
  function unmount() { if (host) { host.remove(); host = root = null; } }
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  function card(kind) {
    mount();
    const wrap = el("div", "wrap"), c = el("div", "card " + kind);
    wrap.appendChild(c); root.appendChild(wrap);
    wrap.addEventListener("keydown", (e) => { if (e.key === "Escape") unmount(); });
    return c;
  }
  const btn = (label, fn, primary) => { const b = el("button", primary ? "primary" : "", label); b.addEventListener("click", fn); return b; };
  const shortUrl = (u) => (u.length > 90 ? u.slice(0, 87) + "…" : u);

  function showScanning(href) {
    const c = card("");
    const h = el("h2"); h.append(el("span", "spin"), el("span", "", "Scanning link…"));
    c.append(h, el("div", "mono", shortUrl(href)), el("div", "muted", "Checking threat intelligence before you continue."));
    const row = el("div", "row"); row.append(btn("Cancel", () => { cancelled = true; unmount(); })); c.append(row);
  }
  let cancelled = false;

  const isFileHref = (href) => { try { return FILE_RE.test(new URL(href).pathname); } catch { return false; } };
  const allowFor = (href) => ask({ type: "allow", url: href, scope: isFileHref(href) ? "url" : "host" }, 3000);

  function proceed(a, href) {
    unmount();
    bypass.add(a);
    try { a.click(); } catch { location.assign(href); }
    setTimeout(() => bypass.delete(a), 1500);
  }

  function escalationLine(r) {
    const st = r.escalation && r.escalation.status;
    if (st === "PENDING") return ["pending", "Escalated to your SOC lead (admin portal). Waiting for a decision…"];
    if (st === "CLEARED") return ["ok", "Cleared by the SOC lead."];
    if (st === "CONFIRMED") return ["bad", "Confirmed malicious by the SOC lead."];
    if (st === "FAILED") return ["bad", "Could not reach the admin portal to raise a case."];
    return ["", "Not connected to the SentinelFlow admin portal, so no case was raised."];
  }

  function showResult(a, href, r) {
    if (cancelled) return;
    const v = r.verdict;
    const c = card(v);
    const icon = { clean: "✓", suspicious: "⚠", malicious: "⛔", unknown: "?" }[v];
    const title = { clean: "Clean", suspicious: "Suspicious link", malicious: "Malicious link blocked", unknown: "No verdict" }[v];
    c.append(el("h2", "", `${icon} ${title}`), el("div", "mono", shortUrl(href)));
    c.append(el("div", "muted", `${r.provider}${r.score ? " · " + r.score : ""}${r.fromCache ? " · cached" : ""}`));
    if (r.message && v !== "clean") c.append(el("div", "muted", r.message));
    if (v === "clean" || v === "unknown") {
      c.append(el("div", "muted", v === "clean" ? "Opening…" : "No provider could rate this link. Opening anyway."));
      setTimeout(async () => { if (!cancelled && host) { if (isFileHref(href)) await allowFor(href); proceed(a, href); } }, v === "clean" ? 500 : 1400);
      return;
    }
    const row = el("div", "row");
    if (v === "suspicious") {
      c.append(el("div", "muted", "This link shows warning signs. Only continue if you trust the source."));
      row.append(btn("Go back", unmount), btn("Proceed anyway", async () => { await allowFor(href); proceed(a, href); }, true));
      c.append(row); return;
    }
    // malicious: blocked until an admin grants access
    const [cls, text] = escalationLine(r);
    const line = el("div", "", ""); const chip = el("span", "chip " + cls, text); line.append(chip); c.append(line);
    row.append(btn("Close", unmount)); c.append(row);
    if (r.escalation && r.escalation.status === "PENDING") pollForDecision(a, href, r, chip, row);
  }

  function pollForDecision(a, href, r, chip, row) {
    let stop = false;
    const tick = async () => {
      if (stop || !host) return;
      const s = await ask({ type: "status", itemType: r.type, indicator: r.indicator }, 8000);
      if (s && s.status === "CLEARED") {
        chip.className = "chip ok"; chip.textContent = "Access granted by the SOC lead.";
        await allowFor(href);
        row.prepend(btn("Continue", () => { stop = true; proceed(a, href); }, true));
        return;
      }
      if (s && s.status === "CONFIRMED") { chip.className = "chip bad"; chip.textContent = "Confirmed malicious by the SOC lead. Access stays blocked."; return; }
      setTimeout(tick, 4000);
    };
    setTimeout(tick, 4000);
  }

  // ---------------------------------------------------------------- webmail: result of an attachment/preview scan
  let toastHost = null;
  function toast(text, kind) {
    if (toastHost) toastHost.remove();
    toastHost = document.createElement("div");
    const r = toastHost.attachShadow({ mode: "closed" });
    const css = `.t{position:fixed;right:18px;bottom:18px;z-index:2147483647;max-width:360px;padding:10px 14px;border-radius:8px;background:#0d1226;color:#e8ecff;border:1px solid #2a3360;border-left:4px solid var(--c);font:13px/1.4 system-ui,Segoe UI,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.4)}.clean{--c:#16a34a}.unknown{--c:#6b7280}`;
    try { const sh = new CSSStyleSheet(); sh.replaceSync(css); r.adoptedStyleSheets = [sh]; } catch { const st = document.createElement("style"); st.textContent = css; r.appendChild(st); }
    const t = el("div", "t " + kind, text); r.appendChild(t);
    document.documentElement.appendChild(toastHost);
    const h = toastHost; setTimeout(() => { if (toastHost === h) { h.remove(); toastHost = null; } }, 4500);
  }

  function showMail(name, r) {
    if (!r || !r.verdict) return;
    const short = name.length > 50 ? name.slice(0, 47) + "…" : name;
    if (r.verdict === "clean") return toast(`✓ Attachment scanned: clean (${short})`, "clean");
    if (r.verdict === "unknown") return toast(`? Attachment ${short}: no verdict (${r.provider})`, "unknown");
    const c = card(r.verdict);
    const bad = r.verdict === "malicious";
    c.append(el("h2", "", bad ? "⛔ Malicious attachment" : "⚠ Suspicious attachment"));
    c.append(el("div", "mono", name));
    c.append(el("div", "muted", `${r.provider}${r.score ? " · " + r.score : ""}${r.fromCache ? " · cached" : ""}`));
    if (r.message) c.append(el("div", "muted", r.message));
    c.append(el("div", "muted", bad ? "Do not open, preview or download it. Close this notice, then delete the email." : "Be careful: only open it if you trust the sender."));
    const [cls, text] = bad ? escalationLine(r) : ["", ""];
    let chip = null;
    if (bad) { const line = el("div", ""); chip = el("span", "chip " + cls, text); line.append(chip); c.append(line); }
    const row = el("div", "row"); row.append(btn("Close", unmount)); c.append(row);
    if (bad && r.escalation && r.escalation.status === "PENDING") pollMail(r, chip);
  }

  function pollMail(r, chip) {
    const tick = async () => {
      if (!host) return;
      const s = await ask({ type: "status", itemType: r.type, indicator: r.indicator }, 8000);
      if (s && s.status === "CLEARED") { chip.className = "chip ok"; chip.textContent = "Cleared by the SOC lead: this attachment is OK to open."; return; }
      if (s && s.status === "CONFIRMED") { chip.className = "chip bad"; chip.textContent = "Confirmed malicious by the SOC lead. Delete the email."; return; }
      setTimeout(tick, 4000);
    };
    setTimeout(tick, 4000);
  }

  try { chrome.runtime.onMessage.addListener((msg) => { if (msg && msg.type === "mailResult") showMail(msg.name || "attachment", msg.result); }); } catch { /* extension reloaded */ }

  // ---------------------------------------------------------------- click interception
  async function guard(a, href) {
    cancelled = false;
    showScanning(href);
    const r = await ask({ type: "scanTarget", url: href, source: "click", pageUrl: location.href }, SCAN_TIMEOUT_MS);
    if (cancelled) return;
    if (!r || r.error || !r.verdict) { unmount(); proceed(a, href); return; } // fail open: the navigation guard still protects
    if (r.status === "private") { unmount(); if (isFileHref(href)) await allowFor(href); proceed(a, href); return; }
    showResult(a, href, r);
  }

  document.addEventListener("click", (e) => {
    if (!alive() || !settings || settings.clickMode === "off") return;
    if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return; // new-tab clicks are caught by the navigation guard
    const a = e.target && e.target.closest ? e.target.closest("a[href], area[href]") : null;
    if (!a || bypass.has(a) || a.hasAttribute("download")) return;
    let u;
    try { u = new URL(a.href, location.href); } catch { return; }
    if (u.protocol !== "http:" && u.protocol !== "https:") return;
    if (u.origin === location.origin && u.pathname === location.pathname && u.search === location.search) return; // same-page anchor
    const isFile = FILE_RE.test(u.pathname);
    if (settings.clickMode === "external" && u.origin === location.origin && !isFile) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    guard(a, u.href);
  }, true);
})();
