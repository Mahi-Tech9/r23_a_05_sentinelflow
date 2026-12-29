/* Animated backgrounds on <canvas id="fx">.
   net     : quiet particle network (app pages)
   rain    : code rain (error page)
   threats : "threat theater" - looping motion-art explainers of real attacks, with a caption and defence tip */
(function () {
  var cv = document.getElementById("fx");
  if (!cv) return;
  var ctx = cv.getContext("2d"), mode = cv.getAttribute("data-fx") || "net";
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var css = getComputedStyle(document.body);
  var A = (css.getPropertyValue("--accent") || "#22d3ee").trim(), B = (css.getPropertyValue("--accent2") || "#a855f7").trim();
  var RED = "#fb4b6b", GREEN = "#34d399", AMBER = "#fbbf24", INK = "#d6ddff", DIM = "rgba(150,165,225,.55)", PANEL = "rgba(10,15,38,.88)";
  var w, h, dpr, mx = .5, my = .5, parts = [], drops = [];

  function size() {
    dpr = Math.min(window.devicePixelRatio || 1, 2); w = innerWidth; h = innerHeight;
    cv.width = w * dpr; cv.height = h * dpr; cv.style.width = w + "px"; cv.style.height = h + "px";
    var n = Math.round(Math.min(90, w * h / 16000)); parts = [];
    for (var i = 0; i < n; i++) parts.push({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random() - .5) * .4, vy: (Math.random() - .5) * .4, r: 1 + Math.random() * 1.4 });
    drops = []; for (i = 0; i < Math.floor(w / 18); i++) drops.push(Math.random() * h / 18);
  }
  addEventListener("resize", function () { size(); if (reduce) frame(performance.now()); });
  addEventListener("mousemove", function (e) { mx = e.clientX / w; my = e.clientY / h; document.documentElement.style.setProperty("--mx", (mx - .5).toFixed(3)); document.documentElement.style.setProperty("--my", (my - .5).toFixed(3)); });
  size();

  /* ---------- small drawing toolkit ---------- */
  function c01(v) { return Math.max(0, Math.min(1, v)); }
  function seg(p, a, b) { return c01((p - a) / (b - a)); }
  function ease(t) { return t < .5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2; }
  function lerp(a, b, t) { return a + (b - a) * t; }
  function rr(x, y, ww, hh, r) { ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + ww, y, x + ww, y + hh, r); ctx.arcTo(x + ww, y + hh, x, y + hh, r); ctx.arcTo(x, y + hh, x, y, r); ctx.arcTo(x, y, x + ww, y, r); ctx.closePath(); }
  function box(x, y, ww, hh, r, fill, stroke, lw) { rr(x, y, ww, hh, r); if (fill) { ctx.fillStyle = fill; ctx.fill(); } if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = lw || 1.5; ctx.stroke(); } }
  function font(sz, wt) { ctx.font = (wt || 600) + " " + sz + "px ui-monospace,Consolas,Menlo,monospace"; }
  function T(s, x, y, sz, col, al, wt) { font(sz, wt); ctx.fillStyle = col; ctx.textAlign = al || "left"; ctx.textBaseline = "middle"; ctx.fillText(s, x, y); }
  function TW(s, sz) { font(sz); return ctx.measureText(s).width; }
  function circ(x, y, r, fill, stroke, lw) { ctx.beginPath(); ctx.arc(x, y, r, 0, 6.2832); if (fill) { ctx.fillStyle = fill; ctx.fill(); } if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = lw || 1.5; ctx.stroke(); } }
  function line(x1, y1, x2, y2, col, lw, dash) { ctx.beginPath(); ctx.setLineDash(dash || []); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.strokeStyle = col; ctx.lineWidth = lw || 1.5; ctx.stroke(); ctx.setLineDash([]); }
  function lock(x, y, s, col, open) {
    box(x - 9 * s, y - 2 * s, 18 * s, 14 * s, 3 * s, col); ctx.beginPath(); ctx.strokeStyle = col; ctx.lineWidth = 3 * s;
    ctx.arc(x, y - 3 * s, 6 * s, Math.PI, 0); ctx.lineTo(x + 6 * s, open ? y - 9 * s : y - 2 * s); ctx.stroke();
  }
  function hood(x, y, s, label) {
    ctx.beginPath(); ctx.moveTo(x - 18 * s, y + 22 * s); ctx.quadraticCurveTo(x - 20 * s, y - 20 * s, x, y - 22 * s); ctx.quadraticCurveTo(x + 20 * s, y - 20 * s, x + 18 * s, y + 22 * s); ctx.closePath();
    ctx.fillStyle = "#1a1030"; ctx.fill(); ctx.strokeStyle = RED; ctx.lineWidth = 2; ctx.stroke();
    circ(x - 6 * s, y - 2 * s, 2.5 * s, RED); circ(x + 6 * s, y - 2 * s, 2.5 * s, RED); if (label) T(label, x, y + 36 * s, 11, RED, "center");
  }
  function server(x, y, s, col, label) {
    for (var i = 0; i < 3; i++) { box(x - 22 * s, y - 30 * s + i * 20 * s, 44 * s, 16 * s, 3 * s, PANEL, col, 1.5); circ(x + 14 * s, y - 22 * s + i * 20 * s, 2 * s, col); }
    if (label) T(label, x, y + 42 * s, 11, col, "center");
  }
  function laptop(x, y, s, col, label) {
    box(x - 28 * s, y - 20 * s, 56 * s, 36 * s, 4 * s, PANEL, col, 1.5); box(x - 36 * s, y + 18 * s, 72 * s, 5 * s, 2 * s, col);
    if (label) T(label, x, y + 38 * s, 11, col, "center");
  }
  function packet(x, y, col) { box(x - 7, y - 5, 14, 10, 2, col); }
  function cylinder(x, y, ww, hh, col) {
    ctx.beginPath(); ctx.moveTo(x - ww, y - hh); ctx.lineTo(x - ww, y + hh); ctx.ellipse(x, y + hh, ww, 12, 0, Math.PI, 0, true); ctx.lineTo(x + ww, y - hh); ctx.fillStyle = PANEL; ctx.fill(); ctx.strokeStyle = col; ctx.lineWidth = 1.8; ctx.stroke();
    ctx.beginPath(); ctx.ellipse(x, y - hh, ww, 12, 0, 0, 6.2832); ctx.fillStyle = "rgba(30,40,90,.9)"; ctx.fill(); ctx.stroke();
    for (var i = 1; i < 3; i++) { ctx.beginPath(); ctx.ellipse(x, y - hh + i * hh * .66, ww, 12, 0, 0, Math.PI); ctx.strokeStyle = col; ctx.globalAlpha *= .5; ctx.stroke(); ctx.globalAlpha /= .5; }
  }
  function stamp(txt, x, y, col, p) {
    if (p <= 0) return; ctx.save(); ctx.translate(x, y); ctx.rotate(-.2); ctx.scale(1 + (1 - p) * .6, 1 + (1 - p) * .6); ctx.globalAlpha *= p;
    var tw = TW(txt, 15) + 22; box(-tw / 2, -14, tw, 28, 4, null, col, 2.5); T(txt, 0, 1, 15, col, "center", 800); ctx.restore();
  }

  /* ---------- scenes: draw(p 0..1, t ms). Design space ~ 760 x 420, origin at centre ---------- */
  function phishing(p, t) {
    box(-230, -150, 460, 290, 10, PANEL, A); box(-230, -150, 460, 30, 10, "rgba(30,42,90,.95)");
    [RED, AMBER, GREEN].forEach(function (c, i) { circ(-210 + i * 16, -135, 4, c); });
    box(-160, -148, 380, 26, 6, "rgba(4,7,18,.95)", DIM, 1);
    var url = "https://paypa1-secure-login.xyz/verify", n = Math.floor(url.length * seg(p, .05, .38)), s = url.slice(0, n);
    T(s, -150, -135, 12, INK, "left");
    if (n > 10) { var x0 = -150 + TW(url.slice(0, 10), 12), wc = TW("1", 12); box(x0 - 1, -146, wc + 2, 22, 3, "rgba(251,75,107,.35)", RED, 1.5); }
    T("PayPal", 0, -85, 20, INK, "center", 800); T("Sign in to confirm your account", 0, -62, 11, DIM, "center");
    box(-120, -40, 240, 28, 5, "rgba(5,8,20,.9)", DIM, 1); box(-120, 0, 240, 28, 5, "rgba(5,8,20,.9)", DIM, 1);
    T("email", -108, -26, 11, DIM); T("••••••••", -108, 14, 11, DIM);
    var pulse = .55 + .45 * Math.sin(t / 220); box(-120, 42, 240, 32, 6, "rgba(34,211,238," + (.35 + pulse * .4) + ")", A, 1.5); T("Sign in", 0, 58, 13, INK, "center", 800);
    var dive = ease(seg(p, .5, .68)), rise = ease(seg(p, .72, .95)), hy = lerp(-250, 40, dive) - rise * 300 + Math.sin(t / 300) * 3 * (1 - dive);
    var hx = 170; line(hx, -260, hx, hy, DIM, 1.5);
    ctx.beginPath(); ctx.strokeStyle = AMBER; ctx.lineWidth = 3; ctx.moveTo(hx, hy); ctx.lineTo(hx, hy + 14); ctx.arc(hx - 9, hy + 14, 9, 0, Math.PI, false); ctx.lineTo(hx - 15, hy + 6); ctx.stroke();
    var ky = p > .68 ? hy + 36 : 76 + Math.sin(t / 400) * 3; // credential key gets snagged
    ctx.save(); ctx.translate(p > .68 ? hx - 9 : 150, ky); circ(0, 0, 7, null, GREEN, 2.5); line(7, 0, 24, 0, GREEN, 2.5); line(19, 0, 19, 6, GREEN, 2.5); line(24, 0, 24, 6, GREEN, 2.5); ctx.restore();
    if (p > .72) T("credentials stolen", hx - 9, hy + 62, 11, RED, "center");
    stamp("SPOOFED DOMAIN", 80, -110, RED, ease(seg(p, .42, .5)));
  }
  function sqli(p, t) {
    box(-330, -110, 210, 220, 10, PANEL, A); T("ADMIN LOGIN", -225, -88, 12, A, "center", 800);
    box(-310, -68, 170, 26, 5, "rgba(5,8,20,.9)", DIM, 1); T("admin", -300, -55, 11, INK);
    box(-310, -28, 170, 26, 5, "rgba(5,8,20,.9)", DIM, 1);
    var inj = "' OR 1=1 --", n = Math.floor(inj.length * seg(p, .08, .4)); T(inj.slice(0, n) + (p < .45 && Math.floor(t / 300) % 2 ? "|" : ""), -300, -15, 11, RED);
    box(-310, 14, 170, 28, 6, "rgba(34,211,238,.4)", A, 1.5); T("Login", -225, 28, 12, INK, "center", 800);
    T("WHERE user='admin' AND", -225, 62, 10, DIM, "center"); T("pw='' OR 1=1 --'", -225, 78, 10, n > 4 ? RED : DIM, "center");
    var flow = seg(p, .35, .6); for (var i = 0; i < 6; i++) { var f = (flow * 1.4 + i / 6) % 1; if (flow > 0) packet(lerp(-110, 90, f), -4 + Math.sin(f * 6 + i) * 8, RED); }
    cylinder(180, 0, 60, 70, p > .55 ? RED : A); T("users.db", 180, 100, 11, DIM, "center");
    if (p > .55) { var k = seg(p, .55, .95); for (var j = 0; j < 14; j++) { var q = (k * 1.2 + j / 14) % 1; ctx.globalAlpha *= (1 - q); box(180 + q * 160 + (j % 3) * 8, -40 + (j * 17) % 90 + q * 30, 46, 7, 2, j % 2 ? AMBER : RED); ctx.globalAlpha /= (1 - q) || 1; } T("rows leaked: " + Math.floor(k * 10482), 180, -100, 12, RED, "center", 800); }
    stamp("AUTH BYPASS", -120, -105, RED, ease(seg(p, .6, .68)));
  }
  function xss(p, t) {
    box(-260, -150, 310, 290, 10, PANEL, A); box(-260, -150, 310, 28, 10, "rgba(30,42,90,.95)"); T("blog.example/comments", -245, -136, 11, INK);
    T("Great article!", -240, -98, 12, INK); box(-245, -80, 280, 22, 4, "rgba(255,255,255,.05)"); T("Nice one, thanks", -238, -69, 11, DIM);
    box(-245, -46, 280, 62, 6, "rgba(5,8,20,.9)", DIM, 1); T("Leave a comment…", -235, -30, 11, DIM);
    var fall = ease(seg(p, .1, .38)), cy = lerp(-250, -12, fall); if (p < .55) { box(-215, cy - 11, 130, 22, 4, "rgba(251,75,107,.25)", RED, 1.5); T("<script>", -150, cy, 12, RED, "center", 800); }
    box(-245, 30, 280, 28, 6, "rgba(34,211,238,.4)", A, 1.5); T("Post", -105, 44, 12, INK, "center", 800);
    if (p > .45) { var pop = ease(seg(p, .45, .55)); ctx.save(); ctx.translate(-105, -20); ctx.scale(pop, pop); box(-70, -28, 140, 56, 8, "rgba(20,12,40,.97)", AMBER, 2); T("alert('XSS')", 0, -8, 12, AMBER, "center", 800); box(-22, 4, 44, 18, 4, AMBER); T("OK", 0, 13, 10, "#111", "center", 800); ctx.restore(); }
    hood(215, 0, 1.1, "evil.tk");
    for (var i = 0; i < 4; i++) { var q = seg(p, .56 + i * .08, .84 + i * .08); if (q > 0 && q < 1) { var x = lerp(-60, 195, q), y = lerp(-20, 0, q) - Math.sin(q * 3.14) * 70; circ(x, y, 7, AMBER); T("c", x, y, 8, "#111", "center", 800); } }
    stamp("SESSION HIJACK", 60, -120, RED, ease(seg(p, .72, .8)));
  }
  function ransom(p, t) {
    var cnt = Math.floor(15 * seg(p, .12, .8)), i, c, r, x, y;
    for (i = 0; i < 15; i++) {
      c = i % 5; r = Math.floor(i / 5); x = -210 + c * 84; y = -110 + r * 80; var enc = i < cnt;
      box(x, y, 52, 62, 5, enc ? "rgba(251,75,107,.2)" : PANEL, enc ? RED : A, 1.8);
      for (var l = 0; l < 3; l++) line(x + 9, y + 16 + l * 10, x + 43, y + 16 + l * 10, enc ? RED : DIM, 1.5);
      if (enc) lock(x + 26, y + 38, .9, RED, false);
    }
    var left = 172800 - Math.floor(seg(p, 0, 1) * 4000), hh = Math.floor(left / 3600) % 100, mm = Math.floor(left / 60) % 60, ss = left % 60;
    function z(v) { return (v < 10 ? "0" : "") + v; }
    box(-210, 130, 420, 40, 6, "rgba(40,8,20,.9)", RED, 1.5); T("PAY IN  " + z(hh) + ":" + z(mm) + ":" + z(ss), -190, 150, 16, RED, "left", 800);
    if (p > .78 && Math.floor(t / 250) % 2) T("FILES ENCRYPTED", 200, 150, 12, AMBER, "right", 800);
    stamp(cnt >= 15 ? "ALL FILES LOCKED" : cnt + " / 15 ENCRYPTED", 250, -120, RED, ease(seg(p, .15, .22)));
  }
  function mitm(p, t) {
    var phase2 = p > .45; laptop(-260, -20, 1, A, "YOU"); server(260, -20, 1, GREEN, "BANK");
    line(-224, -20, 224, -20, phase2 ? "rgba(251,75,107,.3)" : GREEN, 1.8, [6, 6]);
    if (!phase2) { for (var i = 0; i < 5; i++) { var f = ((t / 2400) + i / 5) % 1; packet(lerp(-220, 220, f), -20, GREEN); } lock(0, -50, 1.2, GREEN, false); T("TLS: encrypted", 0, -74, 12, GREEN, "center", 800); }
    else {
      var k = ease(seg(p, .45, .55)); ctx.globalAlpha *= k; hood(0, 90, 1.2, "attacker"); line(-224, -10, -20, 78, RED, 1.8, [5, 5]); line(20, 78, 224, -10, RED, 1.8, [5, 5]); ctx.globalAlpha /= (k || 1);
      for (var j = 0; j < 5; j++) { var g = ((t / 2400) + j / 5) % 1, px, py; if (g < .5) { px = lerp(-220, 0, g * 2); py = lerp(-10, 78, g * 2); } else { px = lerp(0, 220, (g - .5) * 2); py = lerp(78, -10, (g - .5) * 2); } packet(px, py, g < .5 ? AMBER : RED); }
      var lines = ["user=asha", "pw=hunter2", "card=4111…"], reveal = seg(p, .6, .9); for (var m = 0; m < 3; m++) if (reveal > m / 3) T(lines[m], 60, 62 + m * 16, 11, RED, "left");
      stamp("INTERCEPTED", -150, -90, RED, ease(seg(p, .55, .63)));
    }
  }
  function ddos(p, t) {
    var active = 6 + Math.floor(34 * seg(p, 0, .7)), load = seg(p, .05, .8), i;
    for (i = 0; i < 40; i++) {
      var ang = i / 40 * 6.2832 + .3, rad = 175 + (i % 3) * 38, bx = Math.cos(ang) * rad * 1.35, by = Math.sin(ang) * rad * .8; circ(bx, by, 4, i < active ? RED : DIM);
      if (i < active) { var f = ((t / 900) + i * .137) % 1; circ(lerp(bx, 0, f), lerp(by, 0, f), 2.2, RED); }
    }
    var shake = load > .7 ? Math.sin(t / 30) * 2 : 0; ctx.save(); ctx.translate(shake, 0); server(0, 0, 1.4, load > .7 ? RED : A); ctx.restore();
    circ(0, 0, 60 + (t / 12 % 40), null, load > .6 ? "rgba(251,75,107,.35)" : "rgba(34,211,238,.25)", 2);
    box(-110, 112, 220, 12, 6, "rgba(255,255,255,.08)"); box(-110, 112, 220 * load, 12, 6, load > .6 ? RED : AMBER); T("SERVER LOAD " + Math.floor(load * 100) + "%", 0, 140, 12, INK, "center", 800);
    if (p > .78) stamp("503 UNAVAILABLE", 0, -110, RED, ease(seg(p, .78, .86)));
  }
  function brute(p, t) {
    var words = ["123456", "password", "qwerty", "letmein", "admin123", "welcome1", "iloveyou", "Summer24", "abc123", "P@ssw0rd", "monkey", "dragon", "111111", "sunshine", "trustno1", "login"], i;
    box(-300, -130, 220, 260, 8, PANEL, A); T("CANDIDATES", -190, -112, 11, A, "center", 800);
    var speed = 8 + 60 * seg(p, 0, .8), off = (t / 1000) * speed;
    ctx.save(); rr(-300, -100, 220, 230, 8); ctx.clip();
    for (i = -1; i < 14; i++) { var idx = Math.floor(off) + i, yy = -88 + i * 19 - (off % 1) * 19; T(words[((idx % 16) + 16) % 16] + (idx % 5 === 0 ? "!" : ""), -285, yy, 12, idx % 2 ? DIM : INK, "left"); }
    ctx.restore();
    var cracked = p > .82, sk = cracked ? 0 : Math.sin(t / 45) * (3 * seg(p, .1, .8));
    ctx.save(); ctx.translate(40 + sk, 0); lock(0, 0, 4, cracked ? GREEN : RED, cracked); ctx.restore();
    T("attempts: " + Math.floor(seg(p, 0, .82) * 48210).toLocaleString(), 40, 90, 13, INK, "center", 800);
    if (cracked) { T("✔ weak password cracked", 40, 115, 13, GREEN, "center", 800); stamp("ACCESS GRANTED", 140, -100, RED, ease(seg(p, .82, .9))); } else T("trying…", 40, 115, 12, DIM, "center");
    for (i = 0; i < 5; i++) { var f = ((t / 700) + i / 5) % 1; packet(lerp(-76, 0, f), 0, RED); }
  }

  var SCENES = [
    { fn: phishing, tag: "T1566 · PHISHING", title: "A look-alike domain steals the login", tip: "Defence: read the whole domain (paypa1 is not paypal), distrust urgency, and use a password manager that only fills on the real site." },
    { fn: sqli, tag: "CWE-89 · SQL INJECTION", title: "Quotes in a form rewrite the database query", tip: "Defence: parameterised queries, input validation, least-privilege DB accounts. Our Signature Agent flags payloads like this." },
    { fn: xss, tag: "CWE-79 · CROSS-SITE SCRIPTING", title: "A planted <script> runs in every visitor's browser", tip: "Defence: escape output, set a strict Content-Security-Policy, mark session cookies HttpOnly." },
    { fn: ransom, tag: "T1486 · RANSOMWARE", title: "Files encrypted, a countdown demanded", tip: "Defence: offline backups, patching, blocking macros and double-extension attachments such as invoice.pdf.exe." },
    { fn: mitm, tag: "T1557 · ADVERSARY-IN-THE-MIDDLE", title: "Someone sits between you and the bank", tip: "Defence: always HTTPS, never ignore certificate warnings, avoid unknown public Wi-Fi without a VPN." },
    { fn: ddos, tag: "T1498 · DENIAL OF SERVICE", title: "A botnet floods one server until it falls", tip: "Defence: rate limiting, CDN/scrubbing services, autoscaling and an incident runbook." },
    { fn: brute, tag: "T1110 · BRUTE FORCE", title: "Weak passwords fall to guessing in seconds", tip: "Defence: long passphrases, multi-factor authentication, lockouts and breach-password checks." }
  ];
  var DUR = 10500, FADE = 800, cur = 0, started = performance.now(), cap = document.getElementById("threatcap"), dots = [];
  var capTag, capTitle, capTip, capBar;
  if (mode === "threats" && cap) {
    capTag = cap.querySelector(".tc-tag"); capTitle = cap.querySelector(".tc-title"); capTip = cap.querySelector(".tc-tip"); capBar = cap.querySelector(".tc-bar i");
    var dotBox = cap.querySelector(".tc-dots");
    SCENES.forEach(function (s, i) {
      var b = document.createElement("button"); b.type = "button"; b.setAttribute("aria-label", "Show: " + s.tag); b.addEventListener("click", function () { go(i); }); dotBox.appendChild(b); dots.push(b);
    });
    cap.querySelector(".tc-next").addEventListener("click", function () { go((cur + 1) % SCENES.length); });
  }
  function setCaption() {
    if (!capTag) return; var s = SCENES[cur]; capTag.textContent = s.tag; capTitle.textContent = s.title; capTip.textContent = s.tip;
    dots.forEach(function (d, i) { d.classList.toggle("on", i === cur); });
  }
  function go(i) { cur = i; started = performance.now(); setCaption(); if (reduce) frame(started + DUR * .8); }
  setCaption();

  /* ---------- modes ---------- */
  function net() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, w, h); var link = 140, i, j;
    for (i = 0; i < parts.length; i++) {
      var p = parts[i]; p.x += p.vx; p.y += p.vy; if (p.x < 0 || p.x > w) p.vx *= -1; if (p.y < 0 || p.y > h) p.vy *= -1;
      circ(p.x, p.y, p.r, A); ctx.globalAlpha = .8;
      for (j = i + 1; j < parts.length; j++) { var q = parts[j], dx = p.x - q.x, dy = p.y - q.y, d = Math.sqrt(dx * dx + dy * dy); if (d < link) { ctx.globalAlpha = (1 - d / link) * .3; line(p.x, p.y, q.x, q.y, i % 3 ? A : B, .8); } }
      ctx.globalAlpha = 1;
    }
  }
  function rain() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.fillStyle = "rgba(7,10,20,.12)"; ctx.fillRect(0, 0, w, h); font(14, 400);
    for (var i = 0; i < drops.length; i++) { ctx.fillStyle = i % 5 ? A : B; ctx.globalAlpha = .7; ctx.textAlign = "left"; ctx.fillText(String.fromCharCode(0x30A0 + Math.random() * 60 | 0), i * 18, drops[i] * 18); if (drops[i] * 18 > h && Math.random() > .975) drops[i] = 0; drops[i] += .6; }
    ctx.globalAlpha = 1;
  }
  var alpha = parseFloat(cv.getAttribute("data-alpha") || ".6");
  function threats(now) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, w, h);
    // drifting analyst grid + soft hex dots for depth
    var gs = 56, ox = (now / 60) % gs, oy = (now / 90) % gs; ctx.strokeStyle = "rgba(120,140,255,.07)"; ctx.lineWidth = 1; ctx.beginPath();
    for (var x = -gs + ox; x < w; x += gs) { ctx.moveTo(x, 0); ctx.lineTo(x, h); } for (var y = -gs + oy; y < h; y += gs) { ctx.moveTo(0, y); ctx.lineTo(w, y); } ctx.stroke();
    var el = now - started;
    if (!reduce && el > DUR) { cur = (cur + 1) % SCENES.length; started = now; el = 0; setCaption(); }
    var p = c01(el / DUR), fade = Math.min(1, el / FADE, (DUR - el) / FADE), k = Math.max(.5, Math.min(1.25, Math.min(w / 800, h / 560)));
    ctx.save(); ctx.globalAlpha = alpha * (reduce ? 1 : Math.max(0, fade)); ctx.translate(w / 2 - (mx - .5) * 36, h / 2 + 10 - (my - .5) * 24); ctx.scale(k, k);
    SCENES[cur].fn(p, now); ctx.restore(); ctx.globalAlpha = 1;
    // analyst reticle follows the cursor
    if (!reduce && mx !== .5) { var rx = mx * w, ry = my * h; ctx.strokeStyle = A; ctx.globalAlpha = .45; ctx.lineWidth = 1.2; ctx.beginPath(); ctx.arc(rx, ry, 16 + Math.sin(now / 250) * 2, 0, 6.2832); ctx.moveTo(rx - 24, ry); ctx.lineTo(rx - 10, ry); ctx.moveTo(rx + 10, ry); ctx.lineTo(rx + 24, ry); ctx.moveTo(rx, ry - 24); ctx.lineTo(rx, ry - 10); ctx.moveTo(rx, ry + 10); ctx.lineTo(rx, ry + 24); ctx.stroke(); ctx.globalAlpha = 1; }
    if (capBar) capBar.style.width = (p * 100).toFixed(1) + "%";
  }
  var draw = mode === "threats" ? threats : mode === "rain" ? rain : net, raf;
  function frame(now) { draw(now); }
  function loop(now) { frame(now); raf = requestAnimationFrame(loop); }
  cv.__scenes = SCENES; cv.__draw = function (i, p, t) { ctx.setTransform(1, 0, 0, 1, 0, 0); SCENES[i].fn(p, t); };
  if (reduce) { started = performance.now() - DUR * .8; frame(performance.now()); }
  else { raf = requestAnimationFrame(loop); document.addEventListener("visibilitychange", function () { if (document.hidden) cancelAnimationFrame(raf); else { raf = requestAnimationFrame(loop); } }); }
})();
