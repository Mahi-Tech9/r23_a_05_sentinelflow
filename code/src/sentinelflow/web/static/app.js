(function () {
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Mission cards (scan type) switch panels instantly; the links still work without JavaScript.
  var tabs = document.querySelectorAll("[data-tab]");
  tabs.forEach(function (a) {
    a.addEventListener("click", function (e) {
      e.preventDefault();
      var name = a.getAttribute("data-tab");
      tabs.forEach(function (t) { t.classList.toggle("on", t === a); t.setAttribute("aria-selected", t === a ? "true" : "false"); });
      document.querySelectorAll("[data-panel]").forEach(function (p) { p.hidden = p.getAttribute("data-panel") !== name; });
      history.replaceState(null, "", "?tab=" + name);
    });
  });

  // 3D tilt on mission cards.
  if (!reduce) document.querySelectorAll(".mission").forEach(function (m) {
    m.addEventListener("mousemove", function (e) {
      var r = m.getBoundingClientRect(), x = (e.clientX - r.left) / r.width - .5, y = (e.clientY - r.top) / r.height - .5;
      m.style.setProperty("--ry", (x * 10).toFixed(1) + "deg"); m.style.setProperty("--rx", (-y * 10).toFixed(1) + "deg");
    });
    m.addEventListener("mouseleave", function () { m.style.setProperty("--ry", "0deg"); m.style.setProperty("--rx", "0deg"); });
  });

  // Typewriter tagline on the landing page.
  var typed = document.getElementById("typed");
  if (typed) {
    var phrases = (typed.getAttribute("data-phrases") || "").split("|"), pi = 0, ci = 0, del = false;
    if (reduce) { typed.textContent = phrases[0]; }
    else (function tick() {
      var p = phrases[pi];
      ci += del ? -1 : 1; typed.textContent = p.slice(0, ci);
      var wait = del ? 28 : 55;
      if (!del && ci === p.length) { wait = 1700; del = true; } else if (del && ci === 0) { del = false; pi = (pi + 1) % phrases.length; wait = 350; }
      setTimeout(tick, wait);
    })();
  }

  // Count-up numbers.
  document.querySelectorAll("[data-count]").forEach(function (el) {
    var end = parseFloat(el.getAttribute("data-count")), suffix = el.getAttribute("data-suffix") || "", t0 = null;
    if (reduce || isNaN(end)) { el.textContent = (isNaN(end) ? "" : end) + suffix; return; }
    requestAnimationFrame(function step(ts) {
      t0 = t0 || ts; var k = Math.min(1, (ts - t0) / 1100), v = Math.round(end * (1 - Math.pow(1 - k, 3)));
      el.textContent = v + suffix; if (k < 1) requestAnimationFrame(step);
    });
  });

  // Progress widths (set via CSSOM so no inline style attributes are needed).
  document.querySelectorAll("[data-w]").forEach(function (el) { setTimeout(function () { el.style.width = el.getAttribute("data-w") + "%"; }, 60); });
  document.querySelectorAll(".xpfill").forEach(function (el) { el.style.width = "0%"; el.style.transition = "width 1.2s cubic-bezier(.2,.8,.2,1)"; });

  // File drop zone.
  var drop = document.querySelector(".drop"), input = document.querySelector(".drop input[type=file]"), label = document.getElementById("picked");
  if (drop && input) {
    input.addEventListener("change", function () { if (label) label.textContent = input.files.length ? "▣ " + input.files[0].name + " (" + Math.round(input.files[0].size / 1024) + " KB)" : ""; });
    ["dragenter", "dragover"].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add("hot"); }); });
    ["dragleave", "drop"].forEach(function (ev) { drop.addEventListener(ev, function () { drop.classList.remove("hot"); }); });
    drop.addEventListener("drop", function (e) { e.preventDefault(); if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; input.dispatchEvent(new Event("change")); } });
  }

  // Confirm irreversible admin decisions.
  document.querySelectorAll("[data-confirm]").forEach(function (el) {
    el.addEventListener("click", function (e) { if (!window.confirm(el.getAttribute("data-confirm"))) e.preventDefault(); });
  });

  // Scan overlay: a short "agents at work" sequence before the result loads.
  var overlay = document.getElementById("scanner"), msg = document.getElementById("scanText");
  var steps = ["Ingesting subject…", "Intel Agent: querying IOC blocklists…", "Signature Agent: matching detection rules…", "ML Agent: scoring features…", "Verdict Agent: correlating evidence…"];
  document.querySelectorAll("form[data-scan]").forEach(function (f) {
    f.addEventListener("submit", function (e) {
      if (!overlay || f.dataset.sent) return;
      e.preventDefault(); f.dataset.sent = "1";
      overlay.hidden = false; var i = 0; msg.textContent = steps[0];
      var iv = setInterval(function () { i = Math.min(i + 1, steps.length - 1); msg.textContent = steps[i]; }, 380);
      setTimeout(function () { clearInterval(iv); f.submit(); }, reduce ? 0 : 1700);
    });
  });
  // Guard against the back button showing a stuck overlay.
  window.addEventListener("pageshow", function () { if (overlay) overlay.hidden = true; document.querySelectorAll("form[data-sent]").forEach(function (f) { delete f.dataset.sent; }); });
})();
