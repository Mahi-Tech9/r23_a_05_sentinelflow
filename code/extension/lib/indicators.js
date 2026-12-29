// Indicator parsing and normalisation. Pure functions (no chrome.* APIs) so they are unit-testable in Node.

const SHA256_RE = /^[a-f0-9]{64}$/i;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;

export const FILE_EXT_GROUPS = {
  document: ["pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "rtf", "odt", "ods", "odp", "csv", "txt", "hta"],
  image: ["png", "jpg", "jpeg", "gif", "bmp", "webp", "svg", "ico", "tif", "tiff", "heic"],
  archive: ["zip", "rar", "7z", "gz", "tgz", "tar", "bz2", "xz", "iso", "img", "cab"],
  program: ["exe", "msi", "dll", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "wsf", "jar", "apk", "dmg", "pkg", "deb", "rpm", "sh", "lnk", "appimage"],
};
const EXT_TO_GROUP = new Map(Object.entries(FILE_EXT_GROUPS).flatMap(([g, list]) => list.map((e) => [e, g])));

export function isIPv4(s) { return IPV4_RE.test(s); }
export function isIPv6(s) {
  if (!s.includes(":") || /[^0-9a-f:.]/i.test(s)) return false;
  try { new URL(`http://[${s}]/`); return true; } catch { return false; }
}
export function isSha256(s) { return SHA256_RE.test(s); }

/** Return {type, indicator} for a user-supplied string, or null if it is not a supported indicator. */
export function classify(input) {
  if (typeof input !== "string") return null;
  const s = input.trim();
  if (!s || s.length > 2048 || /\s/.test(s)) return null;
  if (isSha256(s)) return { type: "hash", indicator: s.toLowerCase() };
  if (isIPv4(s)) return { type: "ip", indicator: s };
  const v6 = s.replace(/^\[|\]$/g, "");
  if (isIPv6(v6)) return { type: "ip", indicator: v6.toLowerCase() };
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      if (!["http:", "https:", "ftp:"].includes(u.protocol) || !u.hostname) return null;
      return { type: "url", indicator: u.href };
    } catch { return null; }
  }
  if (DOMAIN_RE.test(s)) return { type: "domain", indicator: s.toLowerCase() };
  if (/^[^/?#]+\.[^/?#]+[/?#]/.test(s) || DOMAIN_RE.test(s.split(/[/?#]/)[0])) { // "example.com/path"
    try { const u = new URL("https://" + s); if (DOMAIN_RE.test(u.hostname) || isIPv4(u.hostname)) return { type: "url", indicator: u.href }; } catch { /* fallthrough */ }
  }
  return null;
}

/** Strip fragment (always) and the query string (optional: it often holds session tokens). */
export function normalizeUrl(href, stripQuery = true) {
  const u = new URL(href);
  u.hash = "";
  if (stripQuery) u.search = "";
  u.username = ""; u.password = ""; // never send embedded credentials anywhere
  return u.href;
}

export function hostOf(href) { try { return new URL(href).hostname.toLowerCase(); } catch { return ""; } }

/** True for hosts that third parties cannot know about: never leak these to external providers. */
export function isPrivateHost(host) {
  const h = (host || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan") || h.endsWith(".home.arpa") || h.endsWith(".localhost")) return true;
  if (!h.includes(".") && !h.includes(":")) return true; // single-label intranet names
  if (isIPv4(h)) {
    const [a, b] = h.split(".").map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  if (h.includes(":")) return h === "::1" || h === "::" || /^f[cd]/.test(h) || /^fe[89ab]/.test(h);
  return false;
}

export function fileExtension(href) {
  try {
    const p = new URL(href).pathname;
    const m = /\.([a-z0-9]{1,8})$/i.exec(p.split("/").pop() || "");
    return m ? m[1].toLowerCase() : "";
  } catch { return ""; }
}
/** "document" | "image" | "archive" | "program" | null */
export function fileGroup(href) { return EXT_TO_GROUP.get(fileExtension(href)) || null; }

export function registeredDomain(host) {
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const two = labels.slice(-2).join(".");
  return ["co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "gov.in", "ac.in", "com.au", "net.au", "co.jp", "co.nz", "com.br", "co.za"].includes(two) ? labels.slice(-3).join(".") : two;
}

export function cacheKey(type, indicator) { return `${type}:${indicator.toLowerCase()}`; }

// ---- link redirectors: email/social sites wrap outgoing links, so the REAL destination must be scanned ----
const REDIRECTORS = [
  { host: /^(www\.)?google\.[a-z.]+$/, path: "/url", params: ["q", "url"] },
  { host: /(^|\.)safelinks\.protection\.outlook\.com$/, path: null, params: ["url"] },
  { host: /^l\.facebook\.com$/, path: "/l.php", params: ["u"] },
  { host: /^(www\.)?youtube\.com$/, path: "/redirect", params: ["q"] },
  { host: /^out\.reddit\.com$/, path: null, params: ["url"] },
  { host: /^(www\.)?linkedin\.com$/, path: "/safety/go", params: ["url"] },
];

/** Follow known redirector wrappers (up to 3 levels) and return the final destination URL. */
export function unwrapRedirect(href) {
  try {
    let cur = href;
    for (let i = 0; i < 3; i++) {
      const u = new URL(cur);
      const r = REDIRECTORS.find((x) => x.host.test(u.hostname) && (!x.path || u.pathname === x.path));
      if (!r) break;
      const next = r.params.map((p) => u.searchParams.get(p)).find((v) => v && /^https?:\/\//i.test(v));
      if (!next) break;
      cur = next;
    }
    return cur;
  } catch { return href; }
}

// ---- webmail attachments / previews -------------------------------------------------------------------
// Request URL patterns (regex strings) that fetch an attachment or its preview. Editable in Options.
export const DEFAULT_MAIL_PATTERNS = [
  "^https://mail\\.google\\.com/mail/.*[?&]view=(att|fimg)(&|$)",
  "^https://mail-attachment\\.googleusercontent\\.com/attachment/",
  "^https://outlook\\.(live|office|office365)\\.com/.*(GetFileAttachment|/attachments?/)", // experimental
];
export const MAIL_HOST_FILTER = ["https://mail.google.com/*", "https://mail-attachment.googleusercontent.com/*", "https://outlook.live.com/*", "https://outlook.office.com/*", "https://outlook.office365.com/*"];

export function compilePatterns(list) {
  const out = [];
  for (const src of list || []) { try { out.push(new RegExp(src, "i")); } catch { /* ignore invalid pattern */ } }
  return out;
}
export const matchesMailRequest = (url, patterns) => compilePatterns(patterns).some((rx) => rx.test(url));

/** Best-effort filename from a Content-Disposition header (RFC 5987/6266). */
export function filenameFromDisposition(h) {
  if (!h) return "";
  let m = /filename\*\s*=\s*[^']*'[^']*'([^;]+)/i.exec(h);
  if (m) { try { return decodeURIComponent(m[1].trim()).slice(0, 200); } catch { return m[1].trim().slice(0, 200); } }
  m = /filename\s*=\s*"([^"]+)"/i.exec(h) || /filename\s*=\s*([^;]+)/i.exec(h);
  return m ? m[1].trim().replace(/[\\/]/g, "_").slice(0, 200) : "";
}
