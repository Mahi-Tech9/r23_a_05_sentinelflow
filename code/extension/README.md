# SentinelFlow Threat Waterfall: browser extension

A Manifest V3 extension for **Chrome, Edge and Brave** that scans **links, pages, images, documents and downloads** before you open them. It asks several threat-intelligence providers one after another (a *waterfall*), shows **Clean / Suspicious / Malicious / Unknown**, and when something is **malicious it raises a case in your SentinelFlow admin portal**. When the admin closes that case as a false positive, the extension **unblocks it for you automatically**.

No bundler, no framework, no build step: plain ES-module JavaScript.

## What it does

| You do… | The extension… |
|---|---|
| Click a link (external links and file links by default) | Shows a "Scanning…" overlay. Clean → opens. Suspicious → warns. **Malicious → blocks and escalates.** |
| Open a page (typed URL, bookmark, new tab, redirect) | Checks it in the background. Malicious → replaced by a block page. The toolbar badge shows ✓ / ! / ✗ / ?. |
| Open a **PDF, photo, SVG or text file** in a tab (typed URL, bookmark, new tab, redirect) | Shows a **"Scanning before opening…"** page first. The file's contents are analysed; it opens only if clean. Malicious → blocked + escalated. |
| Click a document / photo / archive link | Checks the URL, computes the file's SHA-256 and checks the hash with the providers, **and deep-scans the contents** on your SentinelFlow server (see below). |
| Download a file | Pauses it, checks the URL, resumes, then hashes the finished file, checks the hash **and deep-scans the contents**. Malicious → deleted + notification + escalation. |
| Right-click a link, selection (URL / IP / hash) or image → **Scan with Threat Waterfall** | Scans it and shows a notification. |
| Open the popup | Scan the current tab or paste any URL / domain / IP / SHA-256. See the verdict, which provider answered, cache status, admin-review status, and the last 15 scans. |

### Deep scan: what it looks for
With the SentinelFlow server connected, the **contents** of files are inspected (static analysis only: nothing is ever opened or executed):
* **PDFs:** JavaScript, `/Launch`, embedded files, auto-run actions, rich media, executable links, and keywords hidden with `#xx` escapes.
* **Photos (PNG/JPEG/GIF):** programs or archives **hidden after the end of the image**, scripts/PHP in metadata, extreme "pixel bomb" dimensions, a program disguised with an image extension.
* **SVG:** `<script>`, event handlers, `javascript:` links, `foreignObject`, XML entities.
* **Word / Excel / PowerPoint:** macros, Equation Editor exploit objects, DDE, remote templates, embedded objects; **RTF** exploit objects; legacy OLE files.
* **Scripts, HTML, archives, programs:** obfuscated PowerShell/JavaScript, HTML smuggling, web shells, zip-slip, zip bombs, packed executables, double extensions, the EICAR test file.

Try it: save the standard EICAR test string as `report.pdf` on any web server you control, or just download it. It should be blocked and appear in the admin queue with the file preview.

### Gmail and other webmail
* **Attachments and previews:** when Gmail (or Outlook on the web) loads an attachment, for example when you click a JPG/PDF to preview it, the extension notices the request, reads the same file, and scans it exactly like a download (hash lookups with the providers **and** the deep content scan on your server). You get a quiet **"✓ Attachment scanned: clean"** toast, or a full-screen **warning for suspicious / malicious** files, and malicious ones are **escalated to the admin portal**. The Download button is protected separately by the download scanner.
* **Links inside emails:** Gmail, Outlook (Safe Links), Facebook, YouTube, Reddit and LinkedIn wrap outgoing links in a redirect (`google.com/url?q=…`). The extension unwraps these and scans the **real destination**.
* **Privacy:** the case sent to the admin records only the mail site's origin and path (e.g. `mail.google.com/mail/u/0/`), never the query string, message ID or fragment.
* **What it cannot do:** (1) It *observes* the attachment request and scans a moment later. It cannot stop Gmail from showing the preview (Manifest V3 does not allow that), so the warning covers the page right after. Gmail renders previews on Google's side, so the real risk is opening or downloading the file, and downloads are held and checked. (2) The Gmail URL patterns are based on how Gmail's attachment URLs look today and are **editable in Options** (*Webmail attachment URL patterns*); I could not test against live Gmail here, so if you see no toast after previewing an attachment, tell me or adjust the patterns. Outlook patterns are experimental. (3) Remote images inside an email body (tracking pixels, proxied images) are not scanned; attached photos shown in a preview are. (4) Files over 25 MB are skipped.
* **Testing it:** Gmail itself rejects the EICAR test file, so use an ordinary PDF or JPG: previewing it should show the clean toast within a few seconds, and the file name appears in the popup's *Recent scans*. To see a block, download the EICAR file from a normal website instead.

### Privacy
* **File contents are never sent to third-party providers.** Providers (VirusTotal etc.) only ever receive a URL, domain, IP address or SHA-256 hash.
* **Deep scanning sends a file's contents to YOUR SentinelFlow server only** (`http://127.0.0.1:8000` by default, i.e. this computer). It is on by default once the server is connected; turn it off in Options (*Deep-scan file contents…*). The Options page warns you if your server is not on this computer. Use HTTPS for any remote server.
* Files over the server's upload limit (10 MB by default, `MAX_UPLOAD_MB`) or over 25 MB are not deep-scanned; hash lookups still apply. Clean results are not stored on the server. Suspicious/malicious files are kept in its quarantine folder for the admin to review.
* Query strings and fragments are stripped before lookups by default (they often hold session tokens). Credentials embedded in URLs are always removed.
* Private/internal addresses (`localhost`, `192.168.x.x`, `*.local`, intranet names) are **never** sent to external providers.
* Page checks use the **domain** by default, which saves your free quota. Files and downloads use the exact URL and hash.

## Install (Chrome, Edge, Brave)
1. Open the extensions page: `chrome://extensions` (Edge: `edge://extensions`, Brave: `brave://extensions`).
2. Switch on **Developer mode** (top-right).
3. Click **Load unpacked** and choose this `extension` folder (the one containing `manifest.json`).
4. The Options page opens automatically. Pin the extension from the puzzle-piece menu so the badge is visible.
5. *(Recommended)* On the extension's **Details** page switch on **Allow access to file URLs**. This lets the extension hash finished downloads straight from disk. Without it, it re-fetches the file from its original URL instead, which fails for one-time or authenticated links.

## Connect it to SentinelFlow (admin escalation)
1. Run SentinelFlow (`python run.py`) and sign in to the **user portal**.
2. Open **Browser Extension** → **Generate token** and copy it (shown once).
3. In the extension **Options**: set **Server URL** (default `http://127.0.0.1:8000`), paste the **token**, click **Test connection**, then **Save settings**.

From then on:
* Admin decisions are checked **first**: an item the admin cleared is allowed; one the admin blocked is blocked, whatever the providers say.
* A **malicious** verdict (optionally also *suspicious*) creates a case in the admin portal's **Escalation queue**, tagged `ext`, with the providers' evidence.
* The admin chooses **Close as false positive** (access granted: the extension unblocks it within about a minute, or instantly on the block page) or **Confirm true positive** (stays blocked).
* With the server connected, SentinelFlow's own offline engine also acts as the last step of the chain, so the extension still gives verdicts for URLs even with no API keys at all.

## API keys (all have free tiers; limits change, so check each site)
Leave any key blank to skip that provider.

| Provider | Used for | How to get a key |
|---|---|---|
| **VirusTotal** | URLs, domains, IPs, hashes | virustotal.com → sign up → profile menu → **API key**. Free tier is rate-limited (about 4 requests/minute and a daily cap). |
| **URLScan.io** | URLs, domains | urlscan.io → sign up → **Settings & API** → **New API key**. |
| **abuse.ch Auth-Key** | URLhaus (URLs/domains) **and** MalwareBazaar (hashes) | auth.abuse.ch → sign in (Google, GitHub, X or LinkedIn) → copy your **Auth-Key**. One key covers both. |
| **OPSWAT MetaDefender** | Hashes | metadefender.opswat.com → sign up → account page → **API key**. |
| **AbuseIPDB** | IP addresses | abuseipdb.com → register → **Account → API** → **Create Key**. |
| **AlienVault OTX** | URLs, domains, IPs, hashes | otx.alienvault.com → sign up → **Settings** → **OTX Key**. |

In Options click **Test API keys** to verify each one; it shows OK / rate-limited / invalid and any rate-limit info the provider returns.

## Fallback chains (reorderable in Options)
* **URLs & domains:** VirusTotal → URLScan.io → URLhaus → AlienVault OTX
* **File hashes (SHA-256):** VirusTotal → MalwareBazaar → OPSWAT MetaDefender → AlienVault OTX
* **IP addresses:** AbuseIPDB → VirusTotal → AlienVault OTX

The next provider is tried **only** when: HTTP 429 or 403, HTTP 5xx or an 8-second timeout (network failure counts the same), the key is blank, or (toggle, on by default) the provider answers "unknown / not found". Two extra safe skips: an invalid key (401) and a provider that cannot handle the indicator (other 4xx). As soon as a provider gives a `clean`, `suspicious` or `malicious` verdict the chain stops, so quotas on the rest are not spent. If every configured provider is rate-limited the popup says **"All quotas exhausted"**.

Every result uses one schema:
```json
{ "indicator": "…", "type": "url|domain|ip|hash", "verdict": "clean|suspicious|malicious|unknown",
  "score": "5/70 engines", "provider": "VirusTotal", "detailsUrl": "https://…", "timestamp": 1700000000000 }
```
(plus `fromCache`, `attempts`, `status`, `escalation` for the UI).

**Caching:** results are cached in `chrome.storage.local` for 24 h (configurable 1-168 h). *Unknown* results are cached for at most 1 h so they get retried. Errors are never cached. Expired entries are cleaned up hourly. **Force rescan** in the popup bypasses the cache.

**Verdict rules** (heuristics you can tune in `api/providers.js`): VirusTotal ≥ 3 malicious engines = malicious, 1-2 or any suspicious = suspicious. AbuseIPDB ≥ 75 % = malicious, ≥ 25 % = suspicious. OTX ≥ 10 pulses = malicious, 2-9 = suspicious (whitelisted = clean). URLhaus / MalwareBazaar listings = malicious (URLhaus host with only offline URLs = suspicious). They never say "clean" (not listed = unknown).

## Limitations (honest ones)
* A browser extension **cannot force** anyone to stay protected: a user can disable it. For enforcement use managed-browser policies.
* Blocking a page navigation is done by redirecting the tab right after the verdict arrives, so the page may begin loading for a moment. Link clicks are held until the verdict arrives.
* Local files opened with `file://` and files already open in a tab are not scanned. Drag-and-drop/blob/data downloads can only be hashed and deep-scanned (not URL-checked).
* Images **embedded in web pages** (ordinary `<img>` tags) are not scanned automatically (that would mean downloading every picture on every page). Photos are scanned when you **open** one in a tab, **click** a link to one, **download** one, or **right-click → Scan with Threat Waterfall**.
* The "scanning before opening" page covers files the browser shows itself (PDF, photos, SVG, `.txt`, `.csv`). Office files, archives and programs normally download instead, and the **download** protection above scans them.
* Static analysis is not an antivirus: heavily encrypted or password-protected files cannot be inspected and are flagged only for that reason.
* URLScan.io is searched for **existing** public scans. The extension never submits a URL for a new public scan.
* Provider free tiers are small. With **By domain** lookups, a day of normal browsing fits comfortably, but heavy use will show "All quotas exhausted".

## Developing / testing
* After editing code, press the reload icon on the extension card.
* Unit tests (Node 18+): `node --test extension/tests/*.test.mjs`. They cover the fallback rules, normalisers, indicator parsing and privacy helpers.
* The project's `pytest` suite also runs an end-to-end test of the real `background.js` against a live SentinelFlow server (malicious → escalated → admin clears → access granted).
