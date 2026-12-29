# SentinelFlow

An Agentic AI-Based Multi-Agent Framework for Intelligent Cyber
Threat Detection, Investigation and Automated Incident Response.

A local web app that checks **files, links and form data** for threats using a small team of detection
agents and machine-learning models, with two separate portals:

| Portal | URL | What it does |
|---|---|---|
| **User** | `/login` | Check a file, a link, or any other data. Flag a result you think is a false alarm. |
| **Admin** | `/admin/login` | See model and agent performance. Review **only items users flagged** and mark them clean or confirm malicious. |

Everything runs in **one Python process from VS Code**. No Docker, no database server, no Node, no Streamlit, no cloud, no API keys.

## Run it (VS Code)

1. Install **Python 3.10+** and the VS Code *Python* extension. Open this folder in VS Code.
2. Terminal → **Run Task… → `1. Setup (create .venv + install)`** (or in a terminal: `python -m venv .venv`, activate it, `pip install -r requirements.txt`).
3. Pick the interpreter: `Ctrl+Shift+P` → *Python: Select Interpreter* → `.venv`.
4. Press **F5** (*SentinelFlow: run app*), or run `python run.py`.

On the first start `run.py` creates `.env` with fresh secrets, creates the admin account and **prints the admin password once**, then trains the models (about 20 s). Open the URLs printed in the terminal.

Run the tests with `python -m pytest` (or the VS Code Testing panel).

## How a check works

```
input ─► Intel Agent ─► Signature Agent ─► ML Agent ─► Verdict Agent ─► SAFE / SUSPICIOUS / MALICIOUS
         blocklists,     rules per type     trained       fuses scores,
         known hashes,                      classifier    explains why
         admin decisions
```

* **Link**: judged from the text only (IP hosts, `@` tricks, look-alike brands, punycode, risky TLDs, executable downloads, blocklists). The link is **never visited**.
* **File**: real type vs. extension, **hidden data after photos**, obfuscated **PDF** JavaScript, Office/RTF exploit objects, SVG scripts, double extensions, packed/high-entropy executables, suspicious APIs, PDF JavaScript/Launch, Office macros/DDE/remote templates, zip-slip and zip bombs, script patterns (PowerShell, LOLBins, web shells), EICAR test string. The file is **never opened or executed**; non-safe files are stored under a random name in `data/quarantine/`.
* **Other data**: SQL/NoSQL injection, XSS, command injection, path traversal, Log4Shell/template injection, SSRF, XXE, header injection, prompt injection, phishing language and risky embedded links. JSON / query strings / `key: value` lines are split into fields so the report says *which field* is bad. URL-, HTML- and Base64-encoded payloads are decoded before matching.

Things to try: the EICAR string saved as a `.txt` file, `' OR 1=1 --`, `<script>alert(1)</script>`, `http://paypal-secure-login.verify-account.xyz/signin.php`.

## The review workflow (admin approval)

1. A user checks something and gets **Suspicious** or **Malicious**.
2. If they think it's wrong they press **Flag for admin review** (optionally with a reason). *Nothing reaches the admin unless the user does this.* Safe results can't be flagged.
3. The admin opens **Review queue**, sees the evidence and each agent's verdict, then chooses:
   * **Mark as clean**: the user sees *SAFE (cleared by admin)* and future checks of that **exact** item (same file hash / normalised link / identical text) are approved automatically.
   * **Confirm malicious**: future checks of that exact item are blocked.
4. Decisions are listed under **Decisions** and can be **revoked**. Everything is written to an audit log.

Admin decisions double as ground truth: **Models & agents** shows each agent's and model's precision against them, next to training metrics, confusion matrices and latency.

## Browser extension (Chrome / Edge / Brave)

The `extension/` folder is a Manifest V3 extension that scans **links you click, pages you open, documents/images you open and files you download** using a multi-provider waterfall (VirusTotal, URLScan, URLhaus, MalwareBazaar, OPSWAT, AbuseIPDB, OTX). It shows Clean / Suspicious / Malicious, and a **malicious find is escalated to the admin portal automatically** (tagged `ext` in the Escalation queue). When the SOC lead closes it as a false positive, the extension unblocks it for the analyst.

Setup: sign in to the user portal → **Browser Extension** → generate a token, then load `extension/` via `chrome://extensions` → Developer mode → Load unpacked, and paste the server URL and token in the extension's Options. Full instructions, API-key links and fallback rules: [`extension/README.md`](extension/README.md).

Third-party providers only ever receive URLs, domains, IPs or SHA-256 hashes. With **deep scan** (on by default once connected) a file's *contents* go to **your own SentinelFlow server** for static analysis (PDF, Office, photos, SVG, scripts, archives), so PDFs and photos can be checked **before they open**, including **Gmail attachment previews**. Turn it off in the extension Options if you prefer hashes only.

## Important limitations

* **The bundled models are trained on generated data** so the project works offline out of the box. Their reported accuracy is optimistic. For real accuracy retrain on real datasets (PhishTank/URLhaus URLs, real payload lists, malware/benign sample folders): `python scripts/train_models.py --help`.
* Static analysis is not an antivirus. It can't see inside password-protected archives, and "safe" is not a guarantee.
* Admin "clean" decisions are exact-match only. Changing one byte of a file makes it a new item.
* Stored per scan: link text, the first 2,000 characters of submitted data, and a quarantined copy of non-safe files (deleted when cleared).

## Security notes

scrypt password hashing; signed session cookies (`SameSite=Lax`, new session on login); CSRF token on every POST; login throttling; strict Content-Security-Policy with no inline scripts; submitted content always escaped and links never clickable; upload size cap (`MAX_UPLOAD_MB`); users only see their own results. Beyond local use, serve over HTTPS and set `COOKIE_SECURE=1`.

## Layout

```
run.py                      start everything
src/sentinelflow/
  analysis/                 url.py, file.py, data.py   (rules + ML features)
  agents/                   core.py (4 agents), pipeline.py
  ml/                       synthetic.py, train.py, registry.py
  web/                      app.py, templates/, static/, charts.py
  metrics.py  auth.py  db.py  config.py
data/intel/                 trusted_domains.txt, blocklist_domains.txt, malware_hashes.txt  (edit freely)
scripts/                    train_models.py, reset_admin_password.py
extension/                  Manifest V3 browser extension (own README, Node unit tests)
tests/                      83 tests: analysis quality, both portals, review workflow, extension API + end-to-end
```
