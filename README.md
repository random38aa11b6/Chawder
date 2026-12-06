# Chawder · چاودێر

Chawder ("the watcher" in Kurdish) is a security website. You give it a link, a QR code, a file, a photo or an IP address. It checks what you gave it against live threat intelligence and explains the result in plain words. It works in six languages: English, Sorani Kurdish, Arabic, Persian, Turkish and Russian.

The back end is object-oriented Python (Flask), deployed as one Vercel function. The front end is plain HTML, CSS and JavaScript with no framework.

## The seven tools

| Tool | What it does |
|---|---|
| **Link and website scanner** | Checks phishing blocklists (Phishing.Database, OpenPhish, optionally Google Safe Browsing and VirusTotal), domain age (RDAP), popularity (Tranco) and look-alike letters. Breaks the link down into its parts (the "X-ray") and grades the website's security setup from A to F: HTTPS, HSTS, CSP, cookies, SPF, DMARC and more. |
| **QR safety scanner** | Decodes the code in the browser, even a small code in a large photo, then judges what is inside: a link, a Wi-Fi network, a phone number or a 2FA setup code. |
| **File antivirus** | Computes the SHA-256 in the browser and looks it up on VirusTotal (about 70 engines). Detects disguised types (double extensions, mismatched magic bytes, right-to-left tricks), Office macros and zip bombs. Uploading to VirusTotal needs your consent. |
| **Password encryption lab** | Runs one password through MD5, SHA-1, SHA-256, PBKDF2, bcrypt, scrypt, Argon2id, AES-256-GCM and ChaCha20-Poly1305, and races their crack times. The ciphers can be decrypted again. |
| **Hidden data in photos** | Finds EXIF/GPS location, device and time, and LSB steganography (with an optional AES password). Detects files appended after the image. It can also hide a message or produce a clean copy. |
| **IP lookup** | Shows location and network, RDAP owner, open ports and CVEs (Shodan InternetDB), and the FireHOL blocklist. |
| **Face check** | The browser turns each face into 128 numbers (face-api), and the server matches them against a roster that only the admin can edit. |

Every result can be explained by **Gemini** ("Explain with AI"), and you can ask follow-up questions. A site-wide security assistant is available on every page. The AI only sees redacted findings. If no key is configured, a template explanation is used instead.

## Architecture

```
browser (src/ → dist/)            Vercel
 ├─ pages + js/pages/*.js  ──►  /api/*  ──►  api/index.py ──► chawder_app.web.create_app()
 └─ face-api, jsQR (local)                     │
                                               ├─ Container (composition root)
                                               ├─ ScannerRegistry ─► Url/Qr/File/HiddenData/Ip scanners
                                               ├─ PasswordLab, FaceService, ExplanationAssistant,
                                               │  IncidentService, LiveThreatMap, AuthService
                                               └─ Database (SQLite locally, Postgres in production)
```

- [docs/architecture.md](docs/architecture.md): request flow, storage and security decisions.
- [docs/class-diagram.md](docs/class-diagram.md): Mermaid class diagram of the back end.

## Object-oriented design

| Principle | Where it lives |
|---|---|
| **Abstraction** | Abstract base classes define what a part does, not how it does it: `Scanner`, `SecurityCheck`, `SiteProbe`, `PasswordAlgorithm`, `ReputationSource`, `AntivirusEngine`, `LanguageModel` and `Database`. |
| **Inheritance** | `UrlScanner`, `QrScanner`, `FileScanner`, `HiddenDataInspector` and `IpScanner` extend `Scanner`. `Md5`/`Sha1`/`Sha256` share `_Digest`. `AesGcm`/`ChaCha20Poly1305` share `_Aead`. The header checks share `_HeaderCheck`. `SqliteDatabase` and `PostgresDatabase` extend `Database`. |
| **Polymorphism** | `ScannerRegistry` dispatches by `kind` without knowing the concrete scanner. `SiteSecurityAuditor` runs a list of `SecurityCheck` objects. `PasswordLab` runs a list of `PasswordAlgorithm` objects. `UrlScanner` asks every `ReputationSource` the same question. |
| **Composition** | `QrScanner` contains a `UrlScanner`, which contains a `SiteSecurityAuditor`. `Container.assemble` builds the whole object graph in one place, and tests pass in fakes instead. |
| **Encapsulation** | API keys stay inside their provider objects (`VirusTotalClient`, `GeminiModel`) and never reach the browser. `PasswordHasher` hides argon2. `AuthService` owns the session tokens and stores only their hashes. `Redactor` decides what the AI may see. |

## Run locally

Requirements: Python 3.12 and Node 22 or later.

```
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt     # macOS/Linux: .venv/bin/pip
npm install
npm run build
.venv/Scripts/flask --app api/index.py run --port 5000
node dev.mjs                                          # http://localhost:8790, proxies /api to :5000
```

Tests:

```
.venv/Scripts/python -m pytest -q
```

## Environment variables

See `.env.example`. Everything is optional locally, where SQLite is used.

| Variable | Purpose |
|---|---|
| `DATABASE_URL` / `POSTGRES_URL` | Postgres in production (required there). |
| `VIRUSTOTAL_KEY` | File and URL reputation. |
| `GEMINI_API_KEY`, `GEMINI_MODEL` | AI explanations and chat. |
| `GOOGLE_SAFE_BROWSING_KEY` | Extra URL reputation source. |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | First admin account (stored as an argon2 hash). |
| `SESSION_SECRET` | Used to hash IP addresses for rate limits. |
| `FACE_THRESHOLD` | Face match distance (default 0.5; lower is stricter). |

## Deploy

Vercel builds the static site with `node build.mjs`. `api/index.py` serves every `/api/*` route (see `vercel.json`). Connect a Postgres database (for example Neon, from Vercel → Storage) and set the variables above.

## Privacy

- Links are fetched by the server, never in your browser.
- Files and photos are inspected and then discarded. A file goes to VirusTotal only after you agree.
- Lab passwords are never stored, logged or sent to the AI.
- Camera frames stay in the browser. Only 128 numbers per face reach the server.
- Each scan is stored with a random id so you can reopen it. Only the admin can browse all scans.
