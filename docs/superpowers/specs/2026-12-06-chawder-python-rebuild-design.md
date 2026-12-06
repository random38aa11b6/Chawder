# Chawder: Python back end rebuild (design)

Date: 2026-12-06 · Status: draft for approval

## 1. Intent

Chawder (چاودێر, "the watcher") is a security tool that checks links and websites, QR codes, files, photos and IP addresses, demonstrates password hashing and encryption, and verifies faces from a camera against a private roster. It must look and behave like a real product and never mention an exhibition or a school project.

It is a **graded school project**. The owner will put the source on GitHub and give the repository to their teacher, who will read the code. So:

- **The back end must be Python and object-oriented.** Classes with clear responsibilities, an abstract base class, inheritance, polymorphism, composition and encapsulation should all be visible and easy to point at.
- **The front end may use JavaScript.** That covers anything in the browser: animation, camera, QR decoding, face descriptors, drawing outlines. **Every verdict is decided in Python.** The browser collects inputs and shows results.
- The repository must read as clean, intentional source, with no deploy tricks in it.

## 2. Goals

1. A Python OOP back end (Flask) on Vercel decides every verdict, reusing and extending the class design in the original `app.py` and `faces.py`.
2. Seven tools, chosen by the owner on 2026-12-06:
   - **Link + website security:** reputation and lookalike checks, plus an A–F security grade for the site.
   - **QR:** a safety scanner. It decodes the code, then checks where it leads.
   - **File:** an antivirus check using VirusTotal.
   - **Password encryption lab:** one password processed by several hashing and encryption algorithms side by side.
   - **Hidden data in photos:** EXIF/GPS, steganography and appended files, plus hiding your own message.
   - **IP lookup:** location, network, open ports and abuse reputation.
   - **Face check:** admin-only roster (section 9).

   Email and Screenshot from the original spec are dropped at the owner's request.
3. **Face verification against an admin-only roster in Postgres, behind a real login.** Passwords are hashed and sessions stored in the database. Only the admin can add or remove people.
4. **Gemini AI:**
   - "Explain this result" on every verdict.
   - An "Ask about this scan" chat panel next to the verdict.
   - A site-wide assistant button.
   - The site keeps working when the AI is unavailable.
5. **Front-end fixes the owner asked for:**
   - restore the original Kurdish wordmark logo;
   - keep the eye animation behind the home page;
   - a polished language picker;
   - a context-aware header action instead of the fixed "Scan a link" button;
   - a dedicated Home button;
   - more interactivity overall.
6. Tests (pytest, no network), a class diagram and a README that explains the design for the teacher.

## 3. Non-goals

- ClamAV. VirusTotal is the antivirus engine.
- Email and screenshot scanning (dropped by the owner).
- Streaming camera video to the server. Only face descriptors, 128 numbers per face, are sent.
- Public user accounts. The only accounts are admin accounts.
- Native mobile apps.

## 4. Anti-goals (failure even if it "works")

- A verdict computed in JavaScript.
- An API key reaching the browser, a log or the repository.
- Any visitor able to see, add or remove roster faces, or to see other people's scans.
- Wording that overclaims. The site says "No threats detected", never "Safe". It never claims to have scanned what it couldn't scan; that is shown as "Scan incomplete".
- Any mention of an exhibition, a demo or a school project in the product UI.
- Downloading, rendering or running a scanned site's page. The website-security check reads only the TLS certificate and the response headers of one request to the site root, with redirects followed manually and capped at 5, and the body discarded.

## 5. Constraints

- **Hosting:** Vercel project `chawder` (team memory-archive). It is already live at https://chawder-memory-archive.vercel.app, behind Vercel Authentication; making it public is a separate decision for later.
- **Secrets already in Vercel (Production only):** `VIRUSTOTAL_KEY`, `GEMINI_API_KEY`.
- **Secrets the owner will add:**
  - `DATABASE_URL`, from creating Neon Postgres in Vercel → Storage, done by the owner;
  - `ADMIN_USERNAME` and `ADMIN_PASSWORD`;
  - `SESSION_SECRET`;
  - optionally `GOOGLE_SAFE_BROWSING_KEY`.
  - Keys are read only from the environment, or from `.env` locally, and `.env` is git-ignored.
- **Vercel limits:**
  - request bodies are at most about 4.5 MB;
  - Python functions are stateless, so every persistent thing lives in Postgres;
  - the bundle must stay well under the 250 MB limit, so no OpenCV or numpy on the server.
- **VirusTotal free tier:** 4 requests per minute and 500 per day, so cache results in Postgres.
- **Gemini free tier:** rate limited, and Google may use the data. Send only redacted findings, never raw emails, files, photos or full URLs with query strings.
- **Languages:** six (en, ckb, ar, tr, fa, ru), with RTL for ckb, ar and fa. Technical indicators (URLs, hashes, headers) always stay LTR. Switching language keeps the current state.
- **Visual language:** graphite UI; mint for active and safe states, amber for suspicious, red for detections; cinematic motion (GSAP and Lenis are already in use).
- **Storage access:** all queries are parameterized.

## 6. Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | **Vercel: Python functions plus a static JS front end** | Keeps the existing URL and the keys already saved. No new account. The browser does camera and QR work, and Python decides. No ClamAV. | **Chosen** |
| B | Hugging Face Spaces (Docker) running a full Python server | Gives ClamAV, server-side OCR and OpenCV. Needs a new account, has cold starts, and the keys would have to move. | Dropped: those benefits only mattered while the back end had to do everything. The owner then confirmed that JS on the front end is fine and VirusTotal is the antivirus. |
| C | Keep the current Node functions and add Python later | Least work. | Fails the "back end in Python" requirement. |

## 7. Architecture

```
Browser (JS)                          Vercel Python function (Flask)            External
─────────────                         ──────────────────────────────            ────────
pages, motion, i18n                   /api/*  → api/index.py → create_app()
camera + face-api ──descriptors──▶    FaceService ──▶ FaceRepository ──────────▶ Postgres (Neon)
QR decode (BarcodeDetector/jsQR) ─▶   QrScanner ──▶ UrlScanner (composition) ──▶ SiteSecurityAuditor
link / file / photo / IP / password ─▶ UrlScanner, FileScanner, HiddenDataInspector, IpScanner, PasswordLab
                                      providers: VirusTotal, Safe Browsing,   ──▶ VT, Google, OpenPhish,
                                        OpenPhish, Tranco, RDAP, DoH, CIRCL,       RDAP, dns.google, CIRCL,
                                        IP geo, Shodan InternetDB, Gemini          ip-api, InternetDB, Gemini
                                      ScanRepository / caches / auth  ─────────▶ Postgres
```

- **Static site:** the existing `build.mjs` builds `src/` into `dist/`, as today.
- **API:** a single Python entry point, `api/index.py`, exposes the Flask app. `vercel.json` rewrites `/api/(.*)` to it.
- **Cleanup:** the Node functions (`api/*.js`), `payload/` and `unpack.mjs` are deleted. Their logic (Tranco, Phishing.Database, OpenPhish, RDAP, DNS-over-HTTPS, CIRCL) is ported to Python provider classes.
- **Data files:** the Tranco top list and the Phishing.Database domain list are still downloaded at build time into `dist/data/` and included in the function bundle (`includeFiles`). Python loads them once per warm instance.

### 7.1 Repository layout

```
chawder/
  api/index.py                 # Vercel entry: from chawder_app.web import create_app; app = create_app()
  backend/chawder_app/
    core/        verdict.py (Verdict enum), finding.py, scan_result.py, scanner.py (Scanner ABC), text.py (normalisation, homoglyphs)
    providers/   http.py (HttpClient w/ timeout+cache), virustotal.py, safe_browsing.py, openphish.py,
                 tranco.py, phishing_db.py, rdap.py, doh.py, circl.py, ip_geo.py, internetdb.py, ip_blocklist.py, gemini.py
    scanners/    url.py, site_security.py (SiteSecurityAuditor + SecurityCheck subclasses), qr.py, file.py, hidden_data.py, ip.py
    password_lab/ algorithms.py (PasswordAlgorithm ABC + subclasses), lab.py, crack_time.py
    storage/     database.py (Database ABC, PostgresDatabase, SqliteDatabase), repositories.py
                 (ScanRepository, IncidentRepository, CacheRepository, FaceRepository, AdminRepository, SessionRepository), schema.sql
    auth/        password_hasher.py, auth_service.py, session_manager.py, rate_limiter.py
    faces/       face_service.py (FaceService, FaceMatcher)
    ai/          redactor.py, explanation_assistant.py, prompts/
    web/         app.py (create_app), blueprints: scan.py, ai.py, faces.py, admin.py, cases.py; errors.py, security.py
  tests/         pytest, offline; provider fakes + fixtures (fixtures/*.json, sample images)
  src/ build.mjs dist/          # front end, as today
  docs/          class-diagram.md (Mermaid), architecture.md, superpowers/specs/
  requirements.txt  pyproject.toml  vercel.json  README.md  .env.example  .github/workflows/tests.yml
```

### 7.2 The OOP core (what the teacher should see)

- **`Verdict`** (Enum): `KNOWN_PHISHING`, `KNOWN_MALWARE`, `SUSPICIOUS`, `NO_THREATS_DETECTED`, `INCOMPLETE`. Each has a severity rank, so results can be combined by taking the worst.
- **`Finding`**: an immutable dataclass holding code, severity, message key (for translation), evidence and source.
- **`ScanResult`**: holds verdict, findings, pivots (url, host, registrable domain, IP, sender, hash), `checks_run` / `checks_failed`, and `to_dict()`.
- **`Scanner`** (ABC): `kind`, and an abstract `scan(input) -> ScanResult`.
  - Subclasses: `UrlScanner`, `QrScanner`, `FileScanner`, `HiddenDataInspector`, `IpScanner`. `PasswordLab` is not a scanner (it returns no verdict); it is a separate class built on the `PasswordAlgorithm` hierarchy.
  - The API calls `scanner.scan(...)` through a `ScannerRegistry` without knowing which subclass it has (polymorphism).
- **Composition:** `QrScanner` holds a `UrlScanner`; `UrlScanner` holds a `SiteSecurityAuditor` (a list of `SecurityCheck` objects); `FileScanner` holds an `AntivirusEngine`; `IpScanner` holds its providers.
- **Provider adapters:** each external service sits behind a small interface.
  - **Interfaces:** `ReputationSource`, `AntivirusEngine` and `LanguageModel`, each with a real class and a `Fake…` used in tests.
  - **Example:** `VirusTotalEngine(AntivirusEngine)`, with `FakeAntivirusEngine` for tests.
  - **Failures:** providers raise `ProviderUnavailable`, and scanners turn that into `INCOMPLETE` instead of crashing.
- **Encapsulation:** key handling stays private.
  - API keys live only inside provider objects, which read them from the environment.
  - Password hashes are never returned from `AdminRepository`.
- **`Database`** (ABC): `PostgresDatabase` in production and `SqliteDatabase` for tests and local runs. This shows polymorphism at the storage layer. Repositories take a `Database` (dependency injection).

## 8. The tools

All scan endpoints accept JSON or multipart and return `ScanResult.to_dict()`, with the scan id saved.

### 8.1 Link — `UrlScanner`

**Never fetches the page.**

**Checks:**
- normalisation (IDNA/punycode, U+202E and other bidi controls, homoglyph and mixed-script detection);
- lookalikes of top brands;
- raw IP hosts, `@` in the URL, excessive subdomains;
- Tranco rank, as a popularity signal only, so youtube.com reads as established;
- Phishing.Database and OpenPhish listings;
- Google Safe Browsing, when the key is set;
- VirusTotal URL report, as a lookup only;
- RDAP domain age and registrar;
- DNS (does it resolve).

**Verdicts:**
- Any blocklist or VirusTotal detection → `KNOWN_PHISHING` / `KNOWN_MALWARE`.
- Strong structural signals → `SUSPICIOUS`.
- Popular and clean → `NO_THREATS_DETECTED`.
- Too many providers failed → `INCOMPLETE`.

### 8.2 QR (safety scanner) — `QrScanner`

**Decoding happens in the browser.**
- Upload, photo, or live camera.
- Uses `BarcodeDetector` where the browser has it.
- Otherwise uses jsQR in a **multi-scale, tiled pass**: downscaled whole image, then overlapping crops at 2–3 scales, then a contrast-boosted retry. This fixes the "no QR code found" bug with large photos where the code is small.
- Sends `{payload, box}` to Python.

**Python classifies the payload:**
- URL → `UrlScanner`. The QR verdict *is* the link verdict, plus QR-specific findings such as a shortener or a mismatch between the visible label and the destination.
- WIFI: open or weak security is flagged.
- mailto / tel / sms: premium-number heuristics.
- otpauth: always `SUSPICIOUS` with "never scan an authenticator code someone sent you".
- Plain text: links found inside it are checked.

**The UI** outlines the code's position on the image and shows the destination without making it clickable.

### 8.3 File (antivirus) — `FileScanner` + `VirusTotalEngine`

**Steps:**
1. The browser computes SHA-256 for display and speed. Python recomputes it for every file it receives.
2. **Files ≤ 4 MB** are uploaded to Python, which checks:
   - magic bytes against the extension;
   - double extensions and RTL-override names;
   - executable or script types;
   - Office macros (OLE/zip markers);
   - zip contents: entry count, nesting, compression-ratio limits, encrypted entries, risky entries inside;
   - CIRCL known-good lookup;
   - VirusTotal hash lookup.
3. **If VirusTotal doesn't know the file**, the UI asks for consent ("Upload to VirusTotal for a full scan? Files sent there can be seen by security researchers."). On yes, Python uploads it, polls the analysis for up to about 25 s, and returns the result. If the analysis is still running, the UI offers a "check again" button keyed by the analysis id.
4. **Files over 4 MB:** the browser sends the hash, name, size and first 4 KB to Python. Python runs a hash lookup and header checks. If VirusTotal doesn't know the file, the verdict is `INCOMPLETE`: "too large for a full scan here".

**Caching:** VirusTotal results are cached in Postgres by hash for 24 h, to respect the free quota.

### 8.4 Website security (part of the Link result) — `SiteSecurityAuditor`

`UrlScanner` composes a `SiteSecurityAuditor`. It is skipped when the link is already a known threat.

**Checks:**
- TLS certificate: valid, issuer, days to expiry, hostname match;
- HTTP → HTTPS redirect;
- HSTS, CSP, X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy;
- cookies without Secure / HttpOnly flags;
- SPF and DMARC records for the domain (DNS-over-HTTPS).

**Output:** an A–F grade from weighted checks, each with a fix tip. Each check is a small `SecurityCheck` subclass with `run(context) -> CheckOutcome`, which makes polymorphism visible.

**Safety:**
- SSRF protection: refuse private, loopback and link-local IPs after DNS resolution, at every redirect hop;
- 5 s timeout;
- the response body is never read beyond the headers.

### 8.5 Password encryption lab — `PasswordLab`

- **Input:** the user types one password; the page suggests a test password.
- **Transport:** it goes to Python over HTTPS and is never stored, logged or sent to Gemini.
- **Base class:** `PasswordAlgorithm` (ABC) with `name`, `family` (hash / KDF / cipher), `process(password) -> AlgorithmOutput` and `estimated_crack_time(length, charset)`.
- **Subclasses:**
  - `Md5`, `Sha1`, `Sha256`;
  - `Bcrypt`, `Scrypt`, `Pbkdf2`, `Argon2id`;
  - `AesGcm`, `ChaCha20Poly1305`. These two use a fresh random key per request and return key, nonce and ciphertext, so the UI can show the round trip.
- **Each result shows:** the output, the time taken in ms, whether the method is reversible, whether it is salted, and the estimated offline crack time for this password's length and character set at a stated GPU guess rate per algorithm.
- **Decrypt:** `POST /api/password/decrypt` (key + nonce + ciphertext) demonstrates that encryption is reversible and hashing is not.

### 8.6 Hidden data in photos — `HiddenDataInspector`

**Inspect:** an upload of ≤ 4 MB goes to Python (Pillow), which looks for three things:

1. **Metadata:**
   - EXIF: GPS shown on a map, device, date taken, software;
   - XMP and IPTC;
   - embedded thumbnails.
2. **Steganography:**
   - decodes Chawder's own LSB format: a magic header + length + payload, optionally AES-GCM encrypted with a password through scrypt;
   - for other images, runs LSB statistics (chi-square / RS analysis) and reports "looks altered" or "no sign of hidden data". It never claims certainty.
3. **Appended data:** bytes after the JPEG EOI / PNG IEND marker, identified by magic bytes (zip, pdf, exe, …), with an offer to download the extracted part.

**Hide:**
- the user gives an image, a message and an optional password;
- Python embeds the message in a lossless PNG and returns it for download;
- JPEG input is converted to PNG, because JPEG compression would destroy the message.

**Clean:** "Download a clean copy" strips all metadata.

**Demo images, generated by the builder** (no real people's photos), in `src/assets/samples/` and offered as "Try a sample":
- a landscape with GPS EXIF set to Erbil Citadel and a phone model;
- an ordinary-looking photo with the hidden message "Meet at the north gate at 9 pm";
- an image with a small zip appended.

### 8.7 IP lookup — `IpScanner`

- **Input:** IPv4/IPv6, or a domain, which is resolved first through DNS-over-HTTPS.
- **Providers (free, no key):**
  - RDAP for the owner network and ASN;
  - ip-api.com or ipinfo-lite for country, city and ISP (the builder confirms the free terms);
  - Shodan InternetDB for open ports, known CVEs and tags;
  - membership in public blocklists (e.g. the FireHOL level1 list or Spamhaus DROP, downloaded at build time).
- **Verdict:**
  - private or reserved addresses → `NO_THREATS_DETECTED` with "this is a private address";
  - blocklisted → `SUSPICIOUS`;
  - risky open ports (RDP, SMB, Telnet, databases) → findings.

## 9. Faces and admin login

**Public `/face` page:**
- The camera starts on a button press.
- face-api (TF.js) detects faces and computes a 128-number descriptor per face, in the browser.
- About 3 times per second, it posts `[{track_id, descriptor}]` to `/api/faces/match`.
- **Python `FaceMatcher`:**
  - compares each descriptor against the roster by Euclidean distance;
  - threshold 0.5, configurable;
  - a match needs agreement over 2 consecutive frames per track.
  - It returns a name or "Not in database".
- **The UI:**
  - draws a mint outline for a match and a red one for unknown;
  - shows the name, or "Unknown person";
  - adds a small confidence meter.
- **Privacy:** no images leave the browser on this page, and descriptors are not stored.

**Admin area (`/admin`):**

- **Login:**
  - username + password;
  - passwords hashed with **argon2id** (`argon2-cffi`);
  - login attempts rate-limited per IP and username in Postgres (5 per 15 min, then a lockout message).
- **Sessions:**
  - a random 256-bit token in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie;
  - only its SHA-256 is stored in `sessions`, with an 8 h expiry;
  - logout deletes it.
  - State-changing admin requests also check the `Origin` header.
- **Bootstrap:** if the `admins` table is empty, the app creates the first admin from `ADMIN_USERNAME` / `ADMIN_PASSWORD` on startup. There is no sign-up page. The admin can change their password in the admin area.
- **People:**
  - add a person with a name and 1–5 photos. The admin's browser computes descriptors from the photos and sends them with a 256 px thumbnail; nothing larger is stored.
  - Python stores the person, the descriptors (as JSON arrays) and the thumbnails (bytea) in Postgres.
  - List, rename, add photos, delete; deletion removes all their data.
  - Python rejects photos where no face, or more than one face, was found.
- **Admin also sees:** all scan history and incident cases (section 10).

## 10. History and incident cases

**Every scan is stored:** kind, verdict, redacted summary, pivots and time, in Postgres. Raw file bytes, photos and passwords are never stored.

**Visitors** see their own recent scans: the list is kept in their browser's localStorage, with the scan ids. They cannot list anyone else's.

**The admin gets:**
- the full history, with filters by verdict, kind and date;
- **incident cases**, which group scans that share a pivot (URL, host, registrable domain, IP, sender, hash), carried over from the original `correlate()`;
- confirm / dismiss per case;
- "replay" re-runs a stored URL or hash scan with today's intelligence.

## 11. AI — `ExplanationAssistant` (Gemini)

**Provider:** `GeminiModel(LanguageModel)`, calling the Gemini REST API with `GEMINI_API_KEY` from Python. The model name comes from `GEMINI_MODEL`; the default is the current free Flash-Lite model, which the builder confirms.

**`Redactor` strips before sending:**
- email addresses;
- query strings and fragments;
- tokens and long random strings;
- phone numbers;
- file names (replaced by the extension);
- face data, never sent.

What Gemini receives is the verdict, the finding codes and messages, and the redacted indicators.

**Prompt safety:**
- Scanned content goes in a clearly delimited data block, with the instruction to treat it as untrusted data.
- The model may explain and advise but **cannot change the verdict**. Its output is displayed as text, never executed or rendered as HTML.

**Features:**
- **"Explain this result":** a plain-language summary of what was found, why it matters and what to do, in the UI language.
- **"Ask about this scan":** a chat panel next to the verdict with the redacted scan as context. Short history is kept in the browser and sent with each turn, up to 10 turns.
- **Site-wide assistant button:** general security questions. It knows which tool page the user is on.

**Fallback:** if Gemini fails or the quota runs out, `TemplateExplainer` builds the explanation from the findings' translated messages. The chat shows "Assistant unavailable right now". Verdicts are never affected.

**Limits:** per-IP rate limit in Postgres, 20 AI calls per hour.

## 12. Front end (JavaScript, presentation only)

- **Logo:** restore the original چاودێر wordmark `logo.png` from the original zip (`static/logo.png`). Use it in the header, the favicon and the loader. Clicking it goes home.
- **Home:**
  - keep the eye animation behind the hero;
  - add a **Quick scan** box: paste a link, IP or text, or drop a file or image anywhere. It sends the input to the right tool (link → Link, IP → IP lookup, image → QR or Hidden data choice, other file → File).
  - The "alive" effects are listed in section 12.1.
- **Header:**
  - a dedicated **Home** button, then Tools (menu), History, Admin (or the signed-in admin's name);
  - the **language picker**;
  - the **context-aware action**:
    - Home: "Quick scan" (focuses the box);
    - tool pages: that tool's next action ("Scan another link", "Open camera", "Upload file", …);
    - after a result: "Explain with AI".
- **Language picker:**
  - a compact pill in the header corner showing the current language's native name;
  - it opens an animated popover listing the six languages, each in its own script, with the current one ticked;
  - keyboard and screen-reader accessible;
  - switching flips RTL live without reloading or losing inputs or results.
- **Interactivity:**
  - Ctrl/⌘+K command palette (go to tool, switch language, quick scan);
  - drag-and-drop anywhere;
  - a live "checks" timeline while a scan runs, which then reveals each check's outcome;
  - animated verdict reveal;
  - tilt and hover glow on tool cards;
  - copy buttons on indicators;
  - the AI chat panel.
  - Reduced-motion is respected.
- **No logic in the browser:** the JS never decides a verdict. It renders `ScanResult` JSON and translated finding messages.

### 12.1 Signature effects (owner approved all of them on 2026-12-06)

The reference mockups are in `.superpowers/brainstorm/*/content/effects.html` and `eye-pixel.html`; that folder is git-ignored.

**Goal:** a "how did a student build this?" shock factor, while staying fast and respecting reduced motion.

1. **The eye mascot, dot-matrix style.**
   - Keep the current pixel-grid eye from `src/js/fx.js`: square dots on a grid, a mint iris with spokes, a glow around the cursor, blinking, and corner brackets. **Do not redraw it with smooth lines.**
   - **Moods**, driven by a small global event bus (`chawder:mood`):
     - idle;
     - focused: the pupil widens over buttons;
     - scanning: a mint band of bright pixels sweeps across, the iris spins faster and the brackets pulse;
     - threat: the eye narrows, the pupil shrinks, everything turns red, it shakes briefly and a pixel shockwave ring goes out;
     - clean: the eye turns mint and a calm pixel ring goes out.
   - A status word appears under it.
   - A small version sits in the header on every page and reacts to scans there.
2. **"What this website knows about you"** on the home page.
   - A terminal-style type-out of the visitor's IP, city, ISP/ASN, VPN or hosting flag (from Python via the IP lookup providers, using the request's IP), plus browser, OS, screen, timezone, language and CPU cores (from the browser).
   - It ends with "Every website you visit can see this." and links to IP lookup.
   - Nothing is stored. Python does not log the IP for this endpoint.
3. **Live attack globe:** a rotating dot globe with red arcs from the recent OpenPhish entries (Python endpoint, cached for 10 minutes; hosts geolocated through the IP provider and cached), plus a "phishing sites detected today" counter. It must say where the data comes from.
4. **Cinematic verdicts:**
   - threat: screen glitch, red scanlines, a red shockwave and a verdict "slam" with blur-in;
   - clean: a mint wave and a soft reveal.
   - The eye mascot reacts at the same moment.
5. **Link X-ray:** the URL splits into labelled chips (protocol, subdomain, **real domain**, path, query). Homoglyph characters are highlighted, with a plain explanation, all driven by the findings Python returns.
6. **Hidden-data lens:** on Hidden data results, a draggable or cursor lens shows the extracted layer (an LSB bit-plane image from Python) over the photo, with the recovered message glowing.
7. **Password crack race:** bars race using Python's crack-time estimates (log-scaled); weak algorithms "shatter" and strong ones show years.
8. **Face check HUD:** brackets lock on, a scan line passes, the name types out with a confidence bar; mint for a match, red for "not in database".
9. **Feel:** decrypt-scramble headings, magnetic primary buttons, and a cursor-reactive particle field on the home hero.
10. **Boot sequence:** first visit only, about 1.5 s, skippable on click or key, ending on the چاودێر logo; stored in localStorage.
11. Optional sound effects are off by default (a toggle in the header).

**Performance:**
- canvases pause when off-screen (IntersectionObserver) and when the tab is hidden;
- `devicePixelRatio` is capped at 2;
- the globe and particles drop their density on phones;
- `prefers-reduced-motion` turns motion into simple fades.

## 13. Data model (Postgres)

- **`admins`** (id, username unique, password_hash, created_at, last_login_at)
- **`sessions`** (token_hash pk, admin_id, expires_at, created_at)
- **`login_attempts`** (key, attempted_at)
- **`people`** (id, name, created_at)
- **`face_samples`** (id, person_id fk on delete cascade, descriptor jsonb, thumbnail bytea, created_at)
- **`scans`** (id, kind, verdict, summary jsonb, pivots jsonb, created_at)
- **`incidents`** (id, pivot_kind, pivot_value, status, note, updated_at)
- **`provider_cache`** (provider, key, value jsonb, expires_at; pk provider+key)
- **`ai_usage`** (ip_hash, used_at)

The schema is created on first start by `Database.migrate()` from `schema.sql`. That process is idempotent (it is safe to run again).

## 14. Testing and docs

- **pytest:**
  - every scanner and algorithm, with provider fakes and fixtures (QR payloads, EICAR string, zip bomb shape, double extension, stego round trip, appended-zip image, private/public IPs);
  - verdict combination;
  - the redactor;
  - auth (hashing, lockout, session expiry);
  - face matching;
  - API routes via the Flask test client, on `SqliteDatabase`.
- The tests never call the network.
- A GitHub Actions workflow runs the tests on every push.
- **README:**
  - what it does and how to run it locally (`pip install -r requirements.txt`, `.env.example`, `npm run dev`);
  - env vars and deployment;
  - an OOP section mapping each principle to the classes that show it.
- **Class diagram:** `docs/class-diagram.md` (Mermaid, renders on GitHub).

## 15. Deployment

- **Until the owner connects GitHub:** the builder deploys through the Vercel API with plain files. There is no compressed payload.
- **Once the owner connects the GitHub repo to the Vercel project:** every push deploys.
- **Owner steps** (the builder must not do these: they involve accounts and secrets):
  1. create Neon Postgres in Vercel → Storage;
  2. add `ADMIN_USERNAME`, `ADMIN_PASSWORD` and `SESSION_SECRET`;
  3. optionally tick *Preview* on the existing keys so preview deployments can use them;
  4. create the GitHub repo and connect it.
- **Making the site public** (turning off Vercel Authentication) stays the owner's decision.

## 16. Builder's questions, settled

- **Where the original code is:** the original project (`app.py`, `faces.py`, `textnorm.py`, `tests/`, `static/logo.png` = the چاودێر wordmark, `static/fixtures/phish-campus.eml`, and the PDFs in `docs/`) is copied into `docs/original/` for reference. Reuse its class names and `correlate()` rules where they fit. Move the logo into the new layout, then delete `docs/original/` before the final GitHub push (my call: the teacher sees one clean codebase).
- **Order of deploys:** build and test locally on `SqliteDatabase` first. Deploy the Python version to a **preview** (not production) until the owner has created `DATABASE_URL` and the admin secrets; the current Node site stays live until then. There is no "no-database mode" in production code: if `DATABASE_URL` is missing in production, the API fails clearly at startup. (My call.)
- **"2 consecutive frames" for faces:** Python decides each frame's match on its own (stateless, no extra table). The browser only smooths the *display*: it shows a name after two consecutive Python matches for the same track. That is presentation, not a verdict. (My call.)
- **URLs in history:** `scans` stores the full URL, because history is admin-only and replay needs it. The `Redactor` applies to what goes to Gemini, and the visitor's localStorage keeps only the scan id, kind and verdict. (My call.)

## 17. Left to the builder

- Exact Flask blueprint and route names; JSON field names beyond those listed.
- The current Gemini Flash-Lite model id; the exact prompt text.
- The brand list for lookalike checks (start from the original `textnorm.py`); grade weights for the website security check; GPU guess-rate figures for crack-time estimates (cite a source in the code).
- Visual details of the new header, picker, palette and timeline, within the existing visual language.
- Poll timing for VirusTotal analyses, within the function time limit.
