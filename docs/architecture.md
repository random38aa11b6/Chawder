# Architecture

## Shape

```
src/                     static front end (HTML pages, CSS, vanilla JS, six locale files)
build.mjs                builds dist/: pages, assets, vendor libraries, threat data
api/index.py             the single Vercel Python function: create_app()
backend/chawder_app/     the Python package
  core/                  Scanner ABC, ScanResult, Finding, Verdict, errors
  scanners/              Url, Qr, File, HiddenData, Ip scanners, site-security checks, registry
  providers/             HTTP clients for RDAP, DNS-over-HTTPS, VirusTotal, Gemini, IP data, feeds
  password_lab/          PasswordAlgorithm family and PasswordLab
  faces/                 FaceMatcher, FaceService
  ai/                    Redactor, TemplateExplainer, ExplanationAssistant
  auth/                  PasswordHasher (argon2), AuthService (sessions, lockout)
  storage/               Database (SQLite/Postgres) and repositories
  incidents.py           groups scans that share evidence into cases
  live.py                live phishing map for the home page
  web/                   Flask app factory, routes, security helpers, Container
tests/                   pytest suite with fakes for every network provider
```

## A request, end to end

1. The browser posts to `/api/scan/link` (for example). Vercel rewrites every `/api/*` request to `api/index.py`.
2. `create_app()` builds the `Container` once per instance (`Container.build(Settings.from_env())`).
3. The route reads the input. It asks `ScannerRegistry.get("link")` for a scanner and calls `scan(request)`.
4. `UrlScanner` asks all its reputation sources at the same time, then checks the Tranco rank, RDAP and DNS, and runs the `SiteSecurityAuditor` with a 15-second deadline. Each finding becomes a `Finding` with a translation key, and the result becomes a `ScanResult` with a `Verdict`.
5. `ScanRepository` stores the result under a random public id. The JSON goes back to the browser.
6. `verdict.js` renders the checks timeline, the verdict, the findings and the tool-specific panels. Text is translated with the `f_*`, `v_*` and `c_*` keys.

A source that fails raises `ProviderUnavailable`. The result lists it under `checks_failed`. If too many sources fail, the verdict is `incomplete`, never "safe".

## Storage

`Database` has two implementations. `SqliteDatabase` is used for tests, local work and previews (in `/tmp`). `PostgresDatabase` is used in production through `DATABASE_URL`. Production refuses to start without it. Each repository owns its table: scans, cache, admins, sessions, login attempts, people and face samples, incident state, and AI usage.

## Security decisions

- **Keys stay on the server.** VirusTotal, Gemini and Safe Browsing keys are read from environment variables and kept inside their provider objects.
- **Admin auth.** argon2 password hashes. Session tokens are random, and only their hash is stored. The cookie is `HttpOnly`, `SameSite=Strict` and `Secure`. Accounts lock after repeated failures. Every state-changing admin route requires the same origin.
- **Server-side fetches are pinned.** The site-security probe resolves DNS once, refuses private addresses and connects to the resolved IP, which blocks DNS rebinding.
- **AI input is redacted.** `Redactor` removes emails, phone numbers, tokens, query strings and the last IP octet. Only allow-listed fields go into a `<scan_data>` block, and the system prompt tells the model to treat that block as data. Calls are rate-limited per hashed IP.
- **Uploads are bounded.** Requests are capped at 4.4 MB. Files are inspected in memory and discarded.
- **Faces.** The browser computes the 128-number descriptors. The server stores only descriptors and a small thumbnail, and only an admin can add people.

## Front end

There are no frameworks. `core.js` handles i18n, storage and events. `api.js` wraps fetch. `shell.js` provides the header, language picker, palette, drag-and-drop routing and boot sequence. `fx.js` draws the pixel eye and its moods. `verdict.js` renders results, and `assistant.js` is the chat drawer. Each page has a small script in `js/pages/`. The six locales are checked for completeness by `tests/test_locales.py`.
