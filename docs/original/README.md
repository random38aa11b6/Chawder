# چاودێر · Chawder

A local, desktop-first cybersecurity exhibition app. Python/Flask backend (object-oriented); the browser frontend is HTML, CSS and presentation-only JavaScript (the final clarification supersedes the Python-only line in the planning PDF). All verdicts are decided in Python.

## Run on your laptop

Python 3.11 or 3.12:

```sh
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
cp .env.example .env             # then add keys (optional)
python app.py
```

Open http://127.0.0.1:7860. The server listens only on the laptop. SQLite is created beside the app (`chawder.sqlite3`). Run the tests with `python -m unittest discover -s tests`.

## Languages

English, Kurdish Sorani, Arabic, Turkish, Persian and Russian, chosen from the header selector. Files: `static/locales/<code>.json` (missing keys fall back to English). Sorani, Arabic and Persian are right-to-left; domains, addresses and hashes stay left-to-right in every language. Switching languages keeps the open scan, verdict and incident. **Have a native speaker review the security wording before the event**, especially Sorani and the Face check text.

## What each scanner checks

| Scanner | Checks |
|---|---|
| Link | Scheme, userinfo `@` tricks, Punycode, mixed/whole-script look-alikes, hidden direction characters (U+202E and friends), numeric IPs, campus look-alikes, Safe Browsing reputation (origin + path only). The link is never opened or followed. |
| Email | Authentication headers (SPF/DKIM/DMARC) kept apart from phishing signals; "sender unverified / auth missing" when headers are absent; From vs Reply-To; display-name impersonation; HTML link text vs real `href`; urgency wording in all six languages after script/diacritic normalisation. |
| QR | Decodes without opening; web payloads go through the link scanner; WIFI:, mailto:, tel:, sms:, otpauth: are classified (Wi-Fi, SMS and OTP-enrolment codes are marked suspicious). |
| File | Size limit, magic-byte type vs extension, double extensions, ZIP listing with entry/size/ratio limits (nothing is extracted), SHA-256, ClamAV. Missing ClamAV or signatures = "scan incomplete". |
| Screenshot | QR decoding plus Tesseract OCR in whichever of `eng, ckb, ara, fas, tur, rus` are installed; extracted links become clickable hotspots. |

Correlation pivots across a case: hostname, registrable domain, IP, sender address, sender domain and file hash. Only the analyst confirms or dismisses a link. Severity (low → critical) escalates as sources accumulate and replay shows it step by step.

## Exhibition resilience

Reputation answers and AI explanations are cached in SQLite and reused if Wi-Fi drops or quota runs out. Fixtures: the fictional `wifi-renewal.example` host always scores as an exhibition phishing sample; with ClamAV missing, the standard EICAR test file is still reported (labelled as a fixture). Ready-made inputs are in `static/fixtures/` (`phish-campus.eml`, `screenshot-sample.png`) and `static/sample.png` (QR poster). Live reputation for real links shows "unavailable" when offline. OCR has no offline fixture: without Tesseract the QR in a screenshot still works but text hotspots do not.

## Live services (optional)

| Capability | Setup |
|---|---|
| URL reputation | `SAFE_BROWSING_API_KEY` in `.env` (non-commercial use). |
| File scanning | Install ClamAV, run FreshClam, `clamscan` on PATH. |
| Screenshot text | Install Tesseract; add `ckb.traineddata` (Sorani) and the Arabic, Persian, Turkish and Russian data. Check with `tesseract --list-langs`. |
| AI explanations | `GEMINI_API_KEY` (and optional `GEMINI_MODEL`). The model receives only finding codes and the locked verdict, labelled as untrusted data. It cannot change a verdict. |

Keys live only in `.env` or the environment. `.env` and `*.sqlite3` are in `.gitignore` and must not be zipped.

## Face check (opt-in)

An extra page for volunteers, not a scanner.

- A volunteer **enrols** with a name, a fictional student ID, a department and an explicit consent tick. Only a numeric face template and those typed fields are stored, never photos.
- **Check face** takes three frames from the webcam and answers *In database* (showing the profile they registered) or *Not in database*. Nobody else's face is stored, and checks are never written to scan history.
- A basic motion check rejects a frozen image. It is **not full liveness detection**: a photo waved in front of the camera can still fool it, so don't present it as spoof-proof.
- A visible "Camera active" badge shows while the camera runs, and "Delete all face data" wipes everything.
- Needs two model files; see `models/README.txt`. Use fictional or volunteer data only. Do not link it to real student records or outside lookup services.

Check local rules and the exhibition organisers' policy before showing any face recognition in public.

## Exhibition walkthrough

1. Email: scan `static/fixtures/phish-campus.eml`; QR: use the sample poster. Both are labelled exhibition samples.
2. Create an incident, add both scans, open the shared hostname, confirm it, and drag the replay slider to watch severity escalate.
3. Switch language and use **Ask about this scan**.
4. Screenshot: `static/fixtures/screenshot-sample.png`. File: a harmless EICAR test file.
5. Face check: enrol one team member, then check them and a non-enrolled person.

## Limits

Copied headers cannot prove who sent an email. File verdicts depend on ClamAV signatures. Results report only the checks actually run.
