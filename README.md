# Chawder

Link, email, QR, file and screenshot scanning, plus live face verification.

Live: https://chawder-memory-archive.vercel.app

## Pages
`/` home · `/link` · `/email` · `/qr` · `/file` · `/screenshot` · `/face` · `/cases` · `/activity` · `/privacy`

## Live intelligence (free, no keys)
- **Tranco** top 250k sites and **Phishing.Database** active domains are downloaded at build time into `dist/data`.
- **OpenPhish** feed, **RDAP** (domain age and registrar), **Google DNS-over-HTTPS** and **CIRCL hashlookup** are queried live by the `/api` functions.
- Optional Vercel environment variables: `GOOGLE_SAFE_BROWSING_KEY` and `MALWAREBAZAAR_KEY`.

Only the URL, the domain or the file's SHA-256 leaves the browser. Files, screenshots and faces stay on the device.

## Face verification
The page detects faces with face-api (TensorFlow.js), outlines each one and matches it against:
1. **The organization roster**: `src/people/people.json`, shipped with the site.
2. **People saved on this device**: register them on the *Register* tab (camera or photo, with consent).

To add someone to the shipped roster:
- Register them on the device, open *People → Export roster*, and paste their entry (with the `descriptor`) into `people` in `src/people/people.json`; **or**
- put a clear front-facing photo at `src/people/<name>.jpg` and add `{ "name": "…", "photo": "<name>.jpg" }`.

`threshold` (default 0.5) controls match strictness: lower means stricter.

The camera needs HTTPS and a normal browser tab. Embedded previews, such as the one inside the Claude app, block camera access.

## Develop
```
npm install
npm run dev        # build + local server on http://localhost:8790
```

## Deploy
`vercel.json` runs `node unpack.mjs && node build.mjs`. `unpack.mjs` restores `build.mjs` and `src/` from the compressed bundle in `payload/` (this was used to deploy through the API). With the Vercel CLI or a Git connection you can deploy the source directly: set the build command to `node build.mjs`, and `payload/` and `unpack.mjs` are no longer needed.
