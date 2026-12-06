// Shared helpers for the reputation functions. Free sources only, no keys required:
//   OpenPhish public feed, Phishing.Database (active domains), Tranco top sites,
//   RDAP (domain registration), Google DNS-over-HTTPS, CIRCL hashlookup.
// Optional: GOOGLE_SAFE_BROWSING_KEY, MALWAREBAZAAR_KEY environment variables.
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const UA = { 'user-agent': 'Chawder/2.0 (+security scanner)' };
const cache = new Map();
const HOUR = 3600e3;

async function cached(key, ttl, fn) {
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < ttl) return hit.value;
  if (hit && hit.pending) return hit.pending;
  const pending = fn().then(value => { cache.set(key, { value, at: Date.now() }); return value; })
    .catch(err => { cache.delete(key); throw err; });
  cache.set(key, { pending, at: 0 });
  return pending;
}

async function getText(url, ms = 8000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    const r = await fetch(url, { headers: UA, signal: ctrl.signal, redirect: 'follow' });
    if (!r.ok) throw new Error(url + ' -> ' + r.status);
    return await r.text();
  } finally { clearTimeout(timer); }
}
async function getJSON(url, ms) { return JSON.parse(await getText(url, ms)); }

// Data files are produced by build.mjs into dist/data. Read from disk when bundled,
// otherwise from this deployment's own static files, otherwise from the original source.
async function dataFile(name, req, fallbackUrl) {
  for (const p of [path.join(process.cwd(), 'dist', 'data', name), path.join(__dirname, '..', 'dist', 'data', name)]) {
    try { return fs.readFileSync(p, 'utf8'); } catch (e) { /* try next */ }
  }
  const host = req && req.headers && (req.headers['x-forwarded-host'] || req.headers.host);
  if (host) {
    const proto = host.startsWith('localhost') ? 'http' : 'https';
    try { return await getText(`${proto}://${host}/data/${name}`, 15000); } catch (e) { /* fall through */ }
  }
  return fallbackUrl ? getText(fallbackUrl, 20000) : '';
}

const lines = t => t.split(/\r?\n/).map(s => s.trim().toLowerCase()).filter(s => s && !s.startsWith('#'));

function topSites(req) {
  return cached('tranco', 24 * HOUR, async () => {
    const t = await dataFile('top-sites.txt', req, null);
    const m = new Map();
    lines(t).forEach((d, i) => m.set(d, i + 1));
    return m;
  });
}
function phishDomains(req) {
  return cached('phishdb', 12 * HOUR, async () => new Set(lines(await dataFile('phish-domains.txt', req,
    'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt'))));
}
function openPhish() {
  return cached('openphish', HOUR, async () => {
    const urls = lines(await getText('https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'));
    const hosts = new Set();
    for (const u of urls) { try { hosts.add(new URL(u).hostname.replace(/^www\./, '')); } catch (e) { /* skip */ } }
    return { urls: new Set(urls.map(u => u.replace(/\/$/, ''))), hosts };
  });
}

function registrable(host) {
  const l = host.split('.');
  if (l.length <= 2) return host;
  const sld = l[l.length - 2];
  if (l[l.length - 1].length === 2 && ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go'].includes(sld)) return l.slice(-3).join('.');
  return l.slice(-2).join('.');
}

async function dns(name, type) {
  const j = await cached('dns:' + type + ':' + name, 10 * 60e3, () => getJSON(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`, 5000));
  const code = { A: 1, AAAA: 28, MX: 15, TXT: 16 }[type];
  return { status: j.Status, answers: (j.Answer || []).filter(a => a.type === code).map(a => String(a.data).replace(/^"|"$/g, '').replace(/"\s*"/g, '')) };
}

async function rdap(domain) {
  return cached('rdap:' + domain, 24 * HOUR, async () => {
    try {
      const d = await getJSON('https://rdap.org/domain/' + encodeURIComponent(domain), 7000);
      const ev = Object.fromEntries((d.events || []).map(e => [e.eventAction, e.eventDate]));
      let registrar = null;
      for (const e of d.entities || []) {
        if ((e.roles || []).includes('registrar')) {
          const fn = ((e.vcardArray || [])[1] || []).find(v => v[0] === 'fn');
          registrar = fn ? fn[3] : (e.publicIds || [])[0]?.identifier || null;
        }
      }
      return { created: ev.registration || null, expires: ev.expiration || null, registrar };
    } catch (e) { return { created: null, error: true }; }
  });
}

async function safeBrowsing(url) {
  const key = process.env.GOOGLE_SAFE_BROWSING_KEY;
  if (!key) return null;
  try {
    const r = await fetch('https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + key, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client: { clientId: 'chawder', clientVersion: '2.0' }, threatInfo: {
        threatTypes: ['SOCIAL_ENGINEERING', 'MALWARE', 'UNWANTED_SOFTWARE'], platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'], threatEntries: [{ url }] } })
    });
    const j = await r.json();
    return (j.matches || []).map(m => m.threatType);
  } catch (e) { return null; }
}

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', status === 200 ? 's-maxage=600, stale-while-revalidate=3600' : 'no-store');
  res.end(JSON.stringify(body));
}
const ageDays = iso => iso ? Math.floor((Date.now() - Date.parse(iso)) / 864e5) : null;

module.exports = { cached, getText, getJSON, topSites, phishDomains, openPhish, registrable, dns, rdap, safeBrowsing, send, ageDays, zlib };
