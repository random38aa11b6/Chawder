/* Chawder scan engine. Static analysis runs in the browser; reputation comes from /api
   (only a URL, a domain or a file hash is ever sent). Every finding carries a level:
   bad (threat), warn (warning sign), ok (positive evidence), info (context or a check that could not run). */
(function () {
'use strict';

/* ---------- text normalisation ---------- */
const BIDI = /[؜‎‏‪-‮⁦-⁩]/g;
const INVIS = /[​‌‍⁠﻿ـ]/g;
const CMAP = {};
'٠١٢٣٤٥٦٧٨٩'.split('').forEach((c, i) => CMAP[c] = String(i));
'۰۱۲۳۴۵۶۷۸۹'.split('').forEach((c, i) => CMAP[c] = String(i));
Object.assign(CMAP, { 'ك': 'ک', 'ي': 'ی', 'ى': 'ی', 'ې': 'ی', 'ێ': 'ی', 'ە': 'ه', 'ة': 'ه', 'ۆ': 'و', 'ڕ': 'ر', 'ڵ': 'ل', 'ı': 'i' });
function normalize(text) {
  const s = String(text).replace(/İ/g, 'i').normalize('NFKD').replace(/\p{Mn}/gu, '').replace(INVIS, '').replace(BIDI, '').toLowerCase();
  let out = ''; for (const c of s) out += CMAP[c] ?? c; return out;
}
const CUES = {
  en: ['urgent', 'urgently', 'immediately', 'act now', 'verify your', 'password', 'account suspended', 'confirm your identity', 'within 24 hours', 'unusual activity', 'locked', 'final notice'],
  ckb: ['بە پەلە', 'وشەی نهێنی', 'پاسۆرد', 'پشتڕاستکردنەوەی هەژمار', 'هەژمارەکەت ڕادەگیرێت', 'هەژمارەکەت دادەخرێت'],
  ar: ['عاجل', 'فورا', 'كلمة المرور', 'تحقق من حسابك', 'سيتم تعليق حسابك', 'تأكيد هويتك', 'خلال 24 ساعة'],
  tr: ['acil', 'hemen', 'şifrenizi', 'şifreniz', 'hesabınız askıya', 'doğrulayın', 'kimliğinizi doğrulayın', '24 saat içinde'],
  fa: ['فوری', 'رمز عبور', 'حساب شما مسدود', 'تایید هویت', 'تأیید هویت', 'ظرف 24 ساعت'],
  ru: ['срочно', 'немедленно', 'подтвердите', 'пароль', 'ваш аккаунт заблокирован', 'в течение 24 часов']
};
const reEsc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const CUE_RE = Object.fromEntries(Object.entries(CUES).map(([l, cs]) => [l, cs.map(c => new RegExp('(?<![\\p{L}\\p{N}_])' + reEsc(normalize(c)) + '(?![\\p{L}\\p{N}_])', 'u'))]));
const urgencyLanguages = text => { const f = normalize(text); return Object.keys(CUE_RE).filter(l => CUE_RE[l].some(p => p.test(f))); };

const CONFUSABLE = new Set('аеорсхуіјѕԁԛɡοѵӏ');
const SCRIPT_RE = ['Latin', 'Cyrillic', 'Greek', 'Arabic', 'Hebrew', 'Armenian', 'Georgian', 'Han', 'Hiragana', 'Katakana', 'Hangul', 'Thai', 'Devanagari'].map(s => [s, new RegExp('\\p{Script=' + s + '}', 'u')]);
const scriptOf = c => { if (!/\p{L}/u.test(c)) return null; for (const [n, re] of SCRIPT_RE) if (re.test(c)) return n; return 'Other'; };
function homoglyph(host) {
  for (const label of host.split('.')) {
    const ch = [...label], scripts = new Set(ch.map(scriptOf).filter(Boolean));
    if (scripts.size > 1) return 'mixed';
    const letters = ch.filter(c => /\p{L}/u.test(c));
    if (letters.length && /[^\x00-\x7f]/.test(label) && letters.every(c => CONFUSABLE.has(c))) return 'whole';
  }
  return null;
}
function registrable(host) {
  const l = host.split('.'); if (l.length <= 2) return host;
  if (l[l.length - 1].length === 2 && ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go'].includes(l[l.length - 2])) return l.slice(-3).join('.');
  return l.slice(-2).join('.');
}
function punyDecode(input) {
  const base = 36, tmin = 1, tmax = 26; const out = []; let n = 128, i = 0, bias = 72;
  let b = input.lastIndexOf('-'); if (b < 0) b = 0;
  for (let j = 0; j < b; j++) out.push(input.charCodeAt(j));
  const adapt = (d, num, first) => { d = first ? Math.floor(d / 700) : d >> 1; d += Math.floor(d / num); let k = 0; while (d > 455) { d = Math.floor(d / 35); k += base; } return k + Math.floor(36 * d / (d + 38)); };
  for (let idx = b > 0 ? b + 1 : 0; idx < input.length;) {
    const old = i;
    for (let w = 1, k = base; ; k += base) {
      if (idx >= input.length) throw new Error('puny');
      const cp = input.charCodeAt(idx++);
      const d = cp - 48 < 10 ? cp - 22 : cp - 65 < 26 ? cp - 65 : cp - 97 < 26 ? cp - 97 : base;
      if (d >= base) throw new Error('puny');
      i += d * w; const tt = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
      if (d < tt) break; w *= base - tt;
    }
    bias = adapt(i - old, out.length + 1, old === 0); n += Math.floor(i / (out.length + 1)); i %= out.length + 1; out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}
const toUnicode = h => h.split('.').map(l => l.startsWith('xn--') ? punyDecode(l.slice(4)) : l).join('.');

/* ---------- results ---------- */
const F = (code, level, detail = '', group = 'heur') => ({ code, level, detail: String(detail ?? ''), group });
const pivot = (kind, value) => ({ kind, value });
const cps = s => [...new Set((s.match(BIDI) || []).map(c => 'U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')))].sort().join(', ');
const HIGH = new Set(['phishing', 'malware_url', 'malware_file']);
const ORDER = ['malware_url', 'malware_file', 'phishing', 'suspicious', 'unknown', 'incomplete', 'clear'];
function score(verdict, findings) {
  const warn = findings.filter(f => f.level === 'warn').length, ok = findings.filter(f => f.level === 'ok').length;
  if (HIGH.has(verdict)) return Math.min(99, 88 + findings.filter(f => f.level === 'bad').length * 3 + warn);
  if (verdict === 'suspicious') return Math.min(84, 44 + warn * 9);
  if (verdict === 'clear') return Math.max(2, 12 - ok * 2);
  if (verdict === 'incomplete') return 35;
  return Math.max(16, 30 - ok * 3);
}
const finish = r => { r.score = score(r.verdict, r.findings); return r; };
async function api(path) {
  const ctrl = new AbortController(); const timer = setTimeout(() => ctrl.abort(), 20000);
  try { const r = await fetch(path, { signal: ctrl.signal }); if (!r.ok) throw new Error(r.status); return await r.json(); }
  finally { clearTimeout(timer); }
}

/* ---------- link ---------- */
const BRANDS = ['paypal', 'apple', 'icloud', 'google', 'gmail', 'microsoft', 'office365', 'outlook', 'live', 'amazon', 'facebook', 'instagram', 'whatsapp', 'netflix',
  'linkedin', 'twitter', 'tiktok', 'telegram', 'snapchat', 'youtube', 'steam', 'roblox', 'binance', 'coinbase', 'metamask', 'dhl', 'fedex', 'ups', 'usps', 'chase', 'wellsfargo', 'bankofamerica', 'hsbc', 'visa', 'mastercard', 'dropbox', 'docusign', 'adobe', 'zoom', 'yahoo'];
const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rebrand.ly', 'ow.ly', 'buff.ly', 'tiny.cc', 'shorturl.at', 'rb.gy', 's.id', 't.ly']);
const RISKY_TLD = new Set(['zip', 'mov', 'top', 'xyz', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'rest', 'cam', 'quest', 'buzz', 'icu', 'sbs', 'cfd', 'lol']);
const isIP = h => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':');

function parseLink(raw) {
  let value = String(raw).trim();
  const out = { findings: [] };
  const c = cps(value);
  if (c) { out.findings.push(F('bidi_override', 'warn', c)); value = value.replace(BIDI, ''); }
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value) && /^[^\s/]+\.[^\s/]{2,}/.test(value)) value = 'https://' + value;
  try {
    if (/\s|\\/.test(value)) throw 0;
    const url = new URL(value);
    if (!/^https?:$/.test(url.protocol) || !url.hostname) throw 0;
    out.url = url; out.value = value; out.host = url.hostname.replace(/\.$/, '').toLowerCase().replace(/^\[|\]$/g, '');
  } catch (e) { out.invalid = true; }
  return out;
}
async function scanLink(raw, opts = {}) {
  const p = parseLink(raw);
  if (p.invalid) return finish({ type: 'link', verdict: 'unknown', target: String(raw).trim(), findings: [...p.findings, F('invalid', 'info')], details: [], hosts: [], pivots: [] });
  const { url, host } = p, findings = p.findings;
  const ip = isIP(host), domain = ip ? host : registrable(host);
  const pivots = [pivot('host', host), pivot('domain', domain)];
  if (ip) pivots.push(pivot('ip', host));
  let readable = host; try { readable = toUnicode(host); } catch (e) { /* keep */ }
  if (url.username || url.password) findings.push(F('userinfo', 'warn', host));
  if (url.protocol === 'http:') findings.push(F('http', 'warn', host));
  if (host.split('.').some(l => l.startsWith('xn--'))) findings.push(F('idna', 'info', readable));
  if (homoglyph(readable)) findings.push(F('homoglyph', 'warn', readable));
  if (ip) findings.push(F('ip', 'warn', host));
  if (SHORTENERS.has(domain)) findings.push(F('shortener', 'warn', domain));
  const tld = host.split('.').pop();
  if (!ip && RISKY_TLD.has(tld)) findings.push(F('risky_tld', 'warn', '.' + tld));
  if (!ip && host.split('.').length > 4) findings.push(F('deep_subdomain', 'warn', host));
  const first = domain.split('.')[0];
  const brand = !ip && BRANDS.find(b => host.split('.').some(l => l.includes(b)) && first !== b);
  if (/(login|signin|verify|secure|account|update|wallet|banking)/i.test(url.pathname + host) && /\.(php|html?)$|\/(wp-|admin)/i.test(url.pathname)) findings.push(F('login_path', 'info', url.pathname));

  let intel = null;
  if (opts.intel !== false) { try { intel = await api('/api/link?url=' + encodeURIComponent(url.href)); } catch (e) { intel = null; } }
  const details = [['d_url', url.href], ['d_scheme', url.protocol.replace(':', '').toUpperCase()], ['d_host', host]];
  if (readable !== host) details.push(['d_unicode', readable]);
  details.push(['d_domain', domain]);
  if (url.pathname && url.pathname !== '/') details.push(['d_path', url.pathname]);
  if (url.search) details.push(['d_query', url.search.slice(0, 200)]);
  let trusted = false;
  if (!intel) findings.push(F('reputation_unavailable', 'info', '', 'intel'));
  else {
    if (intel.listed.length) findings.push(F('rep_listed', 'bad', intel.listed.join(', '), 'intel'));
    else if (intel.sources.length) findings.push(F('rep_clean', 'ok', intel.sources.join(', '), 'intel'));
    if (intel.rank) { findings.push(F('rank_top', 'ok', '#' + intel.rank.toLocaleString('en') + ' · Tranco', 'intel')); details.push(['d_rank', '#' + intel.rank.toLocaleString('en')]); }
    else if (intel.rank === null && !ip) findings.push(F('rank_none', 'info', '', 'intel'));
    const reg = intel.registration;
    if (reg && reg.created) {
      const d = reg.created.slice(0, 10), yrs = Math.floor(reg.ageDays / 365);
      if (reg.ageDays < 30) findings.push(F('age_new', 'warn', d + ' · ' + reg.ageDays + 'd', 'intel'));
      else if (reg.ageDays < 365) findings.push(F('age_young', 'info', d, 'intel'));
      else findings.push(F('age_old', 'ok', d + ' · ' + yrs + 'y', 'intel'));
      details.push(['d_registered', d]);
      if (reg.registrar) details.push(['d_registrar', reg.registrar]);
    } else if (!ip) findings.push(F('age_unknown', 'info', '', 'intel'));
    if (ip) { /* an IP address has no DNS record to check */ }
    else if (intel.dns.resolves === false) findings.push(F('dns_none', 'warn', host, 'intel'));
    else if (intel.dns.resolves) { findings.push(F('dns_ok', 'ok', intel.dns.ips.slice(0, 3).join(', '), 'intel')); if (intel.dns.ips.length) details.push(['d_ip', intel.dns.ips.join(', ')]); }
    trusted = (intel.rank && intel.rank <= 100000) || (reg && reg.ageDays >= 365);
    if (intel.rank && intel.rank <= 20000 && brand) { /* well-known domain that merely contains a brand word */ }
    else if (brand) findings.push(F('brand_lookalike', 'warn', brand));
  }
  if (!intel && brand) findings.push(F('brand_lookalike', 'warn', brand));
  const lv = new Set(findings.map(f => f.level));
  // Impersonation plus several other warning signs is phishing even before a blocklist catches up.
  const warns = findings.filter(f => f.level === 'warn'), deceptive = warns.some(f => ['brand_lookalike', 'homoglyph', 'userinfo', 'bidi_override'].includes(f.code));
  const verdict = lv.has('bad') || (deceptive && warns.length >= 3 && !trusted) ? 'phishing' : lv.has('warn') ? 'suspicious' : intel && trusted ? 'clear' : 'unknown';
  return finish({ type: 'link', verdict, target: url.href, findings, details, hosts: [host], pivots, intel });
}

/* ---------- email ---------- */
function decodeWords(s) {
  return String(s).replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, (m, cs, enc, data) => {
    try { const bytes = enc.toLowerCase() === 'b' ? Uint8Array.from(atob(data), c => c.charCodeAt(0)) : qp(data.replace(/_/g, ' ')); return new TextDecoder(cs).decode(bytes); }
    catch (e) { return m; }
  });
}
function qp(s) {
  s = s.replace(/=\r?\n/g, ''); const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '=' && /^[0-9a-f]{2}$/i.test(s.substr(i + 1, 2))) { out.push(parseInt(s.substr(i + 1, 2), 16)); i += 2; }
    else { const c = s.charCodeAt(i); if (c < 128) out.push(c); else out.push(...new TextEncoder().encode(s[i])); }
  }
  return new Uint8Array(out);
}
function splitMsg(raw) {
  const m = raw.match(/\r?\n\r?\n/);
  const head = m ? raw.slice(0, m.index) : raw, body = m ? raw.slice(m.index + m[0].length) : '';
  const lines = head.replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/);
  if (!/^[\w-]+:/.test(lines[0] || '')) return { headers: {}, body: raw };
  const headers = {};
  for (const line of lines) { const i = line.indexOf(':'); if (i < 1) continue; const k = line.slice(0, i).trim().toLowerCase(); (headers[k] = headers[k] || []).push(line.slice(i + 1).trim()); }
  return { headers, body };
}
const h1 = (h, k) => (h[k] || [])[0] || '';
const param = (v, n) => { const m = new RegExp(n + '\\s*=\\s*"?([^";]+)"?', 'i').exec(v); return m ? m[1] : ''; };
function parseAddr(v) {
  v = decodeWords(v); const m = /^(.*)<([^>]*)>\s*$/.exec(v);
  if (m) return [m[1].trim().replace(/^"|"$/g, ''), m[2].trim()];
  const a = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/.exec(v); return ['', a ? a[0] : v.trim()];
}
function decodePart(headers, body) {
  const cte = h1(headers, 'content-transfer-encoding').toLowerCase(), cs = param(h1(headers, 'content-type'), 'charset') || 'utf-8';
  let bytes;
  if (cte === 'base64') { try { bytes = Uint8Array.from(atob(body.replace(/\s+/g, '')), c => c.charCodeAt(0)); } catch (e) { return body; } }
  else if (cte === 'quoted-printable') bytes = qp(body); else return body;
  try { return new TextDecoder(cs).decode(bytes); } catch (e) { return new TextDecoder().decode(bytes); }
}
function walk(headers, body, out, atts) {
  const ct = (h1(headers, 'content-type') || 'text/plain').toLowerCase(), type = ct.split(';')[0].trim();
  const disp = h1(headers, 'content-disposition');
  if (type.startsWith('multipart/')) {
    const b = param(h1(headers, 'content-type'), 'boundary'); if (!b) return;
    for (const p of body.split('--' + b).slice(1)) { if (p.startsWith('--')) break; const s = splitMsg(p.replace(/^\r?\n/, '')); walk(s.headers, s.body, out, atts); }
  } else if (/attachment/i.test(disp) || param(disp, 'filename') || param(ct, 'name')) {
    atts.push(decodeWords(param(disp, 'filename') || param(ct, 'name') || type));
  } else if (type === 'text/plain' || type === 'text/html') out.push({ type, text: decodePart(headers, body) });
}
const hostOf = s => { s = s.trim(); try { return new URL(s.includes('://') ? s : 'http://' + s).hostname.toLowerCase().replace(/\.$/, ''); } catch (e) { return ''; } };
const looksDest = s => /^(?:https?:\/\/)?[\w.-]+\.[a-z]{2,}(?:[/:?#]\S*)?$/i.test(s.trim());
const URL_RE = /https?:\/\/[^\s<>"')]+/gi;
const linksIn = text => [...new Set((String(text).match(URL_RE) || []).map(m => m.replace(/[.,;:)\]]+$/, '')))].slice(0, 12);
const DANGEROUS_ATT = /\.(exe|scr|com|bat|cmd|js|jse|vbs|vbe|ps1|jar|lnk|msi|iso|img|hta|html?|zip|rar|7z|docm|xlsm)$/i;

async function scanEmail(raw, onStep) {
  const { headers, body } = splitMsg(raw);
  const [name, sender] = parseAddr(h1(headers, 'from'));
  const reply = parseAddr(h1(headers, 'reply-to'))[1], ret = parseAddr(h1(headers, 'return-path'))[1];
  const sDom = (sender.split('@')[1] || '').toLowerCase();
  const findings = [], pivots = [];
  if (sender) { pivots.push(pivot('sender', sender.toLowerCase())); findings.push(F('sender_unverified', 'info', sender)); }
  if (sDom) pivots.push(pivot('sender_domain', sDom));
  const mismatch = !!(sender && reply && sDom !== (reply.split('@')[1] || '').toLowerCase());
  if (mismatch) { findings.push(F('reply_mismatch', 'warn', reply)); pivots.push(pivot('sender', reply.toLowerCase())); }
  const shown = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/.exec(name || '');
  if (shown && (shown[0].split('@')[1] || '').toLowerCase() !== sDom) findings.push(F('display_impersonation', 'warn', shown[0]));
  const brandInName = BRANDS.find(b => normalize(name).replace(/\s/g, '').includes(b));
  if (brandInName && sDom && !sDom.split('.').includes(brandInName) && !sDom.includes(brandInName + '.')) findings.push(F('display_brand', 'warn', name + ' ≠ ' + sDom));
  const auth = [...(headers['authentication-results'] || []), ...(headers['received-spf'] || [])];
  if (auth.length) {
    const joined = auth.join(' ');
    const rep = [...new Set(joined.match(/\b(?:spf|dkim|dmarc)=(?:pass|fail|softfail|neutral|none|temperror|permerror)\b/gi) || [])].map(s => s.toLowerCase()).sort();
    const failed = rep.filter(s => /=(fail|softfail|permerror)/.test(s));
    findings.push(F(failed.length ? 'auth_failed' : 'auth_reported', failed.length ? 'warn' : rep.some(s => /=pass/.test(s)) ? 'ok' : 'info', rep.join(', ') || 'Authentication-Results'));
    const doms = new Set([...joined.matchAll(/(?:header\.d|header\.from|smtp\.mailfrom|envelope-from)=@?(?:[\w.+-]*@)?([\w.-]+)/gi)].map(m => m[1].toLowerCase()));
    if (sDom && doms.size && ![...doms].some(d => d === sDom || d.endsWith('.' + sDom) || sDom.endsWith('.' + d))) findings.push(F('auth_misaligned', 'warn', [...doms].sort().join(', ')));
  } else if (Object.keys(headers).length) findings.push(F('auth_missing', 'info'));
  else findings.push(F('no_headers', 'info'));

  const parts = [], atts = [];
  if (Object.keys(headers).length) walk(headers, body, parts, atts); else parts.push({ type: /<a\s/i.test(raw) ? 'text/html' : 'text/plain', text: raw });
  const anchors = [];
  const text = parts.map(p => {
    if (p.type !== 'text/html') return p.text;
    const doc = new DOMParser().parseFromString(p.text, 'text/html');
    doc.querySelectorAll('a[href]').forEach(a => anchors.push([a.getAttribute('href').trim(), a.textContent.trim()]));
    return doc.body ? doc.body.textContent : p.text;
  }).join('\n') || raw;
  for (const [href, vis] of anchors) {
    if (looksDest(vis) && hostOf(vis) && hostOf(href) && hostOf(vis) !== hostOf(href)) { findings.push(F('link_text_mismatch', 'warn', vis + ' → ' + hostOf(href))); break; }
  }
  const langs = urgencyLanguages(text + ' ' + decodeWords(h1(headers, 'subject')));
  if (langs.length) findings.push(F('email_pressure', 'warn', langs.join(', ')));
  const risky = atts.filter(a => DANGEROUS_ATT.test(a));
  if (risky.length) findings.push(F('attachment_risky', 'warn', risky.join(', ')));

  onStep && onStep(1);
  if (sDom) {
    try {
      const d = await api('/api/domain?d=' + encodeURIComponent(sDom));
      if (d.listed) findings.push(F('sender_listed', 'bad', sDom, 'intel'));
      if (d.spf) findings.push(F('sender_spf_ok', 'ok', d.spf.slice(0, 120), 'intel')); else if (d.spf === null) findings.push(F('sender_spf_missing', 'warn', sDom, 'intel'));
      if (d.dmarc) findings.push(F('sender_dmarc', ['reject', 'quarantine'].includes(d.dmarcPolicy) ? 'ok' : 'info', 'p=' + d.dmarcPolicy, 'intel'));
      else if (d.dmarc === null) findings.push(F('sender_dmarc_missing', 'info', sDom, 'intel'));
      if (d.mx && !d.mx.length) findings.push(F('sender_mx_missing', 'warn', sDom, 'intel'));
      if (d.registration && d.registration.created) {
        if (d.registration.ageDays < 30) findings.push(F('sender_new', 'warn', d.registration.created.slice(0, 10), 'intel'));
        else if (d.registration.ageDays >= 365) findings.push(F('sender_age_old', 'ok', d.registration.created.slice(0, 10), 'intel'));
      }
      if (d.rank) findings.push(F('rank_top', 'ok', sDom + ' #' + d.rank.toLocaleString('en'), 'intel'));
    } catch (e) { findings.push(F('reputation_unavailable', 'info', sDom, 'intel')); }
  }
  onStep && onStep(2);
  const urls = [...new Set([...linksIn(text), ...anchors.map(a => a[0]).filter(h => /^https?:\/\//i.test(h))])].slice(0, 8);
  const links = await Promise.all(urls.map(u => scanLink(u)));
  links.forEach(l => {
    if (['phishing', 'malware_url'].includes(l.verdict)) findings.push(F('link_bad', 'bad', l.target, 'intel'));
    else if (l.verdict === 'suspicious') findings.push(F('link_suspicious', 'warn', l.target + ' — ' + l.findings.filter(f => f.level === 'warn').map(f => f.code).join(', ')));
  });
  const lv = new Set(findings.map(f => f.level));
  const verdict = lv.has('bad') ? 'phishing' : lv.has('warn') ? 'suspicious' : findings.some(f => f.code === 'sender_spf_ok' || f.code === 'auth_reported' && f.level === 'ok') && links.every(l => l.verdict === 'clear') ? 'clear' : 'unknown';
  const allPivots = new Map(); [...pivots, ...links.flatMap(l => l.pivots)].forEach(p => allPivots.set(p.kind + ':' + p.value, p));
  const details = [['d_from', (name ? name + ' <' + sender + '>' : sender) || '—'], ['d_reply', reply || '—'], ['d_return', ret || '—'], ['d_subject', decodeWords(h1(headers, 'subject')) || '—'], ['d_date', h1(headers, 'date') || '—'], ['d_links', String(urls.length)]];
  if (atts.length) details.push(['d_attachments', atts.join(', ')]);
  return finish({ type: 'email', verdict, target: decodeWords(h1(headers, 'subject')) || sender || t('email'), findings, details, hosts: [...new Set(links.flatMap(l => l.hosts))], pivots: [...allPivots.values()],
    links: links.map(l => ({ target: l.target, verdict: l.verdict, score: l.score })) });
}
const t = k => window.Chawder && window.Chawder.t ? window.Chawder.t(k) : k;

/* ---------- QR / screenshot ---------- */
const QR_KINDS = [['wifi:', 'WIFI'], ['mailto:', 'mailto'], ['tel:', 'tel'], ['sms:', 'sms'], ['smsto:', 'sms'], ['otpauth:', 'otpauth'], ['bitcoin:', 'crypto'], ['ethereum:', 'crypto'], ['begin:vcard', 'vcard'], ['geo:', 'geo']];
const QR_RISKY = new Set(['WIFI', 'otpauth', 'sms', 'crypto']);
const classifyQr = p => { const low = p.trim().toLowerCase(); for (const [a, k] of QR_KINDS) if (low.startsWith(a)) return k; if (/^https?:\/\//.test(low)) return 'url'; return 'text'; };
function canvasOf(img, max = 2400) {
  const s = Math.min(1, max / Math.max(img.width, img.height)), c = document.createElement('canvas');
  c.width = Math.max(1, Math.round(img.width * s)); c.height = Math.max(1, Math.round(img.height * s));
  c.getContext('2d', { willReadFrequently: true }).drawImage(img, 0, 0, c.width, c.height); return c;
}
function decodeQr(img) {
  if (typeof jsQR !== 'function') return null;
  for (const max of [1600, 800, 2400]) {
    const c = canvasOf(img, max), d = c.getContext('2d').getImageData(0, 0, c.width, c.height);
    const code = jsQR(d.data, d.width, d.height, { inversionAttempts: 'attemptBoth' });
    if (code && code.data) { const L = code.location; return { text: code.data, polygon: [L.topLeftCorner, L.topRightCorner, L.bottomRightCorner, L.bottomLeftCorner].map(p => [+(p.x / c.width).toFixed(4), +(p.y / c.height).toFixed(4)]) }; }
  }
  return null;
}
async function ocr(img, onProgress) {
  try {
    if (!window.Tesseract) await new Promise((ok, bad) => { const s = document.createElement('script'); s.src = 'https://cdn.jsdelivr.net/npm/tesseract.js@5.1.1/dist/tesseract.min.js'; s.onload = ok; s.onerror = bad; document.head.appendChild(s); });
    const c = canvasOf(img);
    const worker = await Tesseract.createWorker('eng', 1, { logger: m => onProgress && m.status === 'recognizing text' && onProgress(m.progress) });
    const { data } = await worker.recognize(c); await worker.terminate();
    const hotspots = [];
    for (const w of data.words || []) for (const url of linksIn(w.text)) if (hotspots.length < 8) {
      const b = w.bbox; hotspots.push({ url, box: [b.x0 / c.width, b.y0 / c.height, (b.x1 - b.x0) / c.width, (b.y1 - b.y0) / c.height] });
    }
    const bare = [...(data.text || '').matchAll(/\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|co|info|xyz|top|me|app|site|online|link|example)(?:\/[^\s]*)?)/gi)].map(m => m[1]);
    return { ok: true, hotspots, text: data.text || '', bare };
  } catch (e) { return { ok: false, hotspots: [], text: '', bare: [] }; }
}
async function scanImage(img, screenshot, onProgress, name) {
  const findings = [], regions = [], urls = [], details = [];
  let risky = false, hotspots = [], ocrText = '', payload = null;
  const qr = decodeQr(img);
  if (qr) {
    payload = qr.text; regions.push(qr.polygon);
    const kind = classifyQr(qr.text); details.push(['qr_payload', qr.text.slice(0, 400)], ['d_qr_type', kind]);
    if (kind === 'url') urls.push(...linksIn(qr.text));
    else { risky = QR_RISKY.has(kind); findings.push(F('non_web_qr', risky ? 'warn' : 'info', kind)); }
  } else if (!screenshot) findings.push(F('no_qr', 'info'));
  if (screenshot) {
    const o = await ocr(img, onProgress);
    hotspots = o.hotspots; ocrText = o.text;
    urls.push(...hotspots.map(h => h.url), ...o.bare.filter(b => !hotspots.some(h => h.url.includes(b))).slice(0, 4));
    findings.push(F(o.ok ? 'ocr_checked' : 'ocr_unavailable', 'info', o.ok ? String(urls.length) : ''));
    const langs = urgencyLanguages(o.text);
    if (langs.length) findings.push(F('email_pressure', 'warn', langs.join(', ')));
    if (qr) findings.push(F('qr_found', 'info', qr.text.slice(0, 80)));
  }
  details.push(['d_size_px', img.width + ' × ' + img.height]);
  const links = await Promise.all([...new Set(urls)].slice(0, 8).map(u => scanLink(u)));
  links.forEach(l => {
    if (['phishing', 'malware_url'].includes(l.verdict)) findings.push(F('link_bad', 'bad', l.target, 'intel'));
    else if (l.verdict === 'suspicious') findings.push(F('link_suspicious', 'warn', l.target));
    else if (l.verdict === 'clear') findings.push(F('link_clear', 'ok', l.target, 'intel'));
    else findings.push(F('link_unknown', 'info', l.target, 'intel'));
  });
  const lv = new Set(findings.map(f => f.level));
  let verdict = lv.has('bad') ? 'phishing' : lv.has('warn') ? 'suspicious' : links.length && links.every(l => l.verdict === 'clear') ? 'clear' : 'unknown';
  if (!qr && !links.length && !screenshot) verdict = 'incomplete';
  const pv = new Map(); links.flatMap(l => l.pivots).forEach(p => pv.set(p.kind + ':' + p.value, p));
  return finish({ type: screenshot ? 'screenshot' : 'qr', verdict, target: payload || (links[0] && links[0].target) || name || 'image', findings, details, regions, hotspots, ocrText,
    hosts: [...new Set(links.flatMap(l => l.hosts))], pivots: [...pv.values()], links: links.map(l => ({ target: l.target, verdict: l.verdict, score: l.score })) });
}

/* ---------- file ---------- */
const MAX_FILE = 25 * 1024 * 1024;
const MAGIC = [[[0x4d, 0x5a], 'exe'], [[0x7f, 0x45, 0x4c, 0x46], 'elf'], [[0x25, 0x50, 0x44, 0x46, 0x2d], 'pdf'], [[0x50, 0x4b, 3, 4], 'zip'],
  [[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 'png'], [[0xff, 0xd8, 0xff], 'jpg'], [[0x47, 0x49, 0x46, 0x38], 'gif'], [[0x52, 0x49, 0x46, 0x46], 'riff'],
  [[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], 'ole'], [[0x52, 0x61, 0x72, 0x21], 'rar'], [[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], '7z'], [[0x1f, 0x8b], 'gzip'],
  [[0xcf, 0xfa, 0xed, 0xfe], 'macho'], [[0xca, 0xfe, 0xba, 0xbe], 'macho'], [[0x23, 0x21], 'script'], [[0x4c, 0, 0, 0, 1, 0x14, 2, 0], 'lnk']];
const EXT_FOR = { exe: ['.exe', '.dll', '.sys', '.scr', '.com', '.ocx', '.cpl'], elf: ['', '.elf', '.bin', '.so', '.o'], macho: ['', '.dylib', '.bin', '.o', '.app'],
  script: ['', '.sh', '.py', '.pl', '.command', '.rb'], pdf: ['.pdf'], png: ['.png'], jpg: ['.jpg', '.jpeg', '.jfif'], gif: ['.gif'], riff: ['.webp', '.wav', '.avi'], gzip: ['.gz', '.tgz'],
  zip: ['.zip', '.docx', '.xlsx', '.pptx', '.jar', '.apk', '.odt', '.ods', '.odp', '.epub', '.docm', '.xlsm', '.ipa', '.aab'], ole: ['.doc', '.xls', '.ppt', '.msi', '.msg'], rar: ['.rar'], '7z': ['.7z'], lnk: ['.lnk'] };
const EXECUTABLE = new Set(['exe', 'elf', 'macho', 'script', 'lnk']);
const EXEC_EXT = new Set(['.exe', '.scr', '.com', '.bat', '.cmd', '.js', '.jse', '.vbs', '.ps1', '.jar', '.lnk', '.msi', '.hta', '.dll', '.apk']);
const DOUBLE_EXT = /\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|mp4|mp3)\s*\.(?:exe|scr|com|bat|cmd|js|vbs|ps1|jar|lnk|msi|hta)$/i;
const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!' + '$H+H*';
const suffixOf = n => { const b = n.split(/[\\/]/).pop(); const i = b.lastIndexOf('.'); return i > 0 ? b.slice(i).toLowerCase() : ''; };
const detect = b => (MAGIC.find(([m]) => m.every((v, i) => b[i] === v)) || [])[1] || null;
function entropy(b) {
  const n = Math.min(b.length, 4 * 1024 * 1024); if (!n) return 0;
  const f = new Uint32Array(256); for (let i = 0; i < n; i++) f[b[i]]++;
  let e = 0; for (const c of f) if (c) { const p = c / n; e -= p * Math.log2(p); } return e;
}
function inspectZip(b) {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength); let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) return { error: 'archive_unreadable' };
  const count = dv.getUint16(eocd + 10, true), offset = dv.getUint32(eocd + 16, true);
  if (count === 0xffff || offset === 0xffffffff) return { error: 'archive_limits' };
  let p = offset, unpacked = 0, encrypted = false; const names = [];
  try {
    for (let n = 0; n < count; n++) {
      if (dv.getUint32(p, true) !== 0x02014b50) return { error: 'archive_unreadable' };
      if (dv.getUint16(p + 8, true) & 1) encrypted = true;
      unpacked += dv.getUint32(p + 24, true);
      const nl = dv.getUint16(p + 28, true), el = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true);
      names.push(new TextDecoder().decode(b.subarray(p + 46, p + 46 + nl))); p += 46 + nl + el + cl;
    }
  } catch (e) { return { error: 'archive_unreadable' }; }
  return { names, unpacked, encrypted, bomb: count > 2000 || unpacked > 500 * 1048576 || unpacked > 200 * Math.max(1, b.length) };
}
const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join('');
async function scanFile(name, bytes, onStep) {
  const [s256, s1] = await Promise.all([crypto.subtle.digest('SHA-256', bytes), crypto.subtle.digest('SHA-1', bytes)]);
  const sha256 = hex(s256), sha1 = hex(s1);
  const findings = [], pivots = [pivot('sha256', sha256)];
  const details = [['d_name', name], ['d_size', window.Chawder.fmtBytes(bytes.length)], ['sha256', sha256], ['sha1', sha1]];
  if (bytes.length > MAX_FILE) { findings.push(F('file_too_large', 'info', window.Chawder.fmtBytes(bytes.length))); return finish({ type: 'file', verdict: 'incomplete', target: name, findings, details, hosts: [], pivots }); }
  const c = cps(name); if (c) findings.push(F('bidi_override', 'warn', c));
  const clean = name.replace(BIDI, ''), suffix = suffixOf(clean), kind = detect(bytes);
  details.push(['d_type', kind ? kind.toUpperCase() : (suffix || '—')]);
  const ent = entropy(bytes); details.push(['d_entropy', ent.toFixed(2) + ' / 8']);
  if (kind) {
    const known = !!suffix && Object.entries(EXT_FOR).some(([k, ex]) => k !== kind && ex.includes(suffix));
    if (!(EXT_FOR[kind] || []).includes(suffix) && (EXECUTABLE.has(kind) || known)) findings.push(F('file_mismatch', 'warn', (suffix || '(none)') + ' ≠ ' + kind));
    if (EXECUTABLE.has(kind)) findings.push(F('file_executable', 'info', kind));
  }
  if (DOUBLE_EXT.test(clean)) findings.push(F('double_extension', 'warn', clean));
  if (EXECUTABLE.has(kind) && ent > 7.2) findings.push(F('packed', 'info', ent.toFixed(2)));
  if (kind === 'zip') {
    const z = inspectZip(bytes);
    if (z.error) findings.push(F(z.error, 'info'));
    else {
      details.push(['d_archive', z.names.length + ' · ' + window.Chawder.fmtBytes(z.unpacked)]);
      if (z.bomb) findings.push(F('archive_limits', 'warn', z.names.length + ' entries'));
      if (z.encrypted) findings.push(F('archive_encrypted', 'warn'));
      const risky = z.names.filter(n => EXEC_EXT.has(suffixOf(n)) || DOUBLE_EXT.test(n));
      if (risky.length) findings.push(F('archive_executable', 'warn', risky.slice(0, 4).join(', ')));
      if (/\.(docm|xlsm|pptm)$/.test(suffix) || z.names.some(n => /vbaProject\.bin$/i.test(n))) findings.push(F('office_macros', 'warn'));
      details.push(['d_contents', z.names.slice(0, 12).join('\n') + (z.names.length > 12 ? '\n…' : '')]);
    }
  }
  if (kind === 'pdf') {
    const txt = new TextDecoder('latin1').decode(bytes.subarray(0, Math.min(bytes.length, 4 * 1048576)));
    const acts = ['/JavaScript', '/JS', '/OpenAction', '/Launch', '/EmbeddedFile'].filter(k => txt.includes(k));
    if (acts.length) findings.push(F('pdf_active', acts.some(a => a === '/Launch' || a === '/JavaScript') ? 'warn' : 'info', acts.join(' ')));
  }
  if (new TextDecoder('latin1').decode(bytes.subarray(0, 1024)).includes(EICAR)) findings.push(F('eicar', 'bad', 'EICAR-Test-File', 'intel'));
  onStep && onStep(1);
  try {
    const h = await api('/api/hash?sha256=' + sha256);
    if (h.malicious.length) findings.push(F('hash_known_bad', 'bad', h.malicious.join(', '), 'intel'));
    else if (h.knownGood) findings.push(F('hash_known_good', 'ok', [h.fileName, h.knownGood.product].filter(Boolean).join(' · ') || 'NSRL', 'intel'));
    else if (h.sources.length) findings.push(F('hash_unknown', 'info', h.sources.join(', '), 'intel'));
    else findings.push(F('hash_unavailable', 'info', '', 'intel'));
  } catch (e) { findings.push(F('hash_unavailable', 'info', '', 'intel')); }
  const lv = new Set(findings.map(f => f.level));
  const verdict = lv.has('bad') ? 'malware_file' : lv.has('warn') ? 'suspicious' : lv.has('ok') ? 'clear' : 'unknown';
  return finish({ type: 'file', verdict, target: name, findings, details, hosts: [], pivots });
}

/* ---------- cases ---------- */
const LEVELS = ['low', 'medium', 'high', 'critical'];
function correlate(scans, states) {
  const groups = new Map();
  for (const s of scans) for (const p of s.pivots || []) {
    const k = p.kind + '\u0000' + p.value;
    if (!groups.has(k)) groups.set(k, { kind: p.kind, value: p.value, ids: [] });
    const g = groups.get(k); if (!g.ids.includes(s.id)) g.ids.push(s.id);
  }
  const shared = [...groups.values()].filter(g => g.ids.length > 1).sort((a, b) => (a.kind + a.value).localeCompare(b.kind + b.value));
  const hostSets = shared.filter(g => g.kind === 'host').map(g => g.ids.slice().sort().join(','));
  return shared.filter(g => !(g.kind === 'domain' && hostSets.includes(g.ids.slice().sort().join(','))))
    .map(g => { const key = g.kind + ':' + g.value; return { key, ...g, state: states[key] || 'suggested' }; });
}
function severity(scans, links) {
  if (!scans.length) return 'none';
  const vs = new Set(scans.map(s => s.verdict));
  let sc = [...vs].some(v => HIGH.has(v)) ? 2 : vs.has('suspicious') ? 1 : 0;
  const kinds = new Set();
  links.filter(l => l.state !== 'dismissed').forEach(l => scans.filter(s => l.ids.includes(s.id)).forEach(s => kinds.add(s.type)));
  sc += (kinds.size >= 2) + (kinds.size >= 3) + links.some(l => l.state === 'confirmed');
  return LEVELS[Math.min(sc, 3)];
}

window.Scan = { scanLink, scanEmail, scanImage, scanFile, correlate, severity, linksIn, EICAR, HIGH, ORDER, normalize, toUnicode, registrable };
})();
