// Lists every translation key the front end can ask for, plus the dynamic families
// (verdicts, findings, errors, site checks...) that the Python API produces.
// tests/test_locales.py runs this to check that all six locale files are complete.
import fs from 'node:fs';
import path from 'node:path';
const root = path.dirname(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')));
const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
const keys = new Set();
// String values in the JS that are data, not translation keys.
const NOT_KEYS = new Set(['qr_code', 'known_malware', 'known_phishing', 'no_threats_detected', 'chawder_session', 'image_end', 'site_security', 'known_good', 'appended_data', 'phishing_database', 'qr_decode', 'history_load', 'safe_browsing']);
for (const f of walk(path.join(root, 'src')).filter(f => /\.(html|js)$/.test(f))) {
  const s = fs.readFileSync(f, 'utf8');
  for (const m of s.matchAll(/data-i18n(?:-ph|-title)?="([a-z0-9_]+)"/g)) keys.add(m[1]);
  if (f.endsWith('.js')) for (const m of s.matchAll(/'([a-z][a-z0-9]*_[a-z0-9_]*[a-z0-9])'/g)) if (!NOT_KEYS.has(m[1])) keys.add(m[1]);
  if (f.endsWith('.js')) for (const m of s.matchAll(/t\('(yes|no|copy|copied|cancel|close)'/g)) keys.add(m[1]);
}
for (const k of ['yes', 'no']) keys.add(k);
// Families built at runtime from values.
const fam = {
  v_: ['known_malware', 'known_phishing', 'suspicious', 'no_threats_detected', 'incomplete'],
  sev_: ['critical', 'high', 'medium', 'low', 'info'],
  sev_case_: ['none', 'low', 'medium', 'high'], case_: ['suggested', 'confirmed', 'dismissed'],
  pivot_: ['url', 'host', 'domain', 'ip', 'hash'], part_: ['protocol', 'subdomain', 'domain', 'path', 'query', 'fragment', 'port'],
  eye_: ['idle', 'focus', 'scan', 'danger', 'safe'], pw_family_: ['hash', 'kdf', 'cipher'],
  chk_: ['phishing_database', 'openphish', 'safe_browsing', 'virustotal', 'rdap', 'dns', 'site_security', 'blocklist', 'geo', 'internetdb', 'known_good', 'metadata', 'steganography', 'appended_data', 'sha256', 'qr_decode', 'history_load', 'scanning'],
  cam_: ['insecure', 'embedded', 'unsupported', 'denied', 'none', 'busy', 'failed']
};
for (const [p, list] of Object.entries(fam)) for (const v of list) keys.add(p + v);
for (const v of fam.v_) keys.add('vs_' + v);
// What the Python side can emit: finding codes, error keys and site-security checks.
const py = walk(path.join(root, 'backend')).filter(f => f.endsWith('.py')).map(f => fs.readFileSync(f, 'utf8')).join('\n');
for (const m of py.matchAll(/Finding\.of\(\s*"([a-z_]+)"/g)) keys.add('f_' + m[1]);
for (const m of py.matchAll(/"(err_[a-z_]+)"/g)) keys.add(m[1]);
for (const m of py.matchAll(/id(?:, weight)?(?:, header)? = "([a-z_]+)"/g)) { keys.add('c_' + m[1]); keys.add('t_' + m[1]); }
keys.add('f_magic_mismatch');
// The dynamic prefixes themselves are not keys.
for (const k of [...keys]) if (k.endsWith('_') || /^(chk|f|v|vs|sev|sev_case|case|pivot|part|eye|pw_family|cam)$/.test(k)) keys.delete(k);
console.log([...keys].sort().join('\n'));
