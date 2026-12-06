// GET /api/hash?sha256=...  -> file fingerprint lookup. Only the hash is sent, never the file.
// CIRCL hashlookup (free) knows NSRL "known good" software and flags known malicious samples.
// MalwareBazaar is used too when MALWAREBAZAAR_KEY is set.
const L = require('./_lib');

module.exports = async (req, res) => {
  const h = String((req.query && req.query.sha256) || '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(h)) return L.send(res, 400, { error: 'invalid_hash' });
  const out = { sha256: h, sources: [], knownGood: null, malicious: [] };

  const circl = await L.cached('circl:' + h, 24 * 3600e3, async () => {
    const r = await fetch('https://hashlookup.circl.lu/lookup/sha256/' + h, { headers: { accept: 'application/json' } });
    if (r.status === 404) return { found: false };
    if (!r.ok) throw new Error('circl ' + r.status);
    return { found: true, ...(await r.json()) };
  }).catch(() => null);
  if (circl) {
    out.sources.push('CIRCL hashlookup');
    if (circl.found) {
      out.fileName = circl.FileName || null;
      if (circl.KnownMalicious) out.malicious.push('CIRCL (' + circl.KnownMalicious + ')');
      else out.knownGood = { source: 'NSRL', product: (circl.ProductCode && circl.ProductCode.ProductName) || null };
    }
  }

  const key = process.env.MALWAREBAZAAR_KEY;
  if (key) {
    try {
      const r = await fetch('https://mb-api.abuse.ch/api/v1/', { method: 'POST', headers: { 'Auth-Key': key, 'content-type': 'application/x-www-form-urlencoded' }, body: 'query=get_info&hash=' + h });
      const j = await r.json();
      out.sources.push('MalwareBazaar');
      if (j.query_status === 'ok' && j.data && j.data[0]) out.malicious.push('MalwareBazaar (' + (j.data[0].signature || j.data[0].file_type || 'malware') + ')');
    } catch (e) { /* optional source */ }
  }
  L.send(res, 200, out);
};
