// GET /api/domain?d=example.com -> email sender domain checks: MX, SPF, DMARC, age, popularity.
const L = require('./_lib');

module.exports = async (req, res) => {
  const d = String((req.query && req.query.d) || '').trim().toLowerCase().replace(/\.$/, '');
  if (!/^[a-z0-9.-]+\.[a-z0-9-]{2,}$/i.test(d)) return L.send(res, 400, { error: 'invalid_domain' });
  const domain = L.registrable(d);
  const [mx, txt, dmarc, reg, top, phishdb] = await Promise.all([
    L.dns(d, 'MX').catch(() => null),
    L.dns(d, 'TXT').catch(() => null),
    L.dns('_dmarc.' + domain, 'TXT').catch(() => null),
    L.rdap(domain),
    L.topSites(req).catch(() => null),
    L.phishDomains(req).catch(() => null)
  ]);
  const spf = txt ? (txt.answers.find(t => /^v=spf1/i.test(t)) || null) : undefined;
  const dm = dmarc ? (dmarc.answers.find(t => /^v=dmarc1/i.test(t)) || null) : undefined;
  const policy = dm ? ((/;\s*p=(\w+)/i.exec(dm) || [])[1] || 'none').toLowerCase() : null;
  L.send(res, 200, {
    domain: d,
    mx: mx ? mx.answers.map(m => m.split(' ').pop().replace(/\.$/, '')).slice(0, 5) : null,
    spf, dmarc: dm, dmarcPolicy: policy,
    registration: reg ? { created: reg.created, registrar: reg.registrar || null, ageDays: L.ageDays(reg.created) } : null,
    rank: top ? (top.get(d) || top.get(domain) || null) : undefined,
    listed: phishdb ? (phishdb.has(d) || phishdb.has(domain)) : null
  });
};
