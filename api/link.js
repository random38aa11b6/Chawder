// GET /api/link?url=https://...  ->  live reputation for one URL.
// Only the URL is sent here (never page content); the destination itself is never fetched.
const L = require('./_lib');

module.exports = async (req, res) => {
  let url;
  try {
    url = new URL(String((req.query && req.query.url) || ''));
    if (!/^https?:$/.test(url.protocol) || !url.hostname) throw 0;
  } catch (e) { return L.send(res, 400, { error: 'invalid_url' }); }

  const host = url.hostname.replace(/\.$/, '').toLowerCase().replace(/^\[|\]$/g, '');
  const isIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
  const domain = isIP ? host : L.registrable(host);
  const bare = host.replace(/^www\./, '');
  const target = url.origin + url.pathname;
  const sources = [];

  const [top, phishdb, op, a, aaaa, reg, gsb] = await Promise.all([
    L.topSites(req).catch(() => null),
    L.phishDomains(req).catch(() => null),
    L.openPhish().catch(() => null),
    isIP ? null : L.dns(host, 'A').catch(() => null),
    isIP ? null : L.dns(host, 'AAAA').catch(() => null),
    isIP ? null : L.rdap(domain),
    L.safeBrowsing(target)
  ]);

  const listed = [];
  if (phishdb) { sources.push('Phishing.Database'); if (phishdb.has(host) || phishdb.has(bare)) listed.push('Phishing.Database'); }
  if (op) {
    sources.push('OpenPhish');
    const u = url.href.replace(/\/$/, '').toLowerCase();
    // A whole popular domain is never listed because one page on it is (shared hosting, forms, etc.).
    if (op.urls.has(u) || op.hosts.has(bare) && !(top && top.get(domain) <= 50000)) listed.push('OpenPhish');
  }
  if (gsb) { sources.push('Google Safe Browsing'); if (gsb.length) listed.push('Google Safe Browsing'); }

  const rank = top ? (top.get(host) || top.get(bare) || top.get(domain) || null) : undefined;
  const ips = [...((a && a.answers) || []), ...((aaaa && aaaa.answers) || [])];
  const resolves = isIP ? true : (a || aaaa) ? ips.length > 0 : null;

  L.send(res, 200, {
    host, domain, isIP,
    listed, sources, gsb: gsb || [],
    rank, rankSource: top ? 'Tranco top ' + top.size.toLocaleString('en') : null,
    dns: { resolves, ips: ips.slice(0, 6) },
    registration: reg ? { created: reg.created, expires: reg.expires || null, registrar: reg.registrar || null, ageDays: L.ageDays(reg.created) } : null,
    checkedAt: new Date().toISOString()
  });
};
