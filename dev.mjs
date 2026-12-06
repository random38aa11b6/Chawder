// Local preview server: serves dist/ with clean URLs and runs api/*.js like Vercel does.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const root = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.txt': 'text/plain', '.bin': 'application/octet-stream', '.eml': 'message/rfc822' };
const port = +process.env.PORT || 8790;

http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  if (u.pathname.startsWith('/api/')) {
    const file = path.join(root, 'api', path.basename(u.pathname) + '.js');
    if (!fs.existsSync(file)) { res.statusCode = 404; return res.end('{}'); }
    req.query = Object.fromEntries(u.searchParams);
    try { await require(file)(req, res); } catch (e) { console.error(e); res.statusCode = 500; res.end(JSON.stringify({ error: String(e) })); }
    return;
  }
  let p = path.join(root, 'dist', decodeURIComponent(u.pathname));
  if (u.pathname === '/') p = path.join(root, 'dist', 'index.html');
  else if (!path.extname(p)) p += '.html';
  if (!fs.existsSync(p)) { res.statusCode = 404; p = path.join(root, 'dist', '404.html'); }
  res.setHeader('content-type', types[path.extname(p)] || 'application/octet-stream');
  fs.createReadStream(p).pipe(res);
}).listen(port, () => console.log('Chawder dev server on http://localhost:' + port));
