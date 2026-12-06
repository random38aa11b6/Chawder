// Local preview server: serves dist/ with clean URLs and forwards /api/* to the Flask app
// (start it with: .venv/Scripts/flask --app api/index.py run).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const root = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.gif': 'image/gif', '.txt': 'text/plain', '.bin': 'application/octet-stream', '.woff2': 'font/woff2' };
const port = +process.env.PORT || 8790;
const api = { host: '127.0.0.1', port: +process.env.API_PORT || 5000 };

http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  if (u.pathname.startsWith('/api/')) {
    const proxy = http.request({ ...api, path: req.url, method: req.method, headers: req.headers }, up => {
      res.writeHead(up.statusCode, up.headers); up.pipe(res);
    });
    proxy.on('error', () => { res.statusCode = 502; res.end('{"error":"err_provider"}'); });
    return req.pipe(proxy);
  }
  let p = path.join(root, 'dist', decodeURIComponent(u.pathname));
  if (!p.startsWith(path.join(root, 'dist'))) { res.statusCode = 400; return res.end(); }
  if (u.pathname === '/') p = path.join(root, 'dist', 'index.html');
  else if (!path.extname(p)) p += '.html';
  if (!fs.existsSync(p)) { res.statusCode = 404; p = path.join(root, 'dist', '404.html'); }
  res.setHeader('content-type', types[path.extname(p)] || 'application/octet-stream');
  fs.createReadStream(p).pipe(res);
}).listen(port, () => console.log('Chawder dev server on http://localhost:' + port));
