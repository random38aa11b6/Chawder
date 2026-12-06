// Deploy helper: restores build.mjs and src/ from the compressed source bundle (payload/p*.bin), then the normal build runs.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

const EXPECT = process.env.BUNDLE_SHA256 || fs.readFileSync('payload/sha256.txt', 'utf8').trim();
const parts = fs.readdirSync('payload').filter(f => /^p\d+\.bin$/.test(f)).sort((a, b) => parseInt(a.slice(1)) - parseInt(b.slice(1)));
const bufs = parts.map(f => fs.readFileSync(path.join('payload', f)));
parts.forEach((f, i) => console.log('part', f, bufs[i].length, crypto.createHash('sha1').update(bufs[i]).digest('hex')));
const blob = Buffer.concat(bufs);
const got = crypto.createHash('sha256').update(blob).digest('hex');
if (got !== EXPECT) { console.error('bundle checksum mismatch', got); process.exit(1); }
const tar = zlib.brotliDecompressSync(blob);
let n = 0;
for (let o = 0; o + 512 <= tar.length;) {
  const h = tar.subarray(o, o + 512);
  if (h.every(b => b === 0)) break;
  const str = (a, b) => h.subarray(a, b).toString('utf8').replace(/\0.*$/s, '');
  const name = (str(345, 500) ? str(345, 500) + '/' : '') + str(0, 100);
  const size = parseInt(str(124, 136).trim() || '0', 8), type = String.fromCharCode(h[156] || 48);
  o += 512;
  if (name.includes('..')) throw new Error('bad path ' + name);
  if (type === '5') fs.mkdirSync(name, { recursive: true });
  else if (type === '0' || type === '\0') { fs.mkdirSync(path.dirname(name), { recursive: true }); fs.writeFileSync(name, tar.subarray(o, o + size)); n++; }
  o += Math.ceil(size / 512) * 512;
}
fs.mkdirSync('src/assets', { recursive: true });
console.log('restored', n, 'files');
