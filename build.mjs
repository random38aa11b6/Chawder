// Builds the static site into dist/: renders pages into the shared layout, copies assets,
// vendors libraries and face models from node_modules, and downloads threat-intel data.
import fs from 'node:fs';
import path from 'node:path';
import { unzipSync, strFromU8 } from 'fflate';

const root = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const src = p => path.join(root, 'src', p), out = p => path.join(root, 'dist', p);
const keepData = fs.existsSync(out('data/firehol_level1.netset')) && process.env.REFRESH_DATA !== '1' && !process.env.VERCEL;
const savedData = keepData ? Object.fromEntries(fs.readdirSync(out('data')).map(f => [f, fs.readFileSync(out('data/' + f))])) : null;

fs.rmSync(out(''), { recursive: true, force: true });
fs.mkdirSync(out('data'), { recursive: true });
for (const dir of ['css', 'js', 'locales', 'assets', 'people']) fs.cpSync(src(dir), out(dir), { recursive: true });

// pages
const layout = fs.readFileSync(src('layout.html'), 'utf8');
for (const file of fs.readdirSync(src('pages')).filter(f => f.endsWith('.html'))) {
  const raw = fs.readFileSync(src('pages/' + file), 'utf8');
  const m = /^<!--meta\s*([\s\S]*?)-->\s*/.exec(raw);
  const meta = m ? JSON.parse(m[1]) : {};
  const body = m ? raw.slice(m[0].length) : raw;
  const scripts = (meta.scripts || []).map(s => `<script src="/${s}" defer></script>`).join('\n');
  const html = layout
    .replaceAll('{{title}}', meta.title || 'Chawder')
    .replaceAll('{{desc}}', meta.desc || '')
    .replaceAll('{{page}}', meta.page || file.replace('.html', ''))
    .replaceAll('{{titleKey}}', meta.titleKey || '')
    .replace('{{scripts}}', () => scripts)
    .replace('{{body}}', () => body);
  fs.writeFileSync(out(file), html);
}

// libraries and models
const nm = p => path.join(root, 'node_modules', p);
fs.mkdirSync(out('vendor'), { recursive: true });
fs.mkdirSync(out('models'), { recursive: true });
for (const [from, to] of [
  ['@vladmandic/face-api/dist/face-api.js', 'face-api.js'], ['gsap/dist/gsap.min.js', 'gsap.min.js'],
  ['gsap/dist/ScrollTrigger.min.js', 'ScrollTrigger.min.js'], ['lenis/dist/lenis.min.js', 'lenis.min.js'],
  ['jsqr/dist/jsQR.js', 'jsQR.js'], ['qrcode-generator/qrcode.js', 'qrcode.js']
]) fs.copyFileSync(nm(from), out('vendor/' + to));
for (const f of fs.readdirSync(nm('@vladmandic/face-api/model')))
  if (/^(tiny_face_detector|face_landmark_68|face_recognition|ssd_mobilenetv1)_model/.test(f)) fs.copyFileSync(nm('@vladmandic/face-api/model/' + f), out('models/' + f));

// threat-intel data (non-fatal: the API falls back to live sources)
async function data() {
  if (savedData) { for (const [f, b] of Object.entries(savedData)) fs.writeFileSync(out('data/' + f), b); console.log('data: reused'); return; }
  try {
    const r = await fetch('https://tranco-list.eu/top-1m.csv.zip');
    const zip = unzipSync(new Uint8Array(await r.arrayBuffer()));
    const csv = strFromU8(zip[Object.keys(zip)[0]]);
    const top = csv.split('\n').slice(0, 250000).map(l => l.split(',')[1]).filter(Boolean).map(s => s.trim());
    fs.writeFileSync(out('data/top-sites.txt'), top.join('\n'));
    console.log('data: tranco', top.length);
  } catch (e) { console.warn('data: tranco failed', e.message); }
  try {
    const r = await fetch('https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt');
    fs.writeFileSync(out('data/phish-domains.txt'), await r.text());
    console.log('data: phishing database ok');
  } catch (e) { console.warn('data: phishing database failed', e.message); }
  try {
    const r = await fetch('https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    fs.writeFileSync(out('data/firehol_level1.netset'), await r.text());
    console.log('data: firehol level1 ok');
  } catch (e) { console.warn('data: firehol failed', e.message); }
}
await data();
console.log('build complete');
