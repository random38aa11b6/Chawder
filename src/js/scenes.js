/* Tool scenes: one living, full-width dot scene per tool page, drawn around the tool in the homepage's style.
   <section class="tool-stage" data-scene="link|file|qr|password|ip|face|hidden">
     <canvas class="scene-canvas"></canvas> <div class="wrap tool-top"><div class="tool-col">…the tool…</div></div>
   </section>
   The scene draws in the space the tool column leaves free (beside it on wide screens, below it on narrow ones),
   with a dot grid that spills softly behind the tool. It assembles from the middle on load, drifts away as you
   scroll, and follows what the page is really doing:
   scan:start, scan:error, result (verdict.js); hero:url, hero:file, hero:image, pw:typing, pw:lab, face:live (pages). */
(function () {
'use strict';
const C = window.Chawder, { t } = C;
const LAND = '000001806f8fffff000000002000e0000000,0000030000007fff00000002001ff0000000,000003fc8fc03ffe000000041bfffff0f000,01ffbf3ef2780ffc0001fc00dbffffffffef,e1fffffffe1e1fc00007ff1ffbffffffffff,00fffffffe1c1f01c00f7dfffffffffffffe,03ffffffe0600e00003e7fffffffffffffbc,01d0ffffc0720000003e7fffffffffffd480,00801ffff07e00000216fffffffffffe0380,00000ffffeff80000d13fffffffffffe0300,000007ffffff80000b3fffffffffffff0000,000001fffff8600001ffffffffffffff4000,000003fffffc200001fffffffffffffe0000,000003fffff8000001ebe1fffffffffc0000,000003fffff000000f94e47ffffffff00000,000003ffffc000000f129fffffffff208000,000001ffffc0000006701fffffffffb10000,000000ffff80000007f003ffffffff0a0000,0000007fff0000000ffcc3ffffffff880000,0000001fc10000000fffffefffffff800000,0000000f818000001ffffff5ffffff000000,00000017800000003ffffdfa1ffffe800000,00000003808000007ffffeff0ff7f8000000,00000003c81000007ffffefe07c7d0000000,00000000f80000007fffff780783e0800000,000000001e0000007ffffff00301f0800000,00000000060000007fffff80030170000000,0000000002af00001ffffff0010100000000,00000000007f80001ffffff0008080200000,00000000007fe000000fffe0000282000000,00000000007ff000000fffc00001ce000000,0000000000fff800000fff8000008e040000,0000000000ffff00000fff00000046b78000,0000000000ffffc00007ff0000000001f800,0000000000ffffc00007ff0000000401a000,00000000007fff800007ff00000000000000,00000000007fff800007ff100000000e0000,00000000003fff000007ff100000003e4000,00000000000fff000007fe300000007fc000,00000000000fff000007fc20000001fff000,00000000000ffc000003fc60000003fff000,00000000000ff8000003f800000003fff800,00000000000ff8000003f800000003fff800,00000000001ff0000001f000000003fff800,00000000001fe0000001e000000003c3f800,00000000001f80000000000000000000f004,00000000001f800000000000000000006002,00000000003e000000000000000000000002,00000000003c000000000000000000002008,000000000038000000000000000000000010,00000000003c000000000000000000000000,000000000030000000000000000000000000,000000000038000000000000000000000000,000000000000000000000000000000000000,000000000000000000000000000000000000'.split(',');   // Natural Earth 110 m land, 2.5° cells, lat 78 to -57, lon -180 to 180
const TONE = { no_threats_detected: 'ok', suspicious: 'warn', known_phishing: 'bad', known_malware: 'bad', incomplete: 'na' };
const WORD = { ok: 'hero_v_ok', warn: 'hero_v_warn', bad: 'hero_v_bad', na: 'hero_v_na' };
const MONO = '500 12.5px "Geist Mono", ui-monospace, monospace', DOTO = s => `900 ${s}px Doto, "Geist Mono", monospace`;
const clamp = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v));
const ease = k => 1 - Math.pow(1 - clamp(k), 3);
const cut = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;
const hostOf = v => { try { return new URL(/^[a-z]+:\/\//i.test(v) ? v : 'http://' + v).hostname; } catch (e) { return v; } };
const ink = tone => tone === 'ok' ? C.pal.mint : tone === 'warn' ? C.pal.amber : tone === 'bad' ? C.pal.coral : C.pal.mute;
const light = () => C.theme() === 'light';
let seedV = 1; const seed = s => { seedV = s % 2147483647 || 1; }, rnd = () => (seedV = seedV * 16807 % 2147483647) / 2147483647;

/* ---------- the stage: sizing, the free region, pointer, scroll, intro ---------- */
function stage(section, draw) {
  const c = section.querySelector('.scene-canvas'), x = c.getContext('2d'), col = section.querySelector('.tool-col');
  const s = { c, x, W: 0, H: 0, r: { x: 0, y: 0, w: 0, h: 0 }, px: -1, py: -1, t0: performance.now(), on: false, scroll: 0, fade: 1 };
  const size = () => {
    const b = c.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1);
    s.W = b.width; s.H = b.height; c.width = b.width * d; c.height = b.height * d; x.setTransform(d, 0, 0, d, 0, 0);
    const k = col.getBoundingClientRect(), rtl = document.documentElement.dir === 'rtl';
    if (s.W >= 900) {   // beside the tool
      const gap = 48, left = rtl ? 24 : k.right - b.left + gap, right = rtl ? k.left - b.left - gap : s.W - 24;
      s.r = { x: left, y: 30, w: Math.max(200, right - left), h: s.H - 60 };
    } else {            // phones and small tablets: a band above the title and the tool
      const top = k.top - b.top;
      s.r = { x: 16, y: 12, w: s.W - 32, h: Math.max(150, top - 22) };
    }
    s.r.cx = s.r.x + s.r.w / 2; s.r.cy = s.r.y + s.r.h / 2;
    s.reach = Math.hypot(s.r.w, s.r.h) / 2 + 60; s.built = '';
  };
  new ResizeObserver(size).observe(c); new ResizeObserver(size).observe(col); size();
  C.on('lang', size);
  document.addEventListener('pointermove', e => { const b = c.getBoundingClientRect(); s.px = e.clientX - b.left; s.py = e.clientY - b.top; }, { passive: true });
  const loop = now => {
    if (!s.on) return;
    const sb = section.getBoundingClientRect();
    s.scroll = clamp(-sb.top / Math.max(1, sb.height));
    c.style.transform = `translate3d(0,${(s.scroll * sb.height * 0.28).toFixed(1)}px,0)`;
    c.style.opacity = (1 - s.scroll * 0.85).toFixed(3);
    s.now = C.reduce ? s.t0 + 4000 + (now - s.t0) * 0.15 : now;
    s.intro = C.reduce ? 1 : ease((now - s.t0) / 1700);
    x.clearRect(0, 0, s.W, s.H);
    grid(s);
    draw(s, s.now);
    x.globalAlpha = 1;
    requestAnimationFrame(loop);
  };
  new IntersectionObserver(([e]) => { const was = s.on; s.on = e.isIntersecting; if (s.on && !was) requestAnimationFrame(loop); }).observe(section);
  return s;
}
// how far the intro has reached a point: the scene assembles outward from the middle of its region
const rv = (s, px, py) => clamp((s.intro * s.reach * 1.15 - Math.hypot(px - s.r.cx, py - s.r.cy)) / 120);
// the dot grid, with a little pointer parallax; it spills behind the tool and fades out there
function grid(s) {
  const { x, W, H, r } = s, st = 18, P = C.pal, base = light() ? 0.15 : 0.085;
  const ox = s.px < 0 ? 0 : -(s.px - W / 2) * 0.012, oy = s.py < 0 ? 0 : -(s.py - H / 2) * 0.012;
  x.fillStyle = P.ink;
  for (let gx = ((ox % st) + st) % st; gx < W; gx += st) for (let gy = ((oy % st) + st) % st; gy < H; gy += st) {
    const out = W >= 900 ? Math.max(0, (document.documentElement.dir === 'rtl' ? gx - (r.x + r.w) : r.x - gx)) : Math.max(0, gy - (r.y + r.h));
    const a = base * clamp(1 - out / 260) * rv(s, gx, gy) * s.fade;
    if (a < 0.01) continue;
    x.globalAlpha = a; x.fillRect(gx - 0.8, gy - 0.8, 1.7, 1.7);
  }
}
const sq = (x, px, py, sz) => x.fillRect(px - sz / 2, py - sz / 2, sz, sz);
function ringDots(x, cx, cy, R, n, sz) { for (let i = 0; i < n; i++) { const a = i / n * Math.PI * 2; sq(x, cx + Math.cos(a) * R, cy + Math.sin(a) * R, sz); } }
function ping(x, cx, cy, R0, R1, k, col, a = 0.5) { x.globalAlpha = a * (1 - k); x.strokeStyle = col; x.lineWidth = 1.2; x.beginPath(); x.arc(cx, cy, R0 + (R1 - R0) * k, 0, 7); x.stroke(); }
const arcAt = (a, b, f, lift) => [a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f - Math.sin(f * Math.PI) * lift];
function caption(x, text, px, py, col, a, align = 'center') { x.globalAlpha = a; x.font = MONO; x.textAlign = align; x.fillStyle = col; x.fillText(text, px, py); x.textAlign = 'start'; }

/* ---------- link: the link's journey through the checks ---------- */
function link(section) {
  const KEYS = ['phishing_database', 'openphish', 'rdap', 'dns', 'site_security'];
  const PACE = 520, MOVE = 420, SNAP = 380, REPORT = 520;   // ms: per check while waiting, to the catch, the snap, the report line
  // which check caught the link: the checkpoint the comet is stopped at (n = only the verdict could judge it)
  const CATCH = { phishing_database: 1, openphish: 2, phishing_army: 2, virustotal: 2, safe_browsing: 2, new_domain: 3, does_not_resolve: 4 };
  let state = 'idle', host = '', tone = 'na', since = 0, from = 0, litAt = [], at = 0, bits = [];
  const backOut = k => { const c = 1.9; k = clamp(k) - 1; return 1 + (c + 1) * k * k * k + c * k * k; };
  const s = stage(section, (s, now) => {
    const { x, r } = s, P = C.pal, n = KEYS.length + 1;
    const lift = Math.min(36, r.h * 0.08);
    const pts = [[r.x + 6, r.cy + r.h * 0.04]];
    const zig = [-0.22, 0.18, -0.12, 0.24, -0.2, 0.02];
    for (let i = 0; i < n; i++) pts.push([r.x + r.w * (0.12 + i * (0.74 / (n - 1))), r.cy + zig[i] * r.h]);
    const posAt = g => { const i = Math.min(n - 1, Math.max(0, Math.floor(g))); return arcAt(pts[i], pts[i + 1], g - i, lift); };
    const caught = state === 'done' && at < n;
    // where the comet is, in segments along the route (0 = start, n = the verdict ring)
    let p, hit = -1;
    if (state === 'idle') p = ((now - s.t0) / 1150) % (n + 1.6);
    else if (state === 'typing') p = 0;
    else if (state === 'scan') { const k = (now - since) / PACE; p = k < n - 1 ? k : n - 1 - 0.18 + Math.sin(now / 260) * 0.12; }
    else { const target = caught ? at : n, k = (now - since) / MOVE; p = from + (target - from) * ease(k); if (k >= 1) hit = now - since - MOVE; }
    const red = P.coral, R0 = Math.max(14, Math.min(22, r.h * 0.03));
    // the dotted route; after a catch, the rest of it goes quiet
    for (let i = 0; i < n; i++) for (let k = 0; k <= 24; k++) {
      const f = k / 24, q = arcAt(pts[i], pts[i + 1], f, lift), passed = i + f < p && state !== 'idle', beyond = caught && i + f > at;
      x.globalAlpha = (passed ? 0.7 : beyond ? 0.12 : 0.3) * rv(s, q[0], q[1]); x.fillStyle = passed ? (caught && hit >= 0 ? red : P.mint) : P.mute; sq(x, q[0], q[1], passed ? 2.6 : 2);
    }
    // after a catch: a red report line arcs from the catch to the verdict ring, above the quiet route
    if (caught && hit > SNAP * 0.6) {
      const k = ease((hit - SNAP * 0.6) / REPORT), a = pts[at], b = pts[n];
      for (let j = 0; j <= 40; j++) { const f = j / 40; if (f > k) break; const q = arcAt(a, b, f, lift * 1.8); x.globalAlpha = 0.85 * (0.4 + 0.6 * f); x.fillStyle = red; sq(x, q[0], q[1], 2.4); }
    }
    // where the verdict word will sit, so a long check name (Kurdish, Arabic…) next to it moves out of its way
    let vbox = null;
    if (state === 'done') {
      x.font = DOTO(Math.max(18, Math.min(26, r.w / 22)));
      const w = x.measureText(t(WORD[tone])).width, [vx, vy] = pts[n], tx = clamp(vx, r.x + w / 2, r.x + r.w - w / 2), base = vy + R0 * 1.75 + 40;
      vbox = [tx - w / 2 - 12, base - 30, tx + w / 2 + 12, base + 10];
    }
    // the checkpoints
    for (let i = 1; i <= n; i++) {
      const [cx, cy] = pts[i], last = i === n, R = R0 * (last ? 1.75 : 1);
      let reached = p >= i - 0.02;
      if (caught && last) reached = hit > SNAP * 0.6 + REPORT;
      if (caught && !last && i > at) reached = false;
      if (reached && !litAt[i]) litAt[i] = now; if (!reached) litAt[i] = 0;
      const isCatch = caught && i === at && hit >= 0;
      let col = last ? (state === 'done' && reached ? ink(tone) : P.mute) : reached ? P.mint : P.mute;
      let RR = R;
      const alpha = reached ? (state === 'idle' ? 0.6 : 1) : caught && i > at ? 0.18 : 0.4;
      if (isCatch) {   // the ring snaps shut around the link: starts wide, closes past its size and settles
        col = red; RR = R * (1.9 - 1.05 * backOut(hit / SNAP));
        const glow = x.createRadialGradient(cx, cy, 0, cx, cy, R * 3);
        glow.addColorStop(0, C.rgba(P.coral, 0.22 * clamp(1 - hit / 2400, 0.35))); glow.addColorStop(1, C.rgba(P.coral, 0));
        x.globalAlpha = rv(s, cx, cy); x.fillStyle = glow; x.fillRect(cx - R * 3, cy - R * 3, R * 6, R * 6);
      }
      x.globalAlpha = (isCatch ? 1 : alpha) * rv(s, cx, cy); x.fillStyle = col;
      ringDots(x, cx, cy, RR, last ? 40 : 26, last || isCatch ? 2.8 : 2.4);
      if (isCatch) { ringDots(x, cx, cy, RR * 0.55, 14, 2.2); sq(x, cx, cy, 7); }
      else if (reached) { x.globalAlpha *= 0.9; sq(x, cx, cy, last ? 6 : 4); }
      if (isCatch) for (let q = 0; q < 2; q++) { const k = (hit - q * 160) / 1100; if (k > 0 && k < 1) ping(x, cx, cy, R * 0.8, R * 4.2, ease(k), red, 0.8); }
      else if (litAt[i]) { const k = clamp((now - litAt[i]) / 900); if (k < 1) ping(x, cx, cy, R, R + 34, k, col, 0.6); }
      if (isCatch && hit > 1400) ping(x, cx, cy, R, R + 30, ((hit - 1400) / 1800) % 1, red, 0.35);
      if (last && state === 'done' && reached) ping(x, cx, cy, R, R + 46, ((now - since) / 1600) % 1, col, 0.45);
      const label = last ? (state === 'done' && reached ? t(WORD[tone]) : '') : t('chk_' + KEYS[i - 1]);
      if (last && label) { x.globalAlpha = rv(s, cx, cy); x.font = DOTO(Math.max(18, Math.min(26, r.w / 22))); const tw = x.measureText(label).width, tx = clamp(cx, r.x + tw / 2, r.x + r.w - tw / 2); x.textAlign = 'center'; x.fillStyle = col; x.fillText(label, tx, cy + R + 40); x.textAlign = 'start'; }
      else if (label && s.W >= 900) {
        x.font = MONO; const w = x.measureText(label).width;
        const below = !vbox || cx + w / 2 < vbox[0] || cx - w / 2 > vbox[2] || cy + R + 26 < vbox[1] || cy + R + 8 > vbox[3];
        caption(x, label, cx, below ? cy + R + 22 : cy - R - 14, isCatch ? red : P.mute, (isCatch ? 1 : caught && i > at ? 0.4 : 0.85) * rv(s, cx, cy));
      }
      // narrow screens: no room for every name, so only the check the link is at is named, under the route
      // once the verdict word is out, only a catch keeps its name, moved to the top of the band so the two never meet
      else if (label && i === (caught ? at : Math.min(n - 1, Math.max(1, Math.ceil(p - 0.02)))) && (!vbox || isCatch)) caption(x, label, r.cx, vbox ? r.y + 6 : r.y + r.h - 2, isCatch ? red : P.ink, (isCatch ? 1 : 0.75) * s.intro);
    }
    // the comet: a sample link wandering through (red, faint), yours (bright), or yours bursting where it was caught
    if (caught && hit >= 0) {
      const [cx, cy] = pts[at];
      if (!bits.length) bits = Array.from({ length: 26 }, (_, i) => ({ a: i / 26 * Math.PI * 2 + Math.random() * 0.3, v: 26 + Math.random() * 46, sz: 2 + Math.random() * 2.6 }));
      const k = 1 - Math.exp(-hit / 240), fade = clamp(1 - hit / 1100);
      if (fade > 0) bits.forEach(b => { x.globalAlpha = fade; x.fillStyle = red; sq(x, cx + Math.cos(b.a) * b.v * k, cy + Math.sin(b.a) * b.v * k + hit * hit * 0.00002, b.sz * (0.5 + fade * 0.5)); });
    } else {
      const col = state === 'idle' ? P.coral : state === 'done' ? ink(tone) : P.ink;
      for (let j = 0; j < 9; j++) {
        const g = p - j * 0.045; if (g < 0 || g > n) continue;
        const q = posAt(g), sz = 6 - j * 0.5;
        x.globalAlpha = (state === 'idle' ? 0.75 : 1) * (1 - j / 9) * rv(s, q[0], q[1]); x.fillStyle = col; sq(x, q[0], q[1], sz);
      }
    }
    if (state === 'typing' || (state !== 'idle' && host)) {
      const a = state === 'typing' ? 0.6 + 0.4 * Math.sin(now / 300) : 0.85;
      caption(x, cut(host, 34), pts[0][0], pts[0][1] - 18, P.ink, a * rv(s, pts[0][0], pts[0][1]), 'start');
    }
  });
  C.on('hero:url', v => { if (state === 'scan') return; host = hostOf(String(v || '').trim()); state = host ? 'typing' : 'idle'; litAt = []; });
  C.on('scan:start', () => { if (!host) return; state = 'scan'; since = performance.now(); litAt = []; bits = []; C.sound.play('scan'); });
  C.on('result', r => {
    if (r.kind !== 'url' || state !== 'scan') return;
    const n = KEYS.length + 1;
    from = Math.min(n - 1, (performance.now() - since) / PACE); state = 'done'; tone = TONE[r.verdict] || 'na'; since = performance.now(); bits = [];
    at = n;
    if (tone === 'bad' || tone === 'warn') {
      const spots = (r.findings || []).map(f => CATCH[f.source] || CATCH[f.code]).filter(Boolean);
      at = spots.length ? Math.min(...spots) : n;
      from = Math.min(from, at);   // never back past the catch
    }
  });
  C.on('scan:error', () => { state = host ? 'typing' : 'idle'; });
  return s;
}

/* ---------- file: the file comes apart under the scan beam ---------- */
function file(section) {
  let state = 'idle', tone = 'na', name = '', ext = '', since = 0, drops = [];
  stage(section, (s, now) => {
    const { x, r } = s, P = C.pal, sec = (now - s.t0) / 1000;
    const fh = Math.min(380, r.h * 0.7), fw = fh * 0.76, st = Math.max(9, fh / 30), fx = r.cx - fw / 2, fy = r.cy - fh / 2 - 12;
    let beam = -1;
    if (state === 'scan') beam = 0.5 - 0.5 * Math.cos((now - since) / 700);
    else if (state === 'idle') { const k = (sec % 7) / 2.2; if (k < 1) beam = k; }
    const done = state === 'done' ? (now - since) / 1000 : 0;
    for (let gy = 0; gy < fh; gy += st) for (let gx = 0; gx < fw; gx += st) {
      const fold = fw * 0.3; if (gx > fw - fold && gy < fold && gx - (fw - fold) > gy) continue;
      const px = fx + gx + st / 2, py = fy + gy + st / 2, wave = Math.abs(Math.sin(gx * 7.3 + gy * 3.1 + now / 320));
      let col = P.ink, a = 0.42 + 0.2 * Math.sin(sec * 1.4 - gy * 0.03);
      if (beam >= 0 && Math.abs(gy / fh - beam) < 0.1) { col = P.mint; a = state === 'scan' ? 0.45 + 0.5 * wave : 0.5; }
      if (state === 'done' && gy / fh < done * 1.6) { col = ink(tone); a = 0.4 + 0.5 * wave; }
      x.globalAlpha = a * rv(s, px, py); x.fillStyle = col; x.beginPath(); x.arc(px, py, st * 0.24, 0, 7); x.fill();
    }
    // the fold
    x.globalAlpha = 0.5 * rv(s, fx + fw, fy); x.strokeStyle = P.mute; x.lineWidth = 1; x.beginPath(); x.moveTo(fx + fw * 0.7, fy); x.lineTo(fx + fw * 0.7, fy + fw * 0.3); x.lineTo(fx + fw, fy + fw * 0.3); x.stroke();
    if (ext) { x.globalAlpha = rv(s, r.cx, r.cy); x.font = DOTO(Math.round(fh / 8)); x.textAlign = 'center'; x.fillStyle = state === 'done' ? ink(tone) : P.ink; x.fillText(ext, r.cx, fy + fh * 0.64); x.textAlign = 'start'; }
    if (beam >= 0) {
      const ly = fy + beam * fh, a = state === 'scan' ? 0.95 : 0.35;
      const g = x.createLinearGradient(r.x, 0, r.x + r.w, 0);
      g.addColorStop(0, C.rgba(P.mint, 0)); g.addColorStop(0.3, C.rgba(P.mint, a)); g.addColorStop(0.7, C.rgba(P.mint, a)); g.addColorStop(1, C.rgba(P.mint, 0));
      x.globalAlpha = s.intro; x.fillStyle = g; x.fillRect(r.x, ly - 1, r.w, state === 'scan' ? 2 : 1.4);
      if (state === 'scan' && Math.random() < 0.6) drops.push({ x: fx + Math.random() * fw, y: ly, vx: 0.6 + Math.random() * 1.8, vy: -0.3 + Math.random() * 0.6, s: (Math.random() * 256 | 0).toString(16).padStart(2, '0') });
    }
    x.font = MONO;
    drops.forEach(d => { d.x += d.vx; d.y += d.vy; const k = (d.x - fx) / (r.w * 0.6); x.globalAlpha = clamp(0.7 * (1 - k)) * s.intro; x.fillStyle = P.mute; x.fillText(d.s, d.x, d.y); });
    drops = drops.filter(d => d.x < fx + r.w * 0.6).slice(-120);
    const line = state === 'idle' ? t('hero_file_idle') : state === 'scan' ? t('hero_file_scanning', { name: cut(name, 28) }) : t(WORD[tone]);
    if (state === 'done') { x.globalAlpha = rv(s, r.cx, fy + fh); x.font = DOTO(24); x.textAlign = 'center'; x.fillStyle = ink(tone); x.fillText(line, r.cx, fy + fh + 44); x.textAlign = 'start'; }
    else caption(x, line, r.cx, fy + fh + 38, P.mute, rv(s, r.cx, fy + fh));
  });
  C.on('hero:file', f => { name = f.name || ''; const m = name.match(/\.([a-z0-9]{1,5})$/i); ext = m ? '.' + m[1].toUpperCase() : ''; state = 'scan'; since = performance.now(); });
  C.on('result', r => { if (r.kind === 'file' && state === 'scan') { state = 'done'; tone = TONE[r.verdict] || 'na'; since = performance.now(); } });
  C.on('scan:error', () => { state = 'idle'; ext = ''; });
}

/* ---------- qr: a giant living QR code ---------- */
function qr(section) {
  let state = 'idle', tone = 'na', dest = '', since = 0, bits = null, N = 0, flips = new Map();
  stage(section, (s, now) => {
    const { x, r } = s, P = C.pal;
    const n = 29, m = Math.max(6, Math.min(16, Math.floor(Math.min(r.w * 0.86, r.h * 0.9) / n)));
    if (N !== n || !bits) { N = n; seed(20); bits = Array.from({ length: n * n }, () => rnd() < 0.48); }
    const ox = r.cx - n * m / 2, oy = r.cy - n * m / 2;
    const finder = (rr, cc) => { for (const [fr, fc] of [[0, 0], [0, n - 7], [n - 7, 0]]) { const a = rr - fr, b = cc - fc; if (a >= 0 && a < 7 && b >= 0 && b < 7) return (a === 0 || a === 6 || b === 0 || b === 6 || (a >= 2 && a <= 4 && b >= 2 && b <= 4)) ? 2 : 1; } return 0; };
    if (!C.reduce && Math.random() < 0.25) { const i = Math.random() * n * n | 0; if (!finder(i / n | 0, i % n)) flips.set(i, now); }
    const speed = state === 'scan' ? 130 : 340, done = state === 'done';
    for (let rr = 0; rr < n; rr++) for (let cc = 0; cc < n; cc++) {
      const f = finder(rr, cc), i = rr * n + cc, px = ox + cc * m + m / 2, py = oy + rr * m + m / 2;
      let on = f ? f === 2 : bits[i];
      const ft = flips.get(i); let fk = 1;
      if (ft) { fk = clamp((now - ft) / 500); if (fk >= 1) { bits[i] = !bits[i]; flips.delete(i); on = bits[i]; fk = 1; } else if (fk > 0.5) on = !on; }
      const d = Math.hypot(cc - (document.documentElement.dir === 'rtl' ? n : 0), rr - n / 2), w = Math.sin(d * 0.42 - now / speed);
      let a = on ? 0.42 + 0.26 * w : 0.05, col = P.ink;
      if (w > 0.93 && on && !f) col = state === 'scan' ? P.mint : col;
      if (done && on) { col = f ? ink(tone) : col; a *= 0.55; }
      const sz = (m - Math.max(2, m * 0.22)) * (ft ? Math.abs(fk * 2 - 1) : 1);
      x.globalAlpha = a * rv(s, px, py); x.fillStyle = col; x.fillRect(px - sz / 2, py - sz / 2, sz, sz);
    }
    if (done) {   // where the code leads: a dotted path out of the code to its real destination
      const a = [r.cx, r.cy], b = [Math.min(r.x + r.w - 10, ox + n * m + 10), oy - 18], k = ease((now - since) / 700), col = ink(tone);
      for (let j = 0; j <= 40; j++) { const f = j / 40; if (f > k) break; const q = arcAt(a, b, f, 40); x.globalAlpha = 0.95; x.fillStyle = col; sq(x, q[0], q[1], 3); }
      x.globalAlpha = 1; x.fillStyle = col; sq(x, a[0], a[1], 8);
      if (k >= 1) { ping(x, b[0], b[1], 4, 30, ((now - since) / 1500) % 1, col, 0.6); x.font = DOTO(20); x.textAlign = 'end'; x.fillStyle = col; x.fillText(cut(dest, 30), b[0], b[1] - 16); caption(x, t(WORD[tone]), b[0], b[1] - 42, col, 0.9, 'end'); }
    }
  });
  C.on('scan:start', () => { state = 'scan'; });
  C.on('result', r => { if (r.kind !== 'qr') return; state = 'done'; tone = TONE[r.verdict] || 'na'; dest = hostOf(String(r.target || '')) || String(r.target || ''); since = performance.now(); });
  C.on('scan:error', () => { state = 'idle'; });
}

/* ---------- password: the race horizon ---------- */
function password(section) {
  const IDS = ['laptop', 'gamer', 'rig', 'cloud'];
  let state = 'idle', len = 0, lab = null, since = 0;
  stage(section, (s, now) => {
    const { x, r } = s, P = C.pal, x0 = r.x + 10, x1 = r.x + r.w - 20, gap = r.h * 0.17, top = r.cy - gap * 1.9;
    // the finish line
    for (let gy = top - 30; gy < top + gap * 3 + 24; gy += 7) { x.globalAlpha = 0.35 * rv(s, x1, gy); x.fillStyle = P.mute; sq(x, x1, gy, 2); }
    IDS.forEach((id, i) => {
      const y = top + i * gap;
      for (let gx = x0; gx < x1; gx += 8) { x.globalAlpha = 0.32 * rv(s, gx, y); x.fillStyle = P.mute; sq(x, gx, y, 2); }
      caption(x, t('pw_atk_' + id), x0, y - 14, P.ink, 0.75 * rv(s, x0, y), 'start');
      let f, col = P.coral, a = 1, finished = false;
      if (state === 'idle') { f = ((now - s.t0) / 1000 * [0.06, 0.11, 0.2, 0.34][i] + i * 0.31) % 1; a = 0.6; }
      else if (state === 'typing') { f = 0.004 * Math.sin(now / 90 + i); col = P.ink; }
      else {
        const sec = lab.secs[i], dur = 1.1 + Math.max(0, Math.log10(sec + 1)) * 0.55, el = (now - since) / 1000;
        f = sec > 3.15e9 ? Math.min(0.12, el / dur * 0.12) : clamp(el / dur);   // past a century they barely move
        finished = f >= 1; col = sec < 86400 ? P.coral : sec < 3.15e9 ? P.amber : P.mint;
      }
      const hx = x0 + Math.max(0, f) * (x1 - x0);
      for (let j = 0; j < 16; j++) { const tx = hx - j * 7; if (tx < x0 - 1) break; x.globalAlpha = a * (1 - j / 16) * rv(s, tx, y); x.fillStyle = col; sq(x, tx, y, 8 - j * 0.42); }
      if (finished) { ping(x, x1, y, 4, 26, ((now - since) / 1300 + i * 0.2) % 1, col, 0.5); caption(x, lab.labels[i], x1 - 10, y - 12, col, 1, 'end'); }
      else if (state === 'done' && lab.secs[i] > 3.15e9) caption(x, lab.labels[i], x1 - 10, y - 12, col, 0.9, 'end');
    });
    // the big number: characters while typing, the fastest crack time after the race
    const big = state === 'typing' ? String(len) : state === 'done' ? lab.labels[3] : '';
    if (big) {
      const col = state === 'done' ? (lab.secs[3] < 86400 ? P.coral : lab.secs[3] < 3.15e9 ? P.amber : P.mint) : P.ink;
      x.globalAlpha = rv(s, r.cx, r.cy); x.font = DOTO(Math.max(30, Math.min(64, r.w / 9))); x.textAlign = 'end'; x.fillStyle = col;
      x.fillText(cut(big, 16), x1, top + gap * 3 + 86); x.textAlign = 'start';
    }
  });
  C.on('pw:typing', n => { if (state === 'done' && n) return; len = n; state = n ? 'typing' : 'idle'; });
  C.on('pw:lab', l => { lab = l; state = 'done'; since = performance.now(); });
}

/* ---------- ip: a dotted world map ---------- */
function ip(section) {
  const ROWS = LAND.length, COLS = LAND[0].length * 4;
  const land = (rr, cc) => rr >= 0 && rr < ROWS && cc >= 0 && cc < COLS && (parseInt(LAND[rr][cc >> 2], 16) >> (3 - (cc & 3)) & 1) === 1;
  let me = { lat: 36.19, lon: 44.01 }, state = 'idle', target = null, since = 0, cities = [];
  seed(9); for (let k = 0; k < 400 && cities.length < 9; k++) { const rr = rnd() * ROWS | 0, cc = rnd() * COLS | 0; if (land(rr, cc)) cities.push([rr, cc]); }
  window.ChawderApi.get('/api/whoami').then(w => { if (w && w.lat != null && w.lon != null) me = { lat: w.lat, lon: w.lon }; }).catch(() => {});
  stage(section, (s, now) => {
    const { x, r } = s, P = C.pal, st = Math.min(r.w / COLS, r.h * 0.92 / ROWS), ox = r.cx - COLS * st / 2, oy = r.cy - ROWS * st / 2;
    const at = (lat, lon) => [ox + (lon + 180) / 2.5 * st, oy + (78 - lat) / 2.5 * st];
    x.fillStyle = P.ink;
    for (let rr = 0; rr < ROWS; rr++) for (let cc = 0; cc < COLS; cc++) {
      if (!land(rr, cc)) continue;
      const px = ox + cc * st + st / 2, py = oy + rr * st + st / 2;
      x.globalAlpha = (light() ? 0.42 : 0.32) * rv(s, px, py); x.fillRect(px - st * 0.2, py - st * 0.2, st * 0.42, st * 0.42);
    }
    const home = at(me.lat, me.lon);
    if (state === 'idle') {   // quiet traffic between places
      cities.forEach(([rr, cc], i) => {
        const p = [ox + cc * st, oy + rr * st], k = ((now - s.t0) / 2600 + i * 0.37) % 1;
        ping(x, p[0], p[1], 2, 18, k, P.mint, 0.45 * rv(s, p[0], p[1]));
        if (i % 3 === 0) { const q = cities[(i + 4) % cities.length], b = [ox + q[1] * st, oy + q[0] * st], f = ((now - s.t0) / 3800 + i * 0.21) % 1;
          for (let j = 0; j < 6; j++) { const g = f - j * 0.02; if (g < 0) continue; const z = arcAt(p, b, g, 40); x.globalAlpha = 0.6 * (1 - j / 6) * rv(s, z[0], z[1]); x.fillStyle = P.coral; sq(x, z[0], z[1], 3 - j * 0.3); } }
      });
    }
    if (state === 'scan') ping(x, home[0], home[1], 4, 40, ((now - since) / 900) % 1, P.mint, 0.7);
    if (state === 'done' && target) {
      const b = at(target.lat, target.lon), k = ease((now - since) / 750), col = ink(target.tone), lift = Math.min(90, Math.hypot(b[0] - home[0], b[1] - home[1]) * 0.35);
      for (let j = 0; j <= 50; j++) { const f = j / 50; if (f > k) break; const q = arcAt(home, b, f, lift); x.globalAlpha = 0.9; x.fillStyle = P.coral; sq(x, q[0], q[1], 2.6); }
      if (k >= 1) {
        for (let q = 0; q < 3; q++) ping(x, b[0], b[1], 3, 44, ((now - since) / 1600 + q / 3) % 1, col, 0.7);
        x.globalAlpha = 1; x.fillStyle = col; sq(x, b[0], b[1], 7);
        const right = b[0] < r.x + r.w * 0.6, tx = b[0] + (right ? 16 : -16);
        x.font = DOTO(20); x.textAlign = right ? 'start' : 'end'; x.fillStyle = col; x.fillText(cut(target.place, 26), tx, b[1] - 12);
        caption(x, target.who, tx, b[1] + 8, P.mute, 0.9, right ? 'start' : 'end');
      }
    }
    x.globalAlpha = s.intro; x.fillStyle = P.mint; sq(x, home[0], home[1], 6);
  });
  C.on('scan:start', () => { state = 'scan'; since = performance.now(); });
  C.on('result', r => {
    if (r.kind !== 'ip') return; const d = r.details || {};
    if (d.lat == null || d.lon == null) { state = 'idle'; return; }
    target = { lat: d.lat, lon: d.lon, tone: TONE[r.verdict] || 'na', place: [d.city, d.country].filter(Boolean).join(', ') || r.target, who: [d.ip, d.isp].filter(Boolean).join(' · ') };
    state = 'done'; since = performance.now();
  });
  C.on('scan:error', () => { state = 'idle'; });
}

/* ---------- face: a face in dots, watching you back ---------- */
function face(section) {
  let live = false, liveAt = 0;
  stage(section, (s, now) => {
    const { x, r } = s, P = C.pal, ry = Math.min(r.h * 0.4, 190), rx = ry * 0.76, cx = r.cx, cy = r.cy - 6, st = Math.max(7, ry / 17);
    const k = live ? 1 - clamp((now - liveAt) / 600) * 0.85 : 1;
    s.fade = 0.3 + 0.7 * k;
    const scan = cy - ry + ((now / 2600) % 1) * ry * 2;
    // eyes follow the pointer
    const lookX = s.px < 0 ? Math.cos(now / 1900) * 0.6 : clamp((s.px - cx) / 400, -1, 1), lookY = s.py < 0 ? 0 : clamp((s.py - cy) / 400, -1, 1);
    const eyes = [[-rx * 0.4, -ry * 0.16], [rx * 0.4, -ry * 0.16]];
    for (let gy = -ry; gy <= ry; gy += st) for (let gx = -rx; gx <= rx; gx += st) {
      const e = (gx / rx) ** 2 + (gy / ry) ** 2; if (e > 1) continue;
      const px = cx + gx, py = cy + gy, near = Math.abs(py - scan) < st * 1.6;
      let a = 0.16 + 0.22 * (1 - e), col = P.ink, sz = st * 0.28;
      for (const [ex, ey] of eyes) { const d = Math.hypot(gx - ex, (gy - ey) * 1.9); if (d < rx * 0.26) { a = 0.06; } }
      if (Math.abs(gy - ry * 0.42) < st * 0.6 && Math.abs(gx) < rx * 0.36) { a = 0.55; }               // mouth
      if (Math.abs(gx) < st * 0.6 && gy > -ry * 0.05 && gy < ry * 0.2) { a = 0.45; }                 // nose
      if (near) { col = P.mint; a = 0.85; }
      x.globalAlpha = a * k * rv(s, px, py); x.fillStyle = col; sq(x, px, py, sz);
    }
    for (const [ex, ey] of eyes) {   // the eyes: a dotted almond and a pupil that looks around
      const ecx = cx + ex, ecy = cy + ey, w = rx * 0.26;
      x.globalAlpha = 0.85 * k * rv(s, ecx, ecy); x.fillStyle = P.ink;
      for (let i = 0; i < 22; i++) { const a = i / 22 * Math.PI * 2; sq(x, ecx + Math.cos(a) * w, ecy + Math.sin(a) * w * 0.48, 2); }
      x.beginPath(); x.arc(ecx + lookX * w * 0.45, ecy + lookY * w * 0.18, w * 0.2, 0, 7); x.fill();
    }
    // landmarks and the mesh between them
    const L = [[-0.62, -0.34], [0.62, -0.34], [-0.4, -0.16], [0.4, -0.16], [0, 0.18], [-0.36, 0.42], [0, 0.5], [0.36, 0.42], [-0.86, 0.1], [0.86, 0.1], [0, 0.94]].map(([a, b]) => [cx + a * rx, cy + b * ry]);
    x.globalAlpha = 0.35 * k * s.intro; x.strokeStyle = P.mint; x.lineWidth = 1; x.beginPath();
    [[0, 2], [1, 3], [2, 4], [3, 4], [4, 6], [5, 6], [6, 7], [8, 5], [9, 7], [5, 10], [7, 10], [0, 8], [1, 9]].forEach(([i, j]) => { x.moveTo(L[i][0], L[i][1]); x.lineTo(L[j][0], L[j][1]); });
    x.stroke();
    L.forEach(([px, py], i) => { x.globalAlpha = (0.6 + 0.4 * Math.sin(now / 400 + i)) * k * rv(s, px, py); x.fillStyle = P.mint; sq(x, px, py, 5); });
    // corner brackets around the face
    x.globalAlpha = 0.7 * k * s.intro; x.strokeStyle = P.ink; x.lineWidth = 2; const bx = rx * 1.25, by = ry * 1.14, bl = 22;
    x.beginPath(); [[-1, -1], [1, -1], [-1, 1], [1, 1]].forEach(([a, b]) => { const px = cx + a * bx, py = cy + b * by; x.moveTo(px, py - b * bl); x.lineTo(px, py); x.lineTo(px - a * bl, py); }); x.stroke();
  });
  C.on('face:live', on => { live = on; liveAt = performance.now(); });
}

/* ---------- hidden: the photo as a halftone, with a lens on its hidden bits ---------- */
function hidden(section) {
  let photo = null, built = '', dots = [], bitsOf = null, lx = -1, ly = -1, mine = false;
  const pic = document.createElement('canvas');
  const scenery = (W, H) => {   // a morning in light mode, dusk in dark
    pic.width = W; pic.height = H; const a = pic.getContext('2d'), day = light();
    const g = a.createLinearGradient(0, 0, 0, H);
    if (day) { g.addColorStop(0, '#7fa6cc'); g.addColorStop(0.6, '#c9d9e3'); g.addColorStop(1, '#efe2c6'); }
    else { g.addColorStop(0, '#1d2c4c'); g.addColorStop(0.55, '#3d5587'); g.addColorStop(1, '#e09a72'); }
    a.fillStyle = g; a.fillRect(0, 0, W, H);
    const sx = W * 0.7, sy = day ? H * 0.28 : H * 0.6, sun = a.createRadialGradient(sx, sy, 0, sx, sy, H * 0.3);
    sun.addColorStop(0, day ? '#fff8dc' : '#ffd9a8'); sun.addColorStop(0.18, day ? '#fff1c4' : '#ffc890'); sun.addColorStop(1, 'rgba(255,240,200,0)');
    a.fillStyle = sun; a.fillRect(0, 0, W, H);
    const hills = (col, base, amp, f) => { a.fillStyle = col; a.beginPath(); a.moveTo(0, H); for (let k = 0; k <= W; k += 8) a.lineTo(k, H * base - Math.sin(k * f + 1) * amp - Math.sin(k * f * 2.6) * amp * 0.4); a.lineTo(W, H); a.fill(); };
    hills(day ? '#8aa898' : '#24345a', 0.66, H * 0.06, 0.011); hills(day ? '#4f7a60' : '#0e1830', 0.78, H * 0.08, 0.017);
  };
  const build = s => {
    const { r } = s, st = Math.max(7, Math.min(11, r.w / 70)), W = Math.round(r.w), H = Math.round(r.h);
    if (mine && photo) { pic.width = W; pic.height = H; const a = pic.getContext('2d'), iw = photo.naturalWidth, ih = photo.naturalHeight, k = Math.max(W / iw, H / ih); a.drawImage(photo, (W - iw * k) / 2, (H - ih * k) / 2, iw * k, ih * k); }
    else scenery(W, H);
    const d = pic.getContext('2d').getImageData(0, 0, W, H).data; dots = [];
    for (let gy = st / 2; gy < H; gy += st) for (let gx = st / 2; gx < W; gx += st) {
      const i = ((gy | 0) * W + (gx | 0)) * 4, R = d[i], G = d[i + 1], B = d[i + 2], lum = (R * 0.299 + G * 0.587 + B * 0.114) / 255;
      dots.push({ x: r.x + gx, y: r.y + gy, col: `rgb(${R},${G},${B})`, sz: st * (0.25 + 0.6 * (light() ? 1 - lum * 0.55 : 0.35 + lum * 0.65)), bit: (R ^ G ^ B) & 1 });
    }
    s.st = st;
  };
  const s = stage(section, (s, now) => {
    const { x, r } = s, P = C.pal, R = Math.min(90, r.h * 0.24);
    const key = `${r.w}x${r.h}${mine}${C.theme()}`;
    if (built !== key) { build(s); built = key; }
    const over = s.px > r.x && s.px < r.x + r.w && s.py > r.y && s.py < r.y + r.h;
    const tx = over ? s.px : r.cx + Math.cos(now / 1900) * r.w * 0.3, ty = over ? s.py : r.cy + Math.sin(now / 1400) * r.h * 0.22;
    lx = lx < 0 ? tx : lx + (tx - lx) * 0.12; ly = ly < 0 ? ty : ly + (ty - ly) * 0.12;
    seed(77);
    for (const d of dots) {
      const ex = (d.x - r.cx) / (r.w / 2), ey = (d.y - r.cy) / (r.h / 2), inLens = Math.hypot(d.x - lx, d.y - ly) < R, a = rv(s, d.x, d.y) * clamp((1 - (ex * ex + ey * ey)) * 2.6);
      if (a < 0.02) continue;
      if (inLens) { const on = mine ? d.bit : rnd() < 0.5; x.globalAlpha = a * (on ? 0.95 : 0.25); x.fillStyle = on ? P.mint : P.mute; sq(x, d.x, d.y, s.st * 0.4); }
      else { x.globalAlpha = a * 0.92; x.fillStyle = d.col; x.beginPath(); x.arc(d.x, d.y, d.sz / 2, 0, 7); x.fill(); }
    }
    if (!mine) { x.save(); x.beginPath(); x.arc(lx, ly, R, 0, 7); x.clip(); x.globalAlpha = s.intro; x.font = DOTO(Math.round(R / 3.4)); x.textAlign = 'center'; x.textBaseline = 'middle'; x.fillStyle = P.mint; x.fillText('MEET AT 9', r.cx, r.cy); x.textBaseline = 'alphabetic'; x.textAlign = 'start'; x.restore(); }
    x.globalAlpha = s.intro; x.strokeStyle = P.mint; x.lineWidth = 2; x.beginPath(); x.arc(lx, ly, R, 0, 7); x.stroke();
    x.lineWidth = 6; x.lineCap = 'round'; x.beginPath(); x.moveTo(lx + R * 0.72, ly + R * 0.72); x.lineTo(lx + R * 1.12, ly + R * 1.12); x.stroke(); x.lineCap = 'butt';
    caption(x, t(mine ? 'hero_lens_mine' : 'hero_lens'), r.x + r.w, r.y - 10, P.mute, 0.9 * s.intro, 'end');
  });
  C.on('hero:image', img => { const go = () => { photo = img; mine = true; built = ''; }; if (img.complete && img.naturalWidth) go(); else img.addEventListener('load', go, { once: true }); });
  C.on('theme', () => { built = ''; });
  return s;
}

/* after a verdict, bring the results into view once the scene has shown it */
C.on('result', r => setTimeout(() => { const o = document.querySelector('.tool-results #out'); if (o && o.firstChild) o.scrollIntoView({ behavior: C.reduce ? 'auto' : 'smooth', block: 'start' }); }, C.reduce ? 0 : r && ['known_phishing', 'known_malware', 'suspicious'].includes(r.verdict) ? 1700 : 750));

const KINDS = { link, file, qr, password, ip, face, hidden };
C.ready.then(() => document.querySelectorAll('[data-scene]').forEach(el => KINDS[el.dataset.scene] && KINDS[el.dataset.scene](el)));
})();
