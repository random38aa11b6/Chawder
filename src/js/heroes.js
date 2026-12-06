/* Page heroes: one moving, touchable picture per tool page, in the homepage's dot style.
   <div class="tool-hero" data-hero="link|file|hidden"><canvas></canvas></div>
   link   — links slide through a scanner gate; drag any link and throw it through the gate yourself.
   file   — a file made of dots is scanned line by line; grab the scan line and move it.
   hidden — a picture with a lens over the hidden bit layer; drag the lens around. */
(function () {
'use strict';
const C = window.Chawder, { t } = C;
const MINT = '#70d8a7', CORAL = '#ff4d5e', MUTE = '#8c93a6', FAINT = '#5b6275', DOT = '#2a3346';
const MONO = '500 13px "Geist Mono", ui-monospace, monospace';

function stage(box, draw) {
  const c = box.querySelector('canvas'), x = c.getContext('2d');
  const s = { c, x, W: 0, H: 0, on: false, raf: 0, px: -1, py: -1, down: false };
  const size = () => { const r = c.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); s.W = r.width; s.H = r.height; c.width = r.width * d; c.height = r.height * d; x.setTransform(d, 0, 0, d, 0, 0); };
  new ResizeObserver(size).observe(c); size();
  const loop = now => { if (!s.on) return; draw(s, now); s.raf = requestAnimationFrame(loop); };
  new IntersectionObserver(([e]) => { s.on = e.isIntersecting; cancelAnimationFrame(s.raf); if (s.on) s.raf = requestAnimationFrame(loop); }).observe(c);
  const at = e => { const r = c.getBoundingClientRect(); s.px = e.clientX - r.left; s.py = e.clientY - r.top; };
  c.addEventListener('pointermove', e => { at(e); s.onmove && s.onmove(e); });
  c.addEventListener('pointerdown', e => { at(e); if (s.ondown && s.ondown(e)) { s.down = true; c.setPointerCapture(e.pointerId); c.classList.add('grabbing'); } });
  const up = e => { if (!s.down) return; s.down = false; c.classList.remove('grabbing'); s.onup && s.onup(e); };
  c.addEventListener('pointerup', up); c.addEventListener('pointercancel', up);
  c.addEventListener('pointerleave', () => { if (!s.down) { s.px = -1; s.py = -1; } });
  return s;
}

/* ---------- link: the scanner gate ---------- */
const LINKS = [['github.com/login', 0], ['paypa1-secure.ru/verify', 1], ['youtube.com/watch', 0], ['docs.google.com', 0],
  ['apple-id-check.top/signin', 1], ['wikipedia.org', 0], ['bank.example/pay', 0], ['free-gift-card.xyz', 1]];
function link(box) {
  let items = [], last = -1e9, n = 0, held = null;
  const s = stage(box, (s, now) => {
    const { x, W, H } = s, gate = W * 0.58, laneH = Math.min(36, (H - 30) / 4);
    if (!n) for (; n < 3; n++) items.push({ t: LINKS[n], x: gate * (0.62 - n * 0.3), y: 18 + n * laneH * 1.15, vx: 1.3, vy: 0 }), last = now;
    x.clearRect(0, 0, W, H);
    x.fillStyle = '#161c2a';
    for (let gx = 6; gx < W; gx += 12) for (let gy = 6; gy < H; gy += 12) { x.beginPath(); x.arc(gx, gy, 1.1, 0, 7); x.fill(); }
    if (now - last > (C.reduce ? 1e9 : 1500) && items.length < 7) {
      items.push({ t: LINKS[n % LINKS.length], x: -200, y: 18 + (n % 4) * laneH * 1.15, vx: 1.3, vy: 0 }); n++; last = now;
    }
    const g = x.createLinearGradient(gate - 40, 0, gate + 40, 0);
    g.addColorStop(0, 'rgba(112,216,167,0)'); g.addColorStop(0.5, 'rgba(112,216,167,.2)'); g.addColorStop(1, 'rgba(112,216,167,0)');
    x.fillStyle = g; x.fillRect(gate - 40, 0, 80, H); x.fillStyle = MINT; x.fillRect(gate - 1, 0, 2, H);
    x.font = MONO; x.textBaseline = 'middle';
    let hover = null;
    for (const it of items) {
      if (it !== held) {
        it.x += C.reduce ? 0 : it.vx; it.y += it.vy; it.vy *= 0.9; it.vx += (1.3 - it.vx) * 0.02;
        it.y = Math.max(8, Math.min(H - 34, it.y));
      }
      const w = x.measureText(it.t[0]).width + 22;
      it.w = w;
      if (!it.done && it.x + w / 2 > gate) { it.done = true; it.at = now; C.sound.play(it.t[1] ? 'danger' : 'blip'); }
      if (it.done && it.t[1]) { it.x = Math.min(it.x, gate + 6); it.vx = Math.min(it.vx, 0.6); }
      const past = it.done, bad = it.t[1];
      x.fillStyle = past ? (bad ? 'rgba(255,77,94,.2)' : 'rgba(112,216,167,.13)') : '#1b2233';
      x.beginPath(); x.roundRect(it.x, it.y, w, 28, 7); x.fill();
      if (s.px >= it.x && s.px <= it.x + w && s.py >= it.y && s.py <= it.y + 28) hover = it;
      if (it === held || it === hover) { x.strokeStyle = MUTE; x.lineWidth = 1; x.stroke(); }
      x.fillStyle = past ? (bad ? CORAL : MINT) : MUTE;
      x.fillText(it.t[0], it.x + 11, it.y + 14.5);
      if (past && bad) {
        const a = 0.5 + 0.5 * Math.sin(now / 130);
        x.strokeStyle = `rgba(255,77,94,${a})`; x.lineWidth = 1.5; x.strokeRect(it.x - 4, it.y - 4, w + 8, 36);
        x.fillStyle = CORAL; x.fillText(t('hero_caught'), it.x + w + 12, it.y + 14.5);
      }
    }
    items = items.filter(it => it.x < W + 40 && !(it.done && it.t[1] && now - it.at > 3200));
    s.c.style.cursor = held ? 'grabbing' : hover ? 'grab' : '';
    s.hover = hover;
  });
  s.ondown = () => { if (!s.hover) return false; held = s.hover; held.ox = s.px - held.x; held.oy = s.py - held.y; held.lx = s.px; return true; };
  s.onmove = () => { if (!held) return; held.vx = s.px - held.lx; held.lx = s.px; held.x = s.px - held.ox; held.y = s.py - held.oy; };
  s.onup = () => { if (held) { held.vx = Math.max(-6, Math.min(12, held.vx)); held = null; } };
}

/* ---------- file: the dot file and its scan line ---------- */
function file(box) {
  const t0 = performance.now(); let drops = [], manual = null, verdictAt = 0;
  const s = stage(box, (s, now) => {
    const { x, W, H } = s, step = 8, fw = 112, fh = Math.min(144, H - 60), fx = W / 2 - fw / 2, fy = (H - fh) / 2 - 12;
    x.clearRect(0, 0, W, H);
    const cycle = ((now - t0) / 1000) % 6.5;
    const scan = manual != null ? manual : C.reduce ? 1 : Math.min(1, cycle / 3.8);
    for (let gy = 0; gy < fh; gy += step) for (let gx = 0; gx < fw; gx += step) {
      if (gx > fw - 32 && gy < 32 && gx - (fw - 32) > gy) continue; // folded corner
      const lit = gy / fh < scan;
      x.fillStyle = lit ? `rgba(112,216,167,${0.25 + 0.4 * Math.abs(Math.sin(gx * 7.3 + gy * 3.1 + now / 300))})` : DOT;
      x.beginPath(); x.arc(fx + gx + 4, fy + gy + 4, 1.6, 0, 7); x.fill();
    }
    const ly = fy + scan * fh;
    const near = Math.abs(s.py - ly) < 14 && s.px > fx - 30 && s.px < fx + fw + 30;
    s.near = near;
    if (scan < 1 || manual != null) {
      x.fillStyle = MINT; x.fillRect(fx - 18, ly - 1, fw + 36, near || manual != null ? 3 : 2);
      x.beginPath(); x.arc(fx - 18, ly, 4, 0, 7); x.arc(fx + fw + 18, ly, 4, 0, 7); x.fill();
      if (Math.random() < 0.5) drops.push({ x: fx + Math.random() * fw, y: ly, s: (Math.random() * 256 | 0).toString(16).padStart(2, '0') });
    }
    x.font = '11px "Geist Mono", monospace';
    drops.forEach(d => { d.y += 1.5; x.fillStyle = `rgba(140,147,166,${Math.max(0, 1 - (d.y - fy) / fh)})`; x.fillText(d.s, d.x, d.y); });
    drops = drops.filter(d => d.y < fy + fh + 10).slice(-70);
    x.font = '600 14px Geist, system-ui, sans-serif'; x.textAlign = 'center';
    if (scan >= 1) { if (!verdictAt) { verdictAt = now; C.sound.play('safe'); } x.fillStyle = MINT; x.fillText(t('hero_clean'), W / 2, fy + fh + 30); }
    else { verdictAt = 0; x.fillStyle = MUTE; x.fillText(t('hero_checking', { n: Math.round(scan * 100) }), W / 2, fy + fh + 30); }
    x.textAlign = 'start';
    s.c.style.cursor = manual != null ? 'grabbing' : near ? 'grab' : '';
    s.fy = fy; s.fh = fh;
  });
  s.ondown = () => { if (!s.near) return false; manual = Math.max(0, Math.min(1, (s.py - s.fy) / s.fh)); return true; };
  s.onmove = () => { if (manual != null) manual = Math.max(0, Math.min(1, (s.py - s.fy) / s.fh)); };
  s.onup = () => { manual = null; };
}

/* ---------- hidden: the lens over the bit layer ---------- */
function hidden(box) {
  const img = document.createElement('canvas'), bits = document.createElement('canvas');
  let built = '', lx = -1, ly = -1, grabbed = false, idleSince = 0;
  const build = (W, H) => {
    img.width = bits.width = W; img.height = bits.height = H;
    const a = img.getContext('2d'), b = bits.getContext('2d');
    const g = a.createLinearGradient(0, 0, 0, H);
    g.addColorStop(0, '#16233f'); g.addColorStop(0.55, '#34497a'); g.addColorStop(1, '#d98f6a');
    a.fillStyle = g; a.fillRect(0, 0, W, H);
    a.fillStyle = '#ffd9a8'; a.beginPath(); a.arc(W * 0.72, H * 0.6, 24, 0, 7); a.fill();
    a.fillStyle = '#0d1628'; a.beginPath(); a.moveTo(0, H);
    for (let k = 0; k <= W; k += 16) a.lineTo(k, H * 0.74 - Math.sin(k * 0.02) * 20 - Math.sin(k * 0.053) * 10);
    a.lineTo(W, H); a.fill();
    b.fillStyle = '#080a10'; b.fillRect(0, 0, W, H);
    for (let n = 0; n < W * H / 7; n++) { b.fillStyle = Math.random() < 0.5 ? '#1f2738' : '#2a3346'; b.fillRect(Math.random() * W | 0, Math.random() * H | 0, 2, 2); }
    b.font = '900 30px Doto, "Geist Mono", monospace'; b.fillStyle = MINT; b.textAlign = 'center'; b.textBaseline = 'middle';
    b.fillText('MEET AT 9', W / 2, H / 2);
  };
  const s = stage(box, (s, now) => {
    const { x, W, H } = s, R = Math.min(58, H * 0.3);
    if (built !== W + 'x' + H) { build(W, H); built = W + 'x' + H; }
    if (!grabbed && now - idleSince > 2500) { lx = W / 2 + Math.cos(now / 1500) * W * 0.3; ly = H / 2 + Math.sin(now / 1100) * H * 0.2; }
    x.drawImage(img, 0, 0, W, H);
    x.save(); x.beginPath(); x.arc(lx, ly, R, 0, 7); x.clip(); x.drawImage(bits, 0, 0, W, H); x.restore();
    x.strokeStyle = MINT; x.lineWidth = 2; x.beginPath(); x.arc(lx, ly, R, 0, 7); x.stroke();
    x.lineWidth = 6; x.lineCap = 'round'; x.beginPath(); x.moveTo(lx + R * 0.72, ly + R * 0.72); x.lineTo(lx + R * 1.15, ly + R * 1.15); x.stroke();
    x.font = '500 12.5px Geist, system-ui, sans-serif'; x.fillStyle = 'rgba(214,211,212,.85)';
    x.textAlign = 'end'; x.fillText(t('hero_lens'), W - 12, 20); x.textAlign = 'start';
    s.inLens = Math.hypot(s.px - lx, s.py - ly) < R;
    s.c.style.cursor = grabbed ? 'grabbing' : s.inLens ? 'grab' : '';
    s.R = R;
  });
  s.ondown = () => { if (!s.inLens) return false; grabbed = { dx: s.px - lx, dy: s.py - ly }; C.sound.play('click'); return true; };
  s.onmove = () => { if (grabbed) { lx = s.px - grabbed.dx; ly = s.py - grabbed.dy; } };
  s.onup = () => { grabbed = false; idleSince = performance.now(); };
}

const KINDS = { link, file, hidden };
C.ready.then(() => document.querySelectorAll('[data-hero]').forEach(box => KINDS[box.dataset.hero] && KINDS[box.dataset.hero](box)));
})();
