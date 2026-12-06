/* Page heroes: one live, touchable picture per tool page, in the homepage's dot style.
   They follow what the page is really doing (the events below), and rest calmly in between.
   <div class="tool-hero" data-hero="link|file|hidden"><canvas></canvas></div>
   link   — one or two sample links drift through the gate; as you type, they part and your link takes the
            middle lane, waits in the gate while it is checked and
            leaves in its verdict colour. Any link can be grabbed and thrown through the gate.
   file   — the file you chose is drawn in dots and scanned for as long as the scan runs; the dots take
            the verdict colour. The scan line can be grabbed at any time.
   hidden — a picture with a lens over its hidden bit layer; your own photo replaces it once chosen.
   Events: scan:start, scan:error, result (verdict.js); hero:url, hero:file, hero:image (pages). */
(function () {
'use strict';
const C = window.Chawder, { t } = C;
const MINT = '#70d8a7', CORAL = '#ff4d5e', AMBER = '#ffb547', MUTE = '#8c93a6', DOT = '#2a3346';
const MONO = '500 13px "Geist Mono", ui-monospace, monospace', SANS = '500 12.5px Geist, Vazirmatn, system-ui, sans-serif';
const TONE = { no_threats_detected: 'ok', suspicious: 'warn', known_phishing: 'bad', known_malware: 'bad', incomplete: 'na' };
const INK = { ok: MINT, warn: AMBER, bad: CORAL, na: MUTE };
const WORD = { ok: 'hero_v_ok', warn: 'hero_v_warn', bad: 'hero_v_bad', na: 'hero_v_na' };
const ease = (a, b, k) => a + (b - a) * k;
const cut = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;

function stage(box, draw) {
  const c = box.querySelector('canvas'), x = c.getContext('2d');
  const s = { c, x, W: 0, H: 0, on: false, raf: 0, px: -1, py: -1, down: false, t0: performance.now() };
  const size = () => { const r = c.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); s.W = r.width; s.H = r.height; c.width = r.width * d; c.height = r.height * d; x.setTransform(d, 0, 0, d, 0, 0); };
  new ResizeObserver(size).observe(c); size();
  const loop = now => { if (!s.on) return; draw(s, now); s.raf = requestAnimationFrame(loop); };
  new IntersectionObserver(([e]) => { s.on = e.isIntersecting; cancelAnimationFrame(s.raf); if (s.on) s.raf = requestAnimationFrame(loop); }).observe(c);
  const at = e => { const r = c.getBoundingClientRect(); s.px = e.clientX - r.left; s.py = e.clientY - r.top; };
  c.addEventListener('pointermove', e => { at(e); s.onmove && s.onmove(e); });
  c.addEventListener('pointerdown', e => { at(e); if (s.ondown && s.ondown(e)) { s.down = true; c.setPointerCapture(e.pointerId); } });
  const up = e => { if (!s.down) return; s.down = false; s.onup && s.onup(e); };
  c.addEventListener('pointerup', up); c.addEventListener('pointercancel', up);
  c.addEventListener('pointerleave', () => { if (!s.down) { s.px = -1; s.py = -1; } });
  return s;
}
function dotField(s, step, color, shiftX = 0, shiftY = 0) {
  const { x, W, H } = s; x.fillStyle = color;
  const ox = ((shiftX % step) + step) % step, oy = ((shiftY % step) + step) % step;
  for (let gx = ox - step; gx < W + step; gx += step) for (let gy = oy - step; gy < H + step; gy += step) { x.beginPath(); x.arc(gx, gy, 1.05, 0, 7); x.fill(); }
}

/* ---------- link: the scanner gate ---------- */
const SAMPLES = [['github.com/login', 'ok'], ['paypa1-secure.ru/verify', 'bad'], ['docs.google.com', 'ok'], ['apple-id-check.top', 'bad'], ['wikipedia.org', 'ok'], ['free-gift-card.click', 'bad']];
function link(box) {
  // Sample links drift through the gate one or two at a time, each in its own lane. When you type a link,
  // the lanes part (one up, one down) and yours takes the middle.
  const chips = [];
  let mine = null, held = null, nextSpawn = performance.now() + 400, spare = 0;
  const laneY = (s, l) => mine ? (l ? s.H * 0.87 - 14 : s.H * 0.13) : (l ? s.H * 0.68 - 14 : s.H * 0.32 - 14);
  const s = stage(box, (s, now) => {
    const { x, W, H } = s, gate = W * 0.56, sec = (now - s.t0) / 1000;
    x.clearRect(0, 0, W, H);
    const px = s.px < 0 ? W / 2 : s.px, py = s.py < 0 ? H / 2 : s.py;
    dotField(s, 14, '#151b28', -(px - W / 2) * 0.03, -(py - H / 2) * 0.03);
    // the gate: a column of dots that brightens while it works or when the pointer is near
    const busy = mine && mine.state === 'scanning', near = Math.abs(px - gate) < 60;
    const glow = busy ? 0.55 + 0.35 * Math.sin(sec * 6) : near ? 0.45 : 0.25;
    const g = x.createLinearGradient(gate - 46, 0, gate + 46, 0);
    g.addColorStop(0, 'rgba(112,216,167,0)'); g.addColorStop(0.5, `rgba(112,216,167,${glow * 0.45})`); g.addColorStop(1, 'rgba(112,216,167,0)');
    x.fillStyle = g; x.fillRect(gate - 46, 0, 92, H);
    for (let gy = 6; gy < H; gy += 7) { x.globalAlpha = glow + 0.35 * Math.sin(gy * 0.2 + sec * (busy ? 9 : 2)); x.fillStyle = MINT; x.fillRect(gate - 1, gy, 2, 3); }
    x.globalAlpha = 1;
    x.font = MONO; x.textBaseline = 'middle';
    // a new sample joins when a lane is free; none while your own link is being typed or checked
    const quiet = mine && mine.state !== 'done';
    if (now > nextSpawn && chips.length < 2 && !quiet) {
      const lane = chips.some(c => c.lane === 0) ? 1 : chips.some(c => c.lane === 1) ? 0 : (Math.random() < 0.5 ? 0 : 1);
      const smp = SAMPLES[spare++ % SAMPLES.length], w = x.measureText(smp[0]).width + 26;
      chips.push({ text: smp[0], tone: smp[1], lane, w, x: C.reduce ? W * 0.08 : -w - 10, y: laneY(s, lane), vx: 0, vy: 0, judged: 0, alpha: 1, side: 'run', speed: 0.55 + Math.random() * 0.25, phase: Math.random() * 6 });
      nextSpawn = now + 2600 + Math.random() * 2600;
    }
    for (let i = chips.length - 1; i >= 0; i--) {
      const c = chips[i];
      c.w = x.measureText(c.text).width + 26;
      if (c === held) continue;
      if (c.vx || c.vy) { // thrown
        c.x += c.vx; c.y += c.vy; c.vx *= 0.92; c.vy *= 0.92;
        if (Math.abs(c.vx) + Math.abs(c.vy) < 0.3) { c.vx = c.vy = 0; c.lane = c.y + 14 > H / 2 ? 1 : 0; }
      } else {
        if (c.side === 'run' && !C.reduce) c.x += c.speed;
        if (c.side === 'caught' && now - c.judged > 2200) c.side = 'leave';
        if (c.side === 'leave') c.x += 1.2;
        c.y = ease(c.y, laneY(s, c.lane) + Math.sin(sec * 1.3 + c.phase) * 3, 0.06);
      }
      c.y = Math.max(6, Math.min(H - 34, c.y));
      // crossing the gate decides a sample's fate
      if (!c.judged && c.x + c.w / 2 > gate) { c.judged = now; C.sound.play(c.tone === 'bad' ? 'danger' : 'blip'); if (c.tone === 'bad') { c.side = 'caught'; c.vx = 0; } }
      c.alpha = c.side === 'leave' ? Math.max(0, 1 - (now - c.judged - 2200) / 700) : 1;
      if (c.x > W + 20 || c.alpha <= 0 || c.x + c.w < -60) chips.splice(i, 1);
    }
    const all = mine ? [...chips, mine] : chips;
    if (mine) mine.w = x.measureText(mine.text).width + 26;
    // your link
    if (mine) {
      const tx = mine.state === 'typing' ? gate - mine.w - 36 : mine.state === 'scanning' ? gate - mine.w / 2 : gate + 30;
      if (mine !== held) { mine.x = ease(mine.x, tx, 0.07); mine.y = ease(mine.y, H / 2 - 14, 0.07); }
    }
    let hover = null;
    for (const c of all) {
      const judged = c === mine ? mine.state === 'done' : c.judged, tone = c === mine ? mine.tone : c.tone, col = judged ? INK[tone] : c === mine ? '#d6d3d4' : MUTE;
      x.globalAlpha = c === mine ? 1 : c.alpha;
      x.shadowColor = 'rgba(0,0,0,.45)'; x.shadowBlur = 12; x.shadowOffsetY = 4;
      x.fillStyle = judged ? (tone === 'bad' ? 'rgba(255,77,94,.18)' : tone === 'warn' ? 'rgba(255,181,71,.16)' : 'rgba(112,216,167,.13)') : c === mine ? '#222b40' : '#1a2131';
      x.beginPath(); x.roundRect(c.x, c.y, c.w, 28, 8); x.fill(); x.shadowColor = 'transparent';
      if (s.px >= c.x && s.px <= c.x + c.w && s.py >= c.y && s.py <= c.y + 28) hover = c;
      x.strokeStyle = c === mine ? (judged ? col : 'rgba(112,216,167,.7)') : c === hover || c === held ? 'rgba(214,211,212,.4)' : 'rgba(253,247,243,.06)';
      x.lineWidth = 1; x.stroke();
      x.fillStyle = col; x.beginPath(); x.arc(c.x + 12, c.y + 14, 3, 0, 7); x.fill();
      x.fillStyle = judged ? col : c === mine ? '#fdf7f3' : MUTE; x.fillText(c.text, c.x + 21, c.y + 14.5);
      if (c.side === 'caught') { x.strokeStyle = `rgba(255,77,94,${0.5 + 0.5 * Math.sin(now / 130)})`; x.lineWidth = 1.5; x.strokeRect(c.x - 4, c.y - 4, c.w + 8, 36); }
      x.globalAlpha = 1;
    }
    if (mine) {
      x.font = SANS; x.textBaseline = 'alphabetic';
      const label = mine.state === 'typing' ? t('hero_your_link') : mine.state === 'scanning' ? t('hero_checking_link') : t(WORD[mine.tone]);
      x.fillStyle = mine.state === 'done' ? INK[mine.tone] : MUTE;
      x.fillText(label, Math.max(6, mine.x), mine.y - 8);
      if (mine.state === 'scanning') for (let k = 0; k < 3; k++) { // rings travel out from the gate
        const r = ((sec * 40 + k * 26) % 78); x.strokeStyle = `rgba(112,216,167,${0.4 * (1 - r / 78)})`; x.lineWidth = 1.2;
        x.beginPath(); x.ellipse(gate, mine.y + 14, mine.w / 2 + r, 14 + r * 0.6, 0, 0, 7); x.stroke();
      }
    }
    s.c.style.cursor = held ? 'grabbing' : hover ? 'grab' : '';
    s.hover = hover;
  });
  s.ondown = () => { if (!s.hover) return false; held = s.hover; held.ox = s.px - held.x; held.oy = s.py - held.y; held.lx = s.px; held.ly = s.py; return true; };
  s.onmove = () => { if (!held) return; held.vx = s.px - held.lx; held.vy = s.py - held.ly; held.lx = s.px; held.ly = s.py; held.x = s.px - held.ox; held.y = s.py - held.oy; };
  s.onup = () => { if (!held) return; held.vx = Math.max(-14, Math.min(14, held.vx)) * 1.4; held.vy = Math.max(-10, Math.min(10, held.vy)); if (held === mine) held.vx = held.vy = 0; held = null; };
  C.on('hero:url', v => {
    v = (v || '').trim().replace(/^https?:\/\//i, '');
    if (!v) { if (mine && mine.state === 'typing') mine = null; return; }
    if (!mine || mine.state === 'done') mine = { text: '', x: -220, y: s.H / 2 - 14, state: 'typing', tone: 'na', side: 'mine' };
    mine.text = cut(v, 30);
  });
  C.on('scan:start', () => { if (mine) { mine.state = 'scanning'; C.sound.play('scan'); } });
  C.on('result', r => { if (mine && r.kind === 'url') { mine.state = 'done'; mine.tone = TONE[r.verdict] || 'na'; } });
  C.on('scan:error', () => { if (mine) mine.state = 'typing'; });
}

/* ---------- file: the dot file ---------- */
function file(box) {
  let state = 'idle', tone = 'na', name = '', ext = '', manual = null, doneAt = 0, drops = [];
  const s = stage(box, (s, now) => {
    const { x, W, H } = s, step = 8, fw = 104, fh = Math.min(136, H - 64), fx = W / 2 - fw / 2, fy = (H - fh) / 2 - 14;
    const sec = (now - s.t0) / 1000;
    x.clearRect(0, 0, W, H);
    dotField(s, 14, '#131826');
    let scan = -1;                                     // -1: no line
    if (manual != null) scan = manual;
    else if (state === 'scanning') scan = C.reduce ? 0.5 : 0.5 - 0.5 * Math.cos(sec * 2.2);  // sweeps down and up while it waits
    const since = (now - doneAt) / 1000;
    for (let gy = 0; gy < fh; gy += step) for (let gx = 0; gx < fw; gx += step) {
      if (gx > fw - 32 && gy < 32 && gx - (fw - 32) > gy) continue; // folded corner
      const wave = Math.abs(Math.sin(gx * 7.3 + gy * 3.1 + now / 320));
      let col = DOT, a = 1;
      if (state === 'idle') { a = 0.55 + 0.45 * Math.sin(sec * 1.4 - gy * 0.03); }
      if (state === 'scanning' || manual != null) { const lit = scan >= 0 && Math.abs(gy / fh - scan) < 0.18; if (lit) { col = MINT; a = 0.3 + 0.5 * wave; } }
      if (state === 'done' && manual == null) { const reached = gy / fh < since * 1.8; if (reached) { col = INK[tone]; a = 0.35 + 0.45 * wave; } }
      x.globalAlpha = a; x.fillStyle = col; x.beginPath(); x.arc(fx + gx + 4, fy + gy + 4, 1.6, 0, 7); x.fill();
    }
    x.globalAlpha = 1;
    if (ext) { x.font = '900 22px Doto, "Geist Mono", monospace'; x.textAlign = 'center'; x.fillStyle = state === 'done' ? INK[tone] : '#d6d3d4'; x.fillText(ext, W / 2, fy + fh * 0.62); }
    if (scan >= 0) {
      const ly = fy + scan * fh;
      x.fillStyle = MINT; x.fillRect(fx - 18, ly - 1, fw + 36, manual != null ? 3 : 2);
      x.beginPath(); x.arc(fx - 18, ly, 4, 0, 7); x.arc(fx + fw + 18, ly, 4, 0, 7); x.fill();
      if (Math.random() < 0.45) drops.push({ x: fx + Math.random() * fw, y: ly, s: (Math.random() * 256 | 0).toString(16).padStart(2, '0') });
    }
    x.font = '11px "Geist Mono", monospace'; x.textAlign = 'start';
    drops.forEach(d => { d.y += 1.4; x.fillStyle = `rgba(140,147,166,${Math.max(0, 1 - (d.y - fy) / fh)})`; x.fillText(d.s, d.x, d.y); });
    drops = drops.filter(d => d.y < fy + fh + 10).slice(-70);
    x.font = '600 14px Geist, Vazirmatn, system-ui, sans-serif'; x.textAlign = 'center';
    const line = state === 'idle' ? t('hero_file_idle') : state === 'scanning' ? t('hero_file_scanning', { name: cut(name, 26) }) : t(WORD[tone]);
    x.fillStyle = state === 'done' ? INK[tone] : MUTE; x.fillText(line, W / 2, fy + fh + 32);
    x.textAlign = 'start';
    s.near = Math.abs(s.py - (fy + (scan >= 0 ? scan : 0.5) * fh)) < 30 && s.px > fx - 30 && s.px < fx + fw + 30;
    s.c.style.cursor = manual != null ? 'grabbing' : s.near ? 'grab' : '';
    s.fy = fy; s.fh = fh;
  });
  s.ondown = () => { if (!s.near) return false; manual = Math.max(0, Math.min(1, (s.py - s.fy) / s.fh)); return true; };
  s.onmove = () => { if (manual != null) manual = Math.max(0, Math.min(1, (s.py - s.fy) / s.fh)); };
  s.onup = () => { manual = null; };
  C.on('hero:file', f => { name = f.name || ''; const m = name.match(/\.([a-z0-9]{1,5})$/i); ext = m ? '.' + m[1].toUpperCase() : ''; state = 'scanning'; });
  C.on('result', r => { if (r.kind === 'file' && state === 'scanning') { state = 'done'; tone = TONE[r.verdict] || 'na'; doneAt = performance.now(); } });
  C.on('scan:error', () => { state = 'idle'; ext = ''; });
}

/* ---------- hidden: the lens over the bit layer ---------- */
function hidden(box) {
  const pic = document.createElement('canvas'), bits = document.createElement('canvas');
  let built = '', lx = -1, ly = -1, grabbed = false, idleSince = 0, photo = null, isMine = false;
  const scenery = (W, H) => {
    pic.width = bits.width = W; pic.height = bits.height = H;
    const a = pic.getContext('2d'), b = bits.getContext('2d');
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
  // your photo: drawn to cover the hero; the lens shows the lowest bit of each pixel, read at full size
  const fromPhoto = (W, H) => {
    const iw = photo.naturalWidth, ih = photo.naturalHeight, k = Math.min(1, 1600 / Math.max(iw, ih));
    const full = document.createElement('canvas'); full.width = Math.round(iw * k); full.height = Math.round(ih * k);
    const f = full.getContext('2d', { willReadFrequently: true }); f.drawImage(photo, 0, 0, full.width, full.height);
    const d = f.getImageData(0, 0, full.width, full.height), px = d.data;
    for (let i = 0; i < px.length; i += 4) { const on = (px[i] ^ px[i + 1] ^ px[i + 2]) & 1; px[i] = on ? 112 : 10; px[i + 1] = on ? 216 : 14; px[i + 2] = on ? 167 : 22; }
    const plane = document.createElement('canvas'); plane.width = full.width; plane.height = full.height; plane.getContext('2d').putImageData(d, 0, 0);
    pic.width = bits.width = W; pic.height = bits.height = H;
    const sc = Math.max(W / iw, H / ih), dw = iw * sc, dh = ih * sc, ox = (W - dw) / 2, oy = (H - dh) / 2;
    pic.getContext('2d').drawImage(photo, ox, oy, dw, dh);
    const b = bits.getContext('2d'); b.imageSmoothingEnabled = false; b.drawImage(plane, ox, oy, dw, dh);
  };
  const s = stage(box, (s, now) => {
    const { x, W, H } = s, R = Math.min(58, H * 0.3);
    const key = W + 'x' + H + (isMine ? 'p' : '');
    if (built !== key) { (isMine ? fromPhoto : scenery)(W, H); built = key; }
    if (!grabbed && now - idleSince > 2500) { lx = W / 2 + Math.cos(now / 1700) * W * 0.3; ly = H / 2 + Math.sin(now / 1300) * H * 0.2; }
    x.drawImage(pic, 0, 0, W, H);
    x.save(); x.beginPath(); x.arc(lx, ly, R, 0, 7); x.clip(); x.drawImage(bits, 0, 0, W, H); x.restore();
    x.strokeStyle = MINT; x.lineWidth = 2; x.beginPath(); x.arc(lx, ly, R, 0, 7); x.stroke();
    x.lineWidth = 6; x.lineCap = 'round'; x.beginPath(); x.moveTo(lx + R * 0.72, ly + R * 0.72); x.lineTo(lx + R * 1.15, ly + R * 1.15); x.stroke();
    x.font = SANS; x.fillStyle = 'rgba(253,247,243,.9)'; x.shadowColor = 'rgba(0,0,0,.6)'; x.shadowBlur = 6;
    x.textAlign = 'end'; x.fillText(t(isMine ? 'hero_lens_mine' : 'hero_lens'), W - 12, 20); x.textAlign = 'start'; x.shadowColor = 'transparent';
    s.inLens = Math.hypot(s.px - lx, s.py - ly) < R;
    s.c.style.cursor = grabbed ? 'grabbing' : s.inLens ? 'grab' : '';
  });
  s.ondown = () => { if (!s.inLens) return false; grabbed = { dx: s.px - lx, dy: s.py - ly }; C.sound.play('click'); return true; };
  s.onmove = () => { if (grabbed) { lx = s.px - grabbed.dx; ly = s.py - grabbed.dy; } };
  s.onup = () => { grabbed = false; idleSince = performance.now(); };
  C.on('hero:image', img => { const go = () => { photo = img; isMine = true; built = ''; }; if (img.complete && img.naturalWidth) go(); else img.addEventListener('load', go, { once: true }); });
}

const KINDS = { link, file, hidden };
C.ready.then(() => document.querySelectorAll('[data-hero]').forEach(box => KINDS[box.dataset.hero] && KINDS[box.dataset.hero](box)));
})();
