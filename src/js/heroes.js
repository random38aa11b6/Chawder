/* Page heroes: one live, touchable picture per tool page, in the homepage's dot style.
   They follow what the page is really doing (the events below), and rest calmly in between.
   <div class="tool-hero" data-hero="link|file|hidden"><canvas></canvas></div>
   link   — sample links creep in, get thrown to the green line, are checked there and shoved out, one or two at a time;
            as you type, they part and your link takes the
            middle lane, waits in the gate while it is checked and
            leaves in its verdict colour. Any link can be grabbed and thrown through the gate.
   file   — the file you chose is drawn in dots and scanned for as long as the scan runs; the dots take
            the verdict colour. The scan line can be grabbed at any time.
   hidden — a picture with a lens over its hidden bit layer; your own photo replaces it once chosen.
   Events: scan:start, scan:error, result (verdict.js); hero:url, hero:file, hero:image (pages). */
(function () {
'use strict';
const C = window.Chawder, { t } = C;
const P = C.pal;   // live palette: light heroes in light mode, dark in dark
const MONO = '500 13px "Geist Mono", ui-monospace, monospace', SANS = '500 12.5px Geist, Vazirmatn, system-ui, sans-serif';
const TONE = { no_threats_detected: 'ok', suspicious: 'warn', known_phishing: 'bad', known_malware: 'bad', incomplete: 'na' };
const INK = { get ok() { return P.mint; }, get warn() { return P.amber; }, get bad() { return P.coral; }, get na() { return P.mute; } };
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
const CREEP = 700, THROW = 900, HOLD = 2300;   // link hero timeline, in ms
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
    dotField(s, 14, P.field, -(px - W / 2) * 0.03, -(py - H / 2) * 0.03);
    // the gate: a column of dots that brightens while it works or when the pointer is near
    const busy = mine && mine.state === 'scanning', near = Math.abs(px - gate) < 60;
    const glow = busy ? 0.55 + 0.35 * Math.sin(sec * 6) : near ? 0.45 : 0.25;
    const g = x.createLinearGradient(gate - 46, 0, gate + 46, 0);
    g.addColorStop(0, C.rgba(P.mint, 0)); g.addColorStop(0.5, C.rgba(P.mint, glow * 0.45)); g.addColorStop(1, C.rgba(P.mint, 0));
    x.fillStyle = g; x.fillRect(gate - 46, 0, 92, H);
    for (let gy = 6; gy < H; gy += 7) { x.globalAlpha = glow + 0.35 * Math.sin(gy * 0.2 + sec * (busy ? 9 : 2)); x.fillStyle = P.mint; x.fillRect(gate - 1, gy, 2, 3); }
    x.globalAlpha = 1;
    x.font = MONO; x.textBaseline = 'middle';
    // Each sample runs on a clock, not on per-frame steps, so it moves smoothly at any frame rate:
    // creep in slowly from the left edge, get thrown in a straight line to the green line, wait there a second
    // while it is checked, then get shoved off the right edge in its verdict colour.
    const dt = Math.min(50, now - (s.last || now)); s.last = now;
    const follow = k => 1 - Math.exp(-dt / k);
    const quiet = mine && mine.state !== 'done';
    if (now > nextSpawn && chips.length < (C.reduce ? 1 : 2) && !quiet) {
      const lane = chips.some(c => c.lane === 0) ? 1 : chips.some(c => c.lane === 1) ? 0 : (spare % 2);
      const smp = SAMPLES[spare++ % SAMPLES.length];
      chips.push({ text: smp[0], tone: smp[1], lane, x0: null, x: -400, by: laneY(s, lane), y: laneY(s, lane), t0: now, judged: 0, alpha: 0, phase: 'in' });
      nextSpawn = now + 2400 + Math.random() * 1400;
    }
    for (let i = chips.length - 1; i >= 0; i--) {
      const c = chips[i];
      c.w = x.measureText(c.text).width + 26;
      if (c === held) continue;
      const stop = gate - c.w - 8, shake = c.tone === 'bad' ? 420 : 0;
      const T = C.reduce ? HOLD + 100 : now - c.t0;
      if (c.x0 == null) c.x0 = -c.w * 0.55;            // starts mostly hidden past the left edge
      const crept = c.x0 + Math.max(24, c.w * 0.5);    // how far the slow creep brings it in
      let dy = 0;
      c.alpha = 1;
      if (T < CREEP) { c.phase = 'in'; const k = T / CREEP; c.x = c.x0 + (crept - c.x0) * (1 - (1 - k) ** 2); c.alpha = Math.min(1, k * 2); }
      else if (T < THROW) { c.phase = 'wait'; c.x = crept; }
      else if (T < HOLD) {
        const k = Math.min(1, (T - THROW) / 380);       // thrown: fast start, hard stop on the line
        c.phase = k < 1 ? 'thrown' : 'check'; c.x = crept + (stop - crept) * (1 - (1 - k) ** 4);
      }
      else {
        if (!c.judged) { c.judged = now; C.sound.play(c.tone === 'bad' ? 'danger' : 'blip'); }
        const from = c.pushFrom != null ? c.pushFrom : stop;
        if (T < HOLD + shake) { c.phase = 'shake'; const k = (T - HOLD) / shake; c.x = from + Math.sin(k * 26) * 4 * (1 - k); }
        else {
          c.phase = 'push'; const k = Math.min(1, (T - HOLD - shake) / 620);   // shoved: quick start, glides out
          c.x = from + (W + 30 - from) * (1 - (1 - k) ** 2);
          if (c.tone === 'bad') c.alpha = 1 - Math.max(0, k - 0.3) / 0.7;
          if (k >= 1) { chips.splice(i, 1); continue; }
        }
      }
      c.by += (laneY(s, c.lane) - c.by) * follow(140);
      c.y = Math.max(6, Math.min(H - 34, c.by + dy));
    }
    const all = mine ? [...chips, mine] : chips;
    if (mine) mine.w = x.measureText(mine.text).width + 26;
    // your link
    if (mine && mine !== held) {
      const tx = mine.state === 'typing' ? gate - mine.w - 36 : mine.state === 'scanning' ? gate - mine.w / 2 : gate + 30;
      mine.x += (tx - mine.x) * follow(160); mine.y += (H / 2 - 14 - mine.y) * follow(160);
    }
    let hover = null;
    for (const c of all) {
      const judged = c === mine ? mine.state === 'done' : c.judged, tone = c === mine ? mine.tone : c.tone, col = judged ? INK[tone] : c === mine ? P.ink2 : P.mute;
      x.globalAlpha = c === mine ? 1 : c.alpha;
      x.shadowColor = P.shadow; x.shadowBlur = 12; x.shadowOffsetY = 4;
      x.fillStyle = judged ? (tone === 'bad' ? C.rgba(P.coral, .16) : tone === 'warn' ? C.rgba(P.amber, .16) : C.rgba(P.mint, .13)) : c === mine ? P.chipMine : P.chip;
      x.beginPath(); x.roundRect(c.x, c.y, c.w, 28, 8); x.fill(); x.shadowColor = 'transparent';
      if (s.px >= c.x && s.px <= c.x + c.w && s.py >= c.y && s.py <= c.y + 28) hover = c;
      x.strokeStyle = c === mine ? (judged ? col : C.rgba(P.mint, .7)) : c === hover || c === held ? C.rgba(P.ink2, .4) : C.rgba(P.ink, .08);
      x.lineWidth = 1; x.stroke();
      x.fillStyle = col; x.beginPath(); x.arc(c.x + 12, c.y + 14, 3, 0, 7); x.fill();
      x.fillStyle = judged ? col : c === mine ? P.ink : P.mute; x.fillText(c.text, c.x + 21, c.y + 14.5);
      if (c.phase === 'check') { x.strokeStyle = C.rgba(P.mint, 0.35 + 0.35 * Math.sin(now / 110)); x.lineWidth = 1.5; x.beginPath(); x.roundRect(c.x - 4, c.y - 4, c.w + 8, 36, 10); x.stroke(); }
      if (c.phase === 'shake') { x.strokeStyle = C.rgba(P.coral, .8); x.lineWidth = 1.5; x.beginPath(); x.roundRect(c.x - 4, c.y - 4, c.w + 8, 36, 10); x.stroke(); }
      x.globalAlpha = 1;
    }
    if (mine) {
      x.font = SANS; x.textBaseline = 'alphabetic';
      const label = mine.state === 'typing' ? t('hero_your_link') : mine.state === 'scanning' ? t('hero_checking_link') : t(WORD[mine.tone]);
      x.fillStyle = mine.state === 'done' ? INK[mine.tone] : P.mute;
      x.fillText(label, Math.max(6, mine.x), mine.y - 8);
      if (mine.state === 'scanning') for (let k = 0; k < 3; k++) { // rings travel out from the gate
        const r = ((sec * 40 + k * 26) % 78); x.strokeStyle = C.rgba(P.mint, 0.4 * (1 - r / 78)); x.lineWidth = 1.2;
        x.beginPath(); x.ellipse(gate, mine.y + 14, mine.w / 2 + r, 14 + r * 0.6, 0, 0, 7); x.stroke();
      }
    }
    s.c.style.cursor = held ? 'grabbing' : hover ? 'grab' : '';
    s.hover = hover;
  });
  s.ondown = () => { if (!s.hover) return false; held = s.hover; held.ox = s.px - held.x; held.oy = s.py - held.y; held.lx = s.px; held.ly = s.py; return true; };
  s.onmove = () => { if (!held) return; held.vx = s.px - held.lx; held.vy = s.py - held.ly; held.lx = s.px; held.ly = s.py; held.x = s.px - held.ox; held.y = s.py - held.oy; if (held !== mine) held.by = held.y; };
  s.onup = () => {
    if (!held) return;
    const c = held; held = null;
    if (c === mine) return;
    // dropped: take the nearer lane, then hop to the line again, or push on if it was already checked
    c.lane = c.y + 14 > s.H / 2 ? 1 : 0;
    if (c.judged) { c.pushFrom = c.x; c.t0 = performance.now() - HOLD - (c.tone === 'bad' ? 420 : 0); }
    else { c.x0 = c.x - Math.max(24, c.w * 0.5); c.t0 = performance.now() - THROW; }
  };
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
    dotField(s, 14, P.field);
    let scan = -1;                                     // -1: no line
    if (manual != null) scan = manual;
    else if (state === 'scanning') scan = C.reduce ? 0.5 : 0.5 - 0.5 * Math.cos(sec * 2.2);  // sweeps down and up while it waits
    const since = (now - doneAt) / 1000;
    for (let gy = 0; gy < fh; gy += step) for (let gx = 0; gx < fw; gx += step) {
      if (gx > fw - 32 && gy < 32 && gx - (fw - 32) > gy) continue; // folded corner
      const wave = Math.abs(Math.sin(gx * 7.3 + gy * 3.1 + now / 320));
      let col = P.field2, a = 1;
      if (state === 'idle') { a = 0.55 + 0.45 * Math.sin(sec * 1.4 - gy * 0.03); }
      if (state === 'scanning' || manual != null) { const lit = scan >= 0 && Math.abs(gy / fh - scan) < 0.18; if (lit) { col = P.mint; a = 0.3 + 0.5 * wave; } }
      if (state === 'done' && manual == null) { const reached = gy / fh < since * 1.8; if (reached) { col = INK[tone]; a = 0.35 + 0.45 * wave; } }
      x.globalAlpha = a; x.fillStyle = col; x.beginPath(); x.arc(fx + gx + 4, fy + gy + 4, 1.6, 0, 7); x.fill();
    }
    x.globalAlpha = 1;
    if (ext) { x.font = '900 22px Doto, "Geist Mono", monospace'; x.textAlign = 'center'; x.fillStyle = state === 'done' ? INK[tone] : P.ink2; x.fillText(ext, W / 2, fy + fh * 0.62); }
    if (scan >= 0) {
      const ly = fy + scan * fh;
      x.fillStyle = P.mint; x.fillRect(fx - 18, ly - 1, fw + 36, manual != null ? 3 : 2);
      x.beginPath(); x.arc(fx - 18, ly, 4, 0, 7); x.arc(fx + fw + 18, ly, 4, 0, 7); x.fill();
      if (Math.random() < 0.45) drops.push({ x: fx + Math.random() * fw, y: ly, s: (Math.random() * 256 | 0).toString(16).padStart(2, '0') });
    }
    x.font = '11px "Geist Mono", monospace'; x.textAlign = 'start';
    drops.forEach(d => { d.y += 1.4; x.fillStyle = C.rgba(P.mute, Math.max(0, 1 - (d.y - fy) / fh)); x.fillText(d.s, d.x, d.y); });
    drops = drops.filter(d => d.y < fy + fh + 10).slice(-70);
    x.font = '600 14px Geist, Vazirmatn, system-ui, sans-serif'; x.textAlign = 'center';
    const line = state === 'idle' ? t('hero_file_idle') : state === 'scanning' ? t('hero_file_scanning', { name: cut(name, 26) }) : t(WORD[tone]);
    x.fillStyle = state === 'done' ? INK[tone] : P.mute; x.fillText(line, W / 2, fy + fh + 32);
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
    const day = C.theme() === 'light';   // a morning scene in light mode, dusk in dark
    const g = a.createLinearGradient(0, 0, 0, H);
    if (day) { g.addColorStop(0, '#8fb4d8'); g.addColorStop(0.6, '#cfdde6'); g.addColorStop(1, '#f1e6cf'); }
    else { g.addColorStop(0, '#16233f'); g.addColorStop(0.55, '#34497a'); g.addColorStop(1, '#d98f6a'); }
    a.fillStyle = g; a.fillRect(0, 0, W, H);
    if (day) { const sun = a.createRadialGradient(W * 0.72, H * 0.28, 0, W * 0.72, H * 0.28, 70); sun.addColorStop(0, 'rgba(255,248,220,.9)'); sun.addColorStop(1, 'rgba(255,248,220,0)'); a.fillStyle = sun; a.fillRect(0, 0, W, H); }
    a.fillStyle = day ? '#fff6dc' : '#ffd9a8'; a.beginPath(); a.arc(W * 0.72, day ? H * 0.28 : H * 0.6, day ? 20 : 24, 0, 7); a.fill();
    if (day) {   // far hills, then near hills
      a.fillStyle = '#9bb3a6'; a.beginPath(); a.moveTo(0, H);
      for (let k = 0; k <= W; k += 16) a.lineTo(k, H * 0.66 - Math.sin(k * 0.013 + 1) * 16 - Math.sin(k * 0.041) * 7);
      a.lineTo(W, H); a.fill();
    }
    a.fillStyle = day ? '#5f8a6f' : '#0d1628'; a.beginPath(); a.moveTo(0, H);
    for (let k = 0; k <= W; k += 16) a.lineTo(k, H * 0.74 - Math.sin(k * 0.02) * 20 - Math.sin(k * 0.053) * 10);
    a.lineTo(W, H); a.fill();
    b.fillStyle = day ? '#e6e2d9' : '#080a10'; b.fillRect(0, 0, W, H);
    for (let n = 0; n < W * H / 7; n++) { b.fillStyle = day ? (Math.random() < 0.5 ? '#cdc7bb' : '#bdb6a9') : (Math.random() < 0.5 ? '#1f2738' : '#2a3346'); b.fillRect(Math.random() * W | 0, Math.random() * H | 0, 2, 2); }
    b.font = '900 30px Doto, "Geist Mono", monospace'; b.fillStyle = P.mint; b.textAlign = 'center'; b.textBaseline = 'middle';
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
    const key = W + 'x' + H + (isMine ? 'p' : '') + C.theme();
    if (built !== key) { (isMine ? fromPhoto : scenery)(W, H); built = key; }
    if (!grabbed && now - idleSince > 2500) { lx = W / 2 + Math.cos(now / 1700) * W * 0.3; ly = H / 2 + Math.sin(now / 1300) * H * 0.2; }
    x.drawImage(pic, 0, 0, W, H);
    x.save(); x.beginPath(); x.arc(lx, ly, R, 0, 7); x.clip(); x.drawImage(bits, 0, 0, W, H); x.restore();
    x.strokeStyle = P.mint; x.lineWidth = 2; x.beginPath(); x.arc(lx, ly, R, 0, 7); x.stroke();
    x.lineWidth = 6; x.lineCap = 'round'; x.beginPath(); x.moveTo(lx + R * 0.72, ly + R * 0.72); x.lineTo(lx + R * 1.15, ly + R * 1.15); x.stroke();
    const dayLabel = C.theme() === 'light' && !isMine;
    x.font = SANS; x.fillStyle = dayLabel ? 'rgba(18,21,30,.82)' : 'rgba(253,247,243,.9)'; x.shadowColor = dayLabel ? 'rgba(255,255,255,.6)' : 'rgba(0,0,0,.6)'; x.shadowBlur = 6;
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
