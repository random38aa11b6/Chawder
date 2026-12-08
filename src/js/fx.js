/* Chawder motion: the dot-matrix eye (home and header), decrypting headings, magnetic buttons, hero particles.
   Everything pauses off-screen and when the tab is hidden; reduced motion gets stills and fades. */
(function () {
'use strict';
const C = window.Chawder, { $, $$ } = C;
const rtl = () => document.documentElement.dir === 'rtl';
let INK, MINT, RED, AMBER, SOFTRED;   // follow the light/dark palette
const syncPal = () => { INK = C.hexRgb(C.pal.ink); MINT = C.hexRgb(C.pal.mint); RED = C.hexRgb(C.pal.coral); AMBER = C.hexRgb(C.pal.amber); SOFTRED = C.theme() === 'light' ? [200, 60, 80] : [255, 150, 160]; };
syncPal(); C.on('theme', syncPal);
const rgb = c => `rgb(${c[0]},${c[1]},${c[2]})`;
let tabVisible = !document.hidden;
document.addEventListener('visibilitychange', () => { tabVisible = !document.hidden; });

/* ---------- the eye ---------- */
class PixelEye {
  constructor(canvas, opts = {}) {
    this.c = canvas; this.ctx = canvas.getContext('2d');
    this.mini = !!opts.mini; this.layout = opts.layout || (() => null);
    this.state = { open: C.reduce ? 1 : 0, blink: 1, px: 0, py: 0, mx: null, my: null, pupil: 1, mood: 'idle', t0: 0, shake: 0, flash: 0 };
    this.visible = true; this.nextBlink = performance.now() + 1800; this.blinkAt = -1;
    this.resize(); new ResizeObserver(() => this.resize()).observe(canvas);
    new IntersectionObserver(es => { this.visible = es[0].isIntersecting; }).observe(canvas);
    addEventListener('chawder:mood', e => this.setMood(e.detail));
    C.on('theme', () => { if (C.reduce) this.draw(performance.now()); });
    requestAnimationFrame(t => this.frame(t));
  }
  resize() {
    this.dpr = Math.min(2, devicePixelRatio || 1);
    this.W = this.c.clientWidth; this.H = this.c.clientHeight;
    this.c.width = Math.max(1, this.W * this.dpr); this.c.height = Math.max(1, this.H * this.dpr);
    if (C.reduce) this.draw(performance.now());
  }
  setMood(m) {
    const s = this.state;
    if (!['idle', 'focus', 'scan', 'danger', 'safe'].includes(m)) return;
    s.mood = m; s.t0 = performance.now();
    if (m === 'danger') { s.shake = 1; s.flash = 1; }
    if (m === 'safe') s.flash = 1;
    if (C.reduce) this.draw(performance.now());
  }
  frame(now) {
    requestAnimationFrame(t => this.frame(t));
    if (C.reduce || !this.visible || !tabVisible || !this.W) return;
    this.draw(now);
  }
  draw(now) {
    const { ctx, W, H, dpr, state: s } = this;
    const m = s.mood, danger = m === 'danger', acc = danger ? RED : m === 'scan' || m === 'safe' ? MINT : MINT;
    s.open += (1 - s.open) * 0.05;
    if (now > this.nextBlink && m !== 'danger') { this.blinkAt = now; this.nextBlink = now + 2600 + Math.random() * 4200; }
    const bt = (now - this.blinkAt) / 220; s.blink = bt >= 0 && bt < 1 ? 1 - Math.sin(bt * Math.PI) * 0.96 : 1;
    const L = this.layout(W, H) || { cx: W / 2, cy: H / 2, hw: Math.min(W * 0.34, 440) };
    this.L = L;
    const cx = L.cx + (s.shake > 0.01 ? (Math.random() - 0.5) * (this.mini ? 3 : 16) * s.shake : 0), cy = L.cy, hw = L.hw;
    s.shake *= 0.92; s.flash *= 0.97;
    const hh0 = hw * 0.48 * (danger ? 0.62 : 1), hh = hh0 * s.open * s.blink;
    const tx = s.mx == null ? Math.sin(now / 1700) * hw * 0.25 : Math.max(-1, Math.min(1, (s.mx - cx) / (W * 0.5))) * hw * 0.42;
    const ty = s.my == null ? Math.cos(now / 2300) * hh0 * 0.15 : Math.max(-1, Math.min(1, (s.my - cy) / (H * 0.6))) * hh0 * 0.3;
    s.px += (tx - s.px) * 0.08; s.py += (ty - s.py) * 0.08;
    const target = m === 'focus' ? 1.4 : danger ? 0.55 : m === 'scan' ? 1.1 + 0.25 * Math.sin(now / 140) : m === 'safe' ? 1.15 : 1;
    s.pupil += (target - s.pupil) * 0.1;
    const ix = cx + s.px, iy = cy + s.py, irisR = hh0 * 0.78, pupilR = irisR * 0.38 * s.pupil;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    if (!this.mini && C.theme() === 'light') {
      // light mode: a soft eye-shaped shade, darkest at the centre, so the eye lifts off the paper
      ctx.save(); ctx.translate(cx, cy); ctx.scale(1, 0.56);
      const R = hw * 1.55, sh = ctx.createRadialGradient(0, 0, 0, 0, 0, R);
      sh.addColorStop(0, 'rgba(18,21,30,.19)'); sh.addColorStop(0.2, 'rgba(18,21,30,.15)'); sh.addColorStop(0.5, 'rgba(18,21,30,.07)'); sh.addColorStop(1, 'rgba(18,21,30,0)');
      ctx.globalAlpha = s.open; ctx.fillStyle = sh; ctx.beginPath(); ctx.arc(0, 0, R, 0, 7); ctx.fill();
      ctx.restore(); ctx.globalAlpha = 1;
    }
    const gap = this.mini ? 3 : W < 760 ? 12 : 14, tt = now / 1000;
    const sweep = m === 'scan' ? ((now - s.t0) / 1400) % 1 : -1;
    const ring = (m === 'safe' || danger) ? ((now - s.t0) / 1000) * W * 0.6 : -1;
    const x0 = this.mini ? cx - hw - gap : gap / 2, x1 = this.mini ? cx + hw + gap : W;
    for (let y = gap / 2; y < H; y += gap) for (let x = x0; x < x1; x += gap) {
      const dx = x - cx, lim = hh * Math.max(0, 1 - (dx / hw) ** 2);
      const inside = Math.abs(dx) < hw && Math.abs(y - cy) < lim;
      const edge = Math.abs(dx) < hw && Math.abs(Math.abs(y - cy) - lim) < gap * 0.7 && s.open > 0.05;
      let sz, col, a;
      if (inside) {
        const di = Math.hypot(x - ix, y - iy);
        if (di < pupilR) continue;
        if (di < irisR) { const spoke = 0.5 + 0.5 * Math.sin(Math.atan2(y - iy, x - ix) * 14 + tt * (m === 'scan' ? 4 : 0.8) + di * 0.05); sz = (this.mini ? 1.2 : 2) + spoke * (this.mini ? 1.2 : 2.4); col = acc; a = 0.5 + spoke * 0.45; }
        else { sz = (this.mini ? 1.3 : 2 + Math.sin(x * 0.05 + y * 0.04 + tt * 1.5) * 0.5); if (C.theme() === 'light') { col = danger ? SOFTRED : '#05070b'; a = danger ? 0.7 : 0.94; } else { col = danger ? SOFTRED : INK; a = 0.4; } }
      } else if (edge) { sz = this.mini ? 2 : 3.2; col = acc; a = 0.9; }
      else if (this.mini) continue;
      else {
        const dm = s.mx == null ? 1e9 : Math.hypot(x - s.mx, y - s.my), glow = Math.max(0, 1 - dm / 170);
        sz = 1.3 + glow * 2; col = glow > 0.05 ? acc : INK; a = (C.theme() === 'light' ? 0.13 : 0.06) + glow * 0.42 + (danger ? 0.06 * s.flash : 0);
      }
      if (sweep >= 0) { const bx = cx - hw * 1.3 + sweep * hw * 2.6, d = Math.abs(x - bx), band = this.mini ? 6 : 26; if (d < band && Math.abs(y - cy) < hh0 * 1.3) { const k = 1 - d / band; sz = Math.max(sz, (this.mini ? 1.5 : 2) + k * (this.mini ? 1.2 : 2.6)); col = MINT; a = Math.max(a, 0.25 + k * 0.7); } }
      if (ring > 0 && !this.mini) { const d = Math.abs(Math.hypot(x - cx, y - cy) - ring); if (d < 20) { const k = (1 - d / 20) * Math.max(0, 1 - ring / (W * 0.6)); sz = Math.max(sz, 1.5 + k * 3); col = danger ? RED : MINT; a = Math.max(a, k * 0.9); } }
      ctx.globalAlpha = Math.min(1, a); ctx.fillStyle = rgb(col); ctx.fillRect(x - sz / 2, y - sz / 2, sz, sz);
    }
    ctx.globalAlpha = s.open * s.blink * 0.9; ctx.fillStyle = rgb(INK);
    ctx.beginPath(); ctx.arc(ix - pupilR * 0.45, iy - pupilR * 0.5, Math.max(this.mini ? 0.8 : 2, pupilR * 0.22), 0, 7); ctx.fill();
    if (this.mini) { ctx.globalAlpha = 1; return; }
    ctx.globalAlpha = 0.8; ctx.strokeStyle = rgb(acc); ctx.lineWidth = 2; ctx.lineCap = 'round';
    const bx = hw * 1.12, by = hw * 0.48 * 1.25, BL = hw * 0.12 * (0.6 + 0.4 * s.open) * (m === 'scan' ? 1 + 0.2 * Math.sin(now / 120) : 1);
    ctx.beginPath();
    [[-1, -1], [1, -1], [-1, 1], [1, 1]].forEach(([sx, sy]) => { const ox = cx + sx * bx, oy = cy + sy * by; ctx.moveTo(ox - sx * BL, oy); ctx.lineTo(ox, oy); ctx.lineTo(ox, oy - sy * BL); });
    ctx.stroke();
    const word = C.t('eye_' + m);
    if (word && word !== 'eye_' + m) {
      ctx.globalAlpha = 0.9; ctx.font = C.RTL.has(C.lang) ? '600 15px Vazirmatn, Tahoma, sans-serif' : '700 15px Doto, Consolas, monospace'; // Doto has no Arabic letters; a monospace fallback draws them unjoined ctx.textAlign = 'center';
      ctx.fillStyle = rgb(danger ? RED : m === 'idle' || m === 'focus' ? INK : MINT); ctx.fillText(word, cx, cy + by + 34);
    }
    ctx.globalAlpha = 1;
  }
}
C.PixelEye = PixelEye;

const big = $('#eye');
if (big) {
  const eye = new PixelEye(big, {
    layout: (W, H) => {
      const narrow = W < 1000;
      return { cx: narrow ? W * 0.5 : W * (rtl() ? 0.27 : 0.73), cy: narrow ? 30 + Math.min(W * 0.22, 190) : H * 0.46, hw: narrow ? Math.min(W * 0.34, 300) : Math.min(W * 0.22, 420) };
    }
  });
  addEventListener('pointermove', e => { const r = big.getBoundingClientRect(); eye.state.mx = e.clientX - r.left; eye.state.my = e.clientY - r.top; }, { passive: true });
  document.addEventListener('pointerover', e => { const hot = !!(e.target.closest && e.target.closest('.btn,.quick')); if (hot && eye.state.mood === 'idle') eye.state.mood = 'focus'; else if (!hot && eye.state.mood === 'focus') eye.state.mood = 'idle'; });
  C.bigEye = eye;
}
/* The small eye lives only on the home page. Once you scroll past the hero, the big eye seems to fly
   into the logo's corner; it shows there while the header is tucked away, and flies back on the way up. */
const mini = $('.mini-eye');
if (mini && !big) mini.remove();
if (mini && big) {
  document.body.appendChild(mini); mini.classList.add('dock');
  const e = new PixelEye(mini, { mini: true, layout: (W, H) => ({ cx: W / 2, cy: H / 2, hw: W * 0.42 }) });
  // The pupil maps the pointer's place on the screen: centre of the screen, centre of the eye; pointer up, pupil up.
  addEventListener('pointermove', ev => {
    e.state.mx = e.W / 2 + (ev.clientX / innerWidth - 0.5) * e.W;
    e.state.my = e.H / 2 + (ev.clientY / innerHeight - 0.5) * e.H * 1.2;
  }, { passive: true });
  mini.addEventListener('click', () => C.showHeader && C.showHeader());
  const top = $('.top'), logo = $('.top .logo');
  let docked = false, landTimer = 0;
  const bigPose = () => {
    const r = big.getBoundingClientRect(), L = C.bigEye.L || { cx: r.width / 2, cy: r.height / 2, hw: r.width * 0.2 };
    const s = (2 * L.hw) / (mini.offsetWidth * 0.84);
    return { x: r.left + L.cx - mini.offsetWidth * s / 2, y: r.top + L.cy - mini.offsetHeight * s / 2, s };
  };
  const cornerPose = () => {
    const s = innerWidth <= 560 ? 1.1 : 1.18, w = mini.offsetWidth * s, h = mini.offsetHeight * s;
    const l = logo.getBoundingClientRect(), t = top.getBoundingClientRect();
    return { x: rtl() ? l.right - w : l.left, y: t.top + t.height / 2 - h / 2, s };
  };
  const put = (p, animate) => {
    mini.style.transition = animate ? '' : 'none';
    mini.style.transform = `translate(${p.x}px,${p.y}px) scale(${p.s})`;
    if (!animate) { void mini.offsetWidth; mini.style.transition = ''; }
  };
  const show = () => {
    const on = docked && C.headHidden && C.headHidden();
    mini.classList.toggle('on', on);
    clearTimeout(landTimer);
    if (!on) mini.classList.remove('landed'); else landTimer = setTimeout(() => mini.classList.add('landed'), C.reduce ? 0 : 650);
  };
  const dock = d => {
    if (d === docked) return;
    docked = d; document.body.classList.toggle('eye-docked', d);
    if (d) { put(bigPose(), false); put(cornerPose(), !C.reduce); }
    else { mini.classList.remove('landed'); put(bigPose(), !C.reduce); }
    show();
  };
  const check = () => {
    const r = big.getBoundingClientRect(), L = C.bigEye.L, cy = r.top + (L ? L.cy : r.height / 2);
    if (!docked && cy < innerHeight * 0.04) dock(true);
    else if (docked && cy > innerHeight * 0.12) dock(false);
  };
  addEventListener('scroll', check, { passive: true });
  addEventListener('resize', () => { if (docked) put(cornerPose(), false); check(); });
  C.on('head', () => { if (docked) put(cornerPose(), false); show(); });
  C.on('lang', () => { if (docked) put(cornerPose(), false); });
  put(bigPose(), false); requestAnimationFrame(check);
}
/* Moods fade back to idle a few seconds after a verdict. */
let moodTimer = 0;
addEventListener('chawder:mood', e => {
  clearTimeout(moodTimer);
  if (e.detail === 'danger' || e.detail === 'safe') moodTimer = setTimeout(() => C.mood('idle'), 6000);
});

/* ---------- decrypting headings ---------- */
const GLYPHS = '01#%&*+<>/\\=?$@ABCDEFXZ';
C.decryptText = el => {
  if (C.reduce || !el) return;
  const text = el.textContent, len = text.length, start = performance.now(), dur = Math.min(900, 300 + len * 18);
  el.setAttribute('aria-label', text);
  const tick = now => {
    const p = Math.min(1, (now - start) / dur), shown = Math.floor(p * len);
    let out = text.slice(0, shown);
    for (let i = shown; i < len; i++) out += text[i] === ' ' ? ' ' : GLYPHS[(Math.random() * GLYPHS.length) | 0];
    el.textContent = out;
    if (p < 1) requestAnimationFrame(tick); else el.textContent = text;
  };
  requestAnimationFrame(tick);
};
C.ready.then(() => $$('[data-decrypt]').forEach(C.decryptText));
C.on('lang', () => $$('[data-decrypt]').forEach(el => el.removeAttribute('aria-label')));

/* ---------- magnetic primary buttons ---------- */
if (!C.reduce && matchMedia('(pointer: fine)').matches) {
  document.addEventListener('pointermove', e => {
    const b = e.target.closest && e.target.closest('.btn-primary');
    $$('.btn-primary[data-mag]').forEach(x => { if (x !== b) { x.style.translate = ''; x.removeAttribute('data-mag'); } });
    if (!b) return;
    const r = b.getBoundingClientRect();
    b.dataset.mag = '1';
    b.style.translate = `${((e.clientX - r.left) / r.width - 0.5) * 8}px ${((e.clientY - r.top) / r.height - 0.5) * 6}px`;
  }, { passive: true });
}

/* ---------- tool cards: tilt and glow ---------- */
document.addEventListener('pointermove', e => {
  const card = e.target.closest && e.target.closest('.tool-card'); if (!card) return;
  const r = card.getBoundingClientRect(), x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
  card.style.setProperty('--mx', x * 100 + '%'); card.style.setProperty('--my', y * 100 + '%');
  if (!C.reduce) { card.style.setProperty('--ry', (x - 0.5) * 7 + 'deg'); card.style.setProperty('--rx', (0.5 - y) * 7 + 'deg'); }
}, { passive: true });
document.addEventListener('pointerout', e => { const card = e.target.closest && e.target.closest('.tool-card'); if (card && !card.contains(e.relatedTarget)) { card.style.setProperty('--rx', '0deg'); card.style.setProperty('--ry', '0deg'); } });

/* ---------- hero particle field ---------- */
(function particles() {
  const c = $('#hero-particles'); if (!c || C.reduce) return;
  const ctx = c.getContext('2d');
  let W, H, dpr, pts = [], visible = true, mx = -1e9, my = -1e9;
  const size = () => {
    dpr = Math.min(2, devicePixelRatio || 1); W = c.clientWidth; H = c.clientHeight; c.width = W * dpr; c.height = H * dpr;
    const n = Math.round(Math.min(W * H / 9000, matchMedia('(pointer: coarse)').matches ? 50 : 140));
    pts = Array.from({ length: n }, () => ({ x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - 0.5) * 0.25, vy: (Math.random() - 0.5) * 0.25 }));
  };
  size(); new ResizeObserver(size).observe(c);
  new IntersectionObserver(es => { visible = es[0].isIntersecting; }).observe(c);
  addEventListener('pointermove', e => { const r = c.getBoundingClientRect(); mx = e.clientX - r.left; my = e.clientY - r.top; }, { passive: true });
  const frame = () => {
    requestAnimationFrame(frame);
    if (!visible || !tabVisible) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    for (const p of pts) {
      const dx = p.x - mx, dy = p.y - my, d2 = dx * dx + dy * dy;
      if (d2 < 14400) { const f = (1 - Math.sqrt(d2) / 120) * 0.6; p.vx += dx / 120 * f * 0.1; p.vy += dy / 120 * f * 0.1; }
      p.vx *= 0.98; p.vy *= 0.98; p.x += p.vx + 0.05; p.y += p.vy;
      if (p.x < 0) p.x += W; if (p.x > W) p.x -= W; if (p.y < 0) p.y += H; if (p.y > H) p.y -= H;
      ctx.globalAlpha = d2 < 14400 ? 0.7 : 0.22; ctx.fillStyle = d2 < 14400 ? rgb(MINT) : rgb(INK);
      ctx.fillRect(p.x, p.y, 2, 2);
    }
  };
  requestAnimationFrame(frame);
})();
})();
