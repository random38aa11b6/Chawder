/* Chawder motion: smooth scrolling, headline reveal, scroll reveals, report choreography and the home-page eye. */
(function () {
'use strict';
const C = window.Chawder, { $, $$ } = C;
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
const G = window.gsap, ST = window.ScrollTrigger;
if (G && ST) G.registerPlugin(ST);
const rtl = () => document.documentElement.dir === 'rtl';

/* ---------- smooth scroll ---------- */
if (!reduce && window.Lenis && !matchMedia('(pointer: coarse)').matches) {
  const lenis = new Lenis({ lerp: 0.12, smoothWheel: true });
  if (G && ST) { lenis.on('scroll', ST.update); G.ticker.add(time => lenis.raf(time * 1000)); G.ticker.lagSmoothing(0); }
  else { const raf = time => { lenis.raf(time); requestAnimationFrame(raf); }; requestAnimationFrame(raf); }
  // Scrollable panes inside the page keep their own scrolling.
  $$('textarea, .sheet-in, details.more pre').forEach(el => el.setAttribute('data-lenis-prevent', ''));
  C.lenis = lenis;
}

/* ---------- header shadow ---------- */
const top = $('.top');
const onScroll = () => top.classList.toggle('solid', scrollY > 8);
addEventListener('scroll', onScroll, { passive: true }); onScroll();

/* ---------- headline split ---------- */
function split() {
  const h = $('h1.split'); if (!h) return;
  const text = h.textContent.trim();
  h.setAttribute('aria-label', text);
  h.innerHTML = text.split(/\s+/).map(w => `<span class="w" aria-hidden="true"><span>${C.esc(w)}</span></span>`).join(' ');
}

/* ---------- page intro ---------- */
const eye = { open: reduce ? 1 : 0, blink: 1, px: 0, py: 0, mx: null, my: null, pupil: 1, hot: false };
let introDone = false;
C.ready.then(() => {
  split();
  if (!G || reduce) { introDone = true; return; }
  const tl = G.timeline({ defaults: { ease: 'expo.out' }, onComplete: () => { introDone = true; } });
  if ($('h1.split')) {
    tl.from('h1.split .w>span', { yPercent: 110, duration: 1.1, stagger: 0.05 })
      .from('.hero .eyebrow', { y: 14, opacity: 0, duration: 0.9 }, 0.05)
      .from('.hero .lede', { y: 20, opacity: 0, duration: 1 }, 0.25)
      .from('.hero-scan', { y: 24, opacity: 0, duration: 1 }, 0.35)
      .from('.hero-hint', { opacity: 0, duration: 1 }, 0.55)
      .to(eye, { open: 1, duration: 1.4, ease: 'elastic.out(1,.6)' }, 0.1);
  } else if ($('.tool-head')) {
    tl.from('.tool-head .th-row > *', { y: 18, opacity: 0, duration: 0.9, stagger: 0.06 })
      .from('.workspace > *, .face-ws > *, .cases-ws > *, .band.tight, .prose > section', { y: 26, opacity: 0, duration: 1, stagger: 0.07 }, 0.12);
  }
});
C.on('lang', () => { if (introDone || !G) split(); });

/* ---------- scroll reveals ---------- */
if (G && ST && !reduce) {
  C.ready.then(() => {
    ST.batch('.reveal, .tool-card, .recent', {
      start: 'top 90%', once: true,
      onEnter: els => G.fromTo(els, { y: 40, opacity: 0 }, { y: 0, opacity: 1, duration: 1, ease: 'expo.out', stagger: 0.07, overwrite: true })
    });
    if ($('#eye')) G.to('#eye', { yPercent: 14, opacity: 0.3, ease: 'none', scrollTrigger: { trigger: '.hero', start: 'top top', end: 'bottom top', scrub: true } });
    if ($('.demo-report')) G.fromTo('.demo-report .dr-list li', { x: () => rtl() ? 24 : -24, opacity: 0 }, { x: 0, opacity: 1, stagger: 0.12, duration: 0.8, ease: 'expo.out', scrollTrigger: { trigger: '.demo-report', start: 'top 80%' } });
  });
}

/* ---------- pointer glow on cards ---------- */
document.addEventListener('pointermove', e => {
  const card = e.target.closest && e.target.closest('.tool-card'); if (!card) return;
  const r = card.getBoundingClientRect();
  card.style.setProperty('--mx', (e.clientX - r.left) + 'px'); card.style.setProperty('--my', (e.clientY - r.top) + 'px');
}, { passive: true });

/* ---------- report choreography ---------- */
C.on('report', art => {
  if (!G || reduce || !art) return;
  const ring = art.querySelector('.ring'), b = ring && ring.querySelector('b');
  if (ring) {
    const target = +getComputedStyle(ring).getPropertyValue('--v') || 0, o = { v: 0 };
    G.to(o, { v: target, duration: 1.1, ease: 'power3.out', onUpdate: () => { ring.style.setProperty('--v', o.v.toFixed(1)); if (b) b.textContent = Math.round(o.v); } });
  }
  G.fromTo(art.querySelector('.badge'), { scale: 0.6, opacity: 0 }, { scale: 1, opacity: 1, duration: 0.6, ease: 'back.out(2)' });
  G.fromTo(art.querySelectorAll('.rep-sum, .rep-preview, .rep-sec h3, details.more, .rep-foot'), { y: 14, opacity: 0 }, { y: 0, opacity: 1, duration: 0.7, ease: 'expo.out', stagger: 0.05, delay: 0.1 });
  G.fromTo(art.querySelectorAll('.sig li, .rep-sec .rec'), { x: rtl() ? 20 : -20, opacity: 0 }, { x: 0, opacity: 1, duration: 0.55, ease: 'expo.out', stagger: 0.04, delay: 0.2 });
});

/* ---------- the eye (home page) ---------- */
(function eyeCanvas() {
  const c = $('#eye'); if (!c) return;
  const ctx = c.getContext('2d');
  let W = 0, H = 0, dpr = 1, ink = '#f4efe6', mint = '#5ad19a', visible = true;
  const probe = document.createElement('i'); probe.style.cssText = 'position:absolute;width:0;height:0;overflow:hidden';
  document.body.appendChild(probe);
  const resolve = v => { probe.style.color = 'var(' + v + ')'; return getComputedStyle(probe).color; };
  const colors = () => { ink = resolve('--ink'); mint = resolve('--mint'); };
  const size = () => { dpr = Math.min(1.5, devicePixelRatio || 1); W = c.clientWidth; H = c.clientHeight; c.width = W * dpr; c.height = H * dpr; colors(); };
  new ResizeObserver(size).observe(c);
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', colors);
  new IntersectionObserver(es => { visible = es[0].isIntersecting; }).observe(c);
  addEventListener('pointermove', e => { const r = c.getBoundingClientRect(); eye.mx = e.clientX - r.left; eye.my = e.clientY - r.top; }, { passive: true });
  document.addEventListener('pointerover', e => { eye.hot = !!(e.target.closest && e.target.closest('.btn,.hero-scan input')); });
  document.addEventListener('focusin', e => { if (e.target.closest('.hero-scan')) eye.hot = true; });
  let nextBlink = performance.now() + 2500;
  const draw = now => {
    requestAnimationFrame(draw);
    if (!visible || !W) return;
    const narrow = W < 760;
    const cx = narrow ? W * 0.5 : W * (rtl() ? 0.25 : 0.75), cy = narrow ? 40 + W * 0.2 : H * 0.45;
    const hw = narrow ? W * 0.36 : Math.min(W * 0.24, 440), hh0 = hw * 0.48;
    if (!reduce && now > nextBlink) { if (G) G.to(eye, { blink: 0.04, duration: 0.11, yoyo: true, repeat: 1, ease: 'power2.in' }); nextBlink = now + 2600 + Math.random() * 4200; }
    const hh = hh0 * eye.open * eye.blink;
    const tx = eye.mx == null ? Math.sin(now / 1700) * hw * 0.25 : Math.max(-1, Math.min(1, (eye.mx - cx) / (W * 0.5))) * hw * 0.42;
    const ty = eye.my == null ? Math.cos(now / 2300) * hh0 * 0.15 : Math.max(-1, Math.min(1, (eye.my - cy) / (H * 0.6))) * hh0 * 0.3;
    eye.px += (tx - eye.px) * 0.08; eye.py += (ty - eye.py) * 0.08;
    eye.pupil += ((eye.hot ? 1.4 : 1) - eye.pupil) * 0.1;
    const ix = cx + eye.px, iy = cy + eye.py, irisR = hh0 * 0.78, pupilR = irisR * 0.38 * eye.pupil;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    const gap = narrow ? 12 : 14, tt = now / 1000;
    for (let y = gap / 2; y < H; y += gap) for (let x = gap / 2; x < W; x += gap) {
      const dx = x - cx, lim = hh * Math.max(0, 1 - (dx / hw) ** 2);
      const inside = Math.abs(dx) < hw && Math.abs(y - cy) < lim;
      const edge = Math.abs(dx) < hw && Math.abs(Math.abs(y - cy) - lim) < gap * 0.7 && eye.open > 0.05;
      let s, col, a;
      if (inside) {
        const di = Math.hypot(x - ix, y - iy);
        if (di < pupilR) continue;
        if (di < irisR) { const spoke = 0.5 + 0.5 * Math.sin(Math.atan2(y - iy, x - ix) * 14 + tt * 0.8 + di * 0.05); s = 2 + spoke * 2.4; col = mint; a = 0.5 + spoke * 0.45; }
        else { s = 2 + Math.sin(x * 0.05 + y * 0.04 + tt * 1.5) * 0.5; col = ink; a = 0.36; }
      } else if (edge) { s = 3.2; col = mint; a = 0.9; }
      else {
        const dm = eye.mx == null ? 1e9 : Math.hypot(x - eye.mx, y - eye.my), glow = Math.max(0, 1 - dm / 170);
        s = 1.3 + glow * 2; col = glow > 0.05 ? mint : ink; a = 0.06 + glow * 0.42;
      }
      ctx.globalAlpha = a; ctx.fillStyle = col; ctx.fillRect(x - s / 2, y - s / 2, s, s);
    }
    ctx.globalAlpha = eye.open * eye.blink * 0.9; ctx.fillStyle = ink;
    ctx.beginPath(); ctx.arc(ix - pupilR * 0.45, iy - pupilR * 0.5, Math.max(2, pupilR * 0.22), 0, 7); ctx.fill();
    ctx.globalAlpha = 0.8; ctx.strokeStyle = mint; ctx.lineWidth = 2; ctx.lineCap = 'round';
    const bx = hw * 1.12, by = hh0 * 1.25, L = hw * 0.12 * (0.6 + 0.4 * eye.open);
    ctx.beginPath();
    [[-1, -1], [1, -1], [-1, 1], [1, 1]].forEach(([sx, sy]) => { const x0 = cx + sx * bx, y0 = cy + sy * by; ctx.moveTo(x0 - sx * L, y0); ctx.lineTo(x0, y0); ctx.lineTo(x0, y0 - sy * L); });
    ctx.stroke(); ctx.globalAlpha = 1;
  };
  requestAnimationFrame(draw);
})();
})();
