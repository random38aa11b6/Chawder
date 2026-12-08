/* Home: quick scan, "what this website knows about you", and the live phishing globe. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, t } = C;
const ERBIL = { lat: 36.19, lon: 44.01 };

/* ---------- quick scan ---------- */
function quick() {
  const form = $('#quick-form'), input = $('#quick'), file = $('#quick-file');
  form.addEventListener('submit', e => { e.preventDefault(); if (!C.routeText(input.value)) input.focus(); });
  file.addEventListener('change', () => C.routeFile(file.files[0]));
  input.addEventListener('paste', e => { const f = [...((e.clipboardData || {}).files || [])][0]; if (f) { e.preventDefault(); C.routeFile(f); } });
  if (location.hash === '#quick') input.focus();
}

/* ---------- what this website knows about you ---------- */
function browserFacts() {
  const ua = navigator.userAgent;
  const browser = (/Edg\/([\d]+)/.exec(ua) && 'Edge ' + RegExp.$1) || (/OPR\/([\d]+)/.exec(ua) && 'Opera ' + RegExp.$1) || (/Firefox\/([\d]+)/.exec(ua) && 'Firefox ' + RegExp.$1)
    || (/Chrome\/([\d]+)/.exec(ua) && 'Chrome ' + RegExp.$1) || (/Version\/([\d.]+).*Safari/.exec(ua) && 'Safari ' + RegExp.$1) || ua.slice(0, 40);
  const os = /Windows NT 10/.test(ua) ? 'Windows 10/11' : /Windows/.test(ua) ? 'Windows' : /Android ([\d.]+)/.test(ua) ? 'Android ' + RegExp.$1
    : /iPhone OS ([\d_]+)/.test(ua) ? 'iOS ' + RegExp.$1.replace(/_/g, '.') : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '?';
  let gpu = null;
  try { const gl = document.createElement('canvas').getContext('webgl'); const ext = gl && gl.getExtension('WEBGL_debug_renderer_info'); if (ext) gpu = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL).replace(/ANGLE \(|\)$/g, '').slice(0, 60); } catch (e) { /* blocked */ }
  return { browser, os, screen: `${screen.width} × ${screen.height} @${+devicePixelRatio.toFixed(2)}x`, tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
    langs: (navigator.languages || [navigator.language]).slice(0, 3).join(', '), cores: navigator.hardwareConcurrency || null,
    memory: navigator.deviceMemory ? navigator.deviceMemory + ' GB' : null, gpu, touch: navigator.maxTouchPoints > 0 };
}
async function knows() {
  const pre = $('#term pre'); if (!pre) return null;
  const me = await API.get('/api/whoami').catch(() => ({}));
  const b = browserFacts();
  const yes = v => v == null ? '?' : t(v ? 'yes' : 'no');
  /* built on demand so the words follow the chosen language */
  const rowsNow = () => [
    ['knows_ip', me.ip || t('knows_hidden')], ['knows_place', [me.city, me.country].filter(Boolean).join(', ') || '?'],
    ['knows_isp', [me.isp, me.asn].filter(Boolean).join(' · ') || '?'], ['knows_vpn', yes(me.proxy), me.proxy], ['knows_hosting', yes(me.hosting)],
    ['knows_browser', b.browser], ['knows_os', b.os], ['knows_screen', b.screen], ['knows_tz', b.tz], ['knows_langs', b.langs],
    ['knows_cores', b.cores], ['knows_memory', b.memory], ['knows_gpu', b.gpu], ['knows_touch', yes(b.touch)]
  ].filter(r => r[1] != null && r[1] !== '');
  let run = 0, started = false;
  const start = instant => {
    const gen = ++run, rows = rowsNow();
    started = true;
    pre.textContent = '';
    const cursor = document.createElement('span'); cursor.className = 'cursor';
    const line = (k, v, warn) => {
      const row = document.createElement('div');
      const key = document.createElement('span'); key.className = 'k'; key.textContent = '> ' + t(k).padEnd(14, ' ') + ' ';
      const val = document.createElement('span'); val.className = warn ? 'w' : 'v'; val.textContent = String(v);
      row.append(key, val); return row;
    };
    const finish = () => {
      cursor.remove();
      const end = document.createElement('p'); end.className = 'end'; end.style.marginTop = '16px'; end.textContent = t('home_knows_end') + ' ';
      const a = document.createElement('a'); a.href = '/ip'; a.textContent = t('knows_link'); end.appendChild(a);
      pre.appendChild(end);
    };
    if (C.reduce || instant) { rows.forEach(r => pre.appendChild(line(...r))); finish(); return; }
    let i = 0;
    const next = () => {
      if (gen !== run) return; // the language changed mid-typing: the instant redraw has taken over
      if (i >= rows.length) return finish();
      const [k, v, w] = rows[i++], row = line(k, '', w), val = row.lastChild, text = String(v);
      pre.appendChild(row); row.appendChild(cursor); C.sound && C.sound.play('enter');
      let j = 0;
      const type = () => { if (gen !== run) return; val.textContent = text.slice(0, ++j); if (text[j - 1] !== ' ' && C.sound) C.sound.play('key'); if (j < text.length) setTimeout(type, 14); else setTimeout(next, 90); };
      type();
    };
    next();
  };
  const io = new IntersectionObserver(es => { if (es[0].isIntersecting) { io.disconnect(); start(); } }, { threshold: 0.35 });
  io.observe(pre);
  C.on('lang', () => { if (started) start(true); });
  return me;
}

/* ---------- live phishing globe ----------
   The section is a tall scroll stage with a pinned viewport. As it scrolls past, the globe drops in,
   spins faster and comes closer, and the copy reveals itself step by step. It can be dragged to spin,
   and hovering a red point names the phishing server behind it. */
function globe(origin) {
  const stage = $('#globe-stage'), c = $('#globe'); if (!stage || !c) return;
  const ctx = c.getContext('2d'), tip = $('#globe-tip'), reveals = [...stage.querySelectorAll('[data-at]')];
  const phone = matchMedia('(pointer: coarse)').matches;
  const N = phone ? 900 : 1800, pts = [];
  for (let i = 0; i < N; i++) { const y = 1 - (i / (N - 1)) * 2, r = Math.sqrt(1 - y * y), th = Math.PI * (3 - Math.sqrt(5)) * i; pts.push([Math.cos(th) * r, y, Math.sin(th) * r]); }
  const toVec = (lat, lon) => { const p = lat * Math.PI / 180, l = lon * Math.PI / 180; return [Math.cos(p) * Math.sin(l), Math.sin(p), Math.cos(p) * Math.cos(l)]; };
  const slerp = (a, b, f) => { const d = Math.acos(Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]))) || 1e-6, s = Math.sin(d); const k1 = Math.sin((1 - f) * d) / s, k2 = Math.sin(f * d) / s; return [a[0] * k1 + b[0] * k2, a[1] * k1 + b[1] * k2, a[2] * k1 + b[2] * k2]; };
  const clamp = (v, lo = 0, hi = 1) => Math.max(lo, Math.min(hi, v)), lerp = (a, b, f) => a + (b - a) * f;
  const easeOut = f => 1 - Math.pow(1 - f, 3);
  const settle = f => { const k = 1.70158 * 1.2; return 1 + (k + 1) * Math.pow(f - 1, 3) + k * Math.pow(f - 1, 2); }; // overshoots a little, then lands
  const home = toVec(origin.lat, origin.lon);
  // stars for the night the globe brings with it (light mode): spread evenly over a disc around the globe
  const stars = Array.from({ length: matchMedia('(pointer: coarse)').matches ? 260 : 520 }, () => ({ a: Math.random() * Math.PI * 2, r: Math.sqrt(Math.random()), s: Math.random(), tw: Math.random() * 6.28 }));
  // a few soft nebula clouds and the odd shooting star
  const nebulae = [[0.6, 0.55, '86,110,190'], [2.4, 0.75, '112,216,167'], [4.1, 0.5, '150,96,170'], [5.3, 0.85, '86,110,190']].map(([a, r, rgb]) => ({ a, r, rgb }));
  let shoot = null, nextShoot = 0;
  let arcs = [], total = 0, W = 0, H = 0, dpr = 1, visible = false, target = 0, prog = 0, dropped = false;
  let spin = -origin.lon * Math.PI / 180, drag = null, vel = 0, hover = null, lastBlip = 0, ends = [], lastNow = 0;
  // light mode: words that turn white inside the globe's shadow and ink outside it
  const words = [...stage.querySelectorAll('h2, .globe-lede, .counter-label, .source span, .globe-feed h3, .globe-hint')];
  const size = () => { dpr = Math.min(2, devicePixelRatio || 1); W = c.clientWidth; H = c.clientHeight; c.width = W * dpr; c.height = H * dpr; };
  size(); new ResizeObserver(size).observe(c);
  new IntersectionObserver(es => { visible = es[0].isIntersecting; }, { rootMargin: '200px' }).observe(stage);
  // the stage's place on the page is measured only when sizes change; scrolling then just reads scrollY,
  // so a fast scroll never makes the browser redo the layout
  let stageTop = 0, stageRun = 1;
  const place = () => { const r = stage.getBoundingClientRect(); stageTop = r.top + scrollY; stageRun = Math.max(1, r.height - innerHeight); measure(); };
  const measure = () => { target = C.reduce ? 1 : clamp((scrollY - stageTop) / stageRun); };
  addEventListener('scroll', measure, { passive: true }); addEventListener('resize', place); new ResizeObserver(place).observe(document.body); place();

  /* where the globe sits for a given scroll progress */
  const layout = p => {
    const narrow = W < 860, rtl = document.dir === 'rtl', m = Math.min(W, H);
    const drop = settle(clamp(p / 0.42)), grow = easeOut(clamp((p - 0.32) / 0.6));
    const R = narrow ? lerp(W * 0.36, W * 0.95, grow) : lerp(m * 0.27, m * 0.62, grow);
    const cx = narrow ? W * 0.5 : lerp(rtl ? W * 0.3 : W * 0.7, rtl ? W * 0.36 : W * 0.64, grow);
    const rest = narrow ? lerp(H * 0.72, H * 0.98, grow) : H * 0.5;
    return { R, cx, cy: lerp(-R * 1.3, rest, drop), tilt: lerp(0.12, 0.5, grow), alpha: clamp(p / 0.06), grow };
  };
  const project = (v, L) => {
    const x = v[0] * Math.cos(spin) - v[2] * Math.sin(spin), z0 = v[0] * Math.sin(spin) + v[2] * Math.cos(spin);
    const y = v[1] * Math.cos(L.tilt) - z0 * Math.sin(L.tilt), z = v[1] * Math.sin(L.tilt) + z0 * Math.cos(L.tilt);
    return [L.cx + x * L.R, L.cy - y * L.R, z];
  };
  let lastScrollSpin = 0;
  const draw = now => {
    requestAnimationFrame(draw);
    if (!visible || document.hidden || !W) return;
    // timed by the clock, not by frames, so a 120 Hz or 144 Hz screen turns it at the same speed as a 60 Hz one
    const f = Math.min(4, lastNow ? (now - lastNow) / 16.67 : 1); lastNow = now;
    prog += (target - prog) * (C.reduce ? 1 : 1 - Math.pow(0.94, f));
    if (!dropped && prog > 0.02) { dropped = true; C.sound && C.sound.play('whoosh'); }
    if (prog < 0.005) dropped = false;
    for (const el of reveals) el.classList.toggle('on', prog >= +el.dataset.at);
    // scrolling turns the globe; dragging adds momentum; it always drifts a little
    const scrollSpin = prog * Math.PI * 1.1;
    if (!drag) { spin += vel * f; vel *= Math.pow(0.94, f); }
    spin += (scrollSpin - lastScrollSpin) + (C.reduce ? 0 : 0.0016 * f); lastScrollSpin = scrollSpin;
    const L = layout(prog);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    {
      // Both themes draw the same space around the globe (nebulae, stars, shooting stars). Light mode also paints the
      // night itself onto the paper, the vignette, and the two-tone words; in dark mode the page already is the night.
      const lightMode = C.theme() === 'light';
      // light mode: the globe brings its own night with it, a darkness that spreads as it drops and comes closer
      // the fade is sized by the screen as well as the globe, so big screens get a longer, softer fall-off
      const inner = L.R * 0.98, outer = inner + Math.max(L.R * (0.86 + 1.25 * L.grow), Math.hypot(W, H) * (0.22 + 0.2 * L.grow));
      const sh = ctx.createRadialGradient(L.cx, L.cy, inner, L.cx, L.cy, outer);
      const curve = t => { const x = Math.pow(t, 1.4); return 1 - x * x * x * (x * (x * 6 - 15) + 10); };
      // many stops along one smooth curve, so the fade has no visible steps or bands
      for (let i = 0; i <= 48; i++) { const t = i / 48; sh.addColorStop(t, `rgba(12,15,24,${curve(t).toFixed(4)})`); }
      if (lightMode) { ctx.globalAlpha = L.alpha; ctx.fillStyle = sh; ctx.fillRect(0, 0, W, H); }
      // once the globe has come all the way in, the night covers the whole screen
      const full = clamp((L.grow - 0.72) / 0.28), k = full * full * (3 - 2 * full);
      if (lightMode && k > 0) { ctx.globalAlpha = k; ctx.fillStyle = '#0c0f18'; ctx.fillRect(0, 0, W, H); }
      // a soft counter-vignette: past the light ring around the night, the paper darkens a little towards the screen
      // edges. It rides on the shadow, moving outward as the night grows, and melts away once the night fills the screen.
      if (lightMode && k < 1) {
        const far = Math.max(Math.hypot(L.cx, L.cy), Math.hypot(W - L.cx, L.cy), Math.hypot(L.cx, H - L.cy), Math.hypot(W - L.cx, H - L.cy));
        const v0 = Math.min(outer * 1.04, far * 0.98), vg = ctx.createRadialGradient(L.cx, L.cy, v0, L.cx, L.cy, Math.max(far, v0 + 1));
        vg.addColorStop(0, 'rgba(45,40,32,0)'); vg.addColorStop(0.4, 'rgba(45,40,32,.08)'); vg.addColorStop(0.75, 'rgba(45,40,32,.2)'); vg.addColorStop(1, 'rgba(45,40,32,.34)');
        ctx.globalAlpha = L.alpha * (1 - k); ctx.fillStyle = vg; ctx.fillRect(0, 0, W, H);
      }
      // the night is space: nebulae, stars and shooting stars, only where the night has reached, drifting outward as
      // the globe comes closer so the space seems to open up
      const reach = Math.hypot(W, H) * 0.8 * (0.85 + 0.35 * L.grow);
      const nightAt = dist => { const t = (dist - inner) / (outer - inner); return k + (1 - k) * (t > 1 ? 0 : curve(Math.max(0, t))); };
      for (const nb of nebulae) {
        const dist = inner * 1.15 + nb.r * reach * 0.45, x = L.cx + Math.cos(nb.a + spin * 0.05) * dist, y = L.cy + Math.sin(nb.a + spin * 0.05) * dist, rad = L.R * (0.9 + 0.6 * L.grow);
        const g = ctx.createRadialGradient(x, y, 0, x, y, rad); g.addColorStop(0, `rgba(${nb.rgb},.16)`); g.addColorStop(1, `rgba(${nb.rgb},0)`);
        ctx.globalAlpha = L.alpha * nightAt(dist); ctx.fillStyle = g; ctx.fillRect(x - rad, y - rad, rad * 2, rad * 2);
      }
      ctx.fillStyle = '#f6f3ec';
      for (const st of stars) {
        const dist = inner * 1.05 + st.r * reach, x = L.cx + Math.cos(st.a) * dist, y = L.cy + Math.sin(st.a) * dist;
        if (x < -2 || y < -2 || x > W + 2 || y > H + 2) continue;
        const night = nightAt(dist); if (night < 0.2) continue;
        const a = L.alpha * night * (0.55 + 0.45 * st.s) * (0.72 + 0.28 * Math.sin(now / 900 + st.tw));
        const sz = st.s > 0.92 ? 2.4 : 1.1 + st.s * 1.1;
        ctx.globalAlpha = a; ctx.fillRect(x - sz / 2, y - sz / 2, sz, sz);
        if (st.s > 0.96) { ctx.globalAlpha = a * 0.45; ctx.fillRect(x - 4, y - 0.5, 8, 1); ctx.fillRect(x - 0.5, y - 4, 1, 8); }
      }
      if (!shoot && now > nextShoot && L.alpha > 0.9) {
        const ang = Math.random() * Math.PI * 2, dist = inner * 1.3 + Math.random() * reach * 0.5;
        shoot = { x: L.cx + Math.cos(ang) * dist, y: L.cy + Math.sin(ang) * dist, dx: -Math.sign(Math.cos(ang) || 1) * 0.9, dy: 0.45, t0: now };
      }
      if (shoot) {
        const p = (now - shoot.t0) / 900;
        if (p >= 1) { shoot = null; nextShoot = now + 4000 + Math.random() * 6000; }
        else {
          const hx = shoot.x + shoot.dx * p * 260, hy = shoot.y + shoot.dy * p * 260, night = nightAt(Math.hypot(hx - L.cx, hy - L.cy));
          for (let j = 0; j < 14; j++) { ctx.globalAlpha = L.alpha * night * Math.sin(p * Math.PI) * (1 - j / 14) * 0.9; ctx.fillRect(hx - shoot.dx * j * 5 - 1, hy - shoot.dy * j * 5 - 1, 2, 2); }
        }
      }
      // words switch from ink to white where the shadow is about half dark, and get a faint dark outline only near that edge
      if (lightMode) {
      const cr = c.getBoundingClientRect(), gx = cr.left + L.cx, gy = cr.top + L.cy, want = k >= 0.5 ? -1 : (0.5 - k) / (1 - k);
      // where the shadow is half dark: solve curve(t) = want along the fade
      let lo = 0, hi = 1; for (let i = 0; i < 18; i++) { const m = (lo + hi) / 2; if (curve(m) > want) lo = m; else hi = m; }
      const mid = want < 0 ? 1e5 : inner + (outer - inner) * lo * L.alpha;
      // measure every word first, then restyle: mixing the two made the browser redo the layout once per word
      const boxes = words.map(w => w.getBoundingClientRect());
      words.forEach((w, i) => {
        const b = boxes[i]; if (b.bottom < 0 || b.top > innerHeight) return;
        const d = Math.hypot(Math.max(b.left - gx, 0, gx - b.right), Math.max(b.top - gy, 0, gy - b.bottom));
        const far = Math.hypot(Math.max(Math.abs(b.left - gx), Math.abs(b.right - gx)), Math.max(Math.abs(b.top - gy), Math.abs(b.bottom - gy)));
        const edge = d < mid + 90 && far > mid - 90 ? 1 : 0;
        const css = `--gx:${(gx - b.left).toFixed(1)}px;--gy:${(gy - b.top).toFixed(1)}px;--gm:${mid.toFixed(1)}px;--gs:${edge}`;
        if (w._css !== css) { w._css = css; w.style.cssText = css; }   // unchanged words are left alone
      });
      }
    }
    ctx.globalAlpha = L.alpha * 0.9;
    const halo = ctx.createRadialGradient(L.cx, L.cy, L.R * 0.6, L.cx, L.cy, L.R * 1.25);
    halo.addColorStop(0, C.rgba(C.palDark.mint, C.palDark.glow)); halo.addColorStop(1, C.rgba(C.palDark.mint, 0));
    ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(L.cx, L.cy, L.R * 1.25, 0, Math.PI * 2); ctx.fill();
    {
      // a soft light glow hugging the edge, brightest just inside it, so the globe stands apart from its shadow
      const rim = ctx.createRadialGradient(L.cx, L.cy, L.R * 0.78, L.cx, L.cy, L.R * 1.12);
      rim.addColorStop(0, 'rgba(242,239,232,0)'); rim.addColorStop(0.5, 'rgba(242,239,232,.035)'); rim.addColorStop(0.62, 'rgba(242,239,232,.085)');
      rim.addColorStop(0.7, 'rgba(242,239,232,.06)'); rim.addColorStop(0.82, 'rgba(242,239,232,.02)'); rim.addColorStop(1, 'rgba(242,239,232,0)');
      ctx.globalAlpha = L.alpha; ctx.fillStyle = rim; ctx.beginPath(); ctx.arc(L.cx, L.cy, L.R * 1.12, 0, Math.PI * 2); ctx.fill();
    }
    const dot = Math.max(1.6, L.R / 170);
    for (const p of pts) {
      const [x, y, z] = project(p, L);
      if (z < -0.1 || y < -10 || y > H + 10) continue;
      ctx.globalAlpha = L.alpha * (0.1 + Math.max(0, z) * 0.5); ctx.fillStyle = C.palDark.ink; ctx.fillRect(x - dot / 2, y - dot / 2, dot, dot);
    }
    const h = project(home, L);
    if (h[2] > 0) { const hs = Math.max(2.5, Math.min(5, L.R / 70)); ctx.globalAlpha = L.alpha; ctx.fillStyle = C.palDark.mint; ctx.fillRect(h[0] - hs / 2, h[1] - hs / 2, hs, hs); }
    ends = [];
    // each stream, as in the first globe: a dotted path with a bright run of dots flowing along it
    const mark = Math.max(2, Math.min(4.5, L.R / 80));   // small markers that shrink with the globe
    arcs.forEach((a, i) => {
      const phase = ((now / 2600) + i * 0.137) % 1, steps = 30;
      for (let s = 0; s < steps; s++) {
        const f = s / steps, v = slerp(home, a.v, f), lift = 1 + Math.sin(f * Math.PI) * 0.22;
        const p = project([v[0] * lift, v[1] * lift, v[2] * lift], L);
        if (p[2] < -0.05) continue;
        ctx.globalAlpha = L.alpha * 0.22; ctx.fillStyle = C.palDark.coral; ctx.fillRect(p[0] - dot / 2, p[1] - dot / 2, dot, dot);
      }
      // the bright run glides along the path at any point in between, not from one path dot to the next
      for (let j = 0; j < 7; j++) {
        const f = phase - j * 0.024; if (f < 0 || f > 1) continue;
        const v = slerp(home, a.v, f), lift = 1 + Math.sin(f * Math.PI) * 0.22, p = project([v[0] * lift, v[1] * lift, v[2] * lift], L);
        if (p[2] < -0.05) continue;
        const sz = dot * (2.1 - j * 0.14), fade = Math.min(1, f / 0.06) * Math.min(1, (1 - f) / 0.04 + 0.2);
        ctx.globalAlpha = L.alpha * fade * (0.95 - j * 0.11); ctx.fillStyle = C.palDark.coral; ctx.fillRect(p[0] - sz / 2, p[1] - sz / 2, sz, sz);
      }
      if (phase > 0.97 && prog > 0.3 && now - lastBlip > 1400) { lastBlip = now; C.sound && C.sound.play('blip'); }
      const e = project(a.v, L);
      if (e[2] > 0) {
        const hot = hover === a, sz = hot ? mark * 1.8 : mark;
        ctx.globalAlpha = L.alpha; ctx.fillStyle = C.palDark.coral; ctx.fillRect(e[0] - sz / 2, e[1] - sz / 2, sz, sz);
        if (hot) { ctx.strokeStyle = C.palDark.coral; ctx.globalAlpha = 0.6; ctx.strokeRect(e[0] - 8, e[1] - 8, 16, 16); }
        ends.push([e[0], e[1], a]);
      }
    });
    if (hover) { const e = ends.find(x => x[2] === hover); if (e) { tip.style.left = e[0] + 'px'; tip.style.top = e[1] + 'px'; } else { hover = null; tip.hidden = true; } }
    ctx.globalAlpha = 1;
  };
  requestAnimationFrame(draw);

  /* drag to spin, hover to name a server */
  c.addEventListener('pointerdown', e => { drag = { x: e.clientX, spin }; vel = 0; c.setPointerCapture(e.pointerId); c.classList.add('dragging'); });
  c.addEventListener('pointermove', e => {
    if (drag) { const d = (e.clientX - drag.x) / Math.max(200, W * 0.4); const next = drag.spin + d * Math.PI; vel = next - spin; spin = next; return; }
    const r = c.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    let best = null, bd = 14;
    for (const [ex, ey, a] of ends) { const d = Math.hypot(ex - x, ey - y); if (d < bd) { bd = d; best = a; } }
    if (best !== hover) {
      hover = best; tip.hidden = !best;
      if (best) { tip.textContent = (best.host || '').replace(/\./g, '[.]'); const sm = document.createElement('small'); sm.textContent = best.country || '?'; tip.appendChild(sm); C.sound && C.sound.play('hover'); }
    }
  });
  const end = () => { drag = null; c.classList.remove('dragging'); };
  c.addEventListener('pointerup', end); c.addEventListener('pointercancel', end);
  c.addEventListener('pointerleave', () => { hover = null; tip.hidden = true; });

  API.get('/api/threats/live').then(data => {
    const servers = (data.arcs || []).map(a => ({ host: a.host, country: a.country, v: toVec(a.lat, a.lon) }));
    total = data.count_today || 0;
    // STREAMS: one stream for every 10,000 known phishing sites (0.01%), so 149,000 sites give 15 streams.
    // Change STREAM_RATE to have more or fewer. The streams fan out to evenly spread spots around the globe, each
    // to its own area; each real server is listed under the stream nearest to where it is.
    const STREAM_RATE = 0.0001;
    const ns = Math.max(4, Math.min(60, Math.round(total * STREAM_RATE) || servers.length || 4));
    const spots = [], turn = Math.random() * Math.PI * 2;
    for (let i = 0; i < ns + 2; i++) { const y = 1 - (i + 0.5) / (ns + 2) * 2, r = Math.sqrt(1 - y * y), th = Math.PI * (3 - Math.sqrt(5)) * i + turn; spots.push([Math.cos(th) * r, y, Math.sin(th) * r]); }
    const dotH = v => v[0] * home[0] + v[1] * home[1] + v[2] * home[2];
    spots.sort((p, q) => dotH(p) - dotH(q)); spots.length = ns;   // drop the spots right next to you: their streams would be too short
    arcs = spots.map(v => ({ v, members: [] }));
    for (const sv of servers) { let best = arcs[0], bd = -2; for (const st of arcs) { const d = sv.v[0] * st.v[0] + sv.v[1] * st.v[1] + sv.v[2] * st.v[2]; if (d > bd) { bd = d; best = st; } } best.members.push(sv); }
    arcs.forEach((st, i) => {
      const m = st.members[0] || servers[i % Math.max(1, servers.length)] || { host: '', country: '' };
      st.host = m.host + (st.members.length > 1 ? `  +${st.members.length - 1}` : ''); st.country = m.country;
    });
    const el = $('#count');
    const label = () => { c.setAttribute('aria-label', t('globe_aria', { n: servers.length })); };
    label();
    // the counter runs up the first time it is revealed
    const counter = el.closest('[data-at]'); let counted = false;
    const run = () => {
      if (counted) return; counted = true;
      if (C.reduce) { el.textContent = C.fmtNum(total); return; }
      const t0 = performance.now();
      const tick = now => { const p = Math.min(1, (now - t0) / 1600); el.textContent = C.fmtNum(Math.round(total * (1 - Math.pow(1 - p, 3)))); if (p < 1) requestAnimationFrame(tick); };
      requestAnimationFrame(tick);
    };
    new MutationObserver(() => { if (counter.classList.contains('on')) run(); }).observe(counter, { attributes: true, attributeFilter: ['class'] });
    if (counter.classList.contains('on')) run();
    C.on('lang', () => { label(); if (counted) el.textContent = C.fmtNum(total); });
    // the newest servers, defanged so they can't be clicked by accident
    const ol = $('#globe-feed'), max = innerWidth < 860 ? 4 : 6;
    servers.slice(0, max).forEach((a, i) => {
      const li = document.createElement('li'); li.style.setProperty('--i', i);
      const b = document.createElement('b'); b.textContent = a.host.replace(/\./g, '[.]');
      const sp = document.createElement('span'); sp.textContent = a.country || '';
      li.append(b, sp); ol.appendChild(li);
    });
    if (!servers.length) ol.closest('.globe-feed').remove();
  }).catch(() => { $('#count').textContent = '—'; });
}

C.ready.then(async () => {
  quick();
  const me = await knows();
  globe(me && me.lat != null ? { lat: me.lat, lon: me.lon } : ERBIL);
});
})();
