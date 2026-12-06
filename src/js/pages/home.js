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
      pre.appendChild(row); row.appendChild(cursor);
      let j = 0;
      const type = () => { if (gen !== run) return; val.textContent = text.slice(0, ++j); if (j < text.length) setTimeout(type, 14); else setTimeout(next, 90); };
      type();
    };
    next();
  };
  const io = new IntersectionObserver(es => { if (es[0].isIntersecting) { io.disconnect(); start(); } }, { threshold: 0.35 });
  io.observe(pre);
  C.on('lang', () => { if (started) start(true); });
  return me;
}

/* ---------- live phishing globe ---------- */
function globe(origin) {
  const c = $('#globe'); if (!c) return;
  const ctx = c.getContext('2d');
  const phone = matchMedia('(pointer: coarse)').matches;
  const N = phone ? 700 : 1600, pts = [];
  for (let i = 0; i < N; i++) { const y = 1 - (i / (N - 1)) * 2, r = Math.sqrt(1 - y * y), th = Math.PI * (3 - Math.sqrt(5)) * i; pts.push([Math.cos(th) * r, y, Math.sin(th) * r]); }
  const toVec = (lat, lon) => { const p = lat * Math.PI / 180, l = lon * Math.PI / 180; return [Math.cos(p) * Math.sin(l), Math.sin(p), Math.cos(p) * Math.cos(l)]; };
  const slerp = (a, b, f) => { const d = Math.acos(Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]))) || 1e-6, s = Math.sin(d); const k1 = Math.sin((1 - f) * d) / s, k2 = Math.sin(f * d) / s; return [a[0] * k1 + b[0] * k2, a[1] * k1 + b[1] * k2, a[2] * k1 + b[2] * k2]; };
  const home = toVec(origin.lat, origin.lon);
  let arcs = [], W = 0, dpr = 1, visible = true, rot = -origin.lon * Math.PI / 180;
  const size = () => { dpr = Math.min(2, devicePixelRatio || 1); W = c.clientWidth; c.width = W * dpr; c.height = W * dpr; };
  size(); new ResizeObserver(size).observe(c);
  new IntersectionObserver(es => { visible = es[0].isIntersecting; }).observe(c);
  const project = (v, R, cx, tilt) => {
    const x = v[0] * Math.cos(rot) - v[2] * Math.sin(rot), z0 = v[0] * Math.sin(rot) + v[2] * Math.cos(rot);
    const y = v[1] * Math.cos(tilt) - z0 * Math.sin(tilt), z = v[1] * Math.sin(tilt) + z0 * Math.cos(tilt);
    return [cx + x * R, cx - y * R, z];
  };
  const draw = now => {
    requestAnimationFrame(draw);
    if (!visible || document.hidden || !W) return;
    if (!C.reduce) rot += 0.0018;
    const R = W * 0.42, cx = W / 2, tilt = 0.35;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, W);
    for (const p of pts) {
      const [x, y, z] = project(p, R, cx, tilt);
      if (z < -0.1) continue;
      ctx.globalAlpha = 0.12 + Math.max(0, z) * 0.5; ctx.fillStyle = '#fdf7f3'; ctx.fillRect(x - 1, y - 1, 2, 2);
    }
    const h = project(home, R, cx, tilt);
    if (h[2] > 0) { ctx.globalAlpha = 1; ctx.fillStyle = '#70d8a7'; ctx.fillRect(h[0] - 3, h[1] - 3, 6, 6); }
    arcs.forEach((a, i) => {
      const phase = ((now / 2600) + i * 0.137) % 1;
      const steps = 28;
      ctx.lineWidth = 1.4;
      for (let s = 0; s < steps; s++) {
        const f = s / steps, v = slerp(home, a.v, f), lift = 1 + Math.sin(f * Math.PI) * 0.22;
        const p = project([v[0] * lift, v[1] * lift, v[2] * lift], R, cx, tilt);
        if (p[2] < -0.05) continue;
        const head = Math.abs(f - phase) < 0.08;
        ctx.globalAlpha = head ? 0.95 : 0.22; ctx.fillStyle = '#ff4d5e';
        ctx.fillRect(p[0] - (head ? 1.6 : 0.8), p[1] - (head ? 1.6 : 0.8), head ? 3.2 : 1.6, head ? 3.2 : 1.6);
      }
      const e = project(a.v, R, cx, tilt);
      if (e[2] > 0) { ctx.globalAlpha = 0.9; ctx.fillStyle = '#ff4d5e'; ctx.fillRect(e[0] - 2.5, e[1] - 2.5, 5, 5); }
    });
    ctx.globalAlpha = 1;
  };
  requestAnimationFrame(draw);
  API.get('/api/threats/live').then(data => {
    arcs = (data.arcs || []).map(a => ({ host: a.host, v: toVec(a.lat, a.lon) }));
    const el = $('#count'), target = data.count_today || 0, t0 = performance.now();
    const label = () => { c.setAttribute('aria-label', t('globe_aria', { n: arcs.length })); };
    C.on('lang', () => { label(); if (el.textContent !== '—') el.textContent = C.fmtNum(target); });
    const tick = now => { const p = Math.min(1, (now - t0) / 1600); el.textContent = C.fmtNum(Math.round(target * (1 - Math.pow(1 - p, 3)))); if (p < 1) requestAnimationFrame(tick); };
    if (C.reduce) el.textContent = C.fmtNum(target); else requestAnimationFrame(tick);
    label();
  }).catch(() => { $('#count').textContent = '—'; });
}

C.ready.then(async () => {
  quick();
  const me = await knows();
  globe(me && me.lat != null ? { lat: me.lat, lon: me.lon } : ERBIL);
});
})();
