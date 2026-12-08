/* The app shell on every page: header and menus, language picker, context action, command palette,
   first-visit boot sequence, optional sound, and drop-anywhere routing. */
(function () {
'use strict';
const C = window.Chawder, { $, $$, t, store } = C;
const page = document.body.dataset.page;
const TOOLS = [
  { id: 'link', href: '/link', key: 'tool_link' }, { id: 'qr', href: '/qr', key: 'tool_qr' },
  { id: 'file', href: '/file', key: 'tool_file' }, { id: 'password', href: '/password', key: 'tool_password' },
  { id: 'hidden', href: '/hidden', key: 'tool_hidden' }, { id: 'ip', href: '/ip', key: 'tool_ip' },
  { id: 'face', href: '/face', key: 'tool_face' }
];
C.TOOLS = TOOLS;

/* ---------- header ---------- */
$$('[data-nav]').forEach(a => a.classList.toggle('on', a.dataset.nav === page));
$$('.menu-panel a').forEach(a => a.classList.toggle('on', a.dataset.tool === page));
const menuBtn = $('.menu-btn'), menuPanel = $('#toolsMenu');
if (TOOLS.some(x => x.id === page)) menuBtn.classList.add('on');
const closeMenu = () => { menuBtn.setAttribute('aria-expanded', 'false'); menuPanel.hidden = true; };
menuBtn.addEventListener('click', e => {
  e.stopPropagation();
  const open = menuBtn.getAttribute('aria-expanded') !== 'true';
  menuBtn.setAttribute('aria-expanded', String(open)); menuPanel.hidden = !open;
});
const burger = $('.burger'), nav = $('#nav');
const toggleNav = open => { if (open !== nav.classList.contains('open')) tone(open ? 'open' : 'close'); burger.setAttribute('aria-expanded', String(open)); nav.classList.toggle('open', open); };
burger.addEventListener('click', () => toggleNav(!nav.classList.contains('open')));
document.addEventListener('click', e => {
  if (!e.target.closest('.menu')) closeMenu();
  if (!e.target.closest('.lang')) closeLang();
});
document.addEventListener('keydown', e => { if (e.key === 'Escape') { closeMenu(); toggleNav(false); } });
/* Only ask who is signed in when this browser has signed in before; visitors never trigger a 401. */
// The Admin link stays out of sight; it appears only for someone already signed in as an admin.
if (C.store.get('chawder.admin', false)) window.ChawderApi.get('/api/admin/me').then(me => { if (me) { const el = $('.admin-name'); el.removeAttribute('data-i18n'); el.textContent = me.username; el.closest('a').hidden = false; } }).catch(() => C.store.set('chawder.admin', false));

/* ---------- context action ---------- */
const ctx = $('.ctx-btn');
let ctxKey = null;
C.setContextAction = action => {
  if (!action) { ctx.hidden = true; ctxKey = null; return; }
  ctxKey = action.labelKey;
  ctx.querySelector('span').textContent = t(ctxKey);
  ctx.title = t(ctxKey);
  ctx.onclick = action.onClick;
  ctx.hidden = false;
  if (!C.reduce) ctx.animate([{ transform: 'scale(.9)', opacity: 0 }, { transform: 'none', opacity: 1 }], { duration: 260, easing: 'cubic-bezier(.2,.8,.2,1)' });
};
C.on('lang', () => { if (ctxKey) { ctx.querySelector('span').textContent = t(ctxKey); ctx.title = t(ctxKey); } });

/* ---------- language picker ---------- */
const pill = $('.lang-pill'), pop = $('.lang-pop');
const codes = Object.keys(C.LANGS);
let active = 0;
function renderLang() {
  pill.querySelector('b').textContent = C.LANGS[C.lang];
  pop.innerHTML = '';
  codes.forEach((code, i) => {
    const li = document.createElement('li');
    li.setAttribute('role', 'option'); li.id = 'lang-' + code; li.dataset.code = code;
    li.setAttribute('aria-selected', String(code === C.lang));
    li.lang = code; li.dir = C.RTL.has(code) ? 'rtl' : 'ltr';
    li.innerHTML = `<b></b><span>${code.toUpperCase()}</span>`;
    li.querySelector('b').textContent = C.LANGS[code];
    li.classList.toggle('active', i === active);
    li.addEventListener('click', () => choose(code));
    pop.appendChild(li);
  });
  pop.setAttribute('aria-activedescendant', 'lang-' + codes[active]);
}
function openLang() { tone('open'); active = codes.indexOf(C.lang); renderLang(); pop.hidden = false; pill.setAttribute('aria-expanded', 'true'); pop.focus(); }
function closeLang() { if (pop.hidden) return; tone('close'); pop.hidden = true; pill.setAttribute('aria-expanded', 'false'); }
function choose(code) { closeLang(); pill.focus(); C.setLang(code); }
pill.addEventListener('click', e => { e.stopPropagation(); pop.hidden ? openLang() : closeLang(); });
pop.addEventListener('keydown', e => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); active = (active + (e.key === 'ArrowDown' ? 1 : codes.length - 1)) % codes.length; renderLang(); }
  else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(codes[active]); }
  else if (e.key === 'Escape') { closeLang(); pill.focus(); }
  else if (e.key === 'Tab') closeLang();
});
C.on('lang', renderLang);

/* ---------- routing: what to do with pasted text or a dropped file ---------- */
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-f:]+:[0-9a-f:.]*$/i;
C.routeText = raw => {
  const text = String(raw || '').trim();
  if (!text) return false;
  const bare = text.replace(/^\[|\]$/g, '');
  if (IPV4.test(bare) || (bare.includes(':') && IPV6.test(bare) && !bare.includes('.'))) location.href = '/ip?q=' + encodeURIComponent(bare);
  else location.href = '/link?u=' + encodeURIComponent(text);
  return true;
};
/* A file travels to the next page through IndexedDB (sessionStorage is too small for photos). */
const idb = () => new Promise((res, rej) => { const r = indexedDB.open('chawder', 1); r.onupgradeneeded = () => r.result.createObjectStore('handoff'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
C.handoff = {
  async put(file, mode) {
    const db = await idb();
    await new Promise((res, rej) => { const tx = db.transaction('handoff', 'readwrite'); tx.objectStore('handoff').put({ file, mode, name: file.name }, 'file'); tx.oncomplete = res; tx.onerror = () => rej(tx.error); });
    C.session.set('chawder.handoff', { kind: 'file', mode, at: Date.now() });
  },
  async take() {
    const note = C.session.get('chawder.handoff', null);
    if (!note || Date.now() - note.at > 60000) return null;
    sessionStorage.removeItem('chawder.handoff');
    const db = await idb();
    return new Promise(res => {
      const tx = db.transaction('handoff', 'readwrite'), st = tx.objectStore('handoff'), get = st.get('file');
      get.onsuccess = () => { st.delete('file'); const v = get.result; res(v ? new File([v.file], v.name, { type: v.file.type }) : null); };
      get.onerror = () => res(null);
    });
  }
};
C.ask = (titleKey, bodyKey, buttons) => new Promise(resolve => {
  const d = document.createElement('dialog');
  d.innerHTML = '<h2></h2><p></p><div class="dlg-actions"></div>';
  d.querySelector('h2').textContent = t(titleKey); d.querySelector('p').textContent = t(bodyKey);
  for (const b of buttons) {
    const el = document.createElement('button');
    el.className = 'btn ' + (b.primary ? 'btn-primary' : b.danger ? 'btn-danger' : 'btn-ghost');
    el.textContent = t(b.labelKey); el.onclick = () => { d.close(); resolve(b.value); };
    d.querySelector('.dlg-actions').appendChild(el);
  }
  d.addEventListener('close', () => { d.remove(); resolve(null); });
  document.body.appendChild(d); d.showModal();
});
C.routeFile = async file => {
  if (!file) return;
  if (typeof C.onDropFile === 'function' && C.onDropFile(file) !== false) return; // the page takes it
  let target = '/file', mode = 'file';
  if (/^image\//.test(file.type)) {
    const pick = await C.ask('route_image_title', 'route_image_body', [
      { labelKey: 'route_qr', value: 'qr', primary: true }, { labelKey: 'route_hidden', value: 'hidden' }, { labelKey: 'route_file', value: 'file' }]);
    if (!pick) return;
    mode = pick; target = '/' + pick;
  }
  await C.handoff.put(file, mode);
  location.href = target;
};

/* ---------- drop anywhere ---------- */
let dragDepth = 0, overlay = null;
const hasFiles = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => {
  if (!hasFiles(e)) return;
  dragDepth++;
  if (!overlay) { overlay = document.createElement('div'); overlay.className = 'drop'; overlay.textContent = t('drop_to_scan'); document.body.appendChild(overlay); C.mood('focus'); }
});
addEventListener('dragleave', e => { if (!hasFiles(e)) return; if (--dragDepth <= 0 && overlay) { overlay.remove(); overlay = null; dragDepth = 0; C.mood('idle'); } });
addEventListener('dragover', e => { if (hasFiles(e)) e.preventDefault(); });
addEventListener('drop', e => {
  if (!hasFiles(e)) return;
  e.preventDefault(); dragDepth = 0;
  if (overlay) { overlay.remove(); overlay = null; }
  if (e.target.closest && e.target.closest('.dropzone')) return; // the zone handles its own drop
  C.routeFile(e.dataTransfer.files[0]);
});

/* ---------- command palette (Ctrl/⌘+K) ---------- */
function commands() {
  const list = TOOLS.map(x => ({ label: t(x.key), hint: t('palette_tool'), run: () => { location.href = x.href; } }));
  list.unshift({ label: t('palette_quick'), hint: t('nav_home'), run: () => { location.href = '/#quick'; } });
  list.push({ label: t('nav_history'), hint: '', run: () => { location.href = '/history'; } });
  if (C.store.get('chawder.admin', false)) list.push({ label: t('nav_admin'), hint: '', run: () => { location.href = '/admin'; } });
  list.push({ label: t('theme_toggle'), hint: '', run: () => C.setTheme(C.theme() === 'light' ? 'dark' : 'light') });
  for (const code of Object.keys(C.LANGS)) list.push({ label: t('palette_lang') + ' ' + C.LANGS[code], hint: code.toUpperCase(), run: () => C.setLang(code) });
  return list;
}
const fuzzy = (q, s) => { q = q.toLowerCase(); s = s.toLowerCase(); let i = 0; for (const ch of s) if (ch === q[i]) i++; return i === q.length; };
function palette() {
  if ($('.palette')) return;
  tone('open');
  const wrap = document.createElement('div');
  wrap.className = 'palette'; wrap.setAttribute('role', 'dialog'); wrap.setAttribute('aria-modal', 'true');
  wrap.innerHTML = '<div class="palette-box"><input type="text" role="combobox" aria-expanded="true" aria-controls="pal-list" autocomplete="off"><ul id="pal-list" role="listbox"></ul></div>';
  const input = $('input', wrap), ul = $('ul', wrap), all = commands();
  input.placeholder = t('palette_placeholder');
  let shown = all, idx = 0;
  const render = () => {
    shown = all.filter(c => fuzzy(input.value, c.label)).slice(0, 12);
    idx = Math.min(idx, Math.max(0, shown.length - 1));
    ul.innerHTML = '';
    shown.forEach((c, i) => {
      const li = document.createElement('li'); li.setAttribute('role', 'option'); li.id = 'pal-' + i;
      li.innerHTML = '<b></b><span></span>'; li.querySelector('b').textContent = c.label; li.querySelector('span').textContent = c.hint;
      li.classList.toggle('active', i === idx); li.onclick = () => run(c);
      ul.appendChild(li);
    });
    input.setAttribute('aria-activedescendant', shown.length ? 'pal-' + idx : '');
  };
  const close = () => { tone('close'); wrap.remove(); };
  const run = c => { close(); c.run(); };
  input.addEventListener('input', () => { idx = 0; render(); });
  input.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown') { e.preventDefault(); idx = (idx + 1) % Math.max(1, shown.length); render(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); idx = (idx - 1 + shown.length) % Math.max(1, shown.length); render(); }
    else if (e.key === 'Enter' && shown[idx]) run(shown[idx]);
    else if (e.key === 'Escape') close();
  });
  wrap.addEventListener('click', e => { if (e.target === wrap) close(); });
  document.body.appendChild(wrap); render(); input.focus();
}
addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); palette(); } });
C.palette = palette;

/* ---------- sound (on by default; synthesised with Web Audio, no audio files) ----------
   Browsers only allow audio after the visitor's first click or key press, so the engine is created then. */
/* light / dark: the button shows what you will switch to */
const themeBtn = $('.theme-btn');
const renderTheme = () => { if (themeBtn) themeBtn.querySelector('use').setAttribute('href', C.theme() === 'light' ? '#i-moon' : '#i-sun'); };
renderTheme(); C.on('theme', renderTheme);
if (themeBtn) themeBtn.addEventListener('click', () => {
  const next = C.theme() === 'light' ? 'dark' : 'light';
  const go = () => C.setTheme(next);
  if (document.startViewTransition && !C.reduce) document.startViewTransition(go).ready.catch(() => {}); else go();
  C.sound.play('click');
});
const soundBtn = $('.sound-btn');
let soundOn = store.get('chawder.sound', true), audio = null, master = null, noise = null;
const renderSound = () => { soundBtn.setAttribute('aria-pressed', String(soundOn)); soundBtn.querySelector('use').setAttribute('href', soundOn ? '#i-sound' : '#i-mute'); };
renderSound();
function engine() {
  if (audio) { if (audio.state === 'suspended') audio.resume(); return audio; }
  const AC = window.AudioContext || window.webkitAudioContext; if (!AC) return null;
  audio = new AC();
  master = audio.createDynamicsCompressor(); master.connect(audio.destination);
  noise = audio.createBuffer(1, audio.sampleRate * 0.5, audio.sampleRate);
  const d = noise.getChannelData(0); for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
  return audio;
}
const unlock = () => { if (soundOn) engine(); };
addEventListener('pointerdown', unlock, { capture: true }); addEventListener('keydown', unlock, { capture: true });
const ready = () => soundOn && audio && audio.state === 'running';
function beep(f1, f2, start, dur, type = 'sine', vol = 0.06) {
  const now = audio.currentTime, o = audio.createOscillator(), g = audio.createGain();
  o.type = type; o.frequency.setValueAtTime(f1, now + start); o.frequency.exponentialRampToValueAtTime(f2, now + start + dur);
  g.gain.setValueAtTime(0.0001, now + start); g.gain.exponentialRampToValueAtTime(vol, now + start + 0.01); g.gain.exponentialRampToValueAtTime(0.0001, now + start + dur);
  o.connect(g).connect(master); o.start(now + start); o.stop(now + start + dur + 0.05);
}
function hiss(start, dur, from, to, vol, q = 1, type = 'bandpass') {
  const now = audio.currentTime, src = audio.createBufferSource(), flt = audio.createBiquadFilter(), g = audio.createGain();
  src.buffer = noise; src.loop = true; flt.type = type; flt.Q.value = q;
  flt.frequency.setValueAtTime(from, now + start); flt.frequency.exponentialRampToValueAtTime(to, now + start + dur);
  g.gain.setValueAtTime(0.0001, now + start); g.gain.exponentialRampToValueAtTime(vol, now + start + Math.min(0.006, dur / 3)); g.gain.exponentialRampToValueAtTime(0.0001, now + start + dur);
  src.connect(flt).connect(g).connect(master); src.start(now + start, Math.random() * 0.4); src.stop(now + start + dur + 0.05);
}
let lastKey = 0;
const SOUNDS = {
  key() { // a short mechanical click: a bright tick plus a soft low thock, slightly different every time
    const t0 = audio.currentTime; if (t0 - lastKey < 0.028) return; lastKey = t0;
    const r = 0.85 + Math.random() * 0.3;
    hiss(0, 0.018, 4200 * r, 2600 * r, 0.09, 3); beep(190 * r, 120 * r, 0.004, 0.045, 'triangle', 0.035);
  },
  enter() { hiss(0, 0.03, 3000, 1800, 0.1, 2); beep(150, 90, 0.01, 0.08, 'triangle', 0.05); },
  hover() { beep(2400, 2300, 0, 0.03, 'sine', 0.012); },
  click() { hiss(0, 0.02, 2500, 1500, 0.06, 2); beep(620, 480, 0, 0.05, 'triangle', 0.03); },
  open() { beep(500, 900, 0, 0.09, 'sine', 0.03); },
  close() { beep(900, 500, 0, 0.09, 'sine', 0.025); },
  whoosh() { hiss(0, 0.9, 300, 3200, 0.05, 0.8); hiss(0.25, 0.8, 2600, 400, 0.035, 0.8); },
  blip() { beep(1800 + Math.random() * 900, 1500, 0, 0.07, 'sine', 0.012); },
  scan() { beep(1400, 1400, 0, 0.04, 'square', 0.03); beep(300, 900, 0.06, 0.7, 'sine', 0.025); },
  danger() { beep(220, 210, 0, 0.28, 'sawtooth', 0.05); beep(170, 160, 0.32, 0.36, 'sawtooth', 0.05); },
  safe() { beep(880, 880, 0, 0.35); beep(1320, 1320, 0.12, 0.45, 'sine', 0.04); }
};
function tone(kind) {
  if (!ready() || !SOUNDS[kind]) return;
  try { SOUNDS[kind](); } catch (e) { /* audio blocked */ }
}
C.sound = { play: tone, get on() { return soundOn; } };
soundBtn.addEventListener('click', () => { soundOn = !soundOn; store.set('chawder.sound', soundOn); renderSound(); if (soundOn) { engine(); setTimeout(() => tone('safe'), 30); } });
/* soft interface ticks */
let hoverEl = null;
document.addEventListener('pointerover', e => {
  if (e.pointerType !== 'mouse') return;
  const hit = e.target.closest && e.target.closest('.btn,.tool-card,.icon-btn,.nav a,.lang-pill');
  if (hit && hit !== hoverEl) tone('hover'); hoverEl = hit;
});
document.addEventListener('click', e => { if (e.target.closest && e.target.closest('.btn,.icon-btn,.tool-card,.lang-pop li,.nav a')) tone('click'); }, true);
addEventListener('chawder:mood', e => tone(e.detail));

/* ---------- header tucks away on scroll down (on the home page the small eye takes the logo's corner, see fx.js) ---------- */
{
  const top = $('.top');
  let lastY = scrollY, hidden = false;
  const busy = () => (menuPanel && !menuPanel.hidden) || (nav && nav.classList.contains('open')) || top.contains(document.activeElement);
  const set = h => {
    if (h === hidden) return;
    hidden = h; document.body.classList.toggle('head-hide', h); C.emit('head', h);
  };
  C.headHidden = () => hidden;
  C.showHeader = () => set(false);
  addEventListener('scroll', () => {
    const y = scrollY, dy = y - lastY; lastY = y;
    if (y < 90) set(false);
    else if (dy > 6 && !busy()) set(true);
    else if (dy < -10) set(false);
  }, { passive: true });
}

/* ---------- boot sequence (first visit only, ~1.5 s, any key or click skips) ---------- */
function boot() {
  if (store.get('chawder.booted', false)) return;
  store.set('chawder.booted', true);
  const el = document.createElement('div');
  el.className = 'boot'; el.setAttribute('aria-hidden', 'true');
  el.innerHTML = '<pre></pre><img src="/assets/' + (C.theme() === 'light' ? 'logo-light' : 'logo') + '.png" alt=""><small></small>';
  el.querySelector('small').textContent = t('boot_skip');
  document.body.appendChild(el);
  const pre = el.querySelector('pre');
  const lines = ['CHAWDER/2  ' + t('boot_1'), '> ' + t('boot_2'), '> ' + t('boot_3'), '> ' + t('boot_4'), '> ' + t('boot_5')];
  let done = false;
  const finish = () => {
    if (done) return; done = true;
    el.classList.add('logo');
    setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 500); }, C.reduce ? 200 : 450);
    removeEventListener('keydown', finish, true); removeEventListener('pointerdown', finish, true);
  };
  addEventListener('keydown', finish, true); addEventListener('pointerdown', finish, true);
  if (C.reduce) { setTimeout(finish, 300); return; }
  let i = 0;
  const step = () => { if (done) return; if (i < lines.length) { pre.textContent += lines[i++] + '\n'; tone('enter'); setTimeout(step, 190); } else setTimeout(finish, 120); };
  step();
}
C.ready.then(() => {
  boot();
  if (page === 'home') C.setContextAction({ labelKey: 'ctx_quick', onClick: () => { const q = $('#quick'); if (q) { q.scrollIntoView({ block: 'center', behavior: C.reduce ? 'auto' : 'smooth' }); q.focus(); } } });
});
})();
