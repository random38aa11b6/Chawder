/* Chawder core: languages and RTL, storage, events, formatting, toasts and camera access. Loaded on every page.
   The browser never decides a verdict: it renders what the Python API returns. */
(function () {
'use strict';
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const RTL = new Set(['ckb', 'ar', 'fa']);
const LANGS = { en: 'English', ckb: 'کوردی', ar: 'العربية', fa: 'فارسی', tr: 'Türkçe', ru: 'Русский' };
let dict = {}, base = {}, lang = 'en';

/* t('f_new_domain', {days: 3}) fills {days}; unknown placeholders stay visible rather than vanish. */
const t = (k, vars) => {
  let s = dict[k] ?? base[k] ?? k;
  if (vars) for (const [a, b] of Object.entries(vars)) s = s.replaceAll('{' + a + '}', Array.isArray(b) ? b.join(', ') : b);
  return s;
};
const has = k => k in dict || k in base;
const store = {
  get(k, d) { try { const v = JSON.parse(localStorage.getItem(k)); return v ?? d; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } }
};
const session = {
  get(k, d) { try { const v = JSON.parse(sessionStorage.getItem(k)); return v ?? d; } catch (e) { return d; } },
  set(k, v) { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* private mode */ } }
};
const listeners = {};
const on = (e, f) => (listeners[e] = listeners[e] || []).push(f);
const emit = (e, d) => (listeners[e] || []).forEach(f => { try { f(d); } catch (err) { console.error(err); } });

/* The eye and the sound listen for moods: idle, focus, scan, danger, safe. */
const mood = m => window.dispatchEvent(new CustomEvent('chawder:mood', { detail: m }));

/* ---------- i18n ---------- */
const cache = {};
const load = c => cache[c] || (cache[c] = fetch('/locales/' + c + '.json').then(r => r.json()).catch(() => ({})));
function apply() {
  $$('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-ph]').forEach(el => { el.placeholder = t(el.dataset.i18nPh); });
  $$('[data-i18n-title]').forEach(el => { el.title = t(el.dataset.i18nTitle); el.setAttribute('aria-label', el.title); });
  const tk = document.body.dataset.title;
  document.title = tk ? t(tk) + ' · Chawder' : t('home_title_tab');
}
async function setLang(code) {
  if (!LANGS[code]) code = 'en';
  base = await load('en');
  dict = code === 'en' ? base : await load(code);
  lang = code;
  const root = document.documentElement;
  root.lang = code; root.dir = RTL.has(code) ? 'rtl' : 'ltr';
  apply();
  store.set('chawder.lang', code);
  emit('lang', code);
}

/* ---------- formatting ---------- */
const locale = () => lang === 'ckb' ? 'ckb-IQ' : lang;
const fmtDate = (ts, opts) => { try { return new Date(ts).toLocaleString(locale(), opts || { dateStyle: 'medium', timeStyle: 'short' }); } catch (e) { return new Date(ts).toLocaleString(); } };
const fmtNum = n => { try { return new Intl.NumberFormat(locale()).format(n); } catch (e) { return String(n); } };
const fmtBytes = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(2) + ' MB';
const ago = ts => {
  const s = (Date.now() - ts) / 1000;
  try {
    const rtf = new Intl.RelativeTimeFormat(locale(), { numeric: 'auto' });
    if (s < 60) return rtf.format(-Math.round(s), 'second');
    if (s < 3600) return rtf.format(-Math.round(s / 60), 'minute');
    if (s < 86400) return rtf.format(-Math.round(s / 3600), 'hour');
    return rtf.format(-Math.round(s / 86400), 'day');
  } catch (e) { return fmtDate(ts); }
};

/* ---------- toasts, copy, download ---------- */
function toast(msg) {
  const box = $('.toasts'); if (!box) return;
  const el = document.createElement('div'); el.className = 'toast'; el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => { el.style.transition = 'opacity .3s'; el.style.opacity = '0'; setTimeout(() => el.remove(), 320); }, 2800);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast(t('copied')); return true; } catch (e) { toast(t('copy_failed')); return false; }
}
function saveBlob(name, blob) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 800);
}

/* ---------- the visitor's own history (ids only; the scan itself lives on the server) ---------- */
const HISTORY = 'chawder.history';
function remember(result) {
  if (!result || !result.public_id) return;
  const list = store.get(HISTORY, []).filter(x => x.public_id !== result.public_id);
  const target = String(result.target || '');
  list.unshift({ public_id: result.public_id, kind: result.kind, verdict: result.verdict, target_short: target.length > 80 ? target.slice(0, 77) + '…' : target, ts: Date.now() });
  store.set(HISTORY, list.slice(0, 50));
}

/* ---------- camera ---------- */
const embedded = (() => { try { return window.top !== window.self; } catch (e) { return true; } })();
function camPreflight() {
  if (!window.isSecureContext) return 'cam_insecure';
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return embedded ? 'cam_embedded' : 'cam_unsupported';
  return null;
}
function camError(err) {
  const n = err && err.name;
  if (n === 'NotAllowedError' || n === 'SecurityError') return embedded ? 'cam_embedded' : 'cam_denied';
  if (n === 'NotFoundError' || n === 'OverconstrainedError') return 'cam_none';
  if (n === 'NotReadableError' || n === 'AbortError') return 'cam_busy';
  return 'cam_failed';
}
async function openCamera(constraints) {
  const pre = camPreflight(); if (pre) { const e = new Error(pre); e.key = pre; throw e; }
  try { return await navigator.mediaDevices.getUserMedia({ audio: false, video: constraints }); }
  catch (err) { const e = new Error(err && err.message); e.key = camError(err); throw e; }
}

const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
const params = new URLSearchParams(location.search);

/* ---------- theme ----------
   Dark is the brand; light swaps the logo's cream and night. The <head> script sets data-theme before paint.
   Canvases cannot read CSS variables cheaply every frame, so they draw from C.pal and redraw on 'theme'. */
const PAL = {
  dark: { ink: '#fdf7f3', ink2: '#d6d3d4', mute: '#8c93a6', faint: '#5b6275', dim: '#3a4256', mint: '#70d8a7', coral: '#ff4d5e', amber: '#ffb547',
          field: '#151b28', field2: '#2a3346', chip: '#1a2131', chipMine: '#222b40', deep: '#080a10', scrim: 'rgba(8,10,16,.82)', shadow: 'rgba(0,0,0,.45)', glow: 0.06 },
  light: { ink: '#12151e', ink2: '#2b303e', mute: '#525a6b', faint: '#7a8090', dim: '#c3beb3', mint: '#10885c', coral: '#c01b33', amber: '#965700',
           field: '#d6d1c6', field2: '#c9c3b7', chip: '#f2efe8', chipMine: '#e3efe8', deep: '#dcd7cd', scrim: 'rgba(242,239,232,.92)', shadow: 'rgba(45,38,28,.18)', glow: 0.12 }
};
const hexRgb = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
const rgba = (hex, a) => { const [r, g, b] = hexRgb(hex); return `rgba(${r},${g},${b},${a})`; };
const pal = {};
const themeNow = () => document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
const applyTheme = th => {
  document.documentElement.dataset.theme = th;
  Object.assign(pal, PAL[th]);
  const meta = document.querySelector('meta[name=theme-color]'); if (meta) meta.content = th === 'light' ? '#f6f2ec' : '#0c0f18';
  emit('theme', th);
};
const setTheme = th => { store.set('chawder.theme', th); applyTheme(th); };
Object.assign(pal, PAL[themeNow()]);
// with no saved choice, follow the device as it changes
matchMedia('(prefers-color-scheme: light)').addEventListener('change', e => { if (!store.get('chawder.theme', null)) applyTheme(e.matches ? 'light' : 'dark'); });

window.Chawder = window.Chawder || {};
Object.assign(window.Chawder, { $, $$, esc, t, has, store, session, on, emit, mood, setLang, LANGS, RTL, toast, copy, saveBlob,
  pal, palDark: PAL.dark, rgba, hexRgb, setTheme, theme: themeNow,
  remember, openCamera, fmtDate, fmtNum, fmtBytes, ago, reduce, params });
/* Object.assign would copy a getter's value once, so the live language is defined separately. */
Object.defineProperty(window.Chawder, 'lang', { get: () => lang, enumerable: true });

const saved = store.get('chawder.lang', null);
const nav = (navigator.language || 'en').toLowerCase();
const start = saved || (LANGS[nav] ? nav : LANGS[nav.slice(0, 2)] ? nav.slice(0, 2) : nav.startsWith('ku') ? 'ckb' : 'en');
window.Chawder.ready = setLang(start).then(() => { document.documentElement.classList.add('ready'); emit('ready'); });
})();
