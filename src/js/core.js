/* Chawder core: languages, navigation, local storage, toasts. Loaded on every page. */
(function () {
'use strict';
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const RTL = new Set(['ckb', 'ar', 'fa']);
const LANGS = { en: 'English', ckb: 'کوردی', ar: 'العربية', tr: 'Türkçe', fa: 'فارسی', ru: 'Русский' };
let dict = {}, base = {}, lang = 'en';
const t = (k, vars) => {
  let s = dict[k] ?? base[k] ?? k;
  if (vars) for (const [a, b] of Object.entries(vars)) s = s.replaceAll('{' + a + '}', b);
  return s;
};
const store = {
  get(k, d) { try { const v = JSON.parse(localStorage.getItem(k)); return v ?? d; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } }
};
const listeners = {};
const on = (e, f) => (listeners[e] = listeners[e] || []).push(f);
const emit = (e, d) => (listeners[e] || []).forEach(f => { try { f(d); } catch (err) { console.error(err); } });

/* ---------- data shared by every page ---------- */
const DB_KEY = 'chawder.v2';
const db = store.get(DB_KEY, null) || { seq: 0, scans: [], cases: [], open: null };
const save = () => store.set(DB_KEY, db);
window.addEventListener('storage', e => { if (e.key === DB_KEY) { Object.assign(db, store.get(DB_KEY, db)); emit('db'); } });

/* ---------- i18n ---------- */
async function setLang(code) {
  const get = c => fetch('/locales/' + c + '.json').then(r => r.json());
  if (!Object.keys(base).length) base = await get('en').catch(() => ({}));
  dict = code === 'en' ? base : await get(code).catch(() => base);
  lang = code;
  const root = document.documentElement;
  root.lang = code; root.dir = RTL.has(code) ? 'rtl' : 'ltr';
  $$('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-ph]').forEach(el => { el.placeholder = t(el.dataset.i18nPh); });
  const tk = document.body.dataset.title;
  if (tk) document.title = t(tk) + ' · Chawder';
  $('#lang').value = code;
  store.set('chawder.lang', code);
  labelTables();
  emit('lang', code);
}
function labelTables() {
  for (const c of $$('table.stack td')) {
    let i = 0, p = c; while ((p = p.previousElementSibling)) i += p.colSpan;
    const th = c.closest('table').querySelectorAll('thead th')[i];
    c.dataset.l = th ? th.textContent : '';
  }
}
new MutationObserver(() => { if ($('table.stack td:not([data-l])')) labelTables(); }).observe(document.documentElement, { childList: true, subtree: true });

/* ---------- formatting ---------- */
const locale = () => lang === 'ckb' ? 'ckb-IQ' : lang;
const fmtDate = (ts, opts) => { try { return new Date(ts).toLocaleString(locale(), opts || { dateStyle: 'medium', timeStyle: 'short' }); } catch (e) { return new Date(ts).toLocaleString(); } };
const fmtDay = ts => fmtDate(ts, { dateStyle: 'medium' });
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

/* ---------- toasts ---------- */
function toast(msg) {
  const box = $('.toasts'); if (!box) return;
  const el = document.createElement('div'); el.className = 'toast'; el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => { el.style.transition = 'opacity .3s'; el.style.opacity = '0'; setTimeout(() => el.remove(), 320); }, 2600);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast(t('copied')); return true; }
  catch (e) {
    const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand && document.execCommand('copy'); ta.remove();
    if (ok) toast(t('copied'));
    return ok;
  }
}
function download(name, text, type = 'application/json') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}

/* ---------- camera ---------- */
const embedded = (() => { try { return window.top !== window.self; } catch (e) { return true; } })();
function camPreflight() {
  if (!window.isSecureContext) return 'cam_insecure';
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return embedded ? 'cam_embedded' : 'cam_unsupported';
  try { if (document.featurePolicy && !document.featurePolicy.allowsFeature('camera')) return 'cam_embedded'; } catch (e) { /* ignore */ }
  return null;
}
function camError(err) {
  const n = err && err.name;
  if (n === 'NotAllowedError' || n === 'SecurityError') return embedded ? 'cam_embedded' : 'cam_denied';
  if (n === 'NotFoundError' || n === 'OverconstrainedError' || n === 'DevicesNotFoundError') return 'cam_none';
  if (n === 'NotReadableError' || n === 'TrackStartError' || n === 'AbortError') return 'cam_busy';
  return 'cam_failed';
}
async function openCamera(constraints) {
  const pre = camPreflight(); if (pre) { const e = new Error(pre); e.key = pre; throw e; }
  try { return await navigator.mediaDevices.getUserMedia({ audio: false, video: constraints }); }
  catch (err) { const e = new Error(err && err.message); e.key = camError(err); e.cause = err; throw e; }
}

/* ---------- header ---------- */
function header() {
  const page = document.body.dataset.page;
  $$('[data-nav]').forEach(a => a.classList.toggle('on', a.dataset.nav === page));
  $$('.menu-panel a').forEach(a => a.classList.toggle('on', a.dataset.tool === page));
  const btn = $('.menu-btn'), panel = $('#toolsMenu');
  if (['link', 'email', 'qr', 'file', 'screenshot', 'face'].includes(page)) btn.classList.add('on');
  const close = () => { btn.setAttribute('aria-expanded', 'false'); panel.hidden = true; };
  btn.addEventListener('click', e => { e.stopPropagation(); const open = btn.getAttribute('aria-expanded') !== 'true'; btn.setAttribute('aria-expanded', String(open)); panel.hidden = !open; });
  document.addEventListener('click', e => { if (!e.target.closest('.menu')) close(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') { close(); toggleNav(false); } });
  const burger = $('.burger'), nav = $('.nav');
  const toggleNav = open => { burger.setAttribute('aria-expanded', String(open)); nav.classList.toggle('open', open); document.body.style.overflow = open ? 'hidden' : ''; };
  burger.addEventListener('click', () => toggleNav(!nav.classList.contains('open')));
  $('#lang').addEventListener('change', e => setLang(e.target.value));
}

window.Chawder = window.Chawder || {};
Object.assign(window.Chawder, { $, $$, esc, t, store, db, save, on, emit, toast, copy, download, openCamera, embedded, fmtDate, fmtDay, fmtBytes, ago, get lang() { return lang; }, LANGS });

header();
const saved = store.get('chawder.lang', null);
const nav = (navigator.language || 'en').toLowerCase();
const start = saved || (LANGS[nav] ? nav : LANGS[nav.slice(0, 2)] ? nav.slice(0, 2) : nav.startsWith('ku') ? 'ckb' : 'en');
window.Chawder.ready = setLang(start).then(() => { document.documentElement.classList.add('ready'); emit('ready'); });
})();
