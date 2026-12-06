/* Renders a ScanResult from the Python API: checks timeline, cinematic verdict, findings,
   the tool-specific panels and the AI explanation. Presentation only: the verdict comes from the server. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { t, esc } = C;
const TONE = { known_malware: 'bad', known_phishing: 'bad', suspicious: 'warn', no_threats_detected: 'ok', incomplete: 'neutral' };
const sleep = ms => new Promise(r => setTimeout(r, C.reduce ? 0 : ms));
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const label = (prefix, key) => { const k = prefix + key; return C.has(k) ? t(k) : key; };
C.errorText = err => t((err && err.key) || 'err_internal');

/* Evidence values are formatted for display; nested lists become comma lists. */
function vars(evidence) {
  const out = {};
  for (const [k, v] of Object.entries(evidence || {})) {
    if (typeof v === 'number') out[k] = C.fmtNum(v);
    else if (Array.isArray(v)) out[k] = v.slice(0, 6).join(', ');
    else if (v && typeof v === 'object') out[k] = JSON.stringify(v);
    else out[k] = v == null ? '' : String(v);
  }
  return out;
}
C.findingText = f => t(f.message_key, vars(f.evidence));

function kv(rows) {
  const dl = el('dl', 'kv');
  for (const [k, v, opts] of rows) {
    if (v == null || v === '') continue;
    dl.appendChild(el('dt', null, t(k)));
    const dd = el('dd');
    if (opts && opts.ind) { const b = el('bdi', 'ind', String(v)); dd.appendChild(b); dd.appendChild(copyBtn(String(v))); }
    else dd.textContent = String(v);
    dl.appendChild(dd);
  }
  return dl;
}
function copyBtn(text) {
  const b = el('button', 'copy', t('copy'));
  b.type = 'button'; b.onclick = () => C.copy(text);
  return b;
}
function panel(titleKey, ...children) {
  const p = el('section', 'panel');
  if (titleKey) p.appendChild(el('h3', null, t(titleKey)));
  children.filter(Boolean).forEach(c => p.appendChild(c));
  return p;
}

/* ---------- 1. checks timeline ---------- */
async function timeline(mount, result) {
  const names = [...new Set([...(result.checks_run || []), ...(result.checks_failed || [])])];
  if (!names.length) return;
  const ul = el('ol', 'timeline');
  ul.setAttribute('aria-label', t('checks_title'));
  const items = names.map(n => { const li = el('li', null, label('chk_', n)); ul.appendChild(li); return [n, li]; });
  mount.appendChild(ul);
  const step = Math.min(220, 900 / items.length);
  for (const [n, li] of items) {
    li.className = 'run'; await sleep(step);
    const failed = (result.checks_failed || []).includes(n);
    li.className = failed ? 'done fail' : 'done';
    if (failed) li.textContent = label('chk_', n) + ' · ' + t('chk_failed');
  }
}

/* ---------- 2. the verdict ---------- */
function verdictCard(result) {
  const tone = TONE[result.verdict] || 'neutral';
  const card = el('section', 'verdict tone-' + tone);
  card.setAttribute('role', 'status');
  card.appendChild(el('div', 'scan-lines'));
  card.appendChild(el('div', 'word', t('v_' + result.verdict)));
  if (result.target) {
    const row = el('div', 'target');
    row.appendChild(el('bdi', 'ind', result.target));
    row.appendChild(copyBtn(result.target));
    card.appendChild(row);
  }
  card.appendChild(el('p', 'sub', t('vs_' + result.verdict)));
  return card;
}
function cinema(card, verdict) {
  const tone = TONE[verdict];
  if (tone === 'bad') {
    C.mood('danger');
    card.classList.add('slam');
    if (!C.reduce) {
      document.body.classList.add('glitch'); setTimeout(() => document.body.classList.remove('glitch'), 800);
      const s = el('div', 'shock'); document.body.appendChild(s); setTimeout(() => s.remove(), 1000);
    }
  } else if (tone === 'ok') {
    C.mood('safe'); card.classList.add('wave');
    if (!C.reduce) { const s = el('div', 'shock ok'); document.body.appendChild(s); setTimeout(() => s.remove(), 1000); }
  } else if (tone === 'warn') { C.mood('focus'); card.classList.add('wave'); }
  else C.mood('idle');
}

/* ---------- 3. findings ---------- */
function findings(result) {
  if (!result.findings || !result.findings.length) return null;
  const ul = el('ul', 'findings');
  for (const f of result.findings) {
    const li = el('li', 'finding sev-' + f.severity);
    const box = el('div');
    box.appendChild(el('p', null, C.findingText(f)));
    box.appendChild(el('small', null, t('sev_' + f.severity) + (f.source && f.source !== 'chawder' ? ' · ' + f.source : '')));
    li.appendChild(box); ul.appendChild(li);
  }
  return panel('findings_title', ul);
}

/* ---------- 4. tool panels ---------- */
function xray(d) {
  if (!d.parts || !d.parts.length) return null;
  const wrap = el('div', 'chips');
  const sub = d.parts.find(p => p.label === 'subdomain'), subLen = sub ? sub.text.length : -1;
  const marks = new Set(d.homoglyph_positions || []);
  for (const p of d.parts) {
    const chip = el('div', 'xchip ' + p.label);
    chip.appendChild(el('small', null, t('part_' + p.label)));
    const code = el('code');
    const offset = p.label === 'subdomain' ? 0 : p.label === 'domain' ? (sub ? subLen + 1 : 0) : null;
    [...p.text].forEach((ch, i) => {
      if (offset != null && marks.has(offset + i)) { const m = el('mark', null, ch); m.title = t('homoglyph_char', { ch: 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') }); code.appendChild(m); }
      else code.appendChild(document.createTextNode(ch));
    });
    chip.appendChild(code); wrap.appendChild(chip);
  }
  const p = panel('xray_title', wrap);
  if (marks.size) p.appendChild(el('p', 'hint', t('xray_homoglyph', { n: marks.size })));
  else p.appendChild(el('p', 'hint', t('xray_hint')));
  return p;
}
function grade(site) {
  if (!site) return null;
  const top = el('div', 'grade');
  const graded = site.grade != null;
  const letter = el('div', 'grade-letter ' + (graded ? 'g-' + site.grade : 'g-na'), graded ? site.grade : '—');
  letter.setAttribute('aria-label', graded ? t('grade_label', { g: site.grade }) : t('grade_na'));
  const info = el('div');
  info.appendChild(el('h3', null, t('grade_title')));
  info.appendChild(el('p', 'hint', graded ? t('grade_score', { score: site.score }) : t('grade_unreachable')));
  top.append(letter, info);
  const ul = el('ul', 'checks');
  for (const c of site.checks || []) {
    const li = el('li', c.passed === true ? 'pass' : c.passed === false ? 'fail' : 'na');
    const box = el('div', null, t(c.message_key));
    if (c.passed === false) box.appendChild(el('small', null, t(c.tip_key)));
    if (c.passed == null) box.appendChild(el('small', null, t('check_unknown')));
    li.appendChild(box); ul.appendChild(li);
  }
  const p = panel(null, top, ul);
  if (site.redirect_limit_reached) p.appendChild(el('p', 'hint', t('grade_redirects')));
  return p;
}
function linkPanels(d) {
  const rows = [['d_real_domain', d.registrable_domain, { ind: true }], ['d_rank', d.rank ? '#' + C.fmtNum(d.rank) : t('d_rank_none')],
    ['d_created', d.domain_created ? C.fmtDate(d.domain_created, { dateStyle: 'medium' }) : null], ['d_registrar', d.registrar],
    ['d_resolves', d.resolves == null ? null : t(d.resolves ? 'yes' : 'no')]];
  return [xray(d), grade(d.site_security), panel('details_title', kv(rows))];
}
function qrPanels(result, opts) {
  const d = result.details, out = [];
  if (d.destination) {
    const row = el('div', 'target');
    row.append(el('bdi', 'ind', d.destination), copyBtn(d.destination));
    out.push(panel('qr_destination', row, el('p', 'hint', t('qr_not_opened'))));
    out.push(...linkPanels(d));
  } else if (d.payload_type === 'wifi') out.push(panel('qr_wifi', kv([['d_ssid', d.ssid], ['d_security', d.security], ['d_password', t(d.has_password ? 'qr_pw_hidden' : 'no')]])));
  else if (d.text) out.push(panel('qr_text', el('p', null, d.text)));
  if (d.box && opts.image) out.unshift(outline(opts.image, d.box));
  return out;
}
function outline(img, box) {
  const wrap = el('div', 'preview');
  const canvas = el('canvas'); const w = img.naturalWidth, h = img.naturalHeight, scale = Math.min(1, 900 / w);
  canvas.width = w * scale; canvas.height = h * scale;
  const ctx = canvas.getContext('2d'); ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
  ctx.strokeStyle = '#70d8a7'; ctx.lineWidth = 4; ctx.beginPath();
  for (let i = 0; i < box.length; i += 2) ctx[i ? 'lineTo' : 'moveTo'](box[i] * scale, box[i + 1] * scale);
  ctx.closePath(); ctx.stroke();
  wrap.appendChild(canvas);
  return panel('qr_found_here', wrap);
}
function filePanels(result, opts, mount) {
  const d = result.details, out = [];
  out.push(panel('details_title', kv([['d_name', d.name], ['d_size', d.size ? C.fmtBytes(d.size) : null], ['d_type', d.type_guess],
    ['d_sha256', d.sha256, { ind: true }], ['d_md5', d.md5, { ind: true }]])));
  if (d.vt) {
    const v = d.vt, total = v.malicious + v.suspicious + v.harmless + v.undetected;
    const p = panel('vt_title', kv([['vt_malicious', C.fmtNum(v.malicious)], ['vt_suspicious', C.fmtNum(v.suspicious)], ['vt_total', C.fmtNum(total)], ['vt_names', (v.names || []).join(', ')]]));
    if (v.permalink) { const a = el('a', 'btn btn-ghost btn-sm', t('vt_open')); a.href = v.permalink; a.target = '_blank'; a.rel = 'noopener noreferrer'; p.appendChild(a); }
    out.push(p);
  }
  if (d.can_submit && opts.file) {
    const btn = el('button', 'btn btn-primary', t('vt_upload'));
    btn.type = 'button';
    btn.onclick = () => submitFile(opts.file, mount, btn);
    out.push(panel('vt_unknown_title', el('p', 'hint', t('vt_unknown_body')), btn));
  }
  if (d.analysis_id) out.push(panel(null, el('p', 'hint', t('vt_running'))));
  return out;
}
async function submitFile(file, mount, btn) {
  const ok = await C.ask('vt_consent_title', 'vt_consent_body', [{ labelKey: 'vt_consent_yes', value: true, primary: true }, { labelKey: 'cancel', value: false }]);
  if (!ok) return;
  btn.disabled = true; btn.classList.add('busy'); C.mood('scan');
  try {
    const form = new FormData(); form.append('file', file); form.append('consent', 'yes');
    const { analysis_id } = await API.upload('/api/scan/file/submit', form);
    const started = Date.now();
    while (Date.now() - started < 60000) {
      await new Promise(r => setTimeout(r, 4000));
      const r = await API.get('/api/scan/file/analysis/' + encodeURIComponent(analysis_id));
      if (r.verdict !== 'incomplete') { C.renderResult(r, mount, { file }); return; }
    }
    btn.disabled = false; btn.classList.remove('busy'); btn.textContent = t('vt_check_again');
    btn.onclick = async () => { const r = await API.get('/api/scan/file/analysis/' + encodeURIComponent(analysis_id)); C.renderResult(r, mount, { file }); };
    C.toast(t('vt_still_running'));
  } catch (err) { btn.disabled = false; btn.classList.remove('busy'); C.toast(C.errorText(err)); }
}
function hiddenPanels(result, opts) {
  const d = result.details, out = [], meta = d.metadata || {};
  if (d.message != null) {
    const secret = el('p', 'secret', d.message);
    out.push(panel('hidden_message', secret, copyBtn(d.message)));
  }
  if (d.bitplane_png_b64 && opts.image) out.push(lens(opts.image, d.bitplane_png_b64));
  if (meta.gps) {
    const { lat, lon } = meta.gps, z = 14;
    const n = 2 ** z, x = Math.floor((lon + 180) / 360 * n), y = Math.floor((1 - Math.log(Math.tan(lat * Math.PI / 180) + 1 / Math.cos(lat * Math.PI / 180)) / Math.PI) / 2 * n);
    const row = el('div', 'map-pin');
    const img = el('img'); img.alt = t('hidden_map_alt'); img.loading = 'lazy'; img.referrerPolicy = 'no-referrer';
    img.src = `https://tile.openstreetmap.org/${z}/${x}/${y}.png`;
    const info = el('div');
    info.appendChild(el('p', null, t('hidden_gps_body')));
    const coords = `${lat.toFixed(5)}, ${lon.toFixed(5)}`;
    info.appendChild(el('bdi', 'ind', coords));
    const a = el('a', 'btn btn-ghost btn-sm', t('hidden_open_map'));
    a.href = `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=16/${lat}/${lon}`; a.target = '_blank'; a.rel = 'noopener noreferrer';
    info.appendChild(el('div', 'row')).appendChild(a);
    row.append(img, info);
    out.push(panel('hidden_gps', row));
  }
  out.push(panel('details_title', kv([['d_format', d.format], ['d_dimensions', d.width ? `${d.width} × ${d.height}` : null],
    ['d_device', meta.device], ['d_taken', meta.taken], ['d_sha256', d.sha256, { ind: true }]])));
  if (d.appended && opts.file) {
    const btn = el('button', 'btn btn-primary btn-sm', t('hidden_extract'));
    btn.type = 'button';
    btn.onclick = async () => {
      try { const form = new FormData(); form.append('file', opts.file); C.saveBlob('hidden.' + (d.appended.type || 'bin'), await API.download('/api/hidden/extract', form)); }
      catch (err) { C.toast(C.errorText(err)); }
    };
    out.push(panel('hidden_appended', el('p', 'hint', t('hidden_appended_body', { size: C.fmtBytes(d.appended.size), type: d.appended.type || 'bin' })), btn));
  }
  return out;
}
/* The lens shows Python's bit-plane image (the lowest bit of every pixel) over the photo. */
function lens(img, b64) {
  const stage = el('div', 'lens-stage');
  const photo = el('img'); photo.src = img.src; photo.alt = '';
  const glass = el('div', 'lens');
  glass.style.backgroundImage = `url(data:image/png;base64,${b64})`;
  stage.append(photo, glass);
  const move = (x, y) => {
    const r = stage.getBoundingClientRect();
    const px = Math.max(0, Math.min(r.width, x - r.left)), py = Math.max(0, Math.min(r.height, y - r.top));
    glass.style.left = px + 'px'; glass.style.top = py + 'px';
    const zoom = 2;
    glass.style.backgroundSize = `${r.width * zoom}px ${r.height * zoom}px`;
    glass.style.backgroundPosition = `${90 - px * zoom}px ${90 - py * zoom}px`;
  };
  stage.addEventListener('pointermove', e => move(e.clientX, e.clientY));
  requestAnimationFrame(() => { const r = stage.getBoundingClientRect(); move(r.left + r.width / 2, r.top + r.height / 2); });
  return panel('hidden_lens', stage, el('p', 'hint', t('hidden_lens_hint')));
}
function ipPanels(result) {
  const d = result.details, out = [];
  out.push(panel('ip_network', kv([['d_ip', d.ip, { ind: true }], ['d_resolved_from', d.resolved_from, { ind: true }], ['d_location', [d.city, d.country].filter(Boolean).join(', ')],
    ['d_isp', d.isp], ['d_asn', d.asn], ['d_network', d.network_name], ['d_hostnames', (d.hostnames || []).slice(0, 5).join(', ')]])));
  if (d.ports && d.ports.length) {
    const chips = el('div', 'chips');
    d.ports.forEach(p => { const c = el('div', 'xchip'); c.appendChild(el('code', null, String(p))); chips.appendChild(c); });
    out.push(panel('ip_ports', chips, el('p', 'hint', t('ip_ports_hint'))));
  }
  if (d.vulns && d.vulns.length) {
    const chips = el('div', 'chips');
    d.vulns.slice(0, 30).forEach(v => { const a = el('a', 'xchip'); a.href = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(v); a.target = '_blank'; a.rel = 'noopener noreferrer'; a.appendChild(el('code', null, v)); chips.appendChild(a); });
    out.push(panel('ip_cves', chips));
  }
  return out;
}

/* ---------- 5. AI ---------- */
function aiPanel(result) {
  const p = panel('ai_title');
  p.classList.add('ai');
  const explain = el('button', 'btn btn-primary', t('ai_explain'));
  explain.type = 'button';
  const text = el('p', 'ai-text'), src = el('p', 'ai-src');
  text.setAttribute('aria-live', 'polite');
  const run = async () => {
    explain.disabled = true; explain.classList.add('busy');
    try {
      const r = await API.post('/api/ai/explain', { public_id: result.public_id, lang: C.lang });
      text.textContent = r.text; src.textContent = t(r.source === 'ai' ? 'ai_source_ai' : 'ai_source_template');
      explain.hidden = true;
    } catch (err) { text.textContent = C.errorText(err); explain.disabled = false; }
    explain.classList.remove('busy');
  };
  explain.onclick = run;
  p.append(explain, text, src);
  if (result.public_id) p.appendChild(chat({ scanId: result.public_id, titleKey: 'ai_ask' }));
  p.run = run;
  return p;
}
/* A small chat box. Replies are inserted as text, never as HTML. */
function chat({ scanId, titleKey, storeKey }) {
  const box = el('div', 'chat');
  if (titleKey) box.appendChild(el('h3', null, t(titleKey)));
  const log = el('div', 'chat-log'); log.setAttribute('aria-live', 'polite');
  const form = el('form'); const input = el('input', 'input'); input.maxLength = 500; input.placeholder = t('ai_placeholder'); input.setAttribute('aria-label', t('ai_placeholder'));
  const send = el('button', 'btn btn-sm', t('ai_send')); send.type = 'submit';
  form.append(input, send); box.append(log, form);
  let history = storeKey ? C.session.get(storeKey, []) : [];
  const add = (role, text) => { const m = el('div', 'msg ' + role, text); log.appendChild(m); log.scrollTop = log.scrollHeight; };
  history.forEach(h => add(h.role, h.text));
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const q = input.value.trim(); if (!q) return;
    input.value = ''; add('user', q); send.disabled = true; send.classList.add('busy');
    try {
      const r = await API.post('/api/ai/chat', { question: q, history: history.slice(-10), lang: C.lang, page: document.body.dataset.page, public_id: scanId || undefined });
      if (r.source === 'ai') { add('model', r.text); history.push({ role: 'user', text: q }, { role: 'model', text: r.text }); history = history.slice(-10); if (storeKey) C.session.set(storeKey, history); }
      else add('note', t('ai_unavailable'));
    } catch (err) { add('note', C.errorText(err)); }
    send.disabled = false; send.classList.remove('busy');
  });
  return box;
}
C.chat = chat;

/* ---------- entry point ---------- */
let renderId = 0;
C.renderResult = async (result, mount, opts = {}) => {
  const id = ++renderId;
  mount.innerHTML = '';
  mount.classList.add('result');
  C.mood('scan');
  await timeline(mount, result);
  if (id !== renderId) return;
  const card = verdictCard(result);
  mount.appendChild(card);
  cinema(card, result.verdict);
  const d = result.details || {};
  const extra = result.kind === 'url' ? linkPanels(d) : result.kind === 'qr' ? qrPanels(result, opts) : result.kind === 'file' ? filePanels(result, opts, mount)
    : result.kind === 'hidden' ? hiddenPanels(result, opts) : result.kind === 'ip' ? ipPanels(result) : [];
  const parts = [findings(result), ...extra];
  for (const p of parts.filter(Boolean)) mount.appendChild(p);
  if (result.public_id) {
    const ai = aiPanel(result);
    mount.appendChild(ai);
    C.setContextAction({ labelKey: 'ctx_explain', onClick: () => { ai.scrollIntoView({ behavior: C.reduce ? 'auto' : 'smooth', block: 'center' }); if (!ai.querySelector('.btn-primary').hidden) ai.run(); } });
    C.remember(result);
  }
  C.emit('result', result);
};

/* Scanning placeholder: the timeline appears at once so the wait is visible. */
C.showScanning = (mount, labels) => {
  mount.innerHTML = '';
  const ul = el('ol', 'timeline');
  (labels || ['scanning']).forEach((k, i) => ul.appendChild(el('li', i === 0 ? 'run' : null, label('chk_', k))));
  mount.appendChild(ul);
  C.mood('scan');
};
C.showError = (mount, err) => {
  mount.innerHTML = '';
  const box = el('div', 'empty');
  box.appendChild(el('p', 'msg-error', C.errorText(err)));
  mount.appendChild(box);
  C.mood('idle');
};
})();
