/* Renders a ScanResult from the Python API: the verdict (with what the checks found), then the tool's main
   picture beside a narrow column of facts, then one ask bar for the AI. Presentation only: the verdict comes from the server. */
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
C.findingText = f => {
  const v = vars(f.evidence);
  if (v.source && C.has('chk_' + v.source)) v.source = t('chk_' + v.source);   // the list's readable name
  return t(f.message_key, v);
};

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
/* An open section of the results: a heading and its content, no box. */
function block(titleKey, ...children) {
  const p = el('section', 'block');
  if (titleKey) p.appendChild(el('h3', null, t(titleKey)));
  children.filter(Boolean).forEach(c => p.appendChild(c));
  return p;
}
/* On phones a section of the facts column shows as one row: its title and its key fact; tapping opens it.
   On larger screens the CSS shows the same heading as a plain title, always open. */
function fold(sec) {
  const h = sec.querySelector(':scope > h3');
  if (!h) return;
  const btn = el('button', 'fold-head'); btn.type = 'button';
  const grade = sec.querySelector('.grade-letter'), dds = [...sec.querySelectorAll(':scope > .facts dd')].map(d => d.firstChild ? d.firstChild.textContent : d.textContent);
  const peek = sec.dataset.peek || (grade ? [grade.textContent, sec.querySelector('.sec small') && (sec.querySelector('.sec small').textContent.split('·')[0] || '').trim()].filter(Boolean).join(' · ')
    : dds.filter(Boolean).slice(0, 2).join(' · ')) || (sec.querySelector('p') ? sec.querySelector('p').textContent : '');
  btn.append(el('b', null, h.textContent), el('small', null, peek));
  btn.setAttribute('aria-expanded', 'false');
  btn.onclick = () => { const open = !sec.classList.contains('open'); sec.classList.toggle('open', open); btn.setAttribute('aria-expanded', String(open)); };
  sec.classList.add('fold'); h.replaceWith(btn);
}
function facts(rows) { const dl = kv(rows); dl.classList.add('facts'); return dl; }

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
  if (result.findings && result.findings.length) {
    const ul = el('ul', 'found');
    ul.setAttribute('aria-label', t('findings_title'));
    for (const f of result.findings) {
      const li = el('li', 'sev-' + f.severity, C.findingText(f));
      li.title = t('sev_' + f.severity) + (f.source && f.source !== 'chawder' ? ' · ' + f.source : '');
      ul.appendChild(li);
    }
    card.appendChild(ul);
  }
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

/* ---------- 4. tool panels ---------- */
/* Runs fn once, the first time el scrolls into view. */
function whenSeen(el, fn) {
  const io = new IntersectionObserver(([e]) => { if (e.isIntersecting) { io.disconnect(); fn(); } }, { threshold: 0.3 });
  io.observe(el);
}
/* Link X-ray: the link types itself in, a beam passes, then each piece drops out of the link into a row
   that says what it means; the real destination comes with its age counting up. */
function xray(d, verdict) {
  if (!d.parts || !d.parts.length) return null;
  const bad = ['known_phishing', 'known_malware', 'suspicious'].includes(verdict);
  const sub = d.parts.find(p => p.label === 'subdomain'), subLen = sub ? sub.text.length : -1;
  const marks = new Set(d.homoglyph_positions || []);
  const box = el('div', 'xr2'); box.setAttribute('dir', 'ltr');
  const url = el('div', 'xr-url'), beam = el('div', 'xr-beam'), rows = el('div', 'xr-rows');
  box.append(url, beam, rows);
  const tone = p => p.label === 'domain' ? (bad ? 'real-bad' : 'real') : p.label === 'protocol' ? (p.text.startsWith('https') ? 'ok' : 'warn') : p.label === 'subdomain' && bad ? 'warn' : 'plain';
  const why = p => {
    if (p.label === 'protocol') return t(p.text.startsWith('https') ? 'xr_protocol_https' : 'xr_protocol_http');
    if (p.label === 'domain') return t(bad ? 'xr_domain_bad' : 'xr_domain_ok');
    return C.has('xr_' + p.label) ? t('xr_' + p.label) : t('xr_other');
  };
  const spans = d.parts.map(p => { const sp = el('span', 'xp-' + tone(p)); url.appendChild(sp); return sp; });
  const ageText = () => {
    if (!d.domain_created) return null;
    const days = Math.max(0, Math.round((Date.now() - new Date(d.domain_created).getTime()) / 864e5));
    return days >= 730 ? ['xr_age_years', Math.floor(days / 365.25)] : ['xr_age', days];
  };
  d.parts.forEach((p, i) => {
    const row = el('div', 'xr-row xr-' + tone(p));
    const chip = el('div', 'xr-chip');
    chip.appendChild(el('small', null, t('part_' + p.label)));
    const code = el('code');
    const offset = p.label === 'subdomain' ? 0 : p.label === 'domain' ? (sub ? subLen + 1 : 0) : null;
    [...p.text].forEach((ch, k) => {
      if (offset != null && marks.has(offset + k)) { const m = el('mark', null, ch); m.title = t('homoglyph_char', { ch: 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') }); code.appendChild(m); }
      else code.appendChild(document.createTextNode(ch));
    });
    chip.appendChild(code);
    const txt = el('div', 'xr-txt'); txt.setAttribute('dir', document.documentElement.dir || 'ltr');
    txt.appendChild(el('p', null, why(p)));
    if (p.label === 'domain' && ageText()) {
      const [key, n] = ageText();
      const age = el('div', 'xr-age'); const num = el('b', null, '0'); num.dataset.n = n;
      const parts = t(key, { n: '\u0000' }).split('\u0000');
      age.append(document.createTextNode(parts[0] || ''), num, document.createTextNode(parts[1] || ''));
      txt.appendChild(age);
    }
    row.append(chip, txt); rows.appendChild(row);
  });
  const play = async () => {
    const total = d.parts.reduce((n, p) => n + p.text.length, 0), per = Math.max(8, Math.min(30, 1300 / total));
    for (let i = 0; i < d.parts.length; i++) {
      const shown = d.parts[i].text + (d.parts[i].label === 'subdomain' ? '.' : '');
      for (const ch of shown) { spans[i].textContent += ch; if (!C.reduce) await sleep(per); }
      if (C.reduce) spans[i].textContent = shown;
    }
    spans.forEach((sp, i) => { sp.textContent = ''; sp.appendChild(rows.children[i].querySelector('code').cloneNode(true)); if (d.parts[i].label === 'subdomain') sp.appendChild(document.createTextNode('.')); });
    await sleep(200);
    beam.classList.add('go'); C.sound.play('scan');
    await sleep(800);
    box.classList.add('split');
    for (let i = 0; i < rows.children.length; i++) {
      const row = rows.children[i], chip = row.firstChild;
      row.classList.add('in');
      if (!C.reduce) {   // the piece drops out of the link into its row
        const a = spans[i].getBoundingClientRect(), b = chip.getBoundingClientRect();
        chip.animate([{ transform: `translate(${a.left - b.left}px, ${a.top - b.top}px) scale(.9)`, opacity: 0.4 }, { transform: 'none', opacity: 1 }],
          { duration: 650, easing: 'cubic-bezier(.2,.8,.2,1)' });
        spans[i].animate([{ opacity: 1 }, { opacity: 0.35 }, { opacity: 1 }], { duration: 650 });
      }
      await sleep(300); C.sound.play(row.classList.contains('xr-real-bad') ? 'danger' : 'blip');
      const num = row.querySelector('.xr-age b');
      if (num) { const n = +num.dataset.n, steps = Math.min(n, 40); for (let k = 1; k <= steps; k++) { num.textContent = C.fmtNum(Math.round(n * k / steps)); await sleep(30); } }
      await sleep(180);
    }
  };
  const p = block('xray_title', box);
  p.appendChild(el('p', 'hint', marks.size ? t('xray_homoglyph', { n: marks.size }) : t('xray_hint')));
  whenSeen(box, play);
  return p;
}
/* Website security, compact: the grade letter, one square per check (they light up in turn), and the
   checks it failed folded into one line. */
function security(site) {
  const checks = site.checks || [], graded = site.grade != null;
  const name = c => C.has('cs_' + c.id) ? t('cs_' + c.id) : c.id;
  const word = c => t(c.passed === true ? 'sw_pass' : c.passed === false ? 'sw_fail' : 'sw_na');
  const top = el('div', 'sec');
  const letter = el('div', 'grade-letter wait ' + (graded ? 'g-' + site.grade : 'g-na'), graded ? site.grade : '—');
  letter.setAttribute('aria-label', graded ? t('grade_label', { g: site.grade }) : t('grade_na'));
  const passed = checks.filter(c => c.passed === true).length;
  const sum = el('small', null, graded ? t('sec_summary', { score: site.score, passed, total: checks.length }) : t('grade_unreachable'));
  const dots = el('ul', 'sec-dots');
  checks.forEach((c, i) => {
    const li = el('li', c.passed === true ? 'pass' : c.passed === false ? 'fail' : 'na');
    li.dataset.n = name(c) + ' · ' + word(c); li.setAttribute('aria-label', li.dataset.n); li.tabIndex = 0;
    li.style.setProperty('--i', i); dots.appendChild(li);
  });
  top.append(letter, sum, dots);
  const out = block('grade_title', top);
  const fixes = checks.filter(c => c.passed === false);
  if (fixes.length) {
    const det = el('details', 'sec-fix');
    det.appendChild(el('summary', null, t('sec_fix', { n: fixes.length })));
    const ul = el('ul');
    fixes.forEach(c => { const li = el('li'); li.append(el('b', null, name(c)), el('span', null, t(c.tip_key || c.message_key))); ul.appendChild(li); });
    det.appendChild(ul); out.appendChild(det);
  }
  if (site.redirect_limit_reached) out.appendChild(el('p', 'hint', t('grade_redirects')));
  whenSeen(top, () => {
    top.classList.add('go');
    setTimeout(() => { letter.classList.remove('wait'); letter.classList.add('land'); C.sound.play(graded && 'AB'.includes(site.grade) ? 'safe' : 'danger'); },
      C.reduce ? 0 : 250 + checks.length * 70);
  });
  return out;
}
/* Every tool returns { main, rail }: the main picture on the left, a narrow column of facts on the right. */
function linkParts(d, verdict) {
  const rows = [['d_real_domain', d.registrable_domain, { ind: true }], ['d_rank', d.rank ? '#' + C.fmtNum(d.rank) : t('d_rank_none')],
    ['d_created', d.domain_created ? C.fmtDate(d.domain_created, { dateStyle: 'medium' }) : null], ['d_registrar', d.registrar],
    ['d_resolves', d.resolves == null ? null : t(d.resolves ? 'yes' : 'no')]];
  const sec = d.site_security ? security(d.site_security) : TONE[verdict] === 'bad' ? block('grade_title', el('p', 'hint', t('sec_not_checked'))) : null;
  return { main: [xray(d, verdict)], rail: [sec, block('domain_title', facts(rows))] };
}
function qrParts(result, opts) {
  const d = result.details, main = [], rail = [];
  if (d.box && opts.image) main.push(outline(opts.image, d.box));
  if (d.destination) {
    const row = el('div', 'target');
    row.append(el('bdi', 'ind', d.destination), copyBtn(d.destination));
    main.push(block('qr_destination', row, el('p', 'hint', t('qr_not_opened'))));
    const link = linkParts(d, result.verdict);
    main.push(...link.main); rail.push(...link.rail);
  } else if (d.payload_type === 'wifi') main.push(block('qr_wifi', facts([['d_ssid', d.ssid], ['d_security', d.security], ['d_password', t(d.has_password ? 'qr_pw_hidden' : 'no')]])));
  else if (d.text) main.push(block('qr_text', el('p', null, d.text)));
  return { main, rail };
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
  return block('qr_found_here', wrap);
}
function fileParts(result, opts, mount) {
  const d = result.details, main = [];
  if (d.vt) {
    const v = d.vt, total = v.malicious + v.suspicious + v.harmless + v.undetected;
    const meter = el('div', 'meter'); meter.setAttribute('aria-hidden', 'true');
    for (let i = 0; i < total; i++) { const b = el('i', i < v.malicious ? 'bad' : i < v.malicious + v.suspicious ? 'warn' : null); b.style.setProperty('--i', i); meter.appendChild(b); }
    const p = block('vt_engines', meter, el('p', 'hint', t('vt_meter', { n: C.fmtNum(v.malicious + v.suspicious), total: C.fmtNum(total) })));
    if ((v.names || []).length) p.appendChild(facts([['vt_names', v.names.join(', ')]]));
    if (v.permalink) { const a = el('a', 'btn btn-ghost btn-sm', t('vt_open')); a.href = v.permalink; a.target = '_blank'; a.rel = 'noopener noreferrer'; p.appendChild(a); }
    whenSeen(meter, () => meter.classList.add('go'));
    main.push(p);
  }
  if (d.can_submit && opts.file) {
    const btn = el('button', 'btn btn-primary', t('vt_upload'));
    btn.type = 'button';
    btn.onclick = () => submitFile(opts.file, mount, btn);
    main.push(block('vt_unknown_title', el('p', 'hint', t('vt_unknown_body')), btn));
  }
  if (d.analysis_id) main.push(block(null, el('p', 'hint', t('vt_running'))));
  const about = block('file_title', facts([['d_name', d.name], ['d_size', d.size ? C.fmtBytes(d.size) : null], ['d_type', d.type_guess]]));
  if (d.sha256 || d.md5) {
    const det = el('details', 'sec-fix');
    det.append(el('summary', null, t('file_hashes')), kv([['d_sha256', d.sha256, { ind: true }], ['d_md5', d.md5, { ind: true }]]));
    about.appendChild(det);
  }
  return { main, rail: [about] };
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
function hiddenParts(result, opts) {
  const d = result.details, main = [], rail = [], meta = d.metadata || {};
  if (d.message != null) main.push(block('hidden_message', el('p', 'secret', d.message), copyBtn(d.message)));
  if (d.bitplane_png_b64 && opts.image) main.push(lens(opts.image, d.bitplane_png_b64));
  if (meta.gps) {
    const { lat, lon } = meta.gps, z = 14;
    const n = 2 ** z, x = Math.floor((lon + 180) / 360 * n), y = Math.floor((1 - Math.log(Math.tan(lat * Math.PI / 180) + 1 / Math.cos(lat * Math.PI / 180)) / Math.PI) / 2 * n);
    const row = el('div', 'map-pin');
    const img = el('img'); img.alt = t('hidden_map_alt'); img.loading = 'lazy'; img.referrerPolicy = 'no-referrer';
    img.src = `https://tile.openstreetmap.org/${z}/${x}/${y}.png`;
    const info = el('div');
    info.appendChild(el('p', null, t('hidden_gps_body')));
    info.appendChild(el('bdi', 'ind', `${lat.toFixed(5)}, ${lon.toFixed(5)}`));
    const a = el('a', 'btn btn-ghost btn-sm', t('hidden_open_map'));
    a.href = `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=16/${lat}/${lon}`; a.target = '_blank'; a.rel = 'noopener noreferrer';
    info.appendChild(el('div', 'row')).appendChild(a);
    row.append(img, info);
    main.push(block('hidden_gps', row));
  }
  const about = block('details_title', facts([['d_format', d.format], ['d_dimensions', d.width ? `${d.width} × ${d.height}` : null],
    ['d_device', meta.device], ['d_taken', meta.taken]]));
  if (d.sha256) { const det = el('details', 'sec-fix'); det.append(el('summary', null, t('d_sha256')), kv([['d_sha256', d.sha256, { ind: true }]])); about.appendChild(det); }
  rail.push(about);
  if (d.appended && opts.file) {
    const btn = el('button', 'btn btn-primary btn-sm', t('hidden_extract'));
    btn.type = 'button';
    btn.onclick = async () => {
      try { const form = new FormData(); form.append('file', opts.file); C.saveBlob('hidden.' + (d.appended.type || 'bin'), await API.download('/api/hidden/extract', form)); }
      catch (err) { C.toast(C.errorText(err)); }
    };
    rail.push(block('hidden_appended', el('p', 'hint', t('hidden_appended_body', { size: C.fmtBytes(d.appended.size), type: d.appended.type || 'bin' })), btn));
  }
  return { main, rail };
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
  return block('hidden_lens', stage, el('p', 'hint', t('hidden_lens_hint')));
}
function ipParts(result) {
  const d = result.details, main = [];
  if (d.ports && d.ports.length) {
    const chips = el('div', 'chips');
    d.ports.forEach(p => { const c = el('div', 'xchip'); c.appendChild(el('code', null, String(p))); chips.appendChild(c); });
    main.push(block('ip_ports', chips, el('p', 'hint', t('ip_ports_hint'))));
  }
  if (d.vulns && d.vulns.length) {
    const chips = el('div', 'chips');
    d.vulns.slice(0, 30).forEach(v => { const a = el('a', 'xchip'); a.href = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(v); a.target = '_blank'; a.rel = 'noopener noreferrer'; a.appendChild(el('code', null, v)); chips.appendChild(a); });
    main.push(block('ip_cves', chips));
  }
  const rail = [block('ip_network', facts([['d_ip', d.ip, { ind: true }], ['d_resolved_from', d.resolved_from, { ind: true }], ['d_location', [d.city, d.country].filter(Boolean).join(', ')],
    ['d_isp', d.isp], ['d_asn', d.asn], ['d_network', d.network_name], ['d_hostnames', (d.hostnames || []).slice(0, 5).join(', ')]]))];
  return { main, rail };
}

/* ---------- 5. AI ---------- */
/* One ask bar: ready questions that fit the result, a free question box, and the answers under it. "Explain
   this result" uses the explanation endpoint (which falls back to a template); everything else is a chat. */
function questions(result) {
  const tone = TONE[result.verdict], d = result.details || {}, q = ['ask_q_explain'];
  if (result.kind === 'url' || (result.kind === 'qr' && d.destination)) {
    if (tone === 'bad') q.push('ask_q_typed', 'ask_q_report');
    else { q.push('ask_q_login'); if (d.site_security && d.site_security.grade) q.push('ask_q_grade'); q.push('ask_q_next'); }
  } else if (result.kind === 'qr') q.push('ask_q_qr');
  else if (result.kind === 'file') q.push(tone === 'bad' ? 'ask_q_opened' : 'ask_q_file', 'ask_q_next');
  else if (result.kind === 'ip') { q.push('ask_q_ip'); if ((d.ports || []).length) q.push('ask_q_ports'); }
  else if (result.kind === 'hidden') q.push('ask_q_hidden');
  return q.map(k => [k, t(k, { g: d.site_security && d.site_security.grade })]);
}
function askBar(result) {
  const box = el('section', 'ask');
  box.appendChild(el('h3', null, t('ai_ask')));
  const form = el('form', 'ask-box'), input = el('input');
  input.maxLength = 500; input.placeholder = t('ask_placeholder'); input.setAttribute('aria-label', t('ask_placeholder'));
  const send = el('button', 'btn btn-primary btn-sm', t('ask_send')); send.type = 'submit';
  form.append(input, send);
  const chips = el('div', 'ask-chips'), thread = el('div', 'ask-thread');
  thread.setAttribute('aria-live', 'polite');
  box.append(form, chips, thread);
  let history = [], busy = false, explained = false;
  const ask = async (q, explain) => {
    if (busy) return; busy = true; send.disabled = true; send.classList.add('busy');
    const turn = el('div', 'ask-turn'), body = el('div', 'ask-a');
    const ans = el('p', 'ask-text'), note = el('small');
    body.append(ans, note); ans.appendChild(el('span', 'ask-wait'));
    turn.append(el('p', 'ask-q', q), el('span', 'ask-mark'), body);
    thread.appendChild(turn);
    try {
      if (explain) {
        explained = true;
        const r = await API.post('/api/ai/explain', { public_id: result.public_id, lang: C.lang });
        ans.textContent = r.text; note.textContent = t(r.source === 'ai' ? 'ask_ai_note' : 'ai_source_template');
      } else {
        const r = await API.post('/api/ai/chat', { question: q, history: history.slice(-10), lang: C.lang, page: document.body.dataset.page, public_id: result.public_id });
        if (r.source === 'ai') { ans.textContent = r.text; note.textContent = t('ask_ai_note'); history.push({ role: 'user', text: q }, { role: 'model', text: r.text }); }
        else { ans.textContent = t('ai_unavailable'); turn.classList.add('note'); }
      }
    } catch (err) { ans.textContent = C.errorText(err); turn.classList.add('note'); }
    busy = false; send.disabled = false; send.classList.remove('busy');
  };
  questions(result).forEach(([key, text]) => {
    const b = el('button', 'chip-q', text); b.type = 'button';
    b.onclick = () => { if (busy) return; b.remove(); ask(text, key === 'ask_q_explain'); };
    chips.appendChild(b);
  });
  form.addEventListener('submit', e => { e.preventDefault(); const q = input.value.trim(); if (!q || busy) return; input.value = ''; ask(q, false); });
  box.explain = () => { if (explained) return; const b = chips.querySelector('.chip-q'); if (b) b.click(); };
  return box;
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
C.renderResult = async (result, mount, opts = {}) => {
  mount.innerHTML = '';
  mount.classList.add('result');
  const card = verdictCard(result);
  mount.appendChild(card);
  cinema(card, result.verdict);
  const d = result.details || {};
  const parts = result.kind === 'url' ? linkParts(d, result.verdict) : result.kind === 'qr' ? qrParts(result, opts) : result.kind === 'file' ? fileParts(result, opts, mount)
    : result.kind === 'hidden' ? hiddenParts(result, opts) : result.kind === 'ip' ? ipParts(result) : { main: [], rail: [] };
  let main = parts.main.filter(Boolean), rail = parts.rail.filter(Boolean);
  rail.forEach(fold);
  if (!main.length) { main = rail; rail = []; }
  if (main.length) {
    const report = el('div', 'report' + (rail.length ? '' : ' solo'));
    const left = el('div', 'report-main'); main.forEach(p => left.appendChild(p)); report.appendChild(left);
    if (rail.length) { const right = el('aside', 'report-rail'); rail.forEach(p => right.appendChild(p)); report.appendChild(right); }
    mount.appendChild(report);
  }
  if (result.public_id) {
    const ask = askBar(result);
    mount.appendChild(ask);
    C.setContextAction({ labelKey: 'ctx_explain', onClick: () => { ask.scrollIntoView({ behavior: C.reduce ? 'auto' : 'smooth', block: 'center' }); ask.explain(); } });
    C.remember(result);
  }
  C.emit('result', result);
};

/* Scanning placeholder: the timeline appears at once so the wait is visible. */
C.showScanning = (mount, labels) => {
  mount.innerHTML = '';
  C.emit('scan:start');
  const ul = el('ol', 'timeline');
  (labels || ['scanning']).forEach((k, i) => ul.appendChild(el('li', i === 0 ? 'run' : null, label('chk_', k))));
  mount.appendChild(ul);
  C.mood('scan');
};
C.showError = (mount, err) => {
  mount.innerHTML = '';
  C.emit('scan:error');
  const box = el('div', 'empty');
  box.appendChild(el('p', 'msg-error', C.errorText(err)));
  mount.appendChild(box);
  C.mood('idle');
};
})();
