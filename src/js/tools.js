/* Chawder page controllers: scanner tools, reports, cases and activity. */
(function () {
'use strict';
const C = window.Chawder, S = window.Scan;
const { $, $$, esc, t, db, save } = C;
const page = document.body.dataset.page;

/* ---------- verdict presentation ---------- */
const TONE = { clear: 'ok', suspicious: 'warn', phishing: 'bad', malware_url: 'bad', malware_file: 'bad', unknown: 'neutral', incomplete: 'neutral' };
const TONE_COLOR = { ok: 'var(--mint)', warn: 'var(--amber)', bad: 'var(--coral)', neutral: 'var(--mute)' };
const tone = v => TONE[v] || 'neutral';
const badge = v => `<span class="badge tone-${tone(v)}">${esc(t('v_' + v))}</span>`;
const LEVEL_ORDER = { bad: 0, warn: 1, ok: 2, info: 3 };

function store(r) {
  const scan = { id: ++db.seq, ts: Date.now(), ms: r.ms, type: r.type, verdict: r.verdict, score: r.score, target: String(r.target).slice(0, 500),
    findings: r.findings, details: r.details, pivots: r.pivots || [], hosts: r.hosts || [], links: r.links || [], regions: r.regions, hotspots: r.hotspots };
  db.scans.unshift(scan);
  if (db.scans.length > 300) db.scans.length = 300;
  save(); C.emit('db');
  return scan;
}

function findingList(list) {
  return '<ul class="sig">' + list.slice().sort((a, b) => LEVEL_ORDER[a.level] - LEVEL_ORDER[b.level]).map(f =>
    `<li class="${f.level}"><span class="si" aria-hidden="true"></span><div><b>${esc(t('f_' + f.code))}</b>${f.detail ? `<small dir="auto">${esc(f.detail)}</small>` : ''}</div></li>`).join('') + '</ul>';
}

function renderReport(scan, box, opts = {}) {
  const tn = tone(scan.verdict);
  const intel = scan.findings.filter(f => f.group === 'intel'), heur = scan.findings.filter(f => f.group !== 'intel');
  const sec = (title, list) => list.length ? `<section class="rep-sec"><h3>${esc(t(title))}<span class="n">${list.length}</span></h3>${findingList(list)}</section>` : '';
  let preview = '';
  if (opts.image) {
    const poly = (scan.regions || []).map(p => `<polygon points="${p.map(q => q.join(',')).join(' ')}"/>`).join('');
    const hs = (scan.hotspots || []).map(h => `<a class="hotspot" href="/link?url=${encodeURIComponent(h.url)}" title="${esc(h.url)}" style="left:${h.box[0] * 100}%;top:${h.box[1] * 100}%;width:${h.box[2] * 100}%;height:${h.box[3] * 100}%"></a>`).join('');
    preview = `<div class="rep-preview"><img src="${opts.image}" alt="">${poly ? `<svg viewBox="0 0 1 1" preserveAspectRatio="none">${poly}</svg>` : ''}${hs}</div>`;
  }
  const links = (scan.links || []).length ? `<section class="rep-sec"><h3>${esc(t('sec_links'))}<span class="n">${scan.links.length}</span></h3><div class="recent-list">${scan.links.map(l =>
    `<a class="rec" href="/link?url=${encodeURIComponent(l.target)}"><i class="ic ic-link"></i><span class="t" dir="ltr">${esc(l.target)}</span>${badge(l.verdict)}<span class="score tone-${tone(l.verdict)}">${l.score}</span></a>`).join('')}</div></section>` : '';
  const kv = (scan.details || []).length ? `<details class="more"${opts.open ? ' open' : ''}><summary>${esc(t('sec_details'))}</summary><table class="kv"><tbody>${scan.details.map(([k, v]) =>
    `<tr><th>${esc(t(k))}</th><td dir="auto">${esc(v).replace(/\n/g, '<br>')}</td></tr>`).join('')}</tbody></table></details>` : '';
  const ocr = opts.ocrText ? `<details class="more"><summary>${esc(t('sec_ocr'))}</summary><pre dir="auto">${esc(opts.ocrText.trim())}</pre></details>` : '';
  const cases = db.cases.map(c => `<option value="${c.id}"${db.open === c.id ? ' selected' : ''}>${esc(c.title)}</option>`).join('');
  box.innerHTML = `<article class="rep" data-id="${scan.id}">
    <div class="rep-head">
      <div class="ring" style="--v:${scan.score};--c:${TONE_COLOR[tn]}"><b>${scan.score}</b><small>${esc(t('risk_score'))}</small></div>
      <div style="min-width:0">${badge(scan.verdict)}<div class="rep-target" dir="ltr">${esc(scan.target)}</div>
        <div class="rep-meta">${esc(t(scan.type))} · ${esc(C.fmtDate(scan.ts))}${scan.ms ? ' · ' + (scan.ms / 1000).toFixed(1) + 's' : ''}</div></div>
      <div class="rep-actions">
        <button class="btn ghost sm" data-act="copy" type="button">${esc(t('copy_summary'))}</button>
        <button class="btn ghost sm" data-act="json" type="button">${esc(t('export_json'))}</button>
      </div>
    </div>
    <div class="rep-sum tone-${tn}"><p>${esc(t('sum_' + scan.verdict))}</p></div>
    ${preview}${sec('sec_intel', intel)}${sec('sec_analysis', heur)}${links}${kv}${ocr}
    ${opts.compact ? '' : `<div class="rep-foot">
      <select aria-label="${esc(t('nav_cases'))}" data-case><option value="new">${esc(t('new_case'))}</option>${cases}</select>
      <button class="btn sm" data-act="case" type="button">${esc(t('add_to_case'))}</button>
    </div>`}
  </article>`;
  const art = box.firstElementChild;
  art.addEventListener('click', e => {
    const b = e.target.closest('[data-act]'); if (!b) return;
    if (b.dataset.act === 'copy') C.copy(summaryText(scan));
    if (b.dataset.act === 'json') C.download(`chawder-${scan.type}-${scan.id}.json`, JSON.stringify(exportScan(scan), null, 2));
    if (b.dataset.act === 'case') addToCase(scan, art.querySelector('[data-case]').value);
  });
  C.emit('report', art);
  return art;
}
const exportScan = s => ({ tool: 'Chawder', id: s.id, type: s.type, checkedAt: new Date(s.ts).toISOString(), target: s.target, verdict: s.verdict, riskScore: s.score,
  findings: s.findings.map(f => ({ level: f.level, code: f.code, title: t('f_' + f.code), detail: f.detail })), details: Object.fromEntries((s.details || []).map(([k, v]) => [k.replace(/^d_/, ''), v])), links: s.links });
const summaryText = s => [`${t('v_' + s.verdict)} · ${t('risk_score')} ${s.score}/100`, s.target, t('sum_' + s.verdict), '',
  ...s.findings.slice().sort((a, b) => LEVEL_ORDER[a.level] - LEVEL_ORDER[b.level]).filter(f => f.level !== 'info').map(f => `• ${t('f_' + f.code)}${f.detail ? ' — ' + f.detail : ''}`),
  '', `Chawder · ${new Date(s.ts).toISOString()}`].join('\n');

function addToCase(scan, val) {
  let c;
  if (val === 'new') {
    c = { id: 'c' + Date.now().toString(36), title: t('case_default', { n: db.cases.length + 1 }), created: Date.now(), scanIds: [], states: {} };
    db.cases.unshift(c);
  } else c = db.cases.find(x => x.id === val);
  if (!c) return;
  if (!c.scanIds.includes(scan.id)) c.scanIds.push(scan.id);
  db.open = c.id; save(); C.emit('db');
  C.toast(t('added_to', { name: c.title }));
}

/* ---------- live progress ---------- */
const STEPS = {
  link: ['st_parse', 'st_reputation', 'st_verdict'],
  email: ['st_headers', 'st_sender', 'st_links', 'st_verdict'],
  qr: ['st_decode', 'st_links', 'st_verdict'],
  screenshot: ['st_ocr', 'st_links', 'st_verdict'],
  file: ['st_static', 'st_hash', 'st_verdict']
};
function progress(box, type) {
  const keys = STEPS[type];
  box.innerHTML = `<div class="rep"><div class="rep-head"><div class="ring" style="--v:0"><b>…</b></div><div><div class="rep-target">${esc(t('scanning'))}</div></div></div>
    <ol class="steps-live">${keys.map(k => `<li data-k="${k}">${esc(t(k))}<span class="pct"></span></li>`).join('')}</ol>
    <div class="skeleton"><i style="width:92%"></i><i style="width:76%"></i><i style="width:84%"></i></div></div>`;
  const lis = $$('li', box);
  const set = i => lis.forEach((li, j) => { li.className = j < i ? 'done' : j === i ? 'run' : ''; });
  set(0);
  return { set, pct: p => { const s = $('li.run .pct', box); if (s) s.textContent = ' ' + Math.round(p * 100) + '%'; } };
}

/* ---------- recent list ---------- */
function recentRow(s) {
  return `<button class="rec" type="button" data-id="${s.id}"><i class="ic ic-${s.type}"></i><span class="t" dir="ltr">${esc(s.target)}</span>${badge(s.verdict)}<time datetime="${new Date(s.ts).toISOString()}">${esc(C.ago(s.ts))}</time></button>`;
}
function renderRecent(type) {
  const box = $('#recent'); if (!box) return;
  const list = db.scans.filter(s => s.type === type).slice(0, 5);
  box.innerHTML = list.length ? list.map(recentRow).join('') : `<p class="empty">${esc(t('no_recent'))}</p>`;
}

/* ---------- examples ---------- */
const PHISH_EMAIL = `From: "PayPal Security" <service@paypal-account-security.top>
Reply-To: resolution-center@mailbox-secure.xyz
To: you@example.com
Subject: Your account has been limited
Date: Mon, 30 Nov 2026 08:12:44 +0000
Authentication-Results: mx.example.com; spf=softfail smtp.mailfrom=paypal-account-security.top; dkim=none; dmarc=fail header.from=paypal-account-security.top
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>Dear customer,</p>
<p>We noticed unusual activity on your account. Your account has been limited until you confirm your identity.</p>
<p>Please verify your information within 24 hours or your account will be closed.</p>
<p><a href="http://paypal-account-security.top/signin/verify.php">https://www.paypal.com/myaccount</a></p>`;
const SAFE_EMAIL = `From: GitHub <noreply@github.com>
To: you@example.com
Subject: [GitHub] A new SSH key was added to your account
Date: Tue, 1 Dec 2026 10:02:11 +0000
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=github.com; dkim=pass header.d=github.com; dmarc=pass header.from=github.com
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hey there,

A new public key was added to your account. If you added this key, you can ignore this message.

Review your keys: https://github.com/settings/keys

Thanks,
The GitHub Team`;
const qrImage = text => { const q = qrcode(0, 'M'); q.addData(text); q.make(); return q.createDataURL(10, 24); };
function smsImage() {
  const c = document.createElement('canvas'); c.width = 1080; c.height = 720; const g = c.getContext('2d');
  g.fillStyle = '#ffffff'; g.fillRect(0, 0, c.width, c.height);
  g.fillStyle = '#e9e9eb'; g.beginPath(); g.roundRect(60, 120, 900, 420, 40); g.fill();
  g.fillStyle = '#6b6b70'; g.font = '30px Arial, sans-serif'; g.fillText('+44 7700 900461 · Text Message · Today 09:41', 60, 80);
  g.fillStyle = '#111111'; g.font = '40px Arial, sans-serif';
  ['DHL: Your parcel is on hold due to an', 'unpaid customs fee of 1.99 GBP.', 'Pay immediately to avoid return:', 'http://dhl-redelivery-fee.top/pay', 'Final notice.'].forEach((l, i) => g.fillText(l, 100, 200 + i * 66));
  return c.toDataURL('image/png');
}
const FILE_EXAMPLES = {
  eicar: () => new File([S.EICAR], 'eicar-test.com', { type: 'application/octet-stream' }),
  double: () => { const b = new Uint8Array(4096); b.set([0x4d, 0x5a, 0x90, 0, 3, 0, 0, 0, 4]); b.set(new TextEncoder().encode('This program cannot be run in DOS mode.'), 78); return new File([b], 'Invoice_2026-11.pdf.exe', { type: 'application/octet-stream' }); },
  pdf: () => new File(['%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert\\("Update required"\\)) >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF'], 'shipping-label.pdf', { type: 'application/pdf' }),
  text: () => new File(['Meeting notes\n- budget review on Friday\n- send slides to the team\n'], 'notes.txt', { type: 'text/plain' })
};
const EXAMPLES = {
  link: [['youtube.com', 'youtube.com'], ['github.com/settings', 'github.com/settings'], ['http://paypal-account-security.top/signin/verify.php', 'paypal-account-security.top'], ['https://bit.ly/3xYzAbc', 'bit.ly/3xYzAbc'], ['http://192.168.4.20/login', '192.168.4.20/login']],
  email: [['ex_phish_email', PHISH_EMAIL], ['ex_safe_email', SAFE_EMAIL]],
  qr: [['ex_qr_url', () => qrImage('https://www.wikipedia.org/')], ['ex_qr_phish', () => qrImage('http://login-microsoft-verify.click/auth?session=8812')], ['ex_qr_wifi', () => qrImage('WIFI:T:WPA;S:Cafe Guest;P:espresso2026;;')]],
  screenshot: [['ex_sms', smsImage]],
  file: [['ex_eicar', 'eicar'], ['ex_double', 'double'], ['ex_pdf', 'pdf'], ['ex_text', 'text']]
};

/* ---------- tool pages ---------- */
function toolPage(type) {
  const form = $('#scanForm'), report = $('#report'), btn = $('#scanBtn');
  const input = $('#linkInput') || $('#emailInput'), fileInput = $('#fileInput'), chip = $('#fileChip'), drop = $('#drop');
  let file = null, busy = false;

  const setFile = f => {
    file = f;
    if (!chip) return;
    chip.hidden = !f;
    if (f) {
      chip.innerHTML = `<i class="ic ic-${type === 'email' ? 'email' : type === 'file' ? 'file' : 'qr'}"></i><b>${esc(f.name)}</b><small>${C.fmtBytes(f.size)}</small><button type="button" class="mini" aria-label="${esc(t('remove'))}">×</button>`;
      chip.querySelector('button').onclick = () => { setFile(null); if (fileInput) fileInput.value = ''; };
    }
  };
  if (fileInput) fileInput.addEventListener('change', () => fileInput.files[0] && accept(fileInput.files[0]));
  if (drop) {
    ['dragenter', 'dragover'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
    ['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
    drop.addEventListener('drop', e => { const f = e.dataTransfer.files[0]; if (f) accept(f); });
  }
  document.addEventListener('paste', e => {
    if (type === 'link' || (type === 'email' && document.activeElement === input)) return;
    const f = [...(e.clipboardData?.files || [])][0]; if (f) { e.preventDefault(); accept(f); }
  });
  async function accept(f) {
    if (type === 'email') { input.value = await f.text(); setFile(f); return; }
    if ((type === 'qr' || type === 'screenshot') && !/^image\//.test(f.type)) { C.toast(t('need_image')); return; }
    setFile(f); run();
  }

  async function run() {
    if (busy) return;
    const started = performance.now();
    let r, image = null, ocrText = '';
    if (type === 'link' && !input.value.trim()) { input.focus(); C.toast(t('need_link')); return; }
    if (type === 'email' && !input.value.trim()) { input.focus(); C.toast(t('need_email')); return; }
    if (['qr', 'screenshot', 'file'].includes(type) && !file) { (fileInput || form).click?.(); return; }
    busy = true; btn.disabled = true; form.classList.add('busy');
    const p = progress(report, type);
    try {
      if (type === 'link') { p.set(1); r = await S.scanLink(input.value); }
      else if (type === 'email') r = await S.scanEmail(input.value, i => p.set(i));
      else if (type === 'file') { const bytes = new Uint8Array(await file.arrayBuffer()); r = await S.scanFile(file.name, bytes, i => p.set(i)); }
      else {
        image = URL.createObjectURL(file);
        const img = await new Promise((ok, bad) => { const im = new Image(); im.onload = () => ok(im); im.onerror = bad; im.src = image; });
        r = await S.scanImage(img, type === 'screenshot', pc => p.pct(pc), file.name);
        if (type === 'qr' || r.links.length) p.set(1);
        ocrText = r.ocrText;
      }
      p.set(STEPS[type].length - 1);
      r.ms = Math.round(performance.now() - started);
      const scan = store(r);
      renderReport(scan, report, { image, ocrText });
      renderRecent(type);
      if (window.innerWidth < 1020) report.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (err) {
      console.error(err);
      report.innerHTML = `<div class="report-empty"><h2>${esc(t('scan_failed'))}</h2><p>${esc(t('scan_failed_body'))}</p></div>`;
    } finally { busy = false; btn.disabled = false; form.classList.remove('busy'); }
  }
  form.addEventListener('submit', e => { e.preventDefault(); run(); });
  if (type === 'email') input.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) run(); });

  // examples
  const ex = $('#examples');
  const drawExamples = () => {
    ex.innerHTML = EXAMPLES[type].map(([label], i) => `<button type="button" class="chip-btn${type === 'link' ? '' : ' txt'}" data-i="${i}" dir="${type === 'link' ? 'ltr' : 'auto'}">${esc(type === 'link' ? EXAMPLES.link[i][1] : t(label))}</button>`).join('');
  };
  drawExamples(); C.on('lang', drawExamples);
  ex.addEventListener('click', async e => {
    const b = e.target.closest('[data-i]'); if (!b) return;
    const [label, val] = EXAMPLES[type][+b.dataset.i];
    if (type === 'link') { input.value = label; run(); }
    else if (type === 'email') { input.value = val; setFile(null); run(); }
    else if (type === 'file') { setFile(FILE_EXAMPLES[val]()); run(); }
    else { const blob = await (await fetch(val())).blob(); setFile(new File([blob], t(label) + '.png', { type: blob.type || 'image/png' })); run(); }
  });

  // QR camera
  if (type === 'qr') qrCamera(f => { setFile(f); run(); });

  // deep links: /link?url=…
  const q = new URLSearchParams(location.search).get('url');
  if (type === 'link' && q) { input.value = q; C.ready.then(run); }

  // recent
  const recent = $('#recent');
  C.ready.then(() => renderRecent(type));
  C.on('lang', () => renderRecent(type));
  C.on('db', () => renderRecent(type));
  recent && recent.addEventListener('click', e => {
    const b = e.target.closest('[data-id]'); if (!b) return;
    const s = db.scans.find(x => x.id === +b.dataset.id); if (s) { renderReport(s, report, {}); report.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  });
}

function qrCamera(onFrame) {
  const btn = $('#camBtn'), box = $('#camBox'), video = $('#camVideo'), msg = $('#camMsg');
  let stream = null, raf = 0;
  const canvas = document.createElement('canvas'), g = canvas.getContext('2d', { willReadFrequently: true });
  const label = () => btn.querySelector('span').textContent = t(stream ? 'camera_stop' : 'camera');
  const stop = () => { cancelAnimationFrame(raf); if (stream) stream.getTracks().forEach(tr => tr.stop()); stream = null; box.hidden = true; label(); document.body.classList.remove('cam-on'); };
  const tick = () => {
    if (!stream) return;
    if (video.readyState >= 2 && video.videoWidth) {
      canvas.width = video.videoWidth; canvas.height = video.videoHeight; g.drawImage(video, 0, 0);
      const d = g.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(d.data, d.width, d.height, { inversionAttempts: 'dontInvert' });
      if (code && code.data) {
        canvas.toBlob(b => { stop(); msg.textContent = ''; onFrame(new File([b], 'camera.png', { type: 'image/png' })); }, 'image/png');
        return;
      }
    }
    raf = requestAnimationFrame(tick);
  };
  btn.addEventListener('click', async () => {
    if (stream) return stop();
    msg.dataset.kind = ''; msg.textContent = t('cam_starting');
    try {
      stream = await C.openCamera({ facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } });
      video.srcObject = stream; box.hidden = false; await video.play(); label();
      document.body.classList.add('cam-on');
      msg.textContent = t('cam_point_qr'); tick();
    } catch (e) { stop(); msg.dataset.kind = 'bad'; msg.textContent = t(e.key || 'cam_failed'); }
  });
  C.on('lang', label);
  window.addEventListener('pagehide', stop);
}

/* ---------- cases ---------- */
function casesPage() {
  const list = $('#caseList'), view = $('#caseView');
  const scansOf = c => c.scanIds.map(id => db.scans.find(s => s.id === id)).filter(Boolean).sort((a, b) => a.ts - b.ts);
  const sevOf = c => { const sc = scansOf(c); return S.severity(sc, S.correlate(sc, c.states)); };
  const qid = new URLSearchParams(location.search).get('id');
  if (qid && db.cases.some(c => c.id === qid)) db.open = qid;

  function drawList() {
    list.innerHTML = db.cases.length ? db.cases.map(c => {
      const sv = sevOf(c);
      return `<li><button type="button" data-id="${c.id}" class="${db.open === c.id ? 'on' : ''}"><span>${esc(c.title)}<small style="display:block;color:var(--mute);font-size:12.5px">${t('n_scans', { n: c.scanIds.length })}</small></span><span class="sev sev-${sv}">${esc(t('sev_' + sv))}</span></button></li>`;
    }).join('') : `<li class="empty" style="padding:12px">${esc(t('no_cases'))}</li>`;
  }
  function drawView() {
    const c = db.cases.find(x => x.id === db.open) || db.cases[0];
    if (!c) { view.innerHTML = `<div class="report-empty"><i class="ic ic-cases lg"></i><h2>${esc(t('cases_empty_t'))}</h2><p>${esc(t('cases_empty'))}</p><a class="btn primary" href="/link">${esc(t('start_scanning'))}</a></div>`; return; }
    db.open = c.id;
    const sc = scansOf(c), links = S.correlate(sc, c.states), sv = S.severity(sc, links), idx = ['low', 'medium', 'high', 'critical'].indexOf(sv);
    view.innerHTML = `<div class="sec-head row"><h2>${esc(c.title)}</h2><div class="rep-actions">
        <button class="btn ghost sm" data-act="rename" type="button">${esc(t('rename'))}</button>
        <button class="btn ghost sm" data-act="export" type="button">${esc(t('export_json'))}</button>
        <button class="btn danger sm" data-act="delete" type="button">${esc(t('delete'))}</button></div></div>
      <p class="rep-meta">${esc(t('created'))} ${esc(C.fmtDate(c.created))} · ${esc(t('n_scans', { n: sc.length }))}</p>
      <div class="meter" aria-label="${esc(t('severity'))}: ${esc(t('sev_' + sv))}">${[0, 1, 2, 3].map(i => `<i class="${i <= idx ? 'on' : ''}"></i>`).join('')}</div>
      <div class="meter-labels">${['low', 'medium', 'high', 'critical'].map(k => `<span>${esc(t('sev_' + k))}</span>`).join('')}</div>
      ${sc.length > 1 ? `<label class="replay"><span>${esc(t('timeline'))}</span><input type="range" min="1" max="${sc.length}" value="${sc.length}" id="replay"><b id="replayN">${sc.length}/${sc.length}</b></label>` : ''}
      <h3 class="rep-sec-t">${esc(t('case_scans'))}</h3>
      ${sc.length ? `<ul class="case-scans">${sc.map((s, i) => `<li data-i="${i}"><span class="t">${esc(t(s.type))}</span><span class="l" dir="ltr">${esc(s.target)}</span>${badge(s.verdict)}<button class="mini" data-act="remove" data-id="${s.id}" type="button" aria-label="${esc(t('remove'))}">×</button></li>`).join('')}</ul>`
        : `<p class="empty">${esc(t('case_no_scans'))}</p>`}
      <h3 class="rep-sec-t">${esc(t('shared_evidence'))}</h3>
      ${links.length ? `<ul class="links">${links.map(l => `<li data-state="${l.state}"><div><b>${esc(t('pv_' + l.kind))}</b><small dir="ltr">${esc(l.value)} · ${esc(t('n_scans', { n: l.ids.length }))}</small></div>
          <div style="display:flex;gap:6px"><button class="mini${l.state === 'confirmed' ? ' on' : ''}" data-act="confirm" data-k="${esc(l.key)}" type="button">${esc(t('confirm'))}</button><button class="mini" data-act="dismiss" data-k="${esc(l.key)}" type="button">${esc(t(l.state === 'dismissed' ? 'restore' : 'dismiss'))}</button></div></li>`).join('')}</ul>`
        : `<p class="empty">${esc(t('no_links'))}</p>`}`;
    const r = $('#replay', view);
    r && r.addEventListener('input', () => {
      const n = +r.value; $('#replayN', view).textContent = n + '/' + sc.length;
      $$('.case-scans li', view).forEach(li => li.classList.toggle('future', +li.dataset.i >= n));
      const part = sc.slice(0, n), s2 = S.severity(part, S.correlate(part, c.states)), j = ['low', 'medium', 'high', 'critical'].indexOf(s2);
      $$('.meter i', view).forEach((m, i) => m.classList.toggle('on', i <= j));
    });
  }
  const draw = () => { drawList(); drawView(); save(); };
  $('#caseForm').addEventListener('submit', e => {
    e.preventDefault(); const inp = $('#caseTitle');
    const c = { id: 'c' + Date.now().toString(36), title: inp.value.trim() || t('case_default', { n: db.cases.length + 1 }), created: Date.now(), scanIds: [], states: {} };
    db.cases.unshift(c); db.open = c.id; inp.value = ''; draw();
  });
  list.addEventListener('click', e => { const b = e.target.closest('[data-id]'); if (b) { db.open = b.dataset.id; draw(); } });
  view.addEventListener('click', e => {
    const b = e.target.closest('[data-act]'); if (!b) return;
    const c = db.cases.find(x => x.id === db.open); if (!c) return;
    const a = b.dataset.act;
    if (a === 'delete') { if (!confirm(t('confirm_delete_case'))) return; db.cases = db.cases.filter(x => x !== c); db.open = db.cases[0] ? db.cases[0].id : null; }
    if (a === 'rename') { const n = prompt(t('rename'), c.title); if (n && n.trim()) c.title = n.trim(); }
    if (a === 'remove') c.scanIds = c.scanIds.filter(id => id !== +b.dataset.id);
    if (a === 'confirm') c.states[b.dataset.k] = c.states[b.dataset.k] === 'confirmed' ? 'suggested' : 'confirmed';
    if (a === 'dismiss') c.states[b.dataset.k] = c.states[b.dataset.k] === 'dismissed' ? 'suggested' : 'dismissed';
    if (a === 'export') { const sc = scansOf(c); C.download(`chawder-case-${c.id}.json`, JSON.stringify({ tool: 'Chawder', case: c.title, created: new Date(c.created).toISOString(), severity: sevOf(c), scans: sc.map(exportScan), sharedEvidence: S.correlate(sc, c.states) }, null, 2)); return; }
    draw();
  });
  C.ready.then(draw); C.on('lang', draw); C.on('db', draw);
}

/* ---------- activity ---------- */
function activityPage() {
  const body = $('#actBody'), sheet = $('#scanSheet');
  let filter = '', q = '';
  function draw() {
    const rows = db.scans.filter(s => (!filter || s.type === filter) && (!q || (s.target + ' ' + t('v_' + s.verdict)).toLowerCase().includes(q)));
    body.innerHTML = rows.length ? rows.map(s => `<tr data-id="${s.id}" tabindex="0"><td><time>${esc(C.fmtDate(s.ts))}</time></td><td>${esc(t(s.type))}</td><td class="tgt" dir="ltr">${esc(s.target)}</td><td>${badge(s.verdict)}</td><td class="score tone-${tone(s.verdict)}">${s.score}</td></tr>`).join('')
      : `<tr><td colspan="5" class="empty" style="text-align:center;padding:40px">${esc(t(db.scans.length ? 'no_match' : 'no_history'))}</td></tr>`;
  }
  $('#actFilter').addEventListener('click', e => {
    const b = e.target.closest('[data-f]'); if (!b) return;
    filter = b.dataset.f; $$('#actFilter button').forEach(x => x.setAttribute('aria-selected', String(x === b))); draw();
  });
  $('#actSearch').addEventListener('input', e => { q = e.target.value.trim().toLowerCase(); draw(); });
  $('#histClear').addEventListener('click', () => {
    if (!db.scans.length || !confirm(t('confirm_clear'))) return;
    db.scans = []; db.cases.forEach(c => { c.scanIds = []; c.states = {}; }); save(); draw();
  });
  const open = id => { const s = db.scans.find(x => x.id === id); if (!s) return; renderReport(s, $('#sheetBody'), { compact: false }); sheet.showModal(); };
  body.addEventListener('click', e => { const tr = e.target.closest('tr[data-id]'); if (tr) open(+tr.dataset.id); });
  body.addEventListener('keydown', e => { const tr = e.target.closest('tr[data-id]'); if (tr && e.key === 'Enter') open(+tr.dataset.id); });
  $('.sheet-x', sheet).addEventListener('click', () => sheet.close());
  sheet.addEventListener('click', e => { if (e.target === sheet) sheet.close(); });
  C.ready.then(draw); C.on('lang', draw); C.on('db', draw);
}

if (['link', 'email', 'qr', 'file', 'screenshot'].includes(page)) toolPage(page);
else if (page === 'cases') casesPage();
else if (page === 'activity') activityPage();
window.ChawderReport = { renderReport, badge, tone };
})();
