/* Chawder face verification — face-api.js on TensorFlow.js, entirely in the browser.
   Detects every face, traces its outline from 68 landmarks and compares a 128-number
   face template with the registered people. Frames are never stored or uploaded. */
(function () {
'use strict';
const C = window.Chawder, { $, $$, esc, t } = C;
const LS_KEY = 'chawder.faces.v1', THR_KEY = 'chawder.face.thr';
const MINT = '#5ad19a', AMBER = '#f2b84b';

const state = { loaded: false, loading: null, stream: null, running: false, threshold: 0.5, staticPeople: [], localPeople: [], tracks: [], busy: false, photoTracks: null, deviceId: '' };

/* ---------- roster ---------- */
const readLocal = () => C.store.get(LS_KEY, []);
const writeLocal = () => C.store.set(LS_KEY, state.localPeople.map(p => ({ ...p, descriptors: p.descriptors.map(d => Array.from(d)) })));
const toVec = d => { const v = Float32Array.from(Array.isArray(d) ? d : Object.values(d || {})); return v.length === 128 ? v : null; };
const hydrate = list => (list || []).map(p => ({ ...p, descriptors: (p.descriptors || []).map(toVec).filter(Boolean) })).filter(p => p.descriptors.length);
const everyone = () => [...state.staticPeople.map(p => ({ ...p, source: 'static' })), ...state.localPeople.map(p => ({ ...p, source: 'local' }))];
function match(descriptor) {
  let best = null;
  for (const p of everyone()) for (const d of p.descriptors) {
    const dist = faceapi.euclideanDistance(descriptor, d);
    if (!best || dist < best.dist) best = { dist, person: p };
  }
  if (!best) return { dist: 1, person: null, score: 0 };
  return { dist: best.dist, person: best.dist < state.threshold ? best.person : null, score: Math.max(0, 1 - best.dist) };
}

/* ---------- status ---------- */
function setStatus(key, kind) { const el = $('#faceStatus'); el.textContent = t(key); el.dataset.kind = kind || ''; el.dataset.key = key; }
function camMsg(key, kind) { const m = $('#camMsg'); m.textContent = key ? t(key) : ''; m.dataset.kind = kind || ''; m.dataset.key = key || ''; }

/* ---------- models ---------- */
async function load() {
  if (state.loaded) return true;
  if (state.loading) return state.loading;
  state.loading = (async () => {
    setStatus('face_load', 'busy');
    try {
      try { await faceapi.tf.setBackend('webgl'); } catch (e) { await faceapi.tf.setBackend('cpu'); }
      await faceapi.tf.ready();
      await Promise.all([
        faceapi.nets.tinyFaceDetector.loadFromUri('/models'),
        faceapi.nets.faceLandmark68Net.loadFromUri('/models'),
        faceapi.nets.faceRecognitionNet.loadFromUri('/models'),
        faceapi.nets.ssdMobilenetv1.loadFromUri('/models')
      ]);
      await loadRoster();
      state.loaded = true;
      setStatus('face_engine_ready', 'ok');
      if ($('#faceStage').dataset.mode !== 'blocked') { $('#idleMsg').textContent = t('face_idle'); $('#idleMsg').dataset.i18n = 'face_idle'; }
      return true;
    } catch (e) {
      console.error(e); setStatus('face_unavailable', 'bad'); state.loading = null; return false;
    }
  })();
  return state.loading;
}
async function loadRoster() {
  try {
    const data = await (await fetch('/people/people.json', { cache: 'no-cache' })).json();
    if (data.threshold && C.store.get(THR_KEY, null) === null) setThreshold(data.threshold);
    const people = [];
    for (const p of data.people || []) {
      const descriptors = (p.descriptors || []).map(toVec).filter(Boolean);
      for (const src of p.photos || []) {
        try {
          const img = await faceapi.fetchImage(src.startsWith('/') || /^https?:/.test(src) ? src : '/people/' + src);
          const r = await faceapi.detectSingleFace(img, new faceapi.SsdMobilenetv1Options({ minConfidence: 0.5 })).withFaceLandmarks().withFaceDescriptor();
          if (r) descriptors.push(r.descriptor);
        } catch (e) { console.warn('Roster photo could not be read:', src); }
      }
      if (descriptors.length) people.push({ name: p.name, id: p.id || '', department: p.department || '', descriptors });
    }
    state.staticPeople = people;
  } catch (e) { state.staticPeople = []; }
  renderRoster();
}

/* ---------- camera ---------- */
async function listCameras() {
  try {
    const cams = (await navigator.mediaDevices.enumerateDevices()).filter(d => d.kind === 'videoinput');
    const sel = $('#camSelect');
    sel.hidden = cams.length < 2;
    sel.innerHTML = cams.map((d, i) => `<option value="${esc(d.deviceId)}">${esc(d.label || t('camera') + ' ' + (i + 1))}</option>`).join('');
    const cur = state.stream && state.stream.getVideoTracks()[0]?.getSettings().deviceId;
    if (cur) sel.value = cur;
  } catch (e) { /* enumerate not available */ }
}
async function startCamera() {
  const btn = $('#faceStart');
  btn.disabled = true; btn.classList.add('busy');
  camMsg('cam_starting');
  try {
    if (!(await load())) { camMsg('face_unavailable', 'bad'); return; }
    stopPhoto();
    const constraints = state.deviceId ? { deviceId: { exact: state.deviceId }, width: { ideal: 1280 }, height: { ideal: 720 } } : { facingMode: 'user', width: { ideal: 1280 }, height: { ideal: 720 } };
    try { state.stream = await C.openCamera(constraints); }
    catch (e) { return cameraBlocked(e.key || 'cam_failed'); }
    const video = $('#faceVideo');
    video.srcObject = state.stream;
    await video.play().catch(() => {});
    state.running = true;
    document.body.classList.add('cam-on');
    $('#faceStage').dataset.mode = 'live';
    $('#recChip').hidden = false;
    btn.hidden = true; $('#faceStop').hidden = false;
    $('#faceCheck').disabled = false; $('#enrolCamera').disabled = false;
    camMsg('');
    listCameras();
    detectLoop(); drawLoop();
  } finally { btn.disabled = false; btn.classList.remove('busy'); }
}
function cameraBlocked(key) {
  camMsg(key, 'bad');
  setStatus('face_camera_blocked', 'bad');
  $('#faceStage').dataset.mode = 'blocked';
  $('#idleMsg').textContent = t(key); $('#idleMsg').dataset.i18n = key;
  if (key === 'cam_embedded' || key === 'cam_insecure') $('#facePhotoBtn').classList.add('pulse');
}
function stopCamera() {
  state.running = false;
  if (state.stream) state.stream.getTracks().forEach(tr => tr.stop());
  state.stream = null; state.tracks = [];
  document.body.classList.remove('cam-on');
  const st = $('#faceStage'); if (st.dataset.mode === 'live') st.dataset.mode = 'idle';
  $('#recChip').hidden = true;
  $('#faceStart').hidden = false; $('#faceStop').hidden = true;
  $('#faceCheck').disabled = true; $('#enrolCamera').disabled = true;
  clearCanvas(); $('#faceCount').textContent = '0';
  if (state.loaded) setStatus('face_engine_ready', 'ok');
}
const tinyOpts = () => new faceapi.TinyFaceDetectorOptions({ inputSize: 416, scoreThreshold: 0.5 });

async function detectLoop() {
  const video = $('#faceVideo');
  while (state.running) {
    if (video.readyState >= 2 && !document.hidden) {
      try {
        const res = await faceapi.detectAllFaces(video, tinyOpts()).withFaceLandmarks().withFaceDescriptors();
        updateTracks(res.map(r => ({ box: r.detection.box, pts: r.landmarks.positions.map(p => ({ x: p.x, y: p.y })), descriptor: r.descriptor })));
        $('#faceCount').textContent = String(res.length);
      } catch (e) { console.warn(e); }
    }
    await new Promise(r => setTimeout(r, 40));
  }
}
function updateTracks(dets) {
  const next = [];
  for (const d of dets) {
    const cx = d.box.x + d.box.width / 2, cy = d.box.y + d.box.height / 2;
    let best = null, bd = Infinity;
    for (const tr of state.tracks) {
      if (next.includes(tr)) continue;
      const dd = Math.hypot(tr.cx - cx, tr.cy - cy);
      if (dd < bd && dd < d.box.width) { bd = dd; best = tr; }
    }
    const m = match(d.descriptor);
    const tr = best || { pts: d.pts.map(p => ({ ...p })), box: { ...d.box }, votes: [], born: performance.now() };
    tr.target = d; tr.cx = cx; tr.cy = cy;
    tr.votes.push(m.person ? m.person.name : null); if (tr.votes.length > 6) tr.votes.shift();
    const counts = {}; tr.votes.forEach(v => counts[v] = (counts[v] || 0) + 1);
    const top = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
    tr.name = top && top[0] !== 'null' && top[1] >= 2 ? top[0] : null;
    tr.score = m.score;
    next.push(tr);
  }
  state.tracks = next;
  const known = next.filter(x => x.name).length;
  if (next.length) setStatus(known ? 'face_live_known' : 'face_live_unknown', known ? 'ok' : 'busy');
  else setStatus('face_live_none', '');
}

/* ---------- drawing ---------- */
function clearCanvas() { const c = $('#faceCanvas'); c.getContext('2d').clearRect(0, 0, c.width, c.height); }
function drawLoop() {
  const video = $('#faceVideo'), c = $('#faceCanvas');
  const frame = () => {
    if (!state.running) return;
    if (video.videoWidth && (c.width !== video.videoWidth || c.height !== video.videoHeight)) { c.width = video.videoWidth; c.height = video.videoHeight; }
    const ctx = c.getContext('2d'); ctx.clearRect(0, 0, c.width, c.height);
    const now = performance.now();
    for (const tr of state.tracks) {
      const tg = tr.target; if (!tg) continue;
      tr.pts.forEach((p, i) => { p.x += (tg.pts[i].x - p.x) * 0.35; p.y += (tg.pts[i].y - p.y) * 0.35; });
      ['x', 'y', 'width', 'height'].forEach(k => tr.box[k] += (tg.box[k] - tr.box[k]) * 0.35);
      drawFace(ctx, tr, now, true);
    }
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
function smoothPath(ctx, pts, close) {
  if (pts.length < 3) return;
  ctx.moveTo((pts[0].x + pts[1].x) / 2, (pts[0].y + pts[1].y) / 2);
  const n = close ? pts.length : pts.length - 1;
  for (let i = 1; i < n; i++) { const p = pts[i], q = pts[(i + 1) % pts.length]; ctx.quadraticCurveTo(p.x, p.y, (p.x + q.x) / 2, (p.y + q.y) / 2); }
  if (close) ctx.closePath();
}
function outline(pts) {
  const jaw = pts.slice(0, 17);
  const bridge = Math.hypot(pts[27].x - pts[30].x, pts[27].y - pts[30].y);
  const up = { x: (pts[27].x - pts[30].x) / (bridge || 1), y: (pts[27].y - pts[30].y) / (bridge || 1) };
  const brows = pts.slice(17, 27).reverse().map((p, i, arr) => {
    const lift = bridge * (0.55 + 0.75 * Math.sin(Math.PI * (i + 0.5) / arr.length));
    return { x: p.x + up.x * lift, y: p.y + up.y * lift };
  });
  return [...jaw, ...brows];
}
function roundRect(ctx, x, y, w, h, r) {
  ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
}
function drawFace(ctx, tr, now, mirrored) {
  const pts = tr.pts, b = tr.box, known = !!tr.name, color = known ? MINT : AMBER;
  const age = Math.min(1, (now - (tr.born || now)) / 600);
  const unit = Math.max(b.width, ctx.canvas.width / 6), lw = Math.max(2, unit / 110);
  ctx.save(); ctx.lineJoin = 'round'; ctx.lineCap = 'round';
  ctx.shadowColor = color; ctx.shadowBlur = 18; ctx.strokeStyle = color; ctx.lineWidth = lw * 1.4;
  ctx.setLineDash([b.width * 0.08, b.width * 0.03]); ctx.lineDashOffset = -now / 25; ctx.globalAlpha = 0.95 * age;
  ctx.beginPath(); smoothPath(ctx, outline(pts), true); ctx.stroke();
  ctx.setLineDash([]); ctx.shadowBlur = 0;
  ctx.globalAlpha = 0.55 * age; ctx.lineWidth = lw * 0.6;
  [[36, 42], [42, 48], [48, 60]].forEach(([a, z]) => { ctx.beginPath(); smoothPath(ctx, pts.slice(a, z), true); ctx.stroke(); });
  ctx.beginPath(); smoothPath(ctx, pts.slice(17, 22), false); ctx.stroke();
  ctx.beginPath(); smoothPath(ctx, pts.slice(22, 27), false); ctx.stroke();
  ctx.beginPath(); ctx.moveTo(pts[27].x, pts[27].y); for (let i = 28; i <= 30; i++) ctx.lineTo(pts[i].x, pts[i].y); ctx.stroke();
  ctx.fillStyle = '#f4efe6'; ctx.globalAlpha = 0.7 * age;
  pts.forEach((p, i) => { ctx.beginPath(); ctx.arc(p.x, p.y, Math.max(1, lw * (0.55 + 0.35 * Math.sin(now / 300 + i))), 0, 7); ctx.fill(); });
  const pad = b.width * 0.12, x0 = b.x - pad, y0 = b.y - pad * 1.6, x1 = b.x + b.width + pad, y1 = b.y + b.height + pad;
  const L = Math.min(x1 - x0, y1 - y0) * (0.12 + 0.1 * age);
  ctx.globalAlpha = 1; ctx.strokeStyle = color; ctx.lineWidth = lw * 1.6; ctx.beginPath();
  [[x0, y0, 1, 1], [x1, y0, -1, 1], [x0, y1, 1, -1], [x1, y1, -1, -1]].forEach(([x, y, sx, sy]) => { ctx.moveTo(x + sx * L, y); ctx.lineTo(x, y); ctx.lineTo(x, y + sy * L); });
  ctx.stroke();
  const sy = y0 + ((now / 1400) % 1) * (y1 - y0), g = ctx.createLinearGradient(0, sy - 30, 0, sy);
  g.addColorStop(0, 'rgba(90,209,154,0)'); g.addColorStop(1, known ? 'rgba(90,209,154,.35)' : 'rgba(242,184,75,.3)');
  ctx.fillStyle = g; ctx.fillRect(x0, sy - 30, x1 - x0, 30);
  const label = known ? tr.name : t('face_not_registered');
  const sub = known ? t('face_similarity') + ' ' + Math.round(tr.score * 100) + '%' : t('face_unknown');
  const fs = Math.max(14, unit / 11), font = 'Geist, Vazirmatn, system-ui, sans-serif';
  ctx.font = `650 ${fs}px ${font}`; const w1 = ctx.measureText(label).width;
  ctx.font = `500 ${fs * 0.62}px ${font}`; const w2 = ctx.measureText(sub).width;
  const bw = Math.max(w1, w2) + fs * 1.2, bh = fs * 2.1, cx = (x0 + x1) / 2, ly = Math.max(bh + 4, y0 - 10);
  ctx.save(); ctx.translate(cx, ly); if (mirrored) ctx.scale(-1, 1);
  ctx.fillStyle = 'rgba(10,13,18,.84)'; ctx.strokeStyle = color; ctx.lineWidth = 1.5;
  roundRect(ctx, -bw / 2, -bh, bw, bh, bh / 2.4); ctx.fill(); ctx.stroke();
  ctx.fillStyle = color; ctx.textAlign = 'center'; ctx.font = `650 ${fs}px ${font}`; ctx.fillText(label, 0, -bh + fs * 1.08);
  ctx.fillStyle = '#f4efe6'; ctx.font = `500 ${fs * 0.62}px ${font}`; ctx.fillText(sub, 0, -bh + fs * 1.8);
  ctx.restore(); ctx.restore();
}

/* ---------- verification: three frames, one person, motion required ---------- */
function greyCrop(video, box) {
  const c = document.createElement('canvas'); c.width = c.height = 64;
  const ctx = c.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(video, box.x, box.y, box.width, box.height, 0, 0, 64, 64);
  const d = ctx.getImageData(0, 0, 64, 64).data, g = new Float32Array(4096);
  for (let i = 0; i < 4096; i++) g[i] = d[i * 4] * 0.299 + d[i * 4 + 1] * 0.587 + d[i * 4 + 2] * 0.114;
  return g;
}
async function sampleFrames(n, gap) {
  const video = $('#faceVideo'), frames = [];
  for (let i = 0; i < n; i++) {
    const r = await faceapi.detectAllFaces(video, tinyOpts()).withFaceLandmarks().withFaceDescriptors();
    if (!r.length) return { status: 'no_face' };
    if (r.length > 1) return { status: 'multiple_faces' };
    frames.push({ descriptor: r[0].descriptor, grey: greyCrop(video, r[0].detection.box) });
    if (i < n - 1) await new Promise(res => setTimeout(res, gap));
  }
  return { status: 'ok', frames };
}
async function checkFace() {
  if (!state.running || state.busy) return;
  state.busy = true; const btn = $('#faceCheck'); btn.classList.add('busy'); btn.disabled = true;
  showTab('result');
  try {
    const s = await sampleFrames(3, 350);
    if (s.status !== 'ok') return showResult(s);
    const a = s.frames[0].grey, z = s.frames[2].grey;
    let diff = 0; for (let i = 0; i < a.length; i++) diff += Math.abs(a[i] - z[i]); diff /= a.length;
    if (diff < 1.5) return showResult({ status: 'motion_failed' });
    const ms = s.frames.map(f => match(f.descriptor)), first = ms[0];
    if (!first.person || ms.some(m => !m.person || m.person.name !== first.person.name)) return showResult({ status: 'no_match', score: Math.max(...ms.map(m => m.score)) });
    showResult({ status: 'match', person: first.person, score: ms.reduce((s2, m) => s2 + m.score, 0) / ms.length, live: true });
  } finally { state.busy = false; btn.classList.remove('busy'); btn.disabled = !state.running; }
}
const initials = n => (n || '?').trim().split(/\s+/).slice(0, 2).map(w => w.charAt(0).toUpperCase()).join('');
function showResult(r) {
  const el = $('#faceResult');
  let html;
  const time = `<p class="rep-meta">${esc(C.fmtDate(Date.now()))}</p>`;
  if (r.status === 'match') {
    html = `<div class="fr-head"><span class="fr-av">${esc(initials(r.person.name))}</span><div><span class="badge tone-ok">${esc(t('face_match'))}</span><div class="fr-name">${esc(r.person.name)}</div></div></div>
      <table class="kv"><tbody>
      <tr><th>${esc(t('face_id'))}</th><td>${esc(r.person.id || '—')}</td></tr>
      <tr><th>${esc(t('face_dept'))}</th><td>${esc(r.person.department || '—')}</td></tr>
      <tr><th>${esc(t('face_similarity'))}</th><td>${Math.round(r.score * 100)}%</td></tr>
      <tr><th>${esc(t('face_source'))}</th><td>${esc(t(r.person.source === 'static' ? 'face_roster_static' : 'face_on_device'))}</td></tr>
      ${r.live ? `<tr><th>${esc(t('face_liveness'))}</th><td>${esc(t('face_liveness_ok'))}</td></tr>` : ''}
      </tbody></table>${time}`;
  } else if (r.status === 'group') {
    const known = r.tracks.filter(x => x.name);
    html = `<div class="fr-head"><span class="fr-av${known.length ? '' : ' no'}">${r.tracks.length}</span><div><span class="badge tone-${known.length ? 'ok' : 'warn'}">${esc(t('face_n_found', { n: r.tracks.length, k: known.length }))}</span><div class="fr-name">${esc(t('face_group'))}</div></div></div>
      <ul class="fr-list">${r.tracks.map(x => `<li class="${x.name ? 'ok' : 'no'}">${esc(x.name || t('face_not_registered'))}${x.name ? ` · ${Math.round(x.score * 100)}%` : ''}</li>`).join('')}</ul>${time}`;
  } else if (r.status === 'no_match') {
    html = `<div class="fr-head"><span class="fr-av no">?</span><div><span class="badge tone-warn">${esc(t('face_no_match'))}</span><div class="fr-name">${esc(t('face_not_registered'))}</div></div></div>
      <p class="empty">${esc(t('face_no_match_body'))}</p>${time}`;
  } else {
    html = `<div class="fr-empty"><i class="ic ic-face"></i><b>${esc(t('face_' + r.status))}</b><p>${esc(t('face_' + r.status + '_hint'))}</p></div>`;
  }
  el.innerHTML = html;
  el.classList.remove('show'); void el.offsetWidth; el.classList.add('show');
}

/* ---------- photo mode ---------- */
function stopPhoto() { state.photoTracks = null; $('#facePhoto').removeAttribute('src'); }
async function checkPhoto(file) {
  if (!file) return;
  if (!/^image\//.test(file.type)) { camMsg('need_image', 'bad'); return; }
  camMsg('face_reading_photo');
  if (!(await load())) { camMsg('face_unavailable', 'bad'); return; }
  if (state.running) stopCamera();
  const img = $('#facePhoto');
  img.src = URL.createObjectURL(file);
  await img.decode().catch(() => {});
  $('#faceStage').dataset.mode = 'photo';
  $('#facePhotoBtn').classList.remove('pulse');
  const res = await faceapi.detectAllFaces(img, new faceapi.SsdMobilenetv1Options({ minConfidence: 0.45 })).withFaceLandmarks().withFaceDescriptors();
  const c = $('#faceCanvas'); c.width = img.naturalWidth; c.height = img.naturalHeight;
  const tracks = res.map(r => {
    const m = match(r.descriptor);
    return { pts: r.landmarks.positions.map(p => ({ x: p.x, y: p.y })), box: r.detection.box, name: m.person ? m.person.name : null, person: m.person, score: m.score, born: performance.now() };
  });
  state.photoTracks = tracks;
  $('#faceCount').textContent = String(res.length);
  camMsg('');
  const draw = () => {
    if ($('#faceStage').dataset.mode !== 'photo' || state.photoTracks !== tracks) return;
    const ctx = c.getContext('2d'); ctx.clearRect(0, 0, c.width, c.height);
    const now = performance.now(); tracks.forEach(tr => drawFace(ctx, tr, now, false));
    requestAnimationFrame(draw);
  };
  requestAnimationFrame(draw);
  showTab('result');
  if (!res.length) showResult({ status: 'no_face' });
  else if (res.length > 1) showResult({ status: 'group', tracks });
  else showResult(tracks[0].person ? { status: 'match', person: tracks[0].person, score: tracks[0].score } : { status: 'no_match' });
}

/* ---------- registration ---------- */
function enrolFields() {
  const name = $('#enName').value.trim(), id = $('#enId').value.trim(), dept = $('#enDept').value.trim(), consent = $('#enConsent').checked;
  const msg = $('#enMsg');
  if (!name) { msg.textContent = t('face_need_name'); msg.dataset.kind = 'bad'; $('#enName').focus(); return null; }
  if (!consent) { msg.textContent = t('face_consent_required'); msg.dataset.kind = 'bad'; return null; }
  return { name, id, department: dept };
}
function saveEnrolled(fields, descriptors) {
  const existing = state.localPeople.find(p => p.name.toLowerCase() === fields.name.toLowerCase());
  if (existing) existing.descriptors.push(...descriptors);
  else state.localPeople.push({ uid: Date.now().toString(36), ...fields, descriptors, consentAt: new Date().toISOString() });
  writeLocal(); renderRoster();
  $('#enroll').reset();
  const msg = $('#enMsg'); msg.textContent = t('face_enrolled_ok', { name: fields.name }); msg.dataset.kind = 'ok';
  C.toast(t('face_enrolled_ok', { name: fields.name }));
}
async function enrolCamera() {
  const f = enrolFields(); if (!f) return;
  const msg = $('#enMsg');
  if (!state.running) { msg.textContent = t('face_start_first'); msg.dataset.kind = 'bad'; return; }
  const btn = $('#enrolCamera'); btn.classList.add('busy');
  const s = await sampleFrames(3, 250); btn.classList.remove('busy');
  if (s.status !== 'ok') { msg.textContent = t('face_' + s.status); msg.dataset.kind = 'bad'; return; }
  saveEnrolled(f, s.frames.map(x => x.descriptor));
}
async function enrolPhoto(file) {
  const f = enrolFields(); if (!f || !file) return;
  const msg = $('#enMsg'); msg.textContent = t('face_reading_photo'); msg.dataset.kind = '';
  if (!(await load())) { msg.textContent = t('face_unavailable'); msg.dataset.kind = 'bad'; return; }
  const img = new Image(); img.src = URL.createObjectURL(file);
  await img.decode().catch(() => {});
  const res = await faceapi.detectAllFaces(img, new faceapi.SsdMobilenetv1Options({ minConfidence: 0.45 })).withFaceLandmarks().withFaceDescriptors();
  if (res.length !== 1) { msg.textContent = t(res.length ? 'face_multiple_faces' : 'face_no_face'); msg.dataset.kind = 'bad'; return; }
  saveEnrolled(f, [res[0].descriptor]);
}
function renderRoster() {
  const row = (p, del) => `<li><span class="av">${esc(initials(p.name))}</span>
    <span class="who"><b>${esc(p.name)}</b><small>${esc([p.id, p.department].filter(Boolean).join(' · ') || t('face_templates', { n: p.descriptors.length }))}</small></span>
    ${del ? `<button class="mini" type="button" data-del="${esc(p.uid)}">${esc(t('delete'))}</button>` : ''}</li>`;
  $('#rosterStatic').innerHTML = state.staticPeople.length ? state.staticPeople.map(p => row(p, false)).join('') : `<li class="empty">${esc(t('face_roster_empty'))}</li>`;
  $('#rosterLocal').innerHTML = state.localPeople.length ? state.localPeople.map(p => row(p, true)).join('') : `<li class="empty">${esc(t('face_local_empty'))}</li>`;
  $('#enrolledCount').textContent = String(state.staticPeople.length + state.localPeople.length);
}
async function exportRoster() {
  const data = { threshold: state.threshold, people: [...state.staticPeople, ...state.localPeople].map(p => ({
    name: p.name, id: p.id, department: p.department, descriptors: p.descriptors.map(d => Array.from(d, v => +v.toFixed(5))) })) };
  const text = JSON.stringify(data, null, 1);
  if (!(await C.copy(text))) { $('#rosterJson').hidden = false; $('#rosterJson').value = text; $('#rosterJson').select(); }
}

/* ---------- tabs and settings ---------- */
function showTab(name) {
  $$('.face-side [data-tab]').forEach(b => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
  $$('.face-side [data-panel]').forEach(p => { p.hidden = p.dataset.panel !== name; });
}
function setThreshold(v) {
  state.threshold = Math.min(0.65, Math.max(0.35, +v || 0.5));
  $('#threshold').value = state.threshold; $('#thrVal').textContent = state.threshold.toFixed(2);
}

/* ---------- wiring ---------- */
$('#faceStart').addEventListener('click', startCamera);
$('#faceStop').addEventListener('click', stopCamera);
$('#faceCheck').addEventListener('click', checkFace);
$('#facePhotoInput').addEventListener('change', e => { checkPhoto(e.target.files[0]); e.target.value = ''; });
$('#enrolCamera').addEventListener('click', enrolCamera);
$('#enrolPhotoInput').addEventListener('change', e => { enrolPhoto(e.target.files[0]); e.target.value = ''; });
$('#enroll').addEventListener('submit', e => e.preventDefault());
$('#copyRoster').addEventListener('click', exportRoster);
$('#camSelect').addEventListener('change', e => { state.deviceId = e.target.value; if (state.running) { stopCamera(); startCamera(); } });
$('#deleteAll').addEventListener('click', () => {
  if (!state.localPeople.length || !confirm(t('face_confirm_delete'))) return;
  state.localPeople = []; writeLocal(); renderRoster(); C.toast(t('face_deleted'));
});
$('#rosterLocal').addEventListener('click', e => {
  const id = e.target.closest('[data-del]')?.dataset.del; if (!id) return;
  state.localPeople = state.localPeople.filter(p => p.uid !== id); writeLocal(); renderRoster();
});
$$('.face-side [data-tab]').forEach(b => b.addEventListener('click', () => showTab(b.dataset.tab)));
$('#threshold').addEventListener('input', e => { setThreshold(e.target.value); C.store.set(THR_KEY, state.threshold); });
document.addEventListener('visibilitychange', () => { if (document.hidden && state.running) stopCamera(); });
window.addEventListener('pagehide', () => state.running && stopCamera());
C.on('lang', () => {
  renderRoster();
  const s = $('#faceStatus'); if (s.dataset.key) s.textContent = t(s.dataset.key);
  const m = $('#camMsg'); if (m.dataset.key) m.textContent = t(m.dataset.key);
});

setThreshold(C.store.get(THR_KEY, 0.5));
state.localPeople = hydrate(readLocal());
renderRoster();
// Point out environments where the camera cannot work before the user even tries.
C.ready.then(() => {
  if (!window.isSecureContext) cameraBlocked('cam_insecure');
  else if (C.embedded && (!navigator.mediaDevices || (document.featurePolicy && !document.featurePolicy.allowsFeature('camera')))) cameraBlocked('cam_embedded');
  load();
});
window.ChawderFace = { state };
})();
