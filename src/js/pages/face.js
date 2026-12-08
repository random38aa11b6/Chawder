/* Face check with a targeting HUD. Every ~330 ms the faces in view become descriptors, which Python
   matches against the admin's roster. A name is shown only after two matching answers in a row. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, t } = C;
const MINT = '#70d8a7', RED = '#ff4d5e';
C.ready.then(() => {
  const video = $('#video'), hud = $('#hud'), ctx = hud.getContext('2d'), status = $('#status');
  let stream = null, running = false, tracks = [], nextId = 1;
  const iou = (a, b) => {
    const x1 = Math.max(a.x, b.x), y1 = Math.max(a.y, b.y), x2 = Math.min(a.x + a.w, b.x + b.w), y2 = Math.min(a.y + a.h, b.y + b.h);
    const inter = Math.max(0, x2 - x1) * Math.max(0, y2 - y1);
    return inter / (a.w * a.h + b.w * b.h - inter || 1);
  };
  function assign(boxes) {
    const next = [];
    for (const box of boxes) {
      let best = null, score = 0.3;
      for (const tr of tracks) { const s = iou(tr.box, box); if (s > score && !next.includes(tr)) { best = tr; score = s; } }
      const tr = best || { id: 't' + nextId++, born: performance.now(), streak: 0, last: null, shown: null, typed: 0 };
      tr.box = box; tr.seen = performance.now();
      next.push(tr);
    }
    tracks = next;
  }
  async function loop() {
    const fa = await C.loadFaceModels();
    const opts = new fa.TinyFaceDetectorOptions({ inputSize: 416, scoreThreshold: 0.5 });
    while (running) {
      const t0 = performance.now();
      try {
        const found = await fa.detectAllFaces(video, opts).withFaceLandmarks().withFaceDescriptors();
        const vw = video.videoWidth;
        assign(found.slice(0, 10).map(f => { const b = f.detection.box; return { x: vw - b.x - b.width, y: b.y, w: b.width, h: b.height }; }));
        if (found.length) {
          const res = await API.post('/api/faces/match', { faces: tracks.map((tr, i) => ({ track_id: tr.id, descriptor: Array.from(found[i].descriptor) })) });
          for (const m of res.faces) {
            const tr = tracks.find(x => x.id === m.track_id); if (!tr) continue;
            const key = m.matched ? m.name : '';
            tr.streak = key === tr.last ? tr.streak + 1 : 1; tr.last = key;
            if (tr.streak >= 2 && tr.shown !== key) { tr.shown = key; tr.conf = m.confidence; tr.typed = 0; C.mood(m.matched ? 'safe' : 'danger'); }
            if (tr.shown === key) tr.conf = m.confidence;
          }
        }
        status.textContent = t('face_status', { n: found.length });
      } catch (err) { status.textContent = C.errorText(err); }
      await new Promise(r => setTimeout(r, Math.max(0, 330 - (performance.now() - t0))));
    }
  }
  function drawHud(now) {
    if (!running) return;
    requestAnimationFrame(drawHud);
    const W = hud.clientWidth, H = hud.clientHeight, dpr = Math.min(2, devicePixelRatio || 1);
    if (hud.width !== W * dpr) { hud.width = W * dpr; hud.height = H * dpr; }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    const vw = video.videoWidth || 1, vh = video.videoHeight || 1, s = Math.max(W / vw, H / vh), ox = (W - vw * s) / 2, oy = (H - vh * s) / 2;
    const sweep = (now / 2200 % 1) * H;
    ctx.fillStyle = 'rgba(112,216,167,.08)'; ctx.fillRect(0, sweep - 30, W, 30);
    ctx.fillStyle = 'rgba(112,216,167,.5)'; ctx.fillRect(0, sweep, W, 1.5);
    for (const tr of tracks) {
      if (now - tr.seen > 900) continue;
      const lock = Math.min(1, (now - tr.born) / 450), b = tr.box;
      const x = ox + b.x * s, y = oy + b.y * s, w = b.w * s, h = b.h * s;
      const grow = (1 - lock) * 30, L = Math.min(w, h) * 0.22;
      const known = tr.shown != null && tr.shown !== '', unknown = tr.shown === '';
      const col = known ? MINT : unknown ? RED : '#fdf7f3';
      ctx.strokeStyle = col; ctx.lineWidth = 3; ctx.lineCap = 'square';
      ctx.beginPath();
      [[x - grow, y - grow, 1, 1], [x + w + grow, y - grow, -1, 1], [x - grow, y + h + grow, 1, -1], [x + w + grow, y + h + grow, -1, -1]].forEach(([px, py, sx, sy]) => { ctx.moveTo(px + sx * L, py); ctx.lineTo(px, py); ctx.lineTo(px, py + sy * L); });
      ctx.stroke();
      if (tr.shown == null) continue;
      const label = known ? tr.shown : t('face_unknown');
      tr.typed = Math.min(label.length, tr.typed + (C.reduce ? label.length : 0.5));
      const text = label.slice(0, Math.ceil(tr.typed));
      ctx.font = '700 18px Doto, Consolas, monospace';
      const tw = Math.max(ctx.measureText(label).width, 110) + 20, ty = y + h + 12;
      ctx.fillStyle = 'rgba(8,10,16,.82)'; ctx.fillRect(x, ty, tw, known ? 44 : 32);
      ctx.fillStyle = col; ctx.fillText(text, x + 10, ty + 22);
      if (known) {
        ctx.fillStyle = 'rgba(253,247,243,.15)'; ctx.fillRect(x + 10, ty + 32, tw - 20, 5);
        ctx.fillStyle = MINT; ctx.fillRect(x + 10, ty + 32, (tw - 20) * Math.max(0.05, tr.conf || 0), 5);
      }
    }
  }
  const stop = () => {
    running = false; tracks = [];
    if (stream) stream.getTracks().forEach(tr => tr.stop());
    stream = null; $('#idle').hidden = false; $('#stop').hidden = true; status.hidden = true;
    $('#stage').classList.remove('live'); C.emit('face:live', false);
    ctx.clearRect(0, 0, hud.width, hud.height); C.mood('idle');
  };
  async function start() {
    const btn = $('#start'); btn.disabled = true; btn.classList.add('busy'); $('#cam-msg').textContent = t('face_loading');
    try {
      await C.loadFaceModels();
      stream = await C.openCamera({ facingMode: 'user', width: { ideal: 1280 }, height: { ideal: 720 } });
      video.srcObject = stream; await video.play();
      $('#idle').hidden = true; $('#stop').hidden = false; status.hidden = false;
      $('#stage').classList.add('live'); C.emit('face:live', true);
      running = true; C.mood('scan');
      requestAnimationFrame(drawHud); loop();
    } catch (err) { $('#cam-msg').textContent = t(err.key || 'cam_failed'); }
    btn.disabled = false; btn.classList.remove('busy');
  }
  $('#start').addEventListener('click', start);
  $('#stop').addEventListener('click', stop);
  document.addEventListener('visibilitychange', () => { if (document.hidden && running) stop(); });
  C.setContextAction({ labelKey: 'ctx_camera', onClick: () => { if (!running) start(); } });
});
})();
