/* QR safety scanner. The code is decoded here (it is just an image); Python judges the payload. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, $$, t } = C;

/* Decoding strategy, stopping at the first hit:
   1. BarcodeDetector when the browser has it;
   2. jsQR on the whole image scaled to at most 1024 px (normal and inverted codes);
   3. jsQR on overlapping 512 px tiles at scales 0.75, 1 and 0.5 (finds small codes in big photos).
      Each tile gets a 1 px blur first: camera noise otherwise breaks jsQR's local threshold and
      floods it with false finder patterns (measured: 200 ms a tile without the blur, 12 ms with it);
   4. a contrast-stretched retry: the whole image, then unblurred tiles at scale 0.5.
   The loop yields to the browser between tiles, so the page stays responsive on large photos. */
const canvas = document.createElement('canvas'), ctx = canvas.getContext('2d', { willReadFrequently: true });
const idle = () => new Promise(r => setTimeout(r, 0));
function pixels(src, sx, sy, sw, sh, scale, blur) {
  canvas.width = Math.max(1, Math.round(sw * scale)); canvas.height = Math.max(1, Math.round(sh * scale));
  ctx.filter = blur ? `blur(${blur}px)` : 'none';
  ctx.drawImage(src, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);
  return ctx.getImageData(0, 0, canvas.width, canvas.height);
}
function stretch(img) {
  const d = img.data; let lo = 255, hi = 0;
  for (let i = 0; i < d.length; i += 4) { const g = (d[i] * 299 + d[i + 1] * 587 + d[i + 2] * 114) / 1000; d[i] = g; if (g < lo) lo = g; if (g > hi) hi = g; }
  const k = 255 / Math.max(1, hi - lo);
  for (let i = 0; i < d.length; i += 4) { const v = (d[i] - lo) * k; d[i] = d[i + 1] = d[i + 2] = v; }
  return img;
}
function tryJsQr(img, map, invert) {
  const hit = window.jsQR(img.data, img.width, img.height, { inversionAttempts: invert ? 'attemptBoth' : 'dontInvert' });
  if (!hit || !hit.data) return null;
  const L = hit.location, pts = [L.topLeftCorner, L.topRightCorner, L.bottomRightCorner, L.bottomLeftCorner];
  return { payload: hit.data, box: pts.flatMap(p => map(p.x, p.y)).map(v => Math.round(v)) };
}
async function passes(src, W, H, prep, scales, blur) {
  const s0 = Math.min(1, 1024 / Math.max(W, H));
  let r = tryJsQr(prep(pixels(src, 0, 0, W, H, s0)), (x, y) => [x / s0, y / s0], true);
  if (r) return r;
  for (const scale of scales) {
    if (Math.max(W, H) * scale <= 1024) continue; // the whole-image pass already saw this resolution
    const tile = 512 / scale, stride = 384 / scale;
    for (let y = 0; y < H; y += stride) for (let x = 0; x < W; x += stride) {
      const w = Math.min(tile, W - x), h = Math.min(tile, H - y);
      if (w < 64 || h < 64) continue;
      await idle();
      r = tryJsQr(prep(pixels(src, x, y, w, h, scale, blur)), (px, py) => [x + px / scale, y + py / scale], false);
      if (r) return r;
    }
  }
  return null;
}
async function decode(src, W, H) {
  if ('BarcodeDetector' in window) {
    try {
      const found = await new window.BarcodeDetector({ formats: ['qr_code'] }).detect(src);
      if (found.length) return { payload: found[0].rawValue, box: found[0].cornerPoints.flatMap(p => [Math.round(p.x), Math.round(p.y)]) };
    } catch (e) { /* fall back to jsQR */ }
  }
  return (await passes(src, W, H, x => x, [0.75, 1, 0.5], 1)) || passes(src, W, H, stretch, [0.5], 0);
}

C.ready.then(() => {
  const out = $('#out'), pick = $('#pick'), zone = $('#zone');
  async function send(payload, box, image) {
    C.showScanning(out, ['qr_decode', 'phishing_database', 'openphish', 'rdap', 'dns', 'site_security']);
    try { await C.renderResult(await API.post('/api/scan/qr', { payload, box }), out, { image }); }
    catch (err) { C.showError(out, err); }
  }
  async function fromFile(file) {
    if (!file) return;
    C.showScanning(out, ['qr_decode']);
    const img = new Image(); img.src = URL.createObjectURL(file);
    try { await img.decode(); } catch (e) { return C.showError(out, { key: 'err_not_image' }); }
    const hit = await decode(img, img.naturalWidth, img.naturalHeight);
    if (!hit) return C.showError(out, { key: 'err_no_qr' });
    send(hit.payload, hit.box, img);
  }
  pick.addEventListener('change', () => fromFile(pick.files[0]));
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', e => { e.preventDefault(); zone.classList.remove('over'); fromFile(e.dataTransfer.files[0]); });
  C.onDropFile = file => { if (!/^image\//.test(file.type)) return false; fromFile(file); };
  document.addEventListener('paste', e => { const f = [...(e.clipboardData || {}).files || []][0]; if (f) fromFile(f); });

  /* camera: sample a frame every 250 ms */
  let stream = null, timer = 0;
  const video = $('#cam');
  const stop = () => { clearInterval(timer); if (stream) stream.getTracks().forEach(tr => tr.stop()); stream = null; $('#cam-idle').hidden = false; };
  $('#cam-start').addEventListener('click', async () => {
    try {
      stream = await C.openCamera({ facingMode: 'environment' });
      video.srcObject = stream; video.style.transform = 'none'; await video.play();
      $('#cam-idle').hidden = true;
      let busy = false;
      timer = setInterval(async () => {
        if (busy || !video.videoWidth) return;
        busy = true;
        const s = Math.min(1, 800 / video.videoWidth);
        const r = tryJsQr(pixels(video, 0, 0, video.videoWidth, video.videoHeight, s), (x, y) => [x / s, y / s]);
        busy = false;
        if (r) {
          const shot = document.createElement('canvas'); shot.width = video.videoWidth; shot.height = video.videoHeight; shot.getContext('2d').drawImage(video, 0, 0);
          const img = new Image(); img.src = shot.toDataURL('image/jpeg', 0.85); await img.decode();
          stop(); send(r.payload, r.box, img);
        }
      }, 250);
    } catch (err) { $('#cam-msg').textContent = t(err.key || 'cam_failed'); }
  });
  $$('.tabs [data-tab]').forEach(b => b.addEventListener('click', () => {
    $$('.tabs [data-tab]').forEach(x => x.setAttribute('aria-selected', String(x === b)));
    $$('[data-panel]').forEach(p => { p.hidden = p.dataset.panel !== b.dataset.tab; });
    if (b.dataset.tab !== 'camera') stop();
  }));
  C.setContextAction({ labelKey: 'ctx_upload_qr', onClick: () => pick.click() });
  C.handoff.take().then(f => { if (f) fromFile(f); });
});
})();
