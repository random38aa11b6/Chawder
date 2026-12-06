/* File antivirus page: the SHA-256 is computed here first; small files are uploaded, big ones are checked by hash. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, t } = C;
const FULL_LIMIT = 4 * 1024 * 1024;
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const b64 = buf => { let s = ''; new Uint8Array(buf).forEach(b => { s += String.fromCharCode(b); }); return btoa(s); };
C.ready.then(() => {
  const zone = $('#zone'), pick = $('#pick'), out = $('#out'), local = $('#local');
  async function scan(file) {
    if (!file) return;
    C.emit('hero:file', { name: file.name, size: file.size });
    C.showScanning(out, ['sha256', 'virustotal', 'known_good']);
    try {
      const buf = await file.arrayBuffer();
      const sha = hex(await crypto.subtle.digest('SHA-256', buf));
      local.hidden = false; local.innerHTML = '';
      for (const [k, v] of [['d_name', file.name], ['d_size', C.fmtBytes(file.size)], ['d_sha256', sha]]) {
        const dt = document.createElement('dt'); dt.textContent = t(k);
        const dd = document.createElement('dd'); const b = document.createElement('bdi'); b.className = 'ind'; b.textContent = v; dd.appendChild(b);
        local.append(dt, dd);
      }
      let result;
      if (file.size <= FULL_LIMIT) { const form = new FormData(); form.append('file', file); result = await API.upload('/api/scan/file', form); }
      else result = await API.post('/api/scan/file', { name: file.name, size: file.size, sha256: sha, header_b64: b64(buf.slice(0, 4096)) });
      await C.renderResult(result, out, { file: file.size <= FULL_LIMIT ? file : null });
    } catch (err) { C.showError(out, err); }
  }
  pick.addEventListener('change', () => scan(pick.files[0]));
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', e => { e.preventDefault(); zone.classList.remove('over'); scan(e.dataTransfer.files[0]); });
  C.onDropFile = file => { scan(file); };
  C.setContextAction({ labelKey: 'ctx_upload', onClick: () => pick.click() });
  C.handoff.take().then(f => { if (f) scan(f); });
});
})();
