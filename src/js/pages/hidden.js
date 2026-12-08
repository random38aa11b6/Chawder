/* Hidden data in photos: inspect (metadata, hidden messages, appended files), hide a message, or clean a copy. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, $$, t } = C;
C.ready.then(() => {
  const out = $('#out'), pick = $('#pick'), zone = $('#zone'), thumb = $('#thumb');
  let tab = 'inspect', current = null;
  const stem = name => (name || 'photo').replace(/\.[^.]+$/, '');
  async function setFile(file) {
    if (!file) return;
    current = file;
    const img = new Image(); img.src = URL.createObjectURL(file); img.alt = '';
    // the chosen photo shows as a small thumbnail in the drop zone; the scene above shows it large
    thumb.src = img.src; thumb.hidden = false; zone.classList.add('has');
    $('#zone-title').textContent = file.name; $('#zone-hint').textContent = t('hidden_change');
    C.emit('hero:image', img);
    if (tab === 'inspect') inspect(file, img);
  }
  async function inspect(file, img) {
    C.showScanning(out, ['metadata', 'steganography', 'appended_data']);
    try {
      try { await img.decode(); } catch (e) { /* the server will say what is wrong */ }
      const form = new FormData(); form.append('file', file);
      const pw = $('#inspect-pw').value; if (pw) form.append('password', pw);
      await C.renderResult(await API.upload('/api/scan/hidden', form), out, { image: img, file });
    } catch (err) { C.showError(out, err); }
  }
  pick.addEventListener('change', () => setFile(pick.files[0]));
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', e => { e.preventDefault(); zone.classList.remove('over'); setFile(e.dataTransfer.files[0]); });
  C.onDropFile = file => { if (!/^image\//.test(file.type)) return false; setFile(file); };
  $$('[data-sample]').forEach(b => b.addEventListener('click', async () => {
    const name = b.dataset.sample, blob = await (await fetch('/assets/samples/' + name)).blob();
    setFile(new File([blob], name, { type: blob.type }));
  }));
  $('#inspect-pw').addEventListener('change', () => { if (current && tab === 'inspect') setFile(current); });
  $('#hide-form').addEventListener('submit', async e => {
    e.preventDefault();
    if (!current) return C.toast(t('hidden_need_photo'));
    const btn = e.submitter || $('#hide-form button'); btn.disabled = true; btn.classList.add('busy');
    try {
      const form = new FormData(); form.append('file', current); form.append('message', $('#message').value);
      const pw = $('#hide-pw').value; if (pw) form.append('password', pw);
      C.saveBlob(stem(current.name) + '-chawder.png', await API.download('/api/hidden/hide', form));
      C.toast(t('hidden_hidden_ok'));
    } catch (err) { C.toast(C.errorText(err)); }
    btn.disabled = false; btn.classList.remove('busy');
  });
  $('#clean-go').addEventListener('click', async e => {
    if (!current) return C.toast(t('hidden_need_photo'));
    const btn = e.currentTarget; btn.disabled = true; btn.classList.add('busy');
    try {
      const form = new FormData(); form.append('file', current);
      const blob = await API.download('/api/hidden/clean', form);
      C.saveBlob(stem(current.name) + '-clean.' + (blob.type === 'image/jpeg' ? 'jpg' : 'png'), blob);
      C.toast(t('hidden_clean_ok'));
    } catch (err) { C.toast(C.errorText(err)); }
    btn.disabled = false; btn.classList.remove('busy');
  });
  $$('.tabs [data-tab]').forEach(b => b.addEventListener('click', () => {
    tab = b.dataset.tab;
    $$('.tabs [data-tab]').forEach(x => x.setAttribute('aria-selected', String(x === b)));
    $$('[data-panel]').forEach(p => { p.hidden = p.dataset.panel !== tab; });
  }));
  C.setContextAction({ labelKey: 'ctx_upload_photo', onClick: () => pick.click() });
  C.handoff.take().then(f => { if (f) setFile(f); });
});
})();
