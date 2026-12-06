/* IP lookup page. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $ } = C;
C.ready.then(() => {
  const form = $('#scan-form'), input = $('#q'), out = $('#out'), btn = form.querySelector('button[type=submit]');
  const run = async query => {
    btn.disabled = true; btn.classList.add('busy');
    C.showScanning(out, ['blocklist', 'geo', 'rdap', 'internetdb']);
    try { await C.renderResult(await API.post('/api/scan/ip', { query }), out); }
    catch (err) { C.showError(out, err); }
    btn.disabled = false; btn.classList.remove('busy');
  };
  form.addEventListener('submit', e => { e.preventDefault(); run(input.value); });
  $('#mine').addEventListener('click', async () => {
    try { const me = await API.get('/api/whoami'); if (me.ip) { input.value = me.ip; run(me.ip); } else C.toast(C.t('ip_mine_none')); }
    catch (err) { C.toast(C.errorText(err)); }
  });
  C.setContextAction({ labelKey: 'ctx_new_ip', onClick: () => { input.focus(); input.select(); } });
  const q = C.params.get('q');
  if (q) { input.value = q; run(q); }
});
})();
