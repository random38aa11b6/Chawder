/* Link and website scanner page. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $ } = C;
C.ready.then(() => {
  const form = $('#scan-form'), input = $('#url'), out = $('#out'), btn = form.querySelector('button');
  input.addEventListener('input', () => C.emit('hero:url', input.value));
  const run = async url => {
    C.emit('hero:url', url);
    btn.disabled = true; btn.classList.add('busy');
    C.showScanning(out, ['phishing_database', 'openphish', 'virustotal', 'rdap', 'dns', 'site_security']);
    try { await C.renderResult(await API.post('/api/scan/link', { url }), out); }
    catch (err) { C.showError(out, err); }
    btn.disabled = false; btn.classList.remove('busy');
  };
  form.addEventListener('submit', e => { e.preventDefault(); run(input.value); });
  C.setContextAction({ labelKey: 'ctx_new_link', onClick: () => { input.focus(); input.select(); } });
  const u = C.params.get('u');
  if (u) { input.value = u; run(u); }
});
})();
