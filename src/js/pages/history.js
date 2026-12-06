/* The visitor's own scans: only ids are kept on this device; the result is fetched from the server. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, t } = C;
const TONE = { known_malware: 'bad', known_phishing: 'bad', suspicious: 'warn', no_threats_detected: 'ok', incomplete: 'neutral' };
C.ready.then(() => {
  const list = $('#list'), out = $('#out');
  function render() {
    const items = C.store.get('chawder.history', []);
    list.innerHTML = '';
    if (!items.length) { const p = document.createElement('p'); p.className = 'hint'; p.textContent = t('history_empty'); list.appendChild(p); $('#clear').hidden = true; return; }
    for (const it of items) {
      const b = document.createElement('button'); b.type = 'button';
      const pill = document.createElement('span'); pill.className = 'pill tone-' + (TONE[it.verdict] || 'neutral'); pill.textContent = t('v_' + it.verdict);
      const target = document.createElement('bdi'); target.className = 'ind'; target.textContent = it.target_short || it.kind;
      const when = document.createElement('small'); when.textContent = C.ago(it.ts);
      b.append(pill, target, when);
      b.onclick = async () => {
        C.showScanning(out, ['history_load']);
        try { await C.renderResult(await API.get('/api/scans/' + encodeURIComponent(it.public_id)), out); }
        catch (err) { C.showError(out, err); }
      };
      list.appendChild(b);
    }
  }
  $('#clear').addEventListener('click', () => { C.store.set('chawder.history', []); render(); });
  render(); C.on('lang', render);
});
})();
