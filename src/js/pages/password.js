/* Password encryption lab: Python hashes and encrypts the password with every algorithm;
   here the crack-time estimates race as bars on a log scale. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, t } = C;
const DAY = 86400, YEAR = 31557600;
function human(sec) {
  if (sec == null) return t('pw_reversible');
  if (sec < 1) return t('pw_instant');
  const units = [[YEAR * 1e9, 'pw_u_gyears'], [YEAR * 1e6, 'pw_u_myears'], [YEAR * 1000, 'pw_u_kyears'], [YEAR, 'pw_u_years'], [DAY, 'pw_u_days'], [3600, 'pw_u_hours'], [60, 'pw_u_minutes'], [1, 'pw_u_seconds']];
  if (sec >= 1e30) return t('pw_forever');
  for (const [size, key] of units) if (sec >= size) return t(key, { n: C.fmtNum(Math.round(sec / size)) });
  return t('pw_instant');
}
C.ready.then(() => {
  const form = $('#pw-form'), pw = $('#pw'), out = $('#out'), btn = form.querySelector('button');
  $('#show').addEventListener('change', e => { pw.type = e.target.checked ? 'text' : 'password'; });
  form.addEventListener('submit', async e => {
    e.preventDefault();
    btn.disabled = true; btn.classList.add('busy'); C.mood('scan');
    try { render(await API.post('/api/password/lab', { password: pw.value })); }
    catch (err) { C.showError(out, err); }
    btn.disabled = false; btn.classList.remove('busy');
  });
  function render(lab) {
    out.innerHTML = '';
    const head = document.createElement('section'); head.className = 'panel';
    const h = document.createElement('h3'); h.textContent = t('pw_race_title');
    const p = document.createElement('p'); p.className = 'hint'; p.textContent = t('pw_race_hint', { length: lab.length, charset: lab.charset });
    head.append(h, p);
    const race = document.createElement('div'); race.className = 'race';
    head.appendChild(race); out.appendChild(head);
    const logs = lab.results.map(r => r.crack_seconds == null ? 0 : Math.log10(Math.max(1, r.crack_seconds)));
    const max = Math.max(12, ...logs);
    lab.results.forEach((r, i) => {
      const lane = document.createElement('div'); lane.className = 'lane';
      const name = document.createElement('div');
      const b = document.createElement('b'); b.textContent = r.name;
      const s = document.createElement('small'); s.textContent = t('pw_family_' + r.family) + (r.salted && r.family !== 'cipher' ? ' · ' + t('pw_salted') : '') + ' · ' + C.fmtNum(Math.round(r.millis * 10) / 10) + ' ms';
      name.append(b, s);
      const track = document.createElement('div'); track.className = 'track';
      const bar = document.createElement('div'); bar.className = 'bar';
      const time = document.createElement('span'); time.className = 'time'; time.textContent = r.family === 'cipher' ? t('pw_reversible') : human(r.crack_seconds);
      track.append(bar, time);
      const outp = document.createElement('div'); outp.className = 'out'; outp.textContent = r.output.length > 120 ? r.output.slice(0, 117) + '…' : r.output;
      lane.append(name, track, outp);
      const weak = r.crack_seconds != null && r.crack_seconds < DAY;
      if (weak) lane.classList.add('weak');
      if (r.family === 'cipher') {
        const row = document.createElement('div'); row.className = 'cipher-row';
        const dec = document.createElement('button'); dec.type = 'button'; dec.className = 'btn btn-ghost btn-sm'; dec.textContent = t('pw_decrypt');
        const res = document.createElement('span'); res.className = 'hint';
        dec.onclick = async () => {
          try { const d = await API.post('/api/password/decrypt', { algorithm: r.name, key: r.extra.key, nonce: r.extra.nonce, ciphertext: r.output }); res.textContent = t('pw_decrypted', { text: d.plaintext }); }
          catch (err) { res.textContent = C.errorText(err); }
        };
        row.append(dec, res); lane.appendChild(row);
        const note = document.createElement('p'); note.className = 'hint'; note.style.gridColumn = '2'; note.textContent = t('pw_cipher_note');
        lane.appendChild(note);
      }
      race.appendChild(lane);
      const pct = r.family === 'cipher' ? 0 : Math.max(2, logs[i] / max * 100);
      if (C.reduce) { bar.style.width = pct + '%'; if (weak) lane.classList.add('shatter'); return; }
      bar.animate([{ width: '0%' }, { width: pct + '%' }], { duration: 2000, easing: 'cubic-bezier(.2,.8,.2,1)', fill: 'forwards' })
        .finished.then(() => { if (weak) lane.classList.add('shatter'); });
    });
    const anyWeak = lab.results.some(r => r.crack_seconds != null && r.crack_seconds < DAY);
    C.mood(anyWeak ? 'danger' : 'safe');
    const advice = document.createElement('section'); advice.className = 'panel';
    const ah = document.createElement('h3'); ah.textContent = t('pw_lesson_title');
    const ap = document.createElement('p'); ap.textContent = t('pw_lesson');
    advice.append(ah, ap); out.appendChild(advice);
  }
  C.setContextAction({ labelKey: 'ctx_new_password', onClick: () => pw.focus() });
});
})();
