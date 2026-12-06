/* Admin console: sign in, manage the face roster, browse scan history and work incident cases. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, $$, t } = C;
const TONE = { known_malware: 'bad', known_phishing: 'bad', suspicious: 'warn', no_threats_detected: 'ok', incomplete: 'neutral' };
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const pill = verdict => el('span', 'pill tone-' + (TONE[verdict] || 'neutral'), t('v_' + verdict));
const loadImage = file => new Promise((res, rej) => { const img = new Image(); img.onload = () => res(img); img.onerror = rej; img.src = URL.createObjectURL(file); });

C.ready.then(async () => {
  const login = $('#login'), consolePane = $('#console');
  const show = signedIn => { C.store.set('chawder.admin', signedIn); login.hidden = signedIn; consolePane.hidden = !signedIn; if (signedIn) loadPeople(); };
  try { await API.get('/api/admin/me'); show(true); } catch (e) { show(false); }

  login.addEventListener('submit', async e => {
    e.preventDefault();
    const f = new FormData(login), err = $('#login-error'); err.textContent = '';
    try { const me = await API.post('/api/admin/login', { username: f.get('username'), password: f.get('password') }); $('.admin-name').textContent = me.username; login.reset(); show(true); }
    catch (ex) { err.textContent = C.errorText(ex); }
  });

  /* tabs */
  $$('[data-tab]').forEach(b => b.addEventListener('click', () => {
    $$('[data-tab]').forEach(x => x.setAttribute('aria-selected', String(x === b)));
    $$('[data-view]').forEach(v => { v.hidden = v.dataset.view !== b.dataset.tab; });
    ({ people: loadPeople, history: loadScans, cases: loadCases, account: () => {} })[b.dataset.tab]();
  }));

  /* people */
  async function describe(files) {
    const samples = [];
    for (const file of [...files].slice(0, 5)) {
      const s = await C.describePhoto(await loadImage(file));
      if (s.faces_found !== 1) throw { key: s.faces_found ? 'err_face_count' : 'err_no_face', name: file.name };
      samples.push(s);
    }
    return samples;
  }
  const status = $('#add-status');
  $('#add-person').addEventListener('submit', async e => {
    e.preventDefault();
    const form = e.target, files = form.photos.files;
    if (!files.length || files.length > 5) { status.textContent = t('err_sample_count'); return; }
    const btn = form.querySelector('button[type=submit]'); btn.disabled = true; btn.classList.add('busy');
    status.textContent = t('admin_reading_faces');
    try {
      const samples = await describe(files);
      await API.post('/api/admin/people', { name: form.name.value, samples });
      form.reset(); status.textContent = t('admin_saved'); loadPeople();
    } catch (ex) { status.textContent = C.errorText(ex) + (ex.name ? ' (' + ex.name + ')' : ''); }
    btn.disabled = false; btn.classList.remove('busy');
  });
  async function loadPeople() {
    const box = $('#people'); box.innerHTML = '';
    let people;
    try { people = await API.get('/api/admin/people'); } catch (ex) { return handle(ex); }
    if (!people.length) { box.appendChild(el('p', 'hint', t('admin_no_people'))); return; }
    for (const p of people) {
      const card = el('article', 'person');
      if (p.thumbnail_b64) { const img = el('img'); img.alt = ''; img.src = 'data:image/jpeg;base64,' + p.thumbnail_b64; card.appendChild(img); } else card.appendChild(el('div', 'ph'));
      const body = el('div');
      body.append(el('b', null, p.name), el('small', null, t('admin_samples', { n: p.samples })));
      const row = el('div', 'row');
      const rename = el('button', 'btn btn-ghost btn-sm', t('admin_rename'));
      rename.onclick = async () => { const name = prompt(t('admin_rename_prompt'), p.name); if (name && name.trim()) { try { await API.patch('/api/admin/people/' + p.id, { name }); loadPeople(); } catch (ex) { C.toast(C.errorText(ex)); } } };
      const more = el('label', 'btn btn-ghost btn-sm', t('admin_add_photos'));
      const input = el('input'); input.type = 'file'; input.accept = 'image/*'; input.multiple = true; input.hidden = true; more.appendChild(input);
      input.onchange = async () => { try { C.toast(t('admin_reading_faces')); await API.post('/api/admin/people/' + p.id + '/samples', { samples: await describe(input.files) }); loadPeople(); } catch (ex) { C.toast(C.errorText(ex)); } };
      const del = el('button', 'btn btn-danger btn-sm', t('admin_delete'));
      del.onclick = async () => {
        const ok = await C.ask('admin_delete_title', 'admin_delete_body', [{ labelKey: 'admin_delete', value: true, danger: true }, { labelKey: 'cancel', value: false }]);
        if (ok) { try { await API.del('/api/admin/people/' + p.id); loadPeople(); } catch (ex) { C.toast(C.errorText(ex)); } }
      };
      row.append(rename, more, del); body.appendChild(row); card.appendChild(body); box.appendChild(card);
    }
  }

  /* history */
  async function loadScans() {
    const q = new URLSearchParams({ limit: '200' });
    if ($('#f-kind').value) q.set('kind', $('#f-kind').value);
    if ($('#f-verdict').value) q.set('verdict', $('#f-verdict').value);
    if ($('#f-since').value) q.set('since', String(new Date($('#f-since').value).getTime() / 1000));
    const body = $('#scans'); body.innerHTML = '';
    let rows;
    try { rows = await API.get('/api/admin/scans?' + q); } catch (ex) { return handle(ex); }
    if (!rows.length) { const tr = el('tr'); const td = el('td', 'hint', t('admin_no_scans')); td.colSpan = 5; tr.appendChild(td); body.appendChild(tr); return; }
    for (const r of rows) {
      const tr = el('tr');
      const target = el('td'); target.appendChild(el('bdi', 'ind', r.target.length > 90 ? r.target.slice(0, 87) + '…' : r.target));
      const v = el('td'); v.appendChild(pill(r.verdict));
      const act = el('td');
      if (['url', 'qr', 'ip', 'file'].includes(r.kind)) {
        const b = el('button', 'btn btn-ghost btn-sm', t('admin_replay'));
        b.onclick = async () => { b.disabled = true; b.classList.add('busy'); try { const res = await API.post('/api/admin/scans/' + r.id + '/replay'); C.toast(t('admin_replayed', { v: t('v_' + res.verdict) })); loadScans(); } catch (ex) { C.toast(C.errorText(ex)); b.disabled = false; b.classList.remove('busy'); } };
        act.appendChild(b);
      }
      tr.append(el('td', null, C.fmtDate(r.created_at * 1000)), el('td', null, r.kind), target, v, act);
      body.appendChild(tr);
    }
  }
  ['#f-kind', '#f-verdict', '#f-since'].forEach(s => $(s).addEventListener('change', loadScans));

  /* cases */
  async function loadCases() {
    const box = $('#cases'); box.innerHTML = '';
    let cases;
    try { cases = await API.get('/api/admin/cases'); } catch (ex) { return handle(ex); }
    if (!cases.length) { box.appendChild(el('p', 'hint', t('admin_no_cases'))); return; }
    for (const c of cases) {
      const card = el('article', 'card case');
      const head = el('div', 'case-head');
      head.append(el('span', 'sev sev-' + c.severity, t('sev_case_' + c.severity)), el('b', null, t('pivot_' + c.kind)), el('bdi', 'ind', c.value), pill(c.worst_verdict));
      const meta = el('p', 'hint', t('admin_case_meta', { n: c.scan_ids.length, kinds: c.kinds.join(', '), status: t('case_' + c.status) }));
      const note = el('input', 'input'); note.value = c.note || ''; note.placeholder = t('admin_note'); note.maxLength = 1000;
      const row = el('div', 'row');
      const set = status => async () => { try { await API.patch('/api/admin/cases', { kind: c.kind, value: c.value, status, note: note.value }); loadCases(); } catch (ex) { C.toast(C.errorText(ex)); } };
      const confirm = el('button', 'btn btn-primary btn-sm', t('case_confirm')); confirm.onclick = set('confirmed');
      const dismiss = el('button', 'btn btn-ghost btn-sm', t('case_dismiss')); dismiss.onclick = set('dismissed');
      const reset = el('button', 'btn btn-ghost btn-sm', t('case_reset')); reset.onclick = set('suggested');
      row.append(confirm, dismiss, reset);
      card.append(head, meta, note, row); box.appendChild(card);
    }
  }

  /* account */
  $('#pw-change').addEventListener('submit', async e => {
    e.preventDefault();
    const f = new FormData(e.target), err = $('#pw-error'); err.textContent = '';
    try { await API.post('/api/admin/password', { old: f.get('old'), new: f.get('new') }); e.target.reset(); C.toast(t('admin_pw_changed')); }
    catch (ex) { err.textContent = C.errorText(ex.key === 'err_login' ? { key: 'err_old_password' } : ex); }
  });
  $('#logout').addEventListener('click', async () => { try { await API.post('/api/admin/logout'); } catch (e) { /* already out */ } location.reload(); });
  function handle(ex) { if (ex.status === 401) show(false); else C.toast(C.errorText(ex)); }
});
})();
