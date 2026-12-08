/* Password encryption lab. Python runs the word-list attack, hashes and encrypts the password with every
   algorithm and estimates the guesses needed; this page turns that into three live views:
   the crack race (attackers against a sped-up clock), the word-list replay and the wall of bricks. */
(function () {
'use strict';
const C = window.Chawder, API = window.ChawderApi, { $, t } = C;
const DAY = 86400, YEAR = 31557600;
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
function human(sec) {
  if (sec == null) return t('pw_reversible');
  if (sec < 1) return t('pw_instant');
  const units = [[YEAR * 1e9, 'pw_u_gyears'], [YEAR * 1e6, 'pw_u_myears'], [YEAR * 1000, 'pw_u_kyears'], [YEAR, 'pw_u_years'], [DAY, 'pw_u_days'], [3600, 'pw_u_hours'], [60, 'pw_u_minutes'], [1, 'pw_u_seconds']];
  if (sec >= 1e30) return t('pw_forever');
  for (const [size, key] of units) if (sec >= size) return t(key, { n: C.fmtNum(Math.round(sec / size)) });
  return t('pw_instant');
}
const sci = n => n < 1e6 ? C.fmtNum(Math.round(n)) : n.toExponential(1).replace('e+', ' × 10^');
let stopAll = () => {};

C.ready.then(() => {
  const form = $('#pw-form'), pw = $('#pw'), out = $('#out'), btn = form.querySelector('button');
  $('#show').addEventListener('change', e => { pw.type = e.target.checked ? 'text' : 'password'; });

  /* ---------- before the race: the attackers wait at the start while the password builds up ---------- */
  let pre = null;
  function preview() {
    const box = el('section', 'panel pre');
    box.append(el('h3', '', t('pw_pre_title')), el('p', 'hint', t('pw_pre_hint')));
    const grid = el('div', 'pre-grid');
    const start = el('div', 'pre-start');
    ['laptop', 'gamer', 'rig', 'cloud'].forEach((id, i) => {
      const row = el('div', 'pre-atk'); row.style.setProperty('--i', i);
      const car = el('span', 'pre-car'); car.setAttribute('aria-hidden', 'true');
      row.append(car, el('span', 'pre-name', t('pw_atk_' + id)), el('span', 'pre-track'));
      start.appendChild(row);
    });
    const meter = el('div', 'pre-meter');
    const count = el('b', 'pre-count', '0'), countL = el('small', '', t('pw_pre_chars'));
    const bricks = el('div', 'pre-bricks'); bricks.setAttribute('aria-hidden', 'true');
    const kinds = el('div', 'pre-kinds');
    const KIND = { lower: /[a-z]/, upper: /[A-Z]/, digit: /[0-9]/, symbol: /[^a-zA-Z0-9]/ };
    const kindEls = Object.keys(KIND).map(k => { const e = el('span', 'k-' + k, t('pw_wall_' + k)); kinds.appendChild(e); return [k, e]; });
    meter.append(el('div', 'pre-num', null), bricks, kinds);
    meter.firstChild.append(count, countL);
    grid.append(start, meter); box.appendChild(grid);
    out.innerHTML = ''; out.appendChild(box);
    let shown = 0;
    const update = () => {
      const v = pw.value, chars = [...v].slice(0, 40);
      count.textContent = C.fmtNum([...v].length);
      while (bricks.children.length > chars.length) bricks.lastChild.remove();
      chars.forEach((ch, i) => {
        const k = Object.keys(KIND).find(k => KIND[k].test(ch));
        let b = bricks.children[i];
        if (!b) { b = el('i'); bricks.appendChild(b); if (i >= shown) C.sound.play('key'); }
        b.className = 'k-' + k;
      });
      shown = chars.length;
      kindEls.forEach(([k, e]) => e.classList.toggle('on', KIND[k].test(v)));
      box.style.setProperty('--rev', Math.min(1, chars.length / 16));
    };
    pw.addEventListener('input', () => { if (pre) pre(); C.emit('pw:typing', [...pw.value].length); });
    update();
    return update;
  }
  pre = preview();
  form.addEventListener('submit', async e => {
    e.preventDefault();
    stopAll();
    btn.disabled = true; btn.classList.add('busy'); C.mood('scan');
    try { render(await API.post('/api/password/lab', { password: pw.value }), pw.value); }
    catch (err) { C.showError(out, err); }
    btn.disabled = false; btn.classList.remove('busy');
  });

  function render(lab, password) {
    pre = null;
    out.innerHTML = '';
    const timers = [], frames = [];
    stopAll = () => { timers.forEach(clearTimeout); frames.forEach(cancelAnimationFrame); };
    const later = (fn, ms) => timers.push(setTimeout(fn, ms));
    const algos = lab.results.filter(r => r.family !== 'cipher');

    /* ---------- summary and tabs: one view at a time, each starts when first opened ---------- */
    const KEYS = ['race', 'list', 'wall', 'algos'], panes = {}, onOpen = {}, opened = new Set(), tabBtns = {};
    const md5 = algos[0], best = algos[algos.length - 1];
    const cloud = lab.attackers[lab.attackers.length - 1];
    const worst = 10 ** lab.guesses_log10 / (md5.guesses_per_second * cloud.scale);
    const secs = lab.attackers.map(a => 10 ** lab.guesses_log10 / (md5.guesses_per_second * a.scale));
    C.emit('pw:lab', { secs, labels: secs.map(v => v < 1 ? t('pw_sum_instant') : human(v)) });
    const level = worst < DAY ? 'bad' : worst < YEAR * 100 ? 'warn' : 'ok';
    const summary = el('section', 'lab-summary s-' + level);
    const sumText = el('div');
    sumText.append(el('small', '', t('pw_sum_label')), el('b', '', worst < 1 ? t('pw_sum_instant') : t('pw_sum_time', { time: human(worst) })), el('p', 'hint', t('pw_sum_hint')));
    const tiles = el('div', 'lab-tiles');
    const tile = (key, label, value, tone) => {
      const b = el('button', 'lab-tile t-' + tone); b.type = 'button';
      b.append(el('small', '', label), el('b', '', value)); b.onclick = () => show(key); tiles.appendChild(b);
    };
    const needBitsAll = Math.round(lab.guesses_log10 * Math.log2(10));
    tile('list', t('pw_tile_list'), lab.attack.found ? t('pw_tile_found', { word: lab.attack.word }) : t('pw_tile_missing'), lab.attack.found ? 'bad' : 'ok');
    tile('wall', t('pw_tile_wall'), t('pw_wall_real', { n: needBitsAll }), needBitsAll < 64 ? 'bad' : 'ok');
    tile('algos', t('pw_tile_best', { name: best.name }), human(best.crack_seconds), best.crack_seconds < DAY ? 'bad' : 'ok');
    summary.append(sumText, tiles);
    const tabs = el('div', 'tabs lab-tabs'); tabs.setAttribute('role', 'tablist');
    KEYS.forEach(k => {
      const b = el('button', '', t('pw_tab_' + k)); b.type = 'button'; b.setAttribute('role', 'tab'); b.setAttribute('aria-selected', String(k === 'race'));
      b.onclick = () => show(k); tabs.appendChild(b); tabBtns[k] = b;
      panes[k] = el('div', 'lab-pane'); panes[k].setAttribute('role', 'tabpanel'); panes[k].hidden = k !== 'race';
    });
    out.append(summary, tabs, ...KEYS.map(k => panes[k]));
    function show(k) {
      KEYS.forEach(o => { tabBtns[o].setAttribute('aria-selected', String(o === k)); panes[o].hidden = o !== k; });
      if (!opened.has(k)) { opened.add(k); onOpen[k] && onOpen[k](); }
      tabs.scrollIntoView({ block: 'nearest', behavior: C.reduce ? 'auto' : 'smooth' });
    }

    /* ---------- 1. the crack race ---------- */
    const race = el('section', 'panel crack');
    race.append(el('h3', '', t('pw_race2_title')), el('p', 'hint', t('pw_race2_hint')));
    const pick = el('div', 'chips'); pick.setAttribute('role', 'radiogroup'); pick.setAttribute('aria-label', t('pw_stored_as'));
    const pickLabel = el('span', 'hint', t('pw_stored_as'));
    const top = el('div', 'crack-top'); top.append(pickLabel, pick);
    const clock = el('div', 'clock'); clock.setAttribute('aria-live', 'polite');
    const clockN = el('b', '', '0'), clockS = el('small', '', t('pw_clock_fast'));
    clock.append(el('small', '', t('pw_clock')), clockN, clockS);
    const lanesBox = el('div', 'atk-lanes');
    const body = el('div', 'crack-body'); body.append(lanesBox, clock);
    race.append(top, body); panes.race.appendChild(race);
    let chosen = algos[0];
    algos.forEach(a => {
      const b = el('button', 'chip', a.name); b.type = 'button'; b.setAttribute('role', 'radio');
      b.setAttribute('aria-checked', String(a === chosen));
      b.onclick = () => { chosen = a; pick.querySelectorAll('.chip').forEach(x => x.setAttribute('aria-checked', String(x === b))); runRace(); };
      pick.appendChild(b);
    });
    const lanes = lab.attackers.map(a => {
      const lane = el('div', 'atk');
      const who = el('div', 'who'); who.append(el('b', '', t('pw_atk_' + a.id)), el('small', '', t('pw_atk_' + a.id + '_d')));
      const track = el('div', 'atk-track'), fill = el('div', 'atk-fill'), stream = el('div', 'atk-stream');
      stream.setAttribute('dir', 'ltr'); track.append(fill, stream);
      const res = el('div', 'atk-res');
      lane.append(who, track, res); lanesBox.appendChild(lane);
      return { a, lane, fill, stream, res };
    });
    const CH = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%&*';
    const noise = n => Array.from({ length: n }, () => CH[Math.random() * CH.length | 0]).join('');
    let raceFrame = 0;
    function runRace() {
      cancelAnimationFrame(raceFrame);
      const need = lanes.map(l => 10 ** lab.guesses_log10 / (chosen.guesses_per_second * l.a.scale));
      lanes.forEach(l => { l.lane.className = 'atk'; l.fill.style.width = '0%'; l.res.textContent = t('pw_tries_sec', { n: sci(chosen.guesses_per_second * l.a.scale) }); });
      const t0 = performance.now(); let lastTick = 0, cracked = 0;
      const step = now => {
        const real = (now - t0) / 1000;
        const sim = C.reduce ? 1e13 : 10 ** (real * 1.6) - 1;
        clockN.textContent = human(sim);
        let live = 0;
        lanes.forEach((l, i) => {
          if (l.done) return;
          const n = need[i];
          l.fill.style.width = (Math.min(1, Math.log10(1 + sim) / Math.log10(1 + Math.max(n, 1))) * 100) + '%';
          if (sim >= n) {
            l.done = true; l.lane.classList.add('got'); cracked++;
            l.stream.textContent = t('pw_found_word', { pw: password.length > 24 ? password.slice(0, 22) + '…' : password });
            l.res.textContent = n < 1 ? t('pw_instant') : t('pw_found_it', { time: human(n) });
            C.sound.play('danger');
          } else if (real > 7) {
            l.done = true; l.lane.classList.add('held');
            l.stream.textContent = t('pw_still_going');
            l.res.textContent = t('pw_gave_up', { time: human(n) });
          } else {
            live++;
            l.stream.textContent = Array.from({ length: 5 }, () => noise(Math.min(14, Math.max(4, password.length)))).join('   ');
          }
        });
        if (now - lastTick > 110 && live) { C.sound.play('key'); lastTick = now; }
        clockS.textContent = live ? t('pw_clock_fast') : t('pw_clock_done');
        if (live) { raceFrame = requestAnimationFrame(step); frames.push(raceFrame); }
        else C.mood(cracked ? 'danger' : 'safe');
      };
      lanes.forEach(l => { l.done = false; });
      raceFrame = requestAnimationFrame(step); frames.push(raceFrame);
    }

    /* ---------- 2. word list replay  +  3. the wall ---------- */
    const list = el('section', 'panel');
    list.append(el('h3', '', t('pw_list_title')), el('p', 'hint', t('pw_list_hint', { n: C.fmtNum(lab.attack.list_size) })));
    const term = el('div', 'wordlist'); term.setAttribute('dir', 'ltr');
    const verdict = el('p', 'wordlist-end'); verdict.setAttribute('aria-live', 'polite');
    list.append(term, verdict);

    const wall = el('section', 'panel');
    wall.append(el('h3', '', t('pw_wall_title')), el('p', 'hint', t('pw_wall_hint')));
    const stage = el('div', 'wall'); stage.setAttribute('aria-hidden', 'true');
    const tower = el('div', 'tower'), reachLine = el('div', 'wall-line reach'), realLine = el('div', 'wall-line real');
    reachLine.appendChild(el('span', '', t('pw_wall_reach')));
    const realLabel = el('span'); realLine.appendChild(realLabel);
    stage.append(tower, reachLine, realLine);
    const legend = el('div', 'wall-legend');
    ['lower', 'upper', 'digit', 'symbol'].forEach(k => legend.appendChild(el('span', 'k-' + k, t('pw_wall_' + k))));
    const wallNote = el('p', 'hint'); wallNote.setAttribute('aria-live', 'polite');
    wall.append(stage, legend, wallNote);
    panes.list.appendChild(list); panes.wall.appendChild(wall);

    // the replay: Python's sampled trail, typed out line by line
    term.appendChild(el('div', 'wl-dim', t('pw_list_loading')));
    const rule = r => t('pw_rule_' + r);
    onOpen.list = () => {
    lab.attack.trail.forEach((s, i) => later(() => {
      const row = el('div', i === lab.attack.trail.length - 1 && lab.attack.found ? 'wl-hit' : '');
      const n = el('span', 'wl-n', '#' + C.fmtNum(s.n)), g = el('span', 'wl-g', s.guess), r = el('span', 'wl-r', rule(s.rule));
      row.append(n, g, r); term.appendChild(row);
      while (term.children.length > 9) term.firstChild.remove();
      if (i % 2 === 0) C.sound.play('key');
    }, C.reduce ? 0 : 400 + i * 70));
    later(() => {
      verdict.className = 'wordlist-end ' + (lab.attack.found ? 'bad' : 'ok');
      verdict.textContent = lab.attack.found
        ? t('pw_list_match', { n: C.fmtNum(lab.attack.tries), word: lab.attack.word, rule: rule(lab.attack.rule) })
        : t('pw_list_miss', { n: C.fmtNum(lab.attack.tries) });
      if (lab.attack.found) C.sound.play('danger');
    }, C.reduce ? 0 : 500 + lab.attack.trail.length * 70);
    };

    // the wall: one brick per character, as thick as the bits it adds; the attacker can reach 64 bits
    const BITS = { lower: 4.7, upper: 5.7, digit: 3.3, symbol: 6.6 };
    const kind = ch => /[a-z]/.test(ch) ? 'lower' : /[A-Z]/.test(ch) ? 'upper' : /[0-9]/.test(ch) ? 'digit' : 'symbol';
    const chars = [...password].slice(0, 32);
    const hollow = lab.attack.found ? lab.attack.word.length : 0;
    const rough = chars.reduce((n, ch) => n + BITS[kind(ch)], 0);
    const wallBits = Math.log2(lab.charset) * password.length, fit = wallBits / Math.max(rough, 1);
    const needBits = Math.max(0, lab.guesses_log10 * Math.log2(10));
    const REACH = 64, scale = 100 / Math.max(wallBits * 1.08, REACH * 1.2);
    reachLine.style.bottom = (REACH * scale) + '%';
    chars.forEach((ch, i) => {
      const k = kind(ch);
      const b = el('i', 'k-' + k + (i < hollow ? ' hollow' : ''), '•');
      b.style.height = `calc(${BITS[k] * fit * scale}% - 2px)`;
      b.style.animationDelay = (C.reduce ? 0 : i * 70) + 'ms';
      if (i % 2) b.style.marginInlineStart = '18%';
      tower.appendChild(b);
    });
    const over = needBits < REACH;
    onOpen.wall = () => {
    later(() => {
      if (hollow) stage.classList.add('crumble');
      realLabel.textContent = t('pw_wall_real', { n: Math.round(needBits) });
      realLine.classList.add(over ? 'bad' : 'ok');
      realLine.style.bottom = (Math.min(needBits, wallBits) * scale) + '%';
    }, C.reduce ? 0 : 400 + chars.length * 70);
    later(() => {
      wallNote.textContent = (hollow ? t('pw_wall_bits', { wall: Math.round(wallBits), need: Math.round(needBits) }) : t('pw_wall_full', { need: Math.round(needBits) })) + ' '
        + (hollow ? t('pw_wall_word', { word: lab.attack.word }) + ' ' : '')
        + (over ? t('pw_wall_over') : t('pw_wall_held'));
    }, C.reduce ? 0 : 1600 + chars.length * 70);
    };

    /* ---------- 4. every algorithm, as before ---------- */
    const head = el('section', 'panel');
    head.append(el('h3', '', t('pw_race_title')), el('p', 'hint', t('pw_race_hint', { length: lab.length, charset: lab.charset })));
    const algoBox = el('div', 'race'); head.appendChild(algoBox); panes.algos.appendChild(head);
    const logs = lab.results.map(r => r.crack_seconds == null ? 0 : Math.log10(Math.max(1, r.crack_seconds)));
    const max = Math.max(12, ...logs), bars = [];
    lab.results.forEach((r, i) => {
      const lane = el('div', 'lane');
      const name = el('div');
      name.append(el('b', '', r.name), el('small', '', t('pw_family_' + r.family) + (r.salted && r.family !== 'cipher' ? ' · ' + t('pw_salted') : '') + ' · ' + C.fmtNum(Math.round(r.millis * 10) / 10) + ' ms'));
      const track = el('div', 'track'), bar = el('div', 'bar');
      track.append(bar, el('span', 'time', r.family === 'cipher' ? t('pw_reversible') : human(r.crack_seconds)));
      const outp = el('div', 'out');
      if (r.family === 'cipher') outp.appendChild(el('small', '', t('pw_cipher_label')));
      outp.appendChild(el('code', '', r.output.length > 120 ? r.output.slice(0, 117) + '…' : r.output));
      lane.append(name, track, outp);
      const weak = r.crack_seconds != null && r.crack_seconds < DAY;
      if (weak) lane.classList.add('weak');
      if (r.family === 'cipher') {
        lane.classList.add('cipher');
        const row = el('div', 'cipher-row');
        const dec = el('button', 'btn btn-ghost btn-sm', t('pw_decrypt')); dec.type = 'button';
        const res = el('span', 'hint');
        dec.onclick = async () => {
          try { const d = await API.post('/api/password/decrypt', { algorithm: r.name, key: r.extra.key, nonce: r.extra.nonce, ciphertext: r.output }); res.textContent = t('pw_decrypted', { text: d.plaintext }); }
          catch (err) { res.textContent = C.errorText(err); }
        };
        row.append(dec, res); lane.appendChild(row);
        lane.appendChild(el('p', 'hint lane-note', t('pw_cipher_note')));
      }
      algoBox.appendChild(lane);
      const pct = r.family === 'cipher' ? 0 : Math.max(2, logs[i] / max * 100);
      if (C.reduce) { bar.style.width = pct + '%'; return; }
      bars.push(() => bar.animate([{ width: '0%' }, { width: pct + '%' }], { duration: 2000, easing: 'cubic-bezier(.2,.8,.2,1)', fill: 'forwards' })
        .finished.then(() => { if (weak) lane.classList.add('shatter'); }));
    });
    onOpen.algos = () => bars.forEach(f => f());
    const advice = el('section', 'panel');
    advice.append(el('h3', '', t('pw_lesson_title')), el('p', '', t('pw_lesson')));
    panes.algos.appendChild(advice);

    opened.add('race'); runRace();
    summary.scrollIntoView({ block: 'nearest', behavior: C.reduce ? 'auto' : 'smooth' });
  }
  C.setContextAction({ labelKey: 'ctx_new_password', onClick: () => pw.focus() });
});
})();
