/* The site-wide security assistant: a floating button that opens a chat drawer. History stays in this tab only. */
(function () {
'use strict';
const C = window.Chawder, { t } = C;
C.ready.then(() => {
  const btn = document.createElement('button');
  btn.className = 'assist-btn'; btn.type = 'button';
  btn.setAttribute('aria-expanded', 'false');
  btn.innerHTML = '<svg aria-hidden="true"><use href="#i-chat"/></svg>';
  const setLabel = () => { btn.title = t('assist_open'); btn.setAttribute('aria-label', btn.title); };
  setLabel(); C.on('lang', setLabel);
  let drawer = null;
  const close = () => { if (drawer) { drawer.remove(); drawer = null; btn.setAttribute('aria-expanded', 'false'); btn.focus(); } };
  btn.addEventListener('click', () => {
    if (drawer) return close();
    drawer = document.createElement('section');
    drawer.className = 'drawer'; drawer.setAttribute('role', 'dialog'); drawer.setAttribute('aria-label', t('assist_title'));
    const head = document.createElement('header');
    const title = document.createElement('b'); title.textContent = t('assist_title');
    const x = document.createElement('button'); x.className = 'icon-btn'; x.type = 'button'; x.setAttribute('aria-label', t('close'));
    x.innerHTML = '<svg aria-hidden="true"><use href="#i-close"/></svg>'; x.onclick = close;
    head.append(title, x);
    const chat = C.chat({ storeKey: 'chawder.assistant' });
    const log = chat.querySelector('.chat-log');
    if (!log.children.length) { const hello = document.createElement('div'); hello.className = 'msg model'; hello.textContent = t('assist_hello'); log.appendChild(hello); }
    drawer.append(head, chat);
    drawer.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
    document.body.appendChild(drawer);
    btn.setAttribute('aria-expanded', 'true');
    chat.querySelector('input').focus();
  });
  document.body.appendChild(btn);
});
})();
