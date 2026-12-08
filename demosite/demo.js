// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// BurrowScope demo site: a stand-in for the server.
//
// The demo is the real web app with no backend. This classic script runs
// before the app's module and replaces window.fetch for /api/* requests,
// answering from demo-data.json: responses recorded from the real server
// with demo data loaded (see the demosite package). Reading works everywhere,
// including row details, the live log and every export download. A few
// actions (scenes, e.g. opening a kept scan) switch to a snapshot recorded
// after them. Anything else that would scan, import or change something is
// refused with a message, which the app shows as its usual notice, and file
// pickers say the demo can't open files. Quit and Close go back to the
// site's home page.
//
// Like the app, it builds DOM only with createElement/textContent.
(function () {
  'use strict';

  // The app signs in with a token kept in sessionStorage; any well-formed
  // value will do, since nothing here checks it.
  try { sessionStorage.setItem('burrowscope.token', 'demo_token_for_the_static_demo_site'); } catch { /* storage blocked */ }

  const realFetch = window.fetch.bind(window);
  let data = null;
  // A failed load is forgotten, so the app's Retry fetches it again.
  const load = () => (data ??= realFetch('demo-data.json')
    .then((r) => {
      if (!r.ok) throw new Error('Could not load the demo data (' + r.status + ').');
      return r.json();
    })
    .then((d) => {
      banner(d);
      return d;
    }, (err) => {
      data = null;
      throw err;
    }));
  // The snapshot being shown: demo-data.json's own, or a scene's.
  let shown = null;
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const REFUSED = 'This is the BurrowScope demo with sample data, so it can’t do that. Download BurrowScope to use it on your own vCenter.';
  const NO_FILES = 'This is the BurrowScope demo, so it can’t open files from your computer. Download BurrowScope to open and compare your own saved scans.';
  const HOME_DELAY_MS = 2500;

  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text) n.textContent = text;
    return n;
  };

  // Quit and Close have nothing to stop in the demo. After the app's own
  // confirm dialog, say so (in the app's busy overlay) and go back to the
  // site's home page. The request never settles, so the app doesn't go on
  // to its "stopped" or connect screen in the meantime.
  function leave(what, d) {
    const card = el('div', 'overlay-card');
    card.append(el('span', 'spinner'), el('span', '', 'This is the demo, so there is nothing to ' + what + '. Taking you back to the home page…'));
    const overlay = el('div', 'overlay');
    overlay.setAttribute('role', 'status');
    overlay.append(card);
    document.body.append(overlay);
    setTimeout(() => location.assign(d.link), HOME_DELAY_MS);
    return new Promise(() => {});
  }

  // A notice in the app's toast style, for actions that need your own data.
  function notice(message) {
    document.querySelector('.toast')?.remove();
    // In an open modal dialog (e.g. a Pro one), or it would be hidden behind it.
    const host = [...document.querySelectorAll('dialog')].filter((d) => d.matches(':modal')).pop() || document.body;
    const t = el('div', 'toast');
    t.setAttribute('role', 'alert');
    t.append(el('span', '', message));
    host.append(t);
    setTimeout(() => t.remove(), 8000);
  }

  // Every "open a file" in the app clicks a hidden file input. In the demo
  // there is nothing to open a file with: say so instead of showing the
  // browser's file picker.
  const isFile = (input) => input instanceof HTMLInputElement && input.type === 'file';
  const realClick = HTMLInputElement.prototype.click;
  HTMLInputElement.prototype.click = function demoClick() {
    if (isFile(this)) return notice(NO_FILES);
    return realClick.call(this);
  };
  if (HTMLInputElement.prototype.showPicker) {
    const realShowPicker = HTMLInputElement.prototype.showPicker;
    HTMLInputElement.prototype.showPicker = function demoShowPicker() {
      if (isFile(this)) return notice(NO_FILES);
      return realShowPicker.call(this);
    };
  }
  // A visible file input, or a label for one, would open the picker without
  // calling click(): stop that too.
  document.addEventListener('click', (e) => {
    const t = e.target instanceof Element ? e.target.closest('input[type=file], label') : null;
    const input = t instanceof HTMLLabelElement ? t.control : t;
    if (isFile(input)) {
      e.preventDefault();
      notice(NO_FILES);
    }
  }, true);

  // The app calls the API at the site root (fetch('/api/…')), whatever
  // path the demo itself is served from; nothing else is intercepted.
  window.fetch = async function demoFetch(input, init = {}) {
    const url = new URL(input instanceof Request ? input.url : String(input), location.href);
    if (url.origin !== location.origin || !url.pathname.startsWith('/api/')) return realFetch(input, init);
    const path = url.pathname;
    const method = init.method || (input instanceof Request ? input.method : 'GET');
    const d = await load();

    const snap = shown || d;

    if (method.toUpperCase() !== 'GET') {
      if (path === '/api/ping') return new Response(null, { status: 204 });
      if (path === '/api/quit') return leave('quit', d);
      if (path === '/api/disconnect') return leave('close', d);
      const scene = d.scenes?.[method.toUpperCase() + ' ' + path];
      if (scene) {
        shown = await (await realFetch(scene.file)).json();
        return json(scene.response, scene.status);
      }
      return json({ error: REFUSED }, 403);
    }
    if (path === '/api/logs') {
      const after = Number(url.searchParams.get('after')) || 0;
      return json(after ? { entries: [], last: after } : d.logs);
    }
    if (Object.hasOwn(snap.downloads, path)) {
      const f = snap.downloads[path];
      const blob = await (await realFetch(f.file)).blob();
      return new Response(blob, { headers: { 'Content-Type': f.type, 'Content-Disposition': 'attachment; filename="' + f.name + '"' } });
    }
    if (Object.hasOwn(snap.api, path)) return json(snap.api[path]);
    return json({ error: 'no such endpoint' }, 404);
  };

  function banner(d) {
    if (document.querySelector('.demo-banner')) return;
    const bar = el('div', 'demo-banner');
    bar.setAttribute('role', 'note');
    bar.setAttribute('aria-label', 'Demo');
    const text = el('span', 'demo-text');
    text.append(el('strong', '', 'Demo'), el('span', 'demo-muted', ' · sample data from ' + d.captured + ', nothing here is real'));
    const link = el('a', 'demo-link', 'Get BurrowScope →');
    link.href = d.link; // https only: checked by demosite
    link.rel = 'noopener noreferrer';
    bar.append(el('span', 'demo-dot'), text);
    // "Free | Pro": the same sample data in each edition's demo.
    if (d.switch) {
      const sw = el('span', 'demo-switch');
      sw.setAttribute('role', 'group');
      sw.setAttribute('aria-label', 'Edition');
      for (const [key, label] of [['free', 'Free'], ['pro', 'Pro']]) {
        const a = el('a', 'demo-ed' + (d.switch.current === key ? ' on' : ''), label);
        a.href = d.switch[key]; // relative or https only: checked by demosite
        if (d.switch.current === key) a.setAttribute('aria-current', 'page');
        sw.append(a);
      }
      bar.append(sw);
    }
    bar.append(link);
    document.body.append(bar);
  }

  // Opened from disk, the browser blocks the app's module script and
  // fetch, which would leave a blank page: say what to do instead.
  function needsServer() {
    const box = document.createElement('div');
    box.className = 'demo-file';
    const title = document.createElement('h1');
    title.textContent = 'Open this demo through a web server';
    const p1 = document.createElement('p');
    p1.textContent = 'Browsers do not run this page from a file on disk. In the BurrowScope source folder, run "make demo-serve" and open http://127.0.0.1:7650/, or put this folder on any static web host.';
    box.append(title, p1);
    document.getElementById('app').replaceChildren(box);
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (location.protocol === 'file:') return needsServer();
    load().catch(() => { /* the app shows the error and a Retry button */ });
  });
})();
