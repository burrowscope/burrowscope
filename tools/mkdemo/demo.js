// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// BurrowScope demo site: a stand-in for the server.
//
// The demo is the real web app with no backend. This classic script runs
// before the app's module and replaces window.fetch for /api/* requests,
// answering from demo-data.json: responses recorded from the real server
// with demo data loaded (see tools/mkdemo). Reading works everywhere,
// including row details, the live log and every export download. Anything
// that would scan, import or close the scan is refused with a
// message, which the app shows as its usual notice.
//
// Like the app, it builds DOM only with createElement/textContent.
(function () {
  'use strict';

  // The app signs in with a token kept in sessionStorage; any well-formed
  // value will do, since nothing here checks it.
  try { sessionStorage.setItem('burrowscope.token', 'demo_token_for_the_static_demo_site'); } catch { /* storage blocked */ }

  const realFetch = window.fetch.bind(window);
  let data = null;
  const load = () => (data ??= realFetch('demo-data.json').then((r) => r.json()));
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const REFUSED = 'This is the BurrowScope demo with sample data, so it cannot scan, import or close. Download BurrowScope to use it on your own vCenter.';

  // The app calls the API at the site root (fetch('/api/…')), whatever
  // path the demo itself is served from; nothing else is intercepted.
  window.fetch = async function demoFetch(input, init = {}) {
    const url = new URL(input instanceof Request ? input.url : String(input), location.href);
    if (url.origin !== location.origin || !url.pathname.startsWith('/api/')) return realFetch(input, init);
    const path = url.pathname;
    const method = init.method || (input instanceof Request ? input.method : 'GET');
    const d = await load();

    if (method.toUpperCase() !== 'GET') {
      return path === '/api/ping' ? new Response(null, { status: 204 }) : json({ error: REFUSED }, 403);
    }
    if (path === '/api/logs') {
      const after = Number(url.searchParams.get('after')) || 0;
      return json(after ? { entries: [], last: after } : d.logs);
    }
    if (Object.hasOwn(d.downloads, path)) {
      const f = d.downloads[path];
      const blob = await (await realFetch(f.file)).blob();
      return new Response(blob, { headers: { 'Content-Type': f.type, 'Content-Disposition': 'attachment; filename="' + f.name + '"' } });
    }
    if (Object.hasOwn(d.api, path)) return json(d.api[path]);
    return json({ error: 'no such endpoint' }, 404);
  };

  function banner(d) {
    const el = (tag, cls, text) => {
      const n = document.createElement(tag);
      if (cls) n.className = cls;
      if (text) n.textContent = text;
      return n;
    };
    const bar = el('div', 'demo-banner');
    bar.setAttribute('role', 'note');
    bar.setAttribute('aria-label', 'Demo');
    const text = el('span', 'demo-text');
    text.append(el('strong', '', 'Demo'), el('span', 'demo-muted', ' · sample data from ' + d.captured + ', nothing here is real'));
    const link = el('a', 'demo-link', 'Get BurrowScope →');
    link.href = d.link; // https only: checked by mkdemo
    link.rel = 'noopener noreferrer';
    bar.append(el('span', 'demo-dot'), text, link);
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
    load().then(banner);
  });
})();
