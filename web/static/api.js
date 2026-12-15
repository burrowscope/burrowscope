// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// API client. Every call carries the per-run bearer token; there are no
// cookies, so other sites (and other servers on this machine) never see it.
// The token lives in sessionStorage: it survives reloads of this tab but is
// not written to the browser profile for longer than the tab is open.

const TOKEN_KEY = 'burrowscope.token';
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;

export class AuthError extends Error {}

let token = null;

function store(t) {
  token = t;
  try { sessionStorage.setItem(TOKEN_KEY, t); } catch { /* storage blocked: keep it in memory */ }
}

/**
 * Get the API token. The browser is launched with a one-time #boot= code,
 * which is exchanged for the token; the terminal link carries #token=
 * directly. Either way the secret is removed from the address bar.
 * Throws AuthError with the server's message if the code is refused.
 */
export async function initToken() {
  const m = location.hash.match(/^#(boot|token)=([A-Za-z0-9_-]+)$/);
  if (m) {
    history.replaceState(null, '', location.pathname + location.search);
    if (!TOKEN_RE.test(m[2])) throw new AuthError('This link is not valid.');
    if (m[1] === 'token') {
      store(m[2]);
      return true;
    }
    const res = await fetch('/api/session', {
      method: 'POST', credentials: 'omit', cache: 'no-store',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ boot: m[2] }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok || typeof body.token !== 'string' || !TOKEN_RE.test(body.token)) {
      forgetToken();
      throw new AuthError(body.error || 'This link is not valid.');
    }
    store(body.token);
    return true;
  }
  // A token already in memory (just signed in, with storage blocked) stays.
  if (token == null) {
    try { token = sessionStorage.getItem(TOKEN_KEY); } catch { /* storage blocked: nothing kept */ }
  }
  return token != null && TOKEN_RE.test(token);
}

/**
 * How this server is opened: mode "link" (the private link printed in the
 * terminal) or "login" (a network service: username and password), and
 * the edition's name, before signing in.
 */
export async function authInfo() {
  const res = await fetch('/api/auth', { credentials: 'omit', cache: 'no-store' });
  const body = await res.json().catch(() => ({}));
  return { mode: body.mode === 'login' ? 'login' : 'link', edition: typeof body.edition === 'string' ? body.edition : '' };
}

/** Sign in to a network service; keeps the session token like the link's. */
export async function login(username, password) {
  const res = await fetch('/api/login', {
    method: 'POST', credentials: 'omit', cache: 'no-store',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || typeof body.token !== 'string' || !TOKEN_RE.test(body.token)) {
    throw new Error(body.error || 'Sign-in failed.');
  }
  store(body.token);
}

/** Sign out: end the session on the server and forget the token. */
export async function logout() {
  try {
    await request('POST', '/api/logout', undefined, true);
  } finally {
    forgetToken();
  }
}

function forgetToken() {
  token = null;
  try { sessionStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ }
}

async function request(method, path, body, raw = false) {
  const headers = { Authorization: 'Bearer ' + token };
  const init = { method, headers, credentials: 'omit', cache: 'no-store' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    // A string or a file is sent as it is: a scan file is streamed from
    // disk, never read into a string (they can be larger than one can be).
    init.body = typeof body === 'string' || body instanceof Blob ? body : JSON.stringify(body);
  }
  const res = await fetch(path, init);
  if (res.status === 401) {
    forgetToken();
    throw new AuthError('signed out');
  }
  if (!res.ok) {
    let body = {};
    try { body = await res.json(); } catch { /* not JSON */ }
    const err = new Error(body.error || res.status + ' ' + res.statusText);
    err.status = res.status;
    // An untrusted vCenter certificate, for the user to check and pin.
    if (body.certificate) err.certificate = body.certificate;
    throw err;
  }
  return raw ? res : res.json();
}

// call is the raw API request, for edition modules (see plugins.js).
export const call = (method, path, body) => request(method, path, body);

const SCAN_POLL_MS = 1000;

// scan follows a scan, which the server runs on its own: a connect or
// refresh answers when the scan has finished, or, when it takes longer
// (behind a proxy that drops slow requests too), at once with
// { scanning: true }. GET /api/scan then answers the same way until the
// scan is done, and finally as the connect or refresh would have.
let scanning = null; // the id of the scan being followed

async function scan(started) {
  scanning = null;
  try {
    let res = await started;
    while (res?.scanning === true) {
      scanning = res.id;
      await new Promise((r) => setTimeout(r, SCAN_POLL_MS));
      res = await request('GET', '/api/scan?id=' + encodeURIComponent(String(res.id)));
    }
    return res;
  } finally {
    scanning = null;
  }
}

export const api = {
  state: () => request('GET', '/api/state'),
  connect: (creds) => scan(request('POST', '/api/connect', creds)),
  demo: () => request('POST', '/api/demo'),
  importScan: (file) => request('POST', '/api/import', file),
  refresh: () => scan(request('POST', '/api/refresh')),
  // Before the first 202 there is no id yet: then the running scan.
  cancelScan: () => request('POST', '/api/scan/cancel' + (scanning == null ? '' : '?id=' + encodeURIComponent(String(scanning)))),
  disconnect: () => request('POST', '/api/disconnect'),
  // Saves the theme and/or Recent, when BurrowScope keeps them (state.prefs).
  setPrefs: (prefs) => request('POST', '/api/prefs', prefs),
  overview: () => request('GET', '/api/overview'),
  logs: (after) => request('GET', '/api/logs?after=' + encodeURIComponent(String(after))),
  ping: () => request('POST', '/api/ping', undefined, true),
  quit: () => request('POST', '/api/quit', undefined, true),
  views: () => request('GET', '/api/views'),
  view: (id) => request('GET', '/api/views/' + encodeURIComponent(id)),
  rowDetail: (id, i, rev) => request('GET', '/api/views/' + encodeURIComponent(id) + '/rows/' + Number(i) + '?rev=' + Number(rev)),
};

/** Download an export through fetch so the token rides in a header. */
export async function download(path) {
  const res = await request('GET', path, undefined, true);
  const blob = await res.blob();
  const cd = res.headers.get('Content-Disposition') || '';
  const m = cd.match(/filename="([A-Za-z0-9._-]+)"/);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; // blob: URL we just created, not data from the inventory
  a.download = m ? m[1] : 'burrowscope-export';
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
