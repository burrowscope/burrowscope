// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// BurrowScope single-page app. No framework and no build step: the server
// embeds these files as-is. See dom.js for the XSS rules every render follows.

import { h, s as svg, icon, mount } from './dom.js';
import { api, call, initToken, download, AuthError, authInfo, login, logout } from './api.js';
import { registered } from './plugins.js';

const root = document.getElementById('app');

const GROUPS = ['Compute', 'Storage', 'Network', 'Health & hygiene', 'Compliance'];
const MAX_SCAN_FILE = 2 * 1024 * 1024 * 1024; // inventory.MaxScanBytes
// Lookup tables keyed by server-sent strings have no prototype, so a tone
// like "constructor" finds nothing rather than an inherited function.
const TONES = { __proto__: null, ok: 't-ok', warn: 't-warn', crit: 't-crit', muted: 't-muted' };
const SEVERITY_DOT = { __proto__: null, crit: 'd-crit', warn: 'd-warn', muted: 'd-info' };
const ROW_PAGE = 500;
const FILTER_DELAY_MS = 150; // typing pause before the table is filtered
const RECENT_KEY = 'burrowscope.recent';
const FINGERPRINT_RE = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/;
const THEME_KEY = 'burrowscope.theme';
const THEMES = ['system', 'light', 'dark'];
// Views kept for quick switching, least recently shown dropped first:
// at most this many, and this many cells together (~90 bytes of heap a
// cell, search text included). The view on screen is always kept.
const CACHE_VIEWS = 12;
const CACHE_CELLS = 1_500_000;
const PENDING_POLL_MS = 3000;
const PENDING_TRIES = 4; // failed polls in a row before the watch gives up
const HEARTBEAT_MS = 30000; // without a terminal, BurrowScope quits when these stop
const LOG_POLL_MS = 1500;
const LOG_KEEP = 5000;
const LOG_LEVELS = ['DEBUG', 'INFO', 'WARN', 'ERROR'];
const LOG_TONES = { __proto__: null, DEBUG: 'muted', INFO: 'ok', WARN: 'warn', ERROR: 'crit' };
// Features of BurrowScope Pro, shown in the free edition as placeholders.
// An edition module that registers an action with the same key replaces it.
const PRO_SITE = 'burrowscope.com';
// Help & feedback: fixed addresses only. BurrowScope sends nothing itself;
// these open the user's email app or browser.
const SUPPORT_EMAIL = 'support@burrowscope.com';
const ROADMAP_URL = 'https://burrowscope.com/roadmap/';
// Check for updates opens the download page; nothing is sent from here.
const DOWNLOAD_URL = 'https://burrowscope.com/download/';
// place: 'bar' (a top-bar button), 'export' or 'more' (a menu item).
const PRO_FEATURES = [
  { key: 'compare', place: 'bar', icon: 'compare', label: 'Compare…', title: 'Compare scans',
    text: 'Compare this scan with earlier saved scans to see what was added, removed or changed.' },
  { key: 'report', place: 'export', icon: 'report', label: 'Report…', sub: 'Print-ready summary for managers and audits',
    title: 'A report for managers and audits', text: 'A PDF: summary, risks, capacity and compliance.' },
  { key: 'history', place: 'more', icon: 'history', label: 'History…', sub: 'Scans kept on this computer',
    title: 'Scan history and trends', text: 'Keep every scan and watch VMs, storage and findings change over time.' },
  { key: 'vcenters', place: 'more', icon: 'server', label: 'Add vCenter…', sub: 'Up to 10 in one report',
    title: 'Several vCenters in one report', text: 'Put up to 10 vCenters side by side in one report.' },
  { key: 'schedules', place: 'more', icon: 'calendar', label: 'Schedules…', sub: 'Scans that run on their own',
    title: 'Scheduled scans', text: 'Scan and export hourly, daily or weekly while BurrowScope is open.' },
];

const TASKS = [
  { title: 'Plan a migration', desc: 'Size, placement and network layout of everything that has to move.', views: ['vms', 'disks', 'nics', 'overcommit'] },
  { title: 'Reclaim storage', desc: 'Find space held by snapshots, orphans and VMs nobody uses.', views: ['snapshots', 'orphans', 'poweredoff', 'partitions'] },
  { title: 'Audit VM hygiene', desc: 'Tools, hardware versions and leftovers that cause trouble later.', views: ['tools', 'hwversion', 'media', 'health'] },
  { title: 'Check compliance', desc: 'Versions, licensing and what was scanned, for the audit file.', views: ['builds', 'licenses', 'hosts', 'source'] },
];

const state = {
  info: null,          // /api/state
  overview: null,
  views: [],           // summaries
  cache: new Map(),    // view id -> full view, least recently shown first (see cacheView)
  route: { name: 'overview' },
  openGroups: new Set(),
  navQuery: '',
  current: null,       // full view being shown
  query: '',
  sort: null,          // { col, dir }
  selected: null,      // original row index
  limit: ROW_PAGE,
};

let shell = null; // persistent app elements while a scan is loaded
let pendingTimer = null; // polls /api/state while views are collected in the background
let filterTimer = null; // re-filters the table once typing in the filter pauses
let polling = false;
let signedIn = false;
let mode = 'link'; // "login" when this is a network service (see api.authInfo)
let editionName = ''; // known before signing in, for the tab title
let heartbeat = null;
// Live log, kept across visits to the view. min: lowest level shown.
const logs = { entries: [], last: 0, min: 'DEBUG', paused: false, timer: null, busy: false };

// ---------- startup ----------

// start opens the app. rethrow: let the caller show the error (the
// sign-in form does); otherwise a failure shows a Retry screen.
async function start(rethrow = false) {
  try {
    const auth = await authInfo();
    mode = auth.mode;
    editionName = auth.edition;
    document.title = productName();
    if (!(await initToken())) return mode === 'login' ? renderLogin() : renderLocked();
    signedIn = true;
    startHeartbeat();
    state.info = await api.state();
    noticeUpdate();
    if (state.info.prefs) { // saved by BurrowScope, maybe changed in another tab
      theme = THEMES.includes(state.info.prefs.theme) ? state.info.prefs.theme : 'system';
      applyTheme();
    }
    document.title = productName(); // e.g. "BurrowScope Pro" in the browser tab
    await loadEdition(state.info.edition);
    if (state.info.loaded) {
      await openReport({ keepRoute: true });
    } else {
      renderConnect();
    }
  } catch (err) {
    if (rethrow) throw err;
    if (err instanceof AuthError) return handleError(err);
    renderStartFailed(err);
  }
}

// renderStartFailed replaces a blank page when BurrowScope can't be reached.
function renderStartFailed(err) {
  shell = null;
  mount(root,
    h('div', { class: 'center-screen' },
      h('section', { class: 'card narrow stack-16' },
        brand(),
        h('h1', {}, 'BurrowScope could not start'),
        h('p', { class: 'notice', role: 'alert' }, err.message || String(err)),
        h('p', { class: 'muted' }, 'Check that BurrowScope is still running, then try again.'),
        h('button', { type: 'button', class: 'btn btn-primary', onclick: () => start() }, 'Retry'))));
}

// loadEdition imports the edition's own modules, which register their
// additions in plugins.js. Only same-origin /ext/ modules are loaded.
async function loadEdition(edition) {
  for (const src of edition?.scripts || []) {
    if (typeof src !== 'string' || !/^\/ext\/[\w./-]+\.js$/.test(src) || src.includes('..')) continue;
    try {
      // Resolved against this page, not the host's root, so the app also
      // works served from a folder (the demo site at /demo/pro/).
      await import(new URL('.' + src, document.baseURI).href);
    } catch (err) {
      toast('Could not load part of BurrowScope ' + (edition.name || '') + ': ' + (err.message || err));
    }
  }
}

// appHost is what edition modules may use (see plugins.js).
const appHost = {
  get info() { return state.info; },
  call, h, svg, icon, pill, go, busy, toast, handleError, confirmDialog, download,
  maxScanFile: MAX_SCAN_FILE,
  // reload fetches the state and reopens the report, e.g. after the
  // edition changed what the report contains.
  async reload() {
    state.info = await api.state();
    await openReport();
  },
};

function plugins(hook) {
  return registered().map((p) => p[hook]).filter((f) => typeof f === 'function');
}

window.addEventListener('hashchange', () => {
  // The private link pasted into an already-open tab only changes the hash.
  if (/^#(boot|token)=/.test(location.hash)) return start();
  if (!shell) return;
  state.route = parseRoute();
  onRoute();
});

function parseRoute() {
  if (location.hash === '#/logs') return { name: 'logs' };
  if (location.hash === '#/support') return { name: 'support' };
  const m = location.hash.match(/^#\/view\/([a-z0-9-]+)$/);
  return m ? { name: 'view', id: m[1] } : { name: 'overview' };
}

function goLogs() {
  if (location.hash === '#/logs') return;
  location.hash = '#/logs';
}

function goSupport() {
  if (location.hash === '#/support') return;
  location.hash = '#/support';
}

function go(id) {
  const hash = id ? '#/view/' + id : '#/overview';
  if (location.hash === hash) {
    state.route = parseRoute();
    onRoute();
  } else {
    location.hash = hash;
  }
}

/**
 * Load overview + view list and show the app, starting on Overview, or on
 * the page in the address bar when keepRoute (a deep link at startup).
 */
async function openReport({ keepRoute = false } = {}) {
  const [overview, views] = await Promise.all([api.overview(), api.views()]);
  state.overview = overview;
  state.views = views;
  clearCache();
  state.openGroups.clear();
  state.navQuery = '';
  state.dashCluster = ''; // a cluster of the last scan may not be in this one
  state.route = keepRoute ? parseRoute() : { name: 'overview' };
  if (state.route.name === 'overview') history.replaceState(null, '', location.pathname + '#/overview');
  renderApp();
  watchPending();
}

// cacheGen changes whenever cached views go stale, so a view requested
// before that isn't cached after it.
let cacheGen = 0;
function clearCache() {
  state.cache.clear();
  sortedRows = null;
  cacheGen++;
}

// withLead puts a view's lead column (the same value for runs of rows,
// e.g. each row's vCenter) in front of its columns, as if every row had
// the cell itself: the server sends it once per run.
function withLead(view) {
  const { column, values, starts } = view.lead;
  const vals = Array.isArray(values) ? values : [];
  const at = Array.isArray(starts) ? starts : [];
  view.columns = [String(column ?? ''), ...view.columns];
  let k = -1;
  view.rows.forEach((r, i) => {
    while (k + 1 < at.length && at[k + 1] <= i) k++;
    const v = k >= 0 ? vals[k] : null;
    r.cells = [v && typeof v === 'object' ? v : { t: '' }, ...r.cells];
  });
  delete view.lead;
}

// cacheView keeps view as the most recently shown, then drops the least
// recently shown views until the cache is within its bounds.
function cacheView(id, view) {
  state.cache.delete(id);
  state.cache.set(id, view);
  const cells = (v) => v.rows.length * Math.max(1, v.columns.length);
  let total = 0;
  for (const v of state.cache.values()) total += cells(v);
  for (const [k, v] of state.cache) {
    if (k === id || (state.cache.size <= CACHE_VIEWS && total <= CACHE_CELLS)) break;
    state.cache.delete(k);
    total -= cells(v);
  }
}

const isPending = (id) => !!state.info?.pending?.includes(id);

// Datastore files are listed after the scan opens. Poll until they are in,
// then refresh what is on screen and tell the user.
function watchPending() {
  clearInterval(pendingTimer);
  pendingTimer = null;
  if (!state.info?.pending?.length) return;
  const was = state.info.pending;
  let fails = 0;
  let nextAt = 0; // after a failed poll, wait longer before the next one
  const timer = setInterval(async () => {
    if (polling || Date.now() < nextAt) return; // a slow poll is still out: don't finish twice
    polling = true;
    try {
      const info = await api.state();
      if (pendingTimer !== timer) return; // stopped or restarted meanwhile
      fails = 0;
      if (!shell) return stopWatching();
      if (!info.loaded) {
        stopWatching();
        state.info = info;
        return renderConnect();
      }
      if (info.pending?.length) return;
      stopWatching();
      state.info = info;
      const [overview, views] = await Promise.all([api.overview(), api.views()]);
      if (!shell) return;
      state.overview = overview;
      state.views = views;
      // Not only the listed views change: Health gains orphan findings.
      clearCache();
      shell.pending?.remove();
      const route = state.route;
      // Redraw what's on screen if the files changed it: the files views,
      // and Health, which gains the orphan findings (report/build.go).
      if (route.name === 'overview' || was.includes(route.id) || route.id === 'health') onRoute();
      else renderNav();
      const failed = was.some((id) => !views.find((v) => v.id === id)?.collected);
      const partial = was.some((id) => views.find((v) => v.id === id)?.partial);
      toast(failed
        ? 'Datastore files could not be listed. Open Datastore files to see why.'
        : partial
          ? 'Datastore files are ready, but some datastores could not be listed. Open Datastore files to see which.'
          : 'Datastore files are ready. See Datastore files and Orphaned files.');
    } catch (err) {
      if (err.status === 409 && shell) { // the scan is gone
        stopWatching();
        return renderConnect();
      }
      if (pendingTimer !== timer) { // done polling: this was loading the result
        if (shell) handleError(err);
        return;
      }
      if (err instanceof AuthError || ++fails >= PENDING_TRIES) {
        stopWatching();
        return handleError(err);
      }
      nextAt = Date.now() + PENDING_POLL_MS * 2 ** fails;
    } finally {
      polling = false;
    }
  }, PENDING_POLL_MS);
  pendingTimer = timer;
}

function stopWatching() {
  clearInterval(pendingTimer);
  pendingTimer = null;
}

function handleError(err) {
  if (err instanceof AuthError) return mode === 'login' ? renderLogin('Your session has ended. Sign in again.') : renderLocked(err.message);
  toast(err.message || String(err));
}

// ---------- shared UI ----------

// layer is where toasts and the busy overlay go: the topmost open modal
// dialog, if any, since showModal() makes everything outside it inert and
// draws it on top.
function layer() {
  return [...document.querySelectorAll('dialog')].filter((d) => d.matches(':modal')).pop() || document.body;
}

// shownToast is the toast on screen; a newer one, a dismissal or the
// timeout ends it.
let shownToast = null;

function toast(message) {
  shownToast?.remove();
  const el = h('div', { class: 'toast', role: 'alert' },
    h('span', {}, message),
    h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Dismiss', onclick: () => end() }, icon('close')));
  const end = () => {
    el.remove();
    if (shownToast === el) shownToast = null;
  };
  shownToast = el;
  const host = layer();
  host.append(el);
  // A dialog often closes (and is removed) right after a refusal, taking
  // the toast with it before its close event even fires: put the toast
  // back on whatever is on top then, unless it has ended meanwhile.
  if (host !== document.body) host.addEventListener('close', () => { if (shownToast === el) layer().append(el); }, { once: true });
  setTimeout(end, 12000);
}

// busy shows a message over the page while fn runs. The page (or the
// dialog's content) is inert meanwhile, so the keyboard can't act behind it.
// With onCancel, the message has a Cancel button that calls it once.
async function busy(message, fn, onCancel) {
  const stop = onCancel && h('button', { type: 'button', class: 'btn', onclick: () => {
    stop.disabled = true;
    stop.textContent = 'Cancelling…';
    onCancel();
  } }, 'Cancel');
  const overlay = h('div', { class: 'overlay', role: 'status' },
    h('div', { class: 'overlay-card' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), h('span', {}, message), stop || null));
  const host = layer();
  const blocked = (host === document.body ? [root] : [...host.children]).filter((el) => !el.inert);
  for (const el of blocked) el.inert = true;
  host.append(overlay);
  try {
    return await fn();
  } finally {
    overlay.remove();
    for (const el of blocked) el.inert = false;
  }
}

// confirmDialog asks a yes/no question in an in-page modal, never the
// browser's own confirm(). Resolves true only for the confirm button; Cancel,
// Escape and closing the dialog all resolve false.
function confirmDialog({ title, message, confirmLabel }) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (ok) => {
      if (settled) return;
      settled = true;
      dlg.close();
      dlg.remove();
      resolve(ok);
    };
    const cancel = h('button', { type: 'button', class: 'btn', onclick: () => done(false) }, 'Cancel');
    const dlg = h('dialog', {
      class: 'confirm', 'aria-labelledby': 'confirm-title', 'aria-describedby': 'confirm-msg',
      oncancel: (e) => { e.preventDefault(); done(false); },
      // Keep Escape from also closing the detail panel underneath.
      onkeydown: (e) => { if (e.key === 'Escape') e.stopPropagation(); },
    },
    h('h2', { id: 'confirm-title' }, title),
    h('p', { id: 'confirm-msg' }, message),
    h('div', { class: 'confirm-actions' },
      cancel,
      h('button', { type: 'button', class: 'btn btn-primary confirm-ok', onclick: () => done(true) }, confirmLabel)));
    document.body.append(dlg);
    dlg.showModal();
    cancel.focus(); // the safe choice is the default
  });
}

// menuButton is a button that opens a menu of items: { label, sub, icon,
// run, pro } entries, { header } and { sep } (null entries are skipped).
// items is a function, so the menu reflects the moment it opens (e.g. the
// view shown). Escape, a click elsewhere or Tab closes it; arrow keys move
// between items.
function menuButton({ class: cls, label, content, items }) {
  const list = h('div', { class: 'menu', role: 'menu', hidden: true, 'aria-label': label });
  const btn = h('button', { type: 'button', class: cls, title: label, 'aria-label': label, 'aria-haspopup': 'menu', 'aria-expanded': 'false', onclick: () => (list.hidden ? open() : close()) }, content);
  const wrap = h('div', { class: 'menu-wrap' }, btn, list);
  const entries = () => [...list.querySelectorAll('.mi')];
  function open() {
    closeMenus();
    const nodes = items().filter(Boolean).map((it) => {
      if (it.sep) return h('div', { class: 'menu-sep', role: 'separator' });
      if (it.header) return h('div', { class: 'menu-h' }, it.header);
      return h('button', { type: 'button', class: 'mi' + (it.pro ? ' is-pro' : ''), role: 'menuitem', tabindex: '-1',
        onclick: () => { close(true); it.run?.(); } },
      it.icon ? icon(it.icon) : null,
      h('span', { class: 'mi-text' }, it.label, it.sub ? h('span', { class: 'mi-sub' }, it.sub) : null),
      it.pro ? h('span', { class: 'pro-tag' }, 'Pro') : null);
    });
    mount(list, nodes);
    list.hidden = false;
    btn.setAttribute('aria-expanded', 'true');
    openMenu = close;
    entries()[0]?.focus();
  }
  function close(refocus) {
    if (list.hidden) return;
    list.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
    if (openMenu === close) openMenu = null;
    if (refocus) btn.focus();
  }
  list.addEventListener('keydown', (e) => {
    const all = entries();
    const i = all.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      all[(i + (e.key === 'ArrowDown' ? 1 : -1) + all.length) % all.length]?.focus();
    } else if (e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      all[e.key === 'Home' ? 0 : all.length - 1]?.focus();
    } else if (e.key === 'Escape') {
      e.stopPropagation(); // not the detail panel underneath
      close(true);
    } else if (e.key === 'Tab') {
      close();
    }
  });
  return wrap;
}

let openMenu = null; // closes the menu that is open, if any
function closeMenus() { openMenu?.(); }
document.addEventListener('click', (e) => {
  if (openMenu && !e.target.closest?.('.menu-wrap')) closeMenus();
});

// proDialog explains a BurrowScope Pro feature in the free edition.
function proDialog(feature) {
  const close = () => { dlg.close(); dlg.remove(); };
  const ok = h('button', { type: 'button', class: 'btn btn-primary', onclick: close }, 'OK');
  const dlg = h('dialog', {
    class: 'confirm', 'aria-labelledby': 'pro-title', 'aria-describedby': 'pro-msg',
    oncancel: (e) => { e.preventDefault(); close(); },
    onkeydown: (e) => { if (e.key === 'Escape') e.stopPropagation(); },
  },
  h('h2', { id: 'pro-title' }, feature.title, ' ', h('span', { class: 'pro-tag' }, 'Pro')),
  h('p', { id: 'pro-msg' }, feature.text),
  h('p', { class: 'muted' }, 'This is part of BurrowScope Pro. Find out more at ', h('span', { class: 'mono' }, PRO_SITE), '.'),
  h('div', { class: 'confirm-actions' }, ok));
  document.body.append(dlg);
  dlg.showModal();
  ok.focus();
}

const UNSAVED = 'Anything not exported or saved with "Save scan" will be gone.';

function brand() {
  return h('div', { class: 'brand' }, h('span', { class: 'brand-mark' }, icon('logo', 26)), h('span', {}, 'BurrowScope'));
}

function pill(text, tone) {
  const cls = TONES[tone];
  return cls ? h('span', { class: 'pill ' + cls }, text) : text;
}

// productName is "BurrowScope", plus the edition's name unless it's Free.
function productName() {
  const edition = state.info?.edition?.name || editionName;
  return edition && edition !== 'Free' ? 'BurrowScope ' + edition : 'BurrowScope';
}

function footer() {
  const info = state.info;
  const others = (info?.users || []).filter((u) => u !== info?.user);
  return h('footer', { class: 'footer' },
    h('span', {}, [productName(), info?.version].filter(Boolean).join(' ')),
    signedIn && info?.network
      ? h('span', { class: 'small', title: others.length ? 'Everyone signed in shares the open scan' : '' },
        'Signed in as ', h('strong', {}, info.user), others.length ? ' · also signed in: ' + others.join(', ') : '')
      : h('span', { class: 'mono' }, (mode === 'login' ? 'Served at ' : 'Served locally at ') + location.origin),
    h('div', { class: 'footer-actions' },
      signedIn && info?.network ? h('button', { type: 'button', class: 'quit-btn', onclick: onSignOut }, icon('exit', 15), 'Sign out') : null,
      signedIn && !info?.network ? h('button', { type: 'button', class: 'quit-btn', onclick: onQuit }, icon('power', 15), 'Quit') : null,
      // The licenses of the software built in, as their terms require.
      h('button', { type: 'button', class: 'quit-btn', title: 'Licenses of the third-party software in BurrowScope', onclick: () => window.open('third-party-notices.txt', '_blank', 'noopener') }, icon('info', 15), 'Licenses'),
      themeSwitch()));
}

// ---------- app lifetime ----------

// The heartbeat tells BurrowScope a page is still open. The Windows app has
// no terminal, so it quits a few minutes after the last page goes away.
function startHeartbeat() {
  if (heartbeat) return;
  heartbeat = setInterval(() => {
    api.ping().catch((err) => {
      if (err instanceof AuthError) handleError(err);
    });
  }, HEARTBEAT_MS);
}

async function onQuit() {
  if (!await confirmDialog({ title: 'Quit BurrowScope?', message: UNSAVED, confirmLabel: 'Quit' })) return;
  try {
    await api.quit();
  } catch (err) {
    if (err instanceof AuthError) return handleError(err);
    // The server may close the connection as it stops: that is success.
  }
  clearInterval(heartbeat);
  heartbeat = null;
  signedIn = false;
  stopWatching();
  stopLogs();
  shell = null;
  mount(root,
    h('div', { class: 'center-screen' },
      h('section', { class: 'card narrow' },
        brand(),
        h('h1', {}, 'BurrowScope has stopped'),
        h('p', { class: 'muted' }, 'You can close this tab. Start BurrowScope again to scan more.'))));
}

// ---------- theme ----------

// "system" follows the OS; light/dark override it (see :root in app.css).
// In local mode BurrowScope keeps the theme and Recent in its config
// folder, as this origin's port (and so its storage) changes every run.
// The page says so (data-prefs, with the saved theme already applied as
// data-theme, so there is no flash), and /api/state carries them. Else
// (network mode, a container) this browser's localStorage keeps them.
const PAGE_PREFS = document.documentElement.dataset.prefs === 'server';
const serverPrefs = () => (state.info ? !!state.info.prefs : PAGE_PREFS);
let theme = 'system';
if (PAGE_PREFS) {
  theme = THEMES.includes(document.documentElement.dataset.theme) ? document.documentElement.dataset.theme : 'system';
} else {
  try { theme = THEMES.includes(localStorage.getItem(THEME_KEY)) ? localStorage.getItem(THEME_KEY) : 'system'; } catch { /* storage blocked */ }
}
applyTheme();

// savePrefs saves a change of theme or Recent where they are kept. Before
// signing in there is no token: the theme then applies to this page only.
async function savePrefs(change) {
  if (!serverPrefs()) {
    try {
      if (change.theme) localStorage.setItem(THEME_KEY, change.theme);
      if (change.recent) localStorage.setItem(RECENT_KEY, JSON.stringify(change.recent));
    } catch { /* still applies for this page */ }
    return;
  }
  if (!signedIn) return;
  if (state.info?.prefs) Object.assign(state.info.prefs, change);
  try { await api.setPrefs(change); } catch { /* still applies for this page */ }
}

function applyTheme() {
  if (theme === 'system') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
}

function themeSwitch() {
  const group = h('div', { class: 'theme-switch', role: 'group', 'aria-label': 'Theme' },
    THEMES.map((t) => h('button', {
      type: 'button', 'aria-pressed': String(t === theme), 'data-theme': t,
      onclick: () => {
        theme = t;
        savePrefs({ theme: t });
        applyTheme();
        for (const b of group.children) b.setAttribute('aria-pressed', String(b.dataset.theme === t));
      },
    }, t[0].toUpperCase() + t.slice(1))));
  return group;
}

// ---------- locked & connect screens ----------

// renderLogin is the sign-in screen of a network service.
function renderLogin(message) {
  shell = null;
  signedIn = false;
  clearInterval(heartbeat);
  heartbeat = null;
  stopWatching();
  stopLogs();
  const user = h('input', { id: 'l-user', type: 'text', required: true, autocomplete: 'username', spellcheck: 'false', maxlength: '256' });
  const pass = h('input', { id: 'l-pass', type: 'password', required: true, autocomplete: 'current-password', maxlength: '1024' });
  const error = h('p', { class: 'notice', role: 'alert', hidden: !message }, message || '');
  const submit = h('button', { type: 'submit', class: 'btn btn-primary btn-lg' }, 'Sign in');
  const onSubmit = async (e) => {
    e.preventDefault();
    submit.disabled = true;
    try {
      await login(user.value.trim(), pass.value);
      pass.value = '';
      await start(true);
    } catch (err) {
      pass.value = '';
      error.hidden = false;
      error.textContent = err.message || String(err);
      submit.disabled = false;
      pass.focus();
    }
  };
  mount(root,
    h('div', { class: 'center-screen' },
      h('section', { class: 'card narrow stack-16' },
        brand(),
        h('h1', {}, 'Sign in'),
        h('p', { class: 'muted' }, 'This BurrowScope runs on a server. Sign in with your account on it.'),
        error,
        h('form', { class: 'stack-16', onsubmit: onSubmit },
          h('label', { class: 'field', for: 'l-user' }, 'Username', user),
          h('label', { class: 'field', for: 'l-pass' }, 'Password', pass),
          submit))),
    footer());
  user.focus();
}

async function onSignOut() {
  try {
    await logout();
  } catch { /* signed out here either way */ }
  renderLogin('You have signed out.');
}

function renderLocked(reason) {
  shell = null;
  signedIn = false;
  clearInterval(heartbeat);
  heartbeat = null;
  stopWatching();
  stopLogs();
  mount(root,
    h('div', { class: 'center-screen' },
      h('section', { class: 'card narrow' },
        brand(),
        h('h1', {}, 'Open BurrowScope from its terminal link'),
        h('p', { class: 'muted' }, 'For your safety this page only works when opened with the private link BurrowScope printed when it started. ' +
          'Copy that link from the terminal window into this browser, or restart BurrowScope to open it automatically.'),
        reason && reason !== 'signed out' ? h('p', { class: 'notice', role: 'alert' }, reason) : null)),
    footer());
}

// Recent keeps server and username only, in BurrowScope's config folder
// or this browser's localStorage (see savePrefs). Trusted certificates are
// kept by BurrowScope itself, not here: anything this origin's storage
// holds may have been planted by another page once served on the same
// port. A fingerprint stored by older versions is dropped.
function recent() {
  try {
    const list = serverPrefs() ? state.info?.prefs?.recent : JSON.parse(localStorage.getItem(RECENT_KEY) || '[]');
    return Array.isArray(list) ? list.filter((r) => typeof r?.server === 'string' && typeof r?.username === 'string').slice(0, 5)
      .map((r) => ({ server: r.server, username: r.username })) : [];
  } catch {
    return [];
  }
}

function remember(server, username) {
  return savePrefs({ recent: [{ server, username }, ...recent().filter((r) => r.server !== server)].slice(0, 5) });
}

function renderConnect() {
  shell = null;
  stopWatching();
  stopLogs();
  const server = h('input', { id: 'f-server', type: 'text', required: true, autocomplete: 'on', spellcheck: 'false', placeholder: 'vcsa01.example.com', maxlength: '260' });
  const username = h('input', { id: 'f-user', type: 'text', required: true, autocomplete: 'username', spellcheck: 'false', placeholder: 'readonly@vsphere.local', maxlength: '256' });
  const password = h('input', { id: 'f-pass', type: 'password', autocomplete: 'current-password' });
  const trust = h('div', { hidden: true });
  const fileInput = h('input', { type: 'file', accept: '.json,application/json', hidden: true, onchange: onImport });

  const last = recent()[0];
  if (last) {
    server.value = last.server;
    username.value = last.username;
  }

  const submit = h('button', { type: 'submit', class: 'btn btn-primary btn-lg' }, 'Connect and scan');

  function onSubmit(e) {
    e.preventDefault();
    connect({ server: server.value.trim(), username: username.value.trim(), password: password.value });
  }

  async function connect(creds) {
    if (submit.disabled) return; // one connect at a time
    submit.disabled = true;
    try {
      await busy('Connecting to ' + creds.server + ' and scanning. Large environments can take a few minutes…', () => api.connect(creds), cancelScan);
      password.value = '';
      await remember(creds.server, creds.username);
      state.info = await api.state();
      await openReport();
    } catch (err) {
      if (FINGERPRINT_RE.test(err.certificate?.fingerprint)) return showTrust(creds, err.certificate, err.message);
      handleError(err);
    } finally {
      submit.disabled = false;
    }
  }

  // The server's certificate is not trusted here: show its details so the
  // user can compare the fingerprint, then pin it. All fields are untrusted text.
  function showTrust(creds, cert, message) {
    const close = () => { trust.hidden = true; trust.replaceChildren(); };
    const row = (k, v) => h('div', { class: 'kv-row' }, h('dt', {}, k), h('dd', {}, v));
    mount(trust, h('section', { class: 'trust stack-12' + (cert.changed ? ' trust-changed' : ''), role: 'alert' },
      h('h2', {}, cert.changed ? 'The certificate has changed' : 'Check this certificate'),
      h('p', {}, message),
      h('dl', { class: 'kv' },
        row('SHA-256 fingerprint', h('span', { class: 'mono' }, cert.fingerprint)),
        row('Subject', cert.subject), row('Issuer', cert.issuer),
        row('Expires', cert.expired ? pill(cert.notAfter + ' (expired)', 'warn') : cert.notAfter)),
      h('p', { class: 'muted small' }, 'Compare the fingerprint with the one your vCenter shows. Trusting pins this exact certificate for ' +
        creds.server + (state.info?.network ? ', for this connection only.' : '. BurrowScope remembers it, and any other certificate is refused.')),
      h('div', { class: 'actions' },
        // A changed certificate may be an interception: no primary button, and Cancel gets focus.
        h('button', { type: 'button', class: cert.changed ? 'btn' : 'btn btn-primary', onclick: () => { close(); connect({ ...creds, fingerprint: cert.fingerprint }); } },
          cert.changed ? 'Replace trusted certificate' : 'Trust and connect'),
        h('button', { type: 'button', class: 'btn', onclick: close }, 'Cancel'))));
    trust.hidden = false;
    trust.querySelector('h2').scrollIntoView({ block: 'nearest' });
    if (cert.changed) trust.querySelector('button:last-child').focus();
  }

  async function onImport() {
    const file = fileInput.files?.[0];
    fileInput.value = '';
    if (!file) return;
    if (file.size > MAX_SCAN_FILE) return toast('That file is larger than 2 GB.');
    try {
      await busy('Opening ' + file.name + '…', () => api.importScan(file));
      state.info = await api.state();
      await openReport();
    } catch (err) {
      handleError(err);
    }
  }

  async function onDemo() {
    try {
      await busy('Loading demo data…', () => api.demo());
      state.info = await api.state();
      await openReport();
    } catch (err) {
      handleError(err);
    }
  }

  const recents = recent().map((r) => h('button', {
    type: 'button', class: 'recent',
    onclick: () => { server.value = r.server; username.value = r.username; password.focus(); },
  }, h('span', { class: 'mono' }, r.server), h('span', { class: 'muted small' }, r.username)));

  mount(root,
    h('div', { class: 'center-screen' },
      h('section', { class: 'card connect' },
        brand(),
        h('div', { class: 'stack-4' },
          h('h1', {}, 'Connect to vCenter or ESXi'),
          h('p', { class: 'muted' }, 'Read-only. BurrowScope collects inventory and never changes your environment.')),
        trust,
        h('form', { class: 'stack-16', onsubmit: onSubmit },
          h('label', { class: 'field', for: 'f-server' }, 'Server', server),
          h('label', { class: 'field', for: 'f-user' }, 'Username', username),
          h('label', { class: 'field', for: 'f-pass' }, 'Password', password),
          submit),
        h('div', { class: 'divider' }, h('span', {}, 'or')),
        h('div', { class: 'stack-8' },
          h('button', { type: 'button', class: 'btn btn-lg btn-block', onclick: () => fileInput.click() }, icon('upload'), 'Open a saved scan (.json)'),
          fileInput,
          plugins('connect').map((f) => f(appHost)),
          h('button', { type: 'button', class: 'btn btn-lg btn-block', onclick: onDemo }, 'Explore with demo data'))),
      recents.length ? h('section', { class: 'recents' },
        h('h2', {}, 'Recent'), recents,
        h('p', { class: 'muted small' }, 'Passwords are never stored.')) : null),
    footer());
  (last ? password : server).focus();
}

// ---------- app shell ----------

function renderApp() {
  const info = state.info;
  const src = info.source;
  const kindLabel = { __proto__: null, live: 'Live', demo: 'Demo data', imported: 'Saved scan' }[src.kind] || src.kind;

  const filter = h('input', {
    type: 'search', placeholder: 'Filter rows in this view — VM, host, datastore, IP…', 'aria-label': 'Filter rows in this view',
    autocomplete: 'off', spellcheck: 'false',
    oninput: (e) => {
      state.query = e.target.value;
      state.limit = ROW_PAGE;
      if (state.route.name === 'logs') return renderLogList();
      // Filter once typing pauses: a view can have hundreds of thousands
      // of rows, too many to filter on every keystroke.
      clearTimeout(filterTimer);
      filterTimer = setTimeout(() => {
        if (!shell) return;
        const n = renderTable();
        // Only the count is announced, not the re-rendered table.
        shell.status.textContent = n == null || !state.query.trim() ? '' : n + (n === 1 ? ' row matches' : ' rows match');
      }, FILTER_DELAY_MS);
    },
  });
  const navSearch = h('input', {
    type: 'search', placeholder: 'Find a view…', 'aria-label': 'Find a view', autocomplete: 'off', spellcheck: 'false',
    oninput: (e) => { state.navQuery = e.target.value; renderNav(); },
  });

  // The bar: the edition's buttons (Compare), one Export button whose menu
  // holds every download, and a "⋯" menu for the rest. Pro features the
  // edition doesn't have show in their places with a Pro tag.
  const extra = plugins('actions').flatMap((f) => f(appHost) || []);
  const missing = PRO_FEATURES.filter((f) => !extra.some((a) => a.key === f.key));
  const items = (place) => [
    ...extra.filter((a) => a.place === place && !a.node).map((a) => ({ label: a.label, sub: a.sub, icon: a.icon, run: () => a.run?.() })),
    ...missing.filter((f) => f.place === place).map((f) => ({ label: f.label, sub: f.sub, icon: f.icon, pro: true, run: () => proDialog(f) })),
  ];
  let exporting = false; // a second click while the workbook downloads does nothing
  const exportXLSX = async () => {
    if (exporting) return;
    exporting = true;
    try {
      await run(() => download('/api/export/xlsx'));
    } finally {
      exporting = false;
    }
  };
  const exportMenu = menuButton({
    class: 'btn btn-primary split-caret', label: 'More ways to export', content: icon('caret', 16),
    items: () => [
      { header: 'Take it with you' },
      { label: 'Excel workbook', sub: 'Every view, one sheet each (.xlsx)', icon: 'table', run: exportXLSX },
      state.route.name === 'view' && state.current?.collected
        ? { label: 'CSV of this view', sub: 'Every row of ' + state.current.label, icon: 'download', run: () => run(() => download('/api/export/csv/' + encodeURIComponent(state.current.id))) }
        : null,
      ...items('export'),
      { sep: true },
      { label: 'Save scan', sub: 'A .json file to open in BurrowScope later', icon: 'save', run: () => run(() => download('/api/export/json')) },
    ],
  });
  const moreMenu = menuButton({
    class: 'btn more-btn', label: 'More', content: icon('more', 20),
    items: () => {
      const scans = items('more');
      return [
        info.live ? { label: 'Refresh', sub: 'Scan ' + src.server + ' again', icon: 'refresh', run: onRefresh } : null,
        scans.length ? { header: 'Scans' } : null,
        ...scans,
        { sep: true },
        { label: info.live ? 'Disconnect' : 'Close scan', icon: 'exit', run: onDisconnect,
          sub: info.network ? 'Back to the connect screen, for everyone signed in' : 'Back to the connect screen. Quit is in the footer.' },
      ];
    },
  });
  const actions = h('div', { class: 'actions' },
    info.live ? h('button', { type: 'button', class: 'icon-btn', title: 'Refresh: scan ' + src.server + ' again', 'aria-label': 'Refresh', onclick: onRefresh }, icon('refresh')) : null,
    extra.filter((a) => a.node).map((a) => a.node),
    missing.filter((f) => f.place === 'bar').map((f) => h('button', { type: 'button', class: 'btn', title: f.title + ' (BurrowScope Pro)', onclick: () => proDialog(f) },
      f.icon ? icon(f.icon) : null, h('span', { class: 'lbl' }, f.label), h('span', { class: 'pro-tag' }, 'Pro'))),
    h('div', { class: 'btn-split' },
      h('button', { type: 'button', class: 'btn btn-primary', onclick: exportXLSX, title: 'Every view, one sheet each' }, icon('download'), h('span', { class: 'lbl' }, 'Export to Excel')),
      exportMenu),
    moreMenu);

  const filterBox = h('label', { class: 'search' }, icon('search'), filter);
  const nav = h('div', { class: 'nav-groups' });
  const main = h('main', { class: 'main', id: 'main', tabindex: '-1' });

  const pending = info.pending?.length ? h('span', { class: 'pending-chip', role: 'status', title: 'Large datastores can take several minutes. Everything else is ready.' },
    h('span', { class: 'spinner', 'aria-hidden': 'true' }), 'Listing datastore files…') : null;
  // What is loaded, pinned to the bottom of the sidebar so it is always in view.
  const source = h('div', { class: 'source', title: src.fullName || '' },
    h('span', { class: 'source-server' }, h('span', { class: 'dot ' + (src.kind === 'live' ? 'd-ok' : 'd-info') }), h('span', { class: 'mono' }, src.server)),
    h('span', { class: 'source-meta' }, kindLabel + ' · ' + (state.overview.collectedAt || '')),
    // Ages (snapshots, uptimes, license expiry) are measured from the scan.
    src.kind !== 'live' && src.kind !== 'demo' ? h('span', { class: 'source-meta source-asof' }, 'Ages as of this scan') : null);
  const toTop = h('button', { type: 'button', class: 'to-top', 'aria-label': 'Back to top', title: 'Back to top', hidden: true, onclick: scrollToTop }, icon('top'));
  main.addEventListener('scroll', onScroll, { passive: true });

  const status = h('div', { class: 'visually-hidden live-status', role: 'status' });
  shell = { filter, filterBox, nav, main, pending, toTop, status };
  mount(root,
    h('div', { class: 'shell' },
      // Focus only: following #main would change the hash, and routing
      // would then drop the open view for Overview.
      h('a', { href: '#main', class: 'skip-link', onclick: (e) => { e.preventDefault(); main.focus(); } }, 'Skip to content'),
      h('header', { class: 'topbar' },
        brand(),
        filterBox,
        actions),
      h('div', { class: 'body' },
        h('nav', { class: 'sidebar', 'aria-label': 'Views' },
          h('label', { class: 'nav-search' }, icon('search', 17), navSearch),
          h('button', { type: 'button', class: 'nav-item nav-home', 'data-view': '', onclick: () => go(null) },
            h('span', { class: 'nav-label' }, icon('home', 18), 'Overview')),
          nav,
          h('div', { class: 'side-foot' }, pending, source)),
        main),
      footer(),
      toTop,
      status));
  renderNav();
  onRoute();
}

// The main area and a table's rows scroll on their own; on narrow screens
// the whole page does.
const tableScroll = () => shell?.tableArea?.querySelector('.table-scroll');
const scrolled = () => Math.max(shell?.main.scrollTop || 0, tableScroll()?.scrollTop || 0, window.scrollY);

function onScroll() {
  if (shell) shell.toTop.hidden = scrolled() < 600;
}

const motion = () => (matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth');

function scrollToTop() {
  const behavior = motion();
  tableScroll()?.scrollTo({ top: 0, behavior });
  shell?.main.scrollTo({ top: 0, behavior });
  window.scrollTo({ top: 0, behavior });
}

window.addEventListener('scroll', onScroll, { passive: true });

async function run(fn) {
  try {
    await fn();
  } catch (err) {
    handleError(err);
  }
}

// cancelScan stops the running scan; following it then says so.
function cancelScan() {
  api.cancelScan().catch(() => { /* it had just finished */ });
}

async function onRefresh() {
  try {
    await busy('Rescanning ' + state.info.source.server + '…', () => api.refresh(), cancelScan);
    state.info = await api.state();
    await openReport();
  } catch (err) {
    // A failed refresh can end the connection (vCenter's session expired):
    // then the scan is no longer live, and the top bar has to say so.
    const info = err instanceof AuthError ? null : await api.state().catch(() => null);
    if (info && shell && info.live !== state.info?.live) {
      state.info = info;
      renderApp();
    }
    handleError(err);
  }
}

async function onDisconnect() {
  const live = state.info?.live;
  const ok = await confirmDialog({
    title: live ? 'Disconnect from vCenter?' : 'Close this scan?',
    message: UNSAVED,
    confirmLabel: live ? 'Disconnect' : 'Close scan',
  });
  if (!ok) return;
  try {
    await api.disconnect();
    state.info = await api.state();
    renderConnect();
  } catch (err) {
    handleError(err);
  }
}

// ---------- sidebar ----------

// Sidebar groups: the report's view groups, then BurrowScope's own pages.
const APP_GROUP = 'BurrowScope';

function renderNav() {
  const q = state.navQuery.trim().toLowerCase();
  const route = state.route;
  const active = route.name === 'view' ? route.id : route.name === 'logs' || route.name === 'support' ? route.name : null;
  document.querySelector('.nav-home')?.classList.toggle('is-active', !active);
  document.querySelector('.nav-home')?.setAttribute('aria-current', active ? 'false' : 'page');

  const items = (g) => (g === APP_GROUP
    ? [{ id: 'logs', label: 'Live log', tab: 'log', go: goLogs }, { id: 'support', label: 'Help & feedback', tab: 'support', go: goSupport }]
    : state.views.filter((v) => v.group === g).map((v) => ({ id: v.id, label: v.label, tab: v.tab, go: () => go(v.id) })))
    .filter((v) => !q || (v.label + ' ' + v.tab).toLowerCase().includes(q));

  // Edition groups first, then the built-in ones, then any other group a
  // view names, so no view is ever left out of the sidebar.
  const order = [...new Set([...registered().flatMap((p) => p.groups || []), ...GROUPS, ...state.views.map((v) => v.group)])];
  const groups = [...order, APP_GROUP].map((g) => {
    const list = items(g);
    if (!list.length) return null;
    const open = q !== '' || state.openGroups.has(g);
    const id = 'grp-' + g.toLowerCase().replace(/[^a-z]+/g, '-');
    const header = h('button', {
      type: 'button', class: 'nav-group-btn', 'aria-expanded': String(open), 'aria-controls': id, 'data-group': g,
      onclick: () => {
        if (state.openGroups.has(g)) state.openGroups.delete(g); else state.openGroups.add(g);
        renderNav();
      },
    }, h('span', { class: 'chev' + (open ? ' is-open' : '') }, icon('chevron', 17)), h('span', { class: 'grow' }, g), h('span', { class: 'nav-count' }, String(list.length)));
    const body = h('div', { class: 'nav-items', id, hidden: !open },
      list.map((v) => h('button', {
        type: 'button', class: 'nav-item' + (v.id === active ? ' is-active' : ''), 'aria-current': v.id === active ? 'page' : 'false',
        'data-view': v.id, onclick: v.go,
      }, h('span', { class: 'nav-label' }, v.label), h('span', { class: 'nav-tab' }, v.tab))));
    return h('div', { class: 'nav-group' }, header, body);
  });
  // Re-rendering replaces the focused button: focus its replacement.
  const had = shell.nav.contains(document.activeElement) ? document.activeElement : null;
  mount(shell.nav, groups.filter(Boolean).length ? groups : h('p', { class: 'nav-empty' }, 'No views match.'));
  if (had) {
    const same = [...shell.nav.querySelectorAll('button')].find((b) => b.className.split(' ')[0] === had.className.split(' ')[0] &&
      (b.dataset.group ?? b.dataset.view) === (had.dataset.group ?? had.dataset.view));
    same?.focus();
  }
}

// ---------- live log ----------

function renderLogs() {
  state.openGroups.add(APP_GROUP);
  renderNav();
  // A network service doesn't serve its log to browsers (it has other
  // users' details); say where it is instead of waiting for lines.
  if (mode === 'login') {
    mount(shell.main,
      h('div', { class: 'view-head' },
        h('div', { class: 'stack-6' },
          h('div', { class: 'muted small' }, APP_GROUP),
          h('h1', {}, 'Live log'))),
      h('section', { class: 'panel pad' },
        h('p', { class: 'empty' }, 'This server’s log is in its service log (journalctl / service.log) on the server, not in the browser.')));
    return;
  }
  const levels = h('div', { class: 'seg', role: 'group', 'aria-label': 'Lowest level shown' },
    LOG_LEVELS.map((l) => h('button', {
      type: 'button', 'aria-pressed': String(l === logs.min), 'data-level': l,
      onclick: () => {
        logs.min = l;
        for (const b of levels.children) b.setAttribute('aria-pressed', String(b.dataset.level === l));
        renderLogList();
      },
    }, l[0] + l.slice(1).toLowerCase())));
  const pause = h('button', {
    type: 'button', class: 'btn',
    onclick: () => {
      logs.paused = !logs.paused;
      pause.textContent = logs.paused ? 'Resume' : 'Pause';
      if (!logs.paused) pollLogs();
    },
  }, logs.paused ? 'Resume' : 'Pause');
  const list = h('div', { class: 'log', role: 'log', 'aria-label': 'Live log' });
  shell.logList = list;
  mount(shell.main,
    h('div', { class: 'view-head' },
      h('div', { class: 'stack-6' },
        h('div', { class: 'muted small' }, APP_GROUP),
        h('h1', {}, 'Live log'),
        h('p', { class: 'muted desc' }, 'What BurrowScope is doing right now, newest at the bottom. Shows everything, including verbose debug detail, unless you raise the level. ' +
          'Times are in this browser’s time zone (' + Intl.DateTimeFormat().resolvedOptions().timeZone + ').')),
      h('div', { class: 'actions' }, levels, pause)),
    h('section', { class: 'panel log-panel' }, list));
  renderLogList();
  pollLogs();
  logs.timer = setInterval(pollLogs, LOG_POLL_MS);
}

// ---------- help & feedback ----------

// mailto builds an email to support with the subject and a starting body;
// the product and version (from the server, not inventory) help us answer.
function mailto(subject, prompt) {
  const body = prompt + '\n\n\n--\n' + [productName(), state.info?.version].filter(Boolean).join(' ');
  return 'mailto:' + SUPPORT_EMAIL + '?subject=' + encodeURIComponent(subject) + '&body=' + encodeURIComponent(body);
}

// noticeUpdate says once per page when the weekly check (opt-in) found a
// newer version.
let updateNoticed = false;
function noticeUpdate() {
  const up = state.info?.update;
  if (updateNoticed || !up?.newer) return;
  updateNoticed = true;
  toast(productName() + ' ' + up.latest + ' is available: see Help & feedback.');
}

// The weekly update check: off unless turned on here (or -update-check on
// a server, where it can't be changed from the page).
async function setUpdateCheck(on) {
  try {
    await api.setPrefs({ updateCheck: on });
  } catch {
    toast('Could not save the setting.');
  }
  state.info = await api.state();
  if (state.route.name === 'support') renderSupport();
  // The first check runs in the background: look again for its answer.
  if (on) setTimeout(async () => {
    if (!signedIn) return;
    state.info = await api.state();
    noticeUpdate();
    if (state.route.name === 'support') renderSupport();
  }, 5000);
}

function updatesCard() {
  const up = state.info?.update;
  return h('section', { class: 'panel support-card stack-12', 'aria-labelledby': 'support-updates' },
    h('h2', { id: 'support-updates' }, 'Updates'),
    h('p', {}, 'You have ' + productName() + ' ' + (state.info?.version || '') + '.'),
    up?.newer ? h('p', { class: 'update-new' }, pill('New', 'ok'), ' ', productName() + ' ' + up.latest + ' is available.') : null,
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'btn btn-primary', onclick: () => window.open(DOWNLOAD_URL, '_blank', 'noopener,noreferrer') }, 'Check for updates')),
    up ? h('label', { class: 'update-check' },
      h('input', { type: 'checkbox', id: 'update-check', checked: up.enabled, disabled: !up.settable, onchange: (e) => setUpdateCheck(e.target.checked) }),
      ' Check weekly for new versions') : null,
    // No checker (the demo): just the button, nothing to turn on.
    up ? h('p', { class: 'muted small' }, !up.settable
      ? 'On this server it is set when BurrowScope starts (-update-check).'
      : 'Off unless you turn it on. Once a week BurrowScope then asks ' + (up.host || 'downloads.burrowscope.com') + ' for the latest version number; the request carries only your IP address and BurrowScope’s version.') : null,
    up && !up.releasable ? h('p', { class: 'muted small' }, 'This is a development build: it never checks.') : null);
}

function renderSupport() {
  state.openGroups.add(APP_GROUP);
  renderNav();
  const help = mailto(productName() + ' support', 'What happened, and what did you expect to happen?');
  const idea = mailto(productName() + ' feature request', 'What would you like BurrowScope to do, and what would it help you with?');
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(SUPPORT_EMAIL);
      toast('Copied ' + SUPPORT_EMAIL + '.');
    } catch {
      toast('Our address is ' + SUPPORT_EMAIL + '.');
    }
  };
  mount(shell.main,
    h('div', { class: 'view-head' },
      h('div', { class: 'stack-6' },
        h('div', { class: 'muted small' }, APP_GROUP),
        h('h1', {}, 'Help & feedback'),
        h('p', { class: 'muted desc' }, 'Questions, problems or ideas: write to us. BurrowScope sends nothing on its own' + (state.info?.update ? ' (unless you turn on the weekly update check below)' : '') + '. These buttons open your email app, and you choose what to send.'))),
    h('div', { class: 'support-grid' },
      h('section', { class: 'panel support-card stack-12', 'aria-labelledby': 'support-help' },
        h('h2', { id: 'support-help' }, 'Get help'),
        h('p', {}, 'Something not working, or not sure how to do something? Email support and we’ll get back to you.'),
        h('p', { class: 'muted small' }, 'Say what you were doing and what you saw. Your version is filled in for you. Leave out passwords, and anything from your inventory you’d rather not share.'),
        h('div', { class: 'actions' },
          h('button', { type: 'button', class: 'btn btn-primary', 'data-mailto': help, onclick: () => { location.href = help; } }, 'Email support'),
          h('button', { type: 'button', class: 'btn', onclick: copy }, 'Copy address')),
        h('p', { class: 'mono small' }, SUPPORT_EMAIL)),
      h('section', { class: 'panel support-card stack-12', 'aria-labelledby': 'support-idea' },
        h('h2', { id: 'support-idea' }, 'Request a feature'),
        h('p', {}, 'Missing a view, a column or a check? Tell us what you need and why. Feature requests decide what we build next.'),
        h('p', { class: 'muted small' }, 'The roadmap shows what’s planned, such as Proxmox VE support.'),
        h('div', { class: 'actions' },
          h('button', { type: 'button', class: 'btn btn-primary', 'data-mailto': idea, onclick: () => { location.href = idea; } }, 'Suggest a feature'),
          h('button', { type: 'button', class: 'btn', onclick: () => window.open(ROADMAP_URL, '_blank', 'noopener,noreferrer') }, 'See the roadmap'))),
      updatesCard()));
}

function stopLogs() {
  clearInterval(logs.timer);
  logs.timer = null;
  if (shell) shell.logList = null;
}

const logShown = (e, q) => LOG_LEVELS.indexOf(e.level) >= LOG_LEVELS.indexOf(logs.min) &&
  (!q || (e.msg + ' ' + e.attrs).toLowerCase().includes(q));

const logEls = new WeakMap(); // entry -> its row on screen, to trim old rows in place

function logRow(e) {
  const t = new Date(e.time);
  const time = Number.isNaN(t.getTime()) ? '' : t.toLocaleTimeString([], { hour12: false }) + '.' + String(t.getMilliseconds()).padStart(3, '0');
  const row = h('div', { class: 'log-row' },
    h('span', { class: 'log-time mono' }, time),
    pill(e.level, LOG_TONES[e.level] || 'muted'),
    h('span', { class: 'log-text' }, h('span', { class: 'log-msg' }, e.msg), e.attrs ? h('span', { class: 'log-attrs mono' }, e.attrs) : null));
  logEls.set(e, row);
  return row;
}

function renderLogList() {
  const list = shell?.logList;
  if (!list) return;
  const q = state.query.trim().toLowerCase();
  const rows = logs.entries.filter((e) => logShown(e, q)).map(logRow);
  mount(list, rows.length ? rows : h('p', { class: 'empty' }, logs.entries.length ? 'No log lines match.' : 'Waiting for log lines…'));
  list.scrollTop = list.scrollHeight;
}

const LOG_PAGE = 1000; // the server's page size: a full page means more are waiting

async function pollLogs() {
  if (logs.paused || logs.busy || !shell?.logList) return;
  logs.busy = true;
  let more = false;
  try {
    const res = await api.logs(logs.last);
    if (!res.entries.length) return;
    more = res.entries.length >= LOG_PAGE;
    logs.last = res.last;
    logs.entries.push(...res.entries);
    const dropped = logs.entries.splice(0, Math.max(0, logs.entries.length - LOG_KEEP));
    const list = shell?.logList;
    if (!list) return;
    if (list.querySelector('.empty')) return renderLogList();
    // Follow new lines only if the reader is already at the bottom.
    const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
    for (const e of dropped) logEls.get(e)?.remove();
    const q = state.query.trim().toLowerCase();
    for (const e of res.entries) if (logShown(e, q)) list.append(logRow(e));
    if (atBottom) list.scrollTop = list.scrollHeight;
  } catch (err) {
    stopLogs();
    handleError(err);
  } finally {
    logs.busy = false;
    if (more) pollLogs();
  }
}

// ---------- routing ----------

async function onRoute() {
  stopLogs();
  shell.main.scrollTop = 0;
  onScroll();
  state.query = '';
  state.sort = null;
  state.selected = null;
  state.limit = ROW_PAGE;
  state.current = null;
  sortedRows = null; // don't keep the last view's rows alive
  clearTimeout(filterTimer);
  shell.filter.value = '';

  const route = state.route;
  const summary = route.name === 'view' ? state.views.find((v) => v.id === route.id) : null;
  if (summary) state.openGroups.add(summary.group); // reveal where the user is
  renderNav();

  const filtering = !!summary || (route.name === 'logs' && mode !== 'login');
  shell.filter.disabled = !filtering;
  shell.filter.placeholder = route.name === 'logs' ? 'Filter log lines…'
    : filtering ? 'Filter rows in this view — VM, host, datastore, IP…' : 'Open a view to filter its rows';
  shell.filterBox.classList.toggle('is-disabled', !filtering);

  if (route.name === 'logs') return renderLogs();
  if (route.name === 'support') return renderSupport();
  if (route.name !== 'view') return renderOverview();
  if (!summary) {
    mount(shell.main, h('h1', {}, 'View not found'), h('button', { type: 'button', class: 'link-btn', onclick: () => go(null) }, 'Back to Overview'));
    return;
  }
  let view = state.cache.get(route.id);
  if (!view) {
    mount(shell.main, h('p', { class: 'muted loading' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), 'Loading ' + summary.label + '…'));
    const gen = cacheGen;
    try {
      view = await api.view(route.id);
    } catch (err) {
      if (state.route !== route || !shell) return;
      // 409: the scan is gone (in network mode, another user closed it);
      // checked the way watchPending does, then back to Connect.
      if (err.status === 409) {
        try {
          const info = await api.state();
          if (!info.loaded) {
            state.info = info;
            return renderConnect();
          }
        } catch (e) {
          return handleError(e);
        }
      }
      if (err instanceof AuthError) return handleError(err);
      if (!shell) return;
      mount(shell.main, h('h1', {}, summary.label), h('p', { class: 'empty', role: 'alert' }, 'Could not load this view: ' + (err.message || String(err))));
      return;
    }
    if (view.lead) withLead(view);
    // Precompute lowercase search text per row once per view.
    view.search = view.rows.map((r) => r.cells.map((c) => c.t).join('\u0001').toLowerCase());
    if (gen === cacheGen) cacheView(route.id, view); // not from a report replaced meanwhile
  } else {
    cacheView(route.id, view); // now the most recently shown
  }
  if (state.route !== route || !shell) return; // navigated away or closed while loading
  state.current = view;
  renderView();
  shell.main.focus({ preventScroll: true });
}

// ---------- overview ----------

function viewLabel(id) {
  return state.views.find((v) => v.id === id)?.label || id;
}

// ---------- overview dashboard ----------

const STATUS_CLASS = { __proto__: null, ok: 'st-ok', warn: 'st-warn', crit: 'st-crit', muted: 'st-info' };
const GAUGE_WATCH = 75; // % used: amber from here
const GAUGE_ACT = 90; //   red from here
const clamp = (n) => Math.max(0, Math.min(100, Number(n) || 0));
const gaugeTone = (pct) => (pct >= GAUGE_ACT ? 'crit' : pct >= GAUGE_WATCH ? 'warn' : 'ok');

/** A whole split into parts: thin segments with a 2px gap, plus a legend. */
function splitBar(parts, label, tall = false) {
  const total = parts.reduce((n, p) => n + p.n, 0);
  const bar = h('span', { class: 'split-bar' + (tall ? ' is-tall' : ''), role: 'img',
    'aria-label': label + ': ' + parts.map((p) => p.n + ' ' + p.label).join(', ') },
  parts.map((p) => {
    const seg = h('span', { class: 'split-part ' + (STATUS_CLASS[p.tone] || 'st-seq'), title: p.n + ' ' + p.label },
      tall && total && p.n / total >= 0.12 ? Math.round((p.n / total) * 100) + '%' : null);
    seg.style.flexGrow = String(p.n); // CSSOM, allowed by CSP
    return seg;
  }));
  return bar;
}

function legend(parts, withCounts = true) {
  return h('span', { class: 'legend' }, parts.map((p) => h('span', {},
    h('i', { class: 'swatch ' + (STATUS_CLASS[p.tone] || 'st-seq') }), withCounts ? p.n + ' ' + p.label : p.label)));
}

function gaugeArc(pct, r) {
  const a = Math.PI * (1 - clamp(pct) / 100);
  return [60 + r * Math.cos(a), 62 - r * Math.sin(a)].map((v) => v.toFixed(1));
}

/** A half-circle meter for one value against 100%, with ticks at the thresholds. */
function gauge(cluster, label, pct) {
  const tone = gaugeTone(pct);
  const state = { ok: 'OK', warn: 'Watch', crit: 'Act' }[tone];
  const tick = (at) => { const [x1, y1] = gaugeArc(at, 40); const [x2, y2] = gaugeArc(at, 56); return `M${x1} ${y1} L${x2} ${y2}`; };
  const [x, y] = gaugeArc(pct, 48);
  const title = cluster + ' ' + label + ': ' + pct + '% used (' + state + ')';
  return h('figure', { class: 'gauge', title },
    svg('svg', { viewBox: '0 0 120 72', width: 150, height: 90, role: 'img', 'aria-label': title },
      svg('path', { d: 'M12 62 A48 48 0 0 1 108 62', class: 'g-track', fill: 'none', 'stroke-width': 10, 'stroke-linecap': 'round' }),
      svg('path', { d: tick(GAUGE_WATCH), class: 'g-tick', 'stroke-width': 1.5 }),
      svg('path', { d: tick(GAUGE_ACT), class: 'g-tick', 'stroke-width': 1.5 }),
      pct > 0 ? svg('path', { d: `M12 62 A48 48 0 0 1 ${x} ${y}`, class: 'g-arc ' + STATUS_CLASS[tone], fill: 'none', 'stroke-width': 10, 'stroke-linecap': 'round' }) : null,
      svg('text', { x: 60, y: 58, 'text-anchor': 'middle', class: 'g-value' }, pct + '%')),
    h('figcaption', {}, label, tone === 'ok' ? null : h('span', { class: 'g-state ' + STATUS_CLASS[tone] }, state)));
}

/** Horizontal bars, one hue unless a bar carries a status. pct: values are percentages. */
function hbars(bars, { pct = false, note = false } = {}) {
  const max = pct ? 100 : Math.max(1, ...bars.map((b) => b.value));
  return h('div', { class: 'hbars' }, bars.map((b) => {
    const fill = h('span', { class: 'hbar-fill ' + (STATUS_CLASS[b.tone] || 'st-seq') });
    fill.style.width = Math.max(1, (b.value / max) * 100) + '%';
    const value = note ? b.note : String(b.value);
    const body = [h('span', { class: 'hbar-label' }, b.label), h('span', { class: 'hbar-track' }, fill), h('span', { class: 'hbar-value mono' }, value)];
    const title = b.label + ': ' + (pct ? b.value + '% used' : b.value) + (b.note ? ' · ' + b.note : '');
    return b.view
      ? h('button', { type: 'button', class: 'hbar', title, onclick: () => go(b.view) }, body)
      : h('div', { class: 'hbar', title }, body);
  }));
}

function panel(title, view, linkText, ...body) {
  return h('section', { class: 'panel pad' },
    h('div', { class: 'panel-head flat' }, h('h2', {}, title),
      view ? h('button', { type: 'button', class: 'link-btn small', onclick: () => go(view) }, linkText + ' →') : null),
    body);
}

// Heat shades step at the "watch" threshold so the number on top always
// reads at 4.5:1: light-to-mid teal with ink below it, deep teal with light
// text from it (checked in both themes).
function heatShade(value) {
  const v = clamp(value);
  return v < GAUGE_WATCH ? 8 + Math.round((v / GAUGE_WATCH) * 54) : 92 + Math.round(((v - GAUGE_WATCH) / (100 - GAUGE_WATCH)) * 8);
}

function heatCell(value, what, host) {
  const cell = h('span', { class: 'heat-v' + (clamp(value) >= GAUGE_WATCH ? ' is-dark' : '') }, host.up ? String(value) : '—');
  if (host.up) cell.style.background = 'color-mix(in oklab, var(--seq) ' + heatShade(value) + '%, var(--surface))';
  cell.title = host.name + (host.up ? ' · ' + what + ' ' + value + '%' : ' · not connected');
  return cell;
}

function renderCapacity(box, ov) {
  // A pick that isn't a cluster here would empty the panel, with no chip
  // to clear it when there is only one cluster.
  const pick = (ov.clusters || []).some((c) => c.name === state.dashCluster) ? state.dashCluster : '';
  const clusters = (ov.clusters || []).filter((c) => !pick || c.name === pick);
  const hosts = (ov.dashboard.hostLoad || []).filter((hl) => !pick || hl.cluster === pick);
  const chips = ['', ...(ov.clusters || []).map((c) => c.name)].map((name, i) => h('button', {
    type: 'button', class: 'chip', 'aria-pressed': String(name === pick),
    onclick: () => {
      state.dashCluster = name;
      renderCapacity(box, ov);
      box.querySelectorAll('.chip')[i]?.focus(); // the same chip, re-rendered
    },
  }, name || 'All clusters'));

  mount(box,
    h('div', { class: 'section-head' }, h('h2', {}, 'Capacity'),
      ov.clusters?.length > 1 ? h('div', { class: 'chips', role: 'group', 'aria-label': 'Cluster' }, chips) : null),
    h('div', { class: 'split' },
      h('section', { class: 'panel pad grow-3' },
        h('div', { class: 'panel-head flat' }, h('h2', {}, 'Cluster capacity'), h('span', { class: 'muted small' }, '% used')),
        clusters.length ? clusters.map((c) => h('div', { class: 'gauge-row' },
          h('div', { class: 'stack-2' }, h('strong', {}, c.name), h('span', { class: 'muted small' }, c.meta)),
          gauge(c.name, 'CPU', c.cpu), gauge(c.name, 'Memory', c.memory), gauge(c.name, 'Storage', c.storage)))
          : h('p', { class: 'empty' }, 'No clusters in this scan.'),
        legend([{ label: 'Under ' + GAUGE_WATCH + '%', tone: 'ok' }, { label: GAUGE_WATCH + '–' + (GAUGE_ACT - 1) + '% · watch', tone: 'warn' },
          { label: GAUGE_ACT + '%+ · act', tone: 'crit' }], false)),
      h('section', { class: 'panel pad grow-2' },
        h('div', { class: 'panel-head flat' }, h('h2', {}, 'Host load'),
          h('button', { type: 'button', class: 'link-btn small', onclick: () => go('hosts') }, 'ESXi hosts →')),
        hosts.length ? h('div', { class: 'heat' }, hosts.map((hl) => h('button', { type: 'button', class: 'heat-host', onclick: () => go('hosts'), 'aria-label': hl.name + ': CPU ' + hl.cpu + '%, memory ' + hl.memory + '%' },
          heatCell(hl.cpu, 'CPU', hl), heatCell(hl.memory, 'memory', hl),
          h('span', { class: 'heat-name' }, hl.name.split('.')[0]))))
          : h('p', { class: 'empty' }, 'No hosts in this scan.'),
        h('div', { class: 'heat-key small muted' },
          h('span', {}, 'Top: CPU · bottom: memory, % used. Deep teal: ' + GAUGE_WATCH + '% or more'),
          h('span', { class: 'heat-scale', 'aria-hidden': 'true' })))));
}

function renderOverview() {
  const ov = state.overview;
  const dash = ov.dashboard || {};
  const kpis = ov.kpis.map((k) => h('button', { type: 'button', class: 'kpi', onclick: () => go(k.view) },
    h('span', { class: 'kpi-label' }, k.label),
    h('span', { class: 'kpi-value' }, k.value),
    h('span', { class: 'kpi-sub' }, k.sub),
    k.parts?.length ? splitBar(k.parts, k.label) : null,
    k.parts?.length ? legend(k.parts) : null));

  const attention = ov.attention.length
    ? ov.attention.map((a) => h('button', { type: 'button', class: 'attn', onclick: () => go(a.view) },
      h('span', { class: 'dot ' + (SEVERITY_DOT[a.severity] || 'd-info') }),
      h('span', { class: 'visually-hidden' }, { __proto__: null, crit: 'Critical: ', warn: 'Warning: ' }[a.severity] || 'Info: '),
      h('span', { class: 'attn-text' }, h('span', { class: 'attn-title' }, a.title), h('span', { class: 'attn-sub' }, a.sub)),
      h('span', { class: 'attn-link' }, viewLabel(a.view) + ' →')))
    : h('p', { class: 'empty' }, 'No findings. Everything BurrowScope checks looks healthy.');

  const tasks = TASKS.map((t) => h('div', { class: 'task' },
    h('div', { class: 'stack-4' }, h('strong', {}, t.title), h('span', { class: 'muted small' }, t.desc)),
    h('div', { class: 'stack-6' }, t.views.filter((id) => state.views.some((v) => v.id === id))
      .map((id) => h('button', { type: 'button', class: 'link-btn', onclick: () => go(id) }, viewLabel(id))))));

  const top = plugins('overviewTop').map((f) => f(appHost));

  const capacity = h('div', { class: 'stack-12' });
  const snapAge = dash.snapshotAge || [];
  const snapMax = Math.max(1, ...snapAge.map((b) => b.value));

  mount(shell.main,
    h('div', { class: 'page-head' },
      h('h1', {}, 'Overview'),
      h('p', { class: 'muted' }, 'What is in ' + ov.server + ', and what needs a look. Click any panel, bar or finding to jump to the rows behind it.')),
    top,
    h('div', { class: 'kpis' }, kpis),
    capacity,
    h('div', { class: 'section-head' }, h('h2', {}, 'Inventory health')),
    h('div', { class: 'split' },
      h('section', { class: 'panel grow-3' },
        h('div', { class: 'panel-head' }, h('h2', {}, 'Needs attention'), h('span', { class: 'muted small' }, ov.findings + ' findings · worst first')),
        h('div', { class: 'attn-list' }, attention)),
      panel('Findings by area', 'health', 'Health checks',
        dash.findingAreas?.length ? hbars(dash.findingAreas) : h('p', { class: 'empty' }, 'No findings.'))),
    h('div', { class: 'split' },
      panel('Fullest datastores', 'datastores', 'Datastores',
        dash.datastores?.length ? hbars(dash.datastores, { pct: true, note: true }) : h('p', { class: 'empty' }, 'No datastores in this scan.'),
        legend([{ label: 'OK', tone: 'ok' }, { label: '10–15% free', tone: 'warn' }, { label: 'Under 10% free', tone: 'crit' }], false)),
      panel('Snapshot age', 'snapshots', 'Snapshots',
        h('div', { class: 'columns', role: 'img', 'aria-label': 'Snapshots by age: ' + snapAge.map((b) => b.value + ' ' + b.label).join(', ') },
          snapAge.map((b) => {
            const col = h('span', { class: 'column-bar ' + (STATUS_CLASS[b.tone] || 'st-seq') });
            col.style.height = Math.round((b.value / snapMax) * 100) + '%';
            return h('button', { type: 'button', class: 'column', title: b.value + ' snapshots, ' + b.label, onclick: () => go('snapshots') },
              h('span', { class: 'column-value' }, String(b.value)), h('span', { class: 'column-plot' }, col), h('span', { class: 'column-label' }, b.label));
          })),
        legend([{ label: 'Older than 30 days: consolidate or delete', tone: 'crit' }], false))),
    h('div', { class: 'split' },
      panel('Guest operating systems', 'vms', 'Virtual machines',
        dash.guestOs?.length ? hbars(dash.guestOs) : h('p', { class: 'empty' }, 'No VMs in this scan.')),
      panel('VMware Tools', 'tools', 'VMware Tools',
        dash.tools?.length ? [splitBar(dash.tools, 'VMware Tools', true), legend(dash.tools)] : h('p', { class: 'empty' }, 'No VMs in this scan.'))),
    h('section', { class: 'stack-12' },
      h('h2', {}, 'Start from a task'),
      h('div', { class: 'tasks' }, tasks)));
  renderCapacity(capacity, ov);
}

// ---------- table view ----------

function renderView() {
  const v = state.current;
  const header = h('div', { class: 'view-head' },
    h('div', { class: 'stack-6' },
      h('div', { class: 'muted small' }, v.group),
      h('div', { class: 'title-row' }, h('h1', {}, v.label), h('span', { class: 'tab-badge mono' }, 'RVTools tab: ' + v.tab)),
      h('p', { class: 'muted desc' }, v.description)),
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'btn', onclick: () => run(() => download('/api/export/csv/' + encodeURIComponent(v.id))) }, icon('download'), 'Export CSV')));

  // A collected view can still be incomplete (datastores whose files
  // could not be listed): say so, or its rows read as the whole story.
  const notice = v.collected
    ? (v.partial ? h('div', { class: 'notice', role: 'note' }, icon('info'), h('span', {}, v.partial)) : null)
    : h('div', { class: 'notice', role: 'note' }, icon('info'),
      h('span', {}, isPending(v.id)
        ? 'Still listing files on your datastores. This view fills in by itself when that is done, and you will get a notice.'
        : 'Not collected in this scan. ' + (v.note || 'This scan did not include this information.')));

  const tableArea = h('section', { class: 'panel table-panel' });
  const detailArea = h('aside', { class: 'detail', 'aria-label': 'Row details', hidden: true });
  shell.tableArea = tableArea;
  shell.detailArea = detailArea;

  mount(shell.main, header, notice, h('div', { class: 'view-body' }, tableArea, detailArea));
  renderTable();
}

// sortedRows is the last sort's row order ({ v, col, dir, idx }), so
// filtering a sorted view doesn't sort all its rows again on every change.
let sortedRows = null;

// visibleRows returns the row numbers of v the filter matches, in the
// sorted order. Callers must not change the array.
function visibleRows(v) {
  const q = state.query.trim().toLowerCase();
  let idx;
  if (state.sort) {
    const { col, dir } = state.sort;
    if (sortedRows?.v !== v || sortedRows.col !== col || sortedRows.dir !== dir) {
      const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
      const all = v.rows.map((_, i) => i);
      all.sort((a, b) => {
        const ca = v.rows[a].cells[col];
        const cb = v.rows[b].cells[col];
        // Numbers by value, text by collation; text after numbers in both
        // directions, so the order is total.
        if ((ca.n != null) !== (cb.n != null)) return ca.n != null ? -1 : 1;
        return dir * (ca.n != null ? ca.n - cb.n : collator.compare(ca.t, cb.t));
      });
      sortedRows = { v, col, dir, idx: all };
    }
    idx = sortedRows.idx;
  } else {
    idx = v.rows.map((_, i) => i);
  }
  return q ? idx.filter((i) => v.search[i].includes(q)) : idx;
}

function cell(c) {
  return pill(c.t, c.tone);
}

// renderTable draws the current view's table and returns how many rows
// the filter matches.
function renderTable() {
  const v = state.current;
  if (!v || !shell.tableArea) return null;
  const idx = visibleRows(v);
  const shown = idx.slice(0, state.limit);

  const head = h('tr', {}, v.columns.map((name, col) => {
    const sorted = state.sort?.col === col ? state.sort.dir : 0;
    return h('th', { scope: 'col', 'aria-sort': sorted ? (sorted > 0 ? 'ascending' : 'descending') : 'none' },
      h('button', {
        type: 'button', class: 'th-btn', 'data-col': col,
        onclick: () => {
          state.sort = sorted === 1 ? { col, dir: -1 } : sorted === -1 ? null : { col, dir: 1 };
          renderTable();
          shell.tableArea.querySelector(`.th-btn[data-col="${col}"]`)?.focus();
        },
      }, name, icon(sorted > 0 ? 'up' : sorted < 0 ? 'down' : 'sort', 14)));
  }));

  // One row is in the tab order (the selected one, else the first); the
  // arrow keys move between rows.
  const stop = shown.includes(state.selected) ? state.selected : shown[0];
  const rows = shown.map((i) => h('tr', {
    class: 'row' + (state.selected === i ? ' is-sel' : ''), tabindex: i === stop ? '0' : '-1', 'data-i': i, 'aria-selected': String(state.selected === i),
    onclick: () => select(i, true),
    onkeydown: (e) => onRowKey(e, i),
  }, v.rows[i].cells.map((c) => h('td', {}, cell(c)))));

  const body = rows.length ? h('tbody', {}, rows) : h('tbody', {}, h('tr', {}, h('td', { colspan: v.columns.length, class: 'empty' },
    state.query ? 'No rows match “' + state.query + '”.' : (v.collected ? 'Nothing to show — this scan has no rows for this view.' : 'Not collected for this scan.'))));

  const more = idx.length > shown.length
    ? h('button', {
      type: 'button', class: 'link-btn',
      onclick: () => {
        const first = state.limit; // focus the first of the rows added
        state.limit += ROW_PAGE;
        renderTable();
        const tr = shell.tableArea.querySelectorAll('tr.row')[first];
        if (tr) {
          tabStop(tr);
          tr.focus();
        }
      },
    }, 'Show ' + Math.min(ROW_PAGE, idx.length - shown.length) + ' more')
    : null;

  mount(shell.tableArea,
    h('div', { class: 'table-scroll', onscroll: onScroll }, h('table', { class: 'grid' }, h('thead', {}, head), body)),
    h('div', { class: 'table-foot' },
      h('span', {}, 'Showing ' + shown.length + ' of ' + idx.length + (idx.length !== v.rows.length ? ' matching (' + v.rows.length + ' total)' : '') + ' rows'),
      more,
      h('span', { class: 'muted' }, 'Click a row (or press Enter) for full details')));
  renderDetail();
  return idx.length;
}

// tabStop makes tr the one row in the tab order.
function tabStop(tr) {
  for (const r of shell.tableArea.querySelectorAll('tr.row[tabindex="0"]')) r.tabIndex = -1;
  tr.tabIndex = 0;
}

// select shows row i's details. reveal: the user picked it (click or
// Enter), so on a narrow screen, where the details are below the table,
// scroll to them (again once they have loaded: until then the page may be
// too short to bring them to the top).
let revealDetail = false;
function select(i, reveal = false) {
  revealDetail = reveal && matchMedia('(max-width: 720px)').matches;
  state.selected = i;
  for (const tr of shell.tableArea.querySelectorAll('tr.row')) {
    const on = Number(tr.dataset.i) === i;
    tr.classList.toggle('is-sel', on);
    tr.setAttribute('aria-selected', String(on));
    if (on) tabStop(tr);
  }
  renderDetail();
}

function onRowKey(e, i) {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    select(i, true);
    shell.detailArea.querySelector('h2')?.focus({ preventScroll: true });
  } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault();
    const tr = e.currentTarget[e.key === 'ArrowDown' ? 'nextElementSibling' : 'previousElementSibling'];
    if (tr) {
      tr.focus();
      select(Number(tr.dataset.i));
    }
  } else if (e.key === 'Escape') {
    e.preventDefault();
    closeDetail();
  }
}

function closeDetail() {
  const prev = state.selected;
  state.selected = null;
  for (const tr of shell.tableArea.querySelectorAll('tr.row.is-sel')) {
    tr.classList.remove('is-sel');
    tr.setAttribute('aria-selected', 'false');
  }
  renderDetail();
  if (prev != null) shell.tableArea.querySelector(`tr.row[data-i="${Number(prev)}"]`)?.focus();
}

// ---------- detail panel ----------

function renderDetail() {
  const v = state.current;
  const panel = shell.detailArea;
  if (!v || state.selected == null || !v.rows[state.selected]) {
    panel.hidden = true;
    panel.replaceChildren();
    return;
  }
  const i = state.selected;
  const row = v.rows[i];
  if (!row.detail && !row.failed) loadDetail(v, i);
  const sections = row.failed
    ? h('p', { class: 'muted small' }, 'Could not load details. ',
      h('button', { type: 'button', class: 'link-btn', onclick: () => { row.failed = false; renderDetail(); } }, 'Retry'))
    : !row.detail ? h('p', { class: 'muted small' }, 'Loading details…') : row.detail.map((s) => h('section', { class: 'detail-section' },
    h('h3', {}, s.title),
    s.fields ? h('dl', { class: 'kv' }, s.fields.map((f) => h('div', { class: 'kv-row' }, h('dt', {}, f.k), h('dd', {}, pill(f.v, f.tone))))) : null,
    s.columns ? (s.rows?.length
      ? h('div', { class: 'table-scroll mini' }, h('table', { class: 'grid mini' },
        h('thead', {}, h('tr', {}, s.columns.map((c) => h('th', { scope: 'col' }, c)))),
        h('tbody', {}, s.rows.map((r) => h('tr', {}, r.map((c) => h('td', {}, cell(c))))))))
      : h('p', { class: 'muted small' }, s.empty || 'None')) : null));

  const headFocused = !!document.activeElement?.matches('.detail h2'); // keep it when the details arrive
  mount(panel,
    h('div', { class: 'detail-head' },
      h('div', { class: 'stack-2' }, h('span', { class: 'muted small' }, v.label), h('h2', { tabindex: '-1' }, row.cells[0]?.t || '')),
      h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Close details', onclick: closeDetail }, icon('close'))),
    h('div', { class: 'detail-body' }, sections));
  panel.hidden = false;
  panel.scrollTop = 0;
  if (headFocused) panel.querySelector('h2').focus({ preventScroll: true });
  if (revealDetail) {
    panel.scrollIntoView({ block: 'start', behavior: motion() });
    if (row.detail || row.failed) revealDetail = false;
  }
}

// Views arrive without row details (they are most of a view's size), so a
// row's detail is fetched the first time it is opened, then kept. Row
// numbers belong to the report revision the view came from; if the report
// was replaced since (412), every cached view is stale, so reload.
async function loadDetail(v, i) {
  const row = v.rows[i];
  if (row.loading) return;
  row.loading = true;
  try {
    row.detail = (await api.rowDetail(v.id, i, v.rev)).detail;
  } catch (err) {
    if (err.status === 412) {
      clearCache();
      if (shell && state.current === v) {
        toast('The scan was updated, so this view was reloaded.');
        onRoute();
      }
      return;
    }
    row.failed = true;
    handleError(err);
  } finally {
    row.loading = false;
  }
  if (shell && state.current === v && state.selected === i) renderDetail();
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && shell?.detailArea && !shell.detailArea.hidden && !e.defaultPrevented) closeDetail();
});

start();
