// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// End-to-end tests: start the real binary, drive the real browser launch
// flow, and exercise the UI, including the XSS and session-takeover guards.
//
// Run with `make e2e` (first time: `make e2e-setup`). POSIX only: the
// browser launch is intercepted with a fake xdg-open / open on PATH.

import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { createServer as createHTTPServer } from 'node:http';
import { createServer as createTLSServer } from 'node:tls';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const here = dirname(fileURLToPath(import.meta.url));
const binary = resolve(here, '../../dist/burrowscope');
const artifacts = join(here, 'artifacts');

let server, stdout = '', tmp, launchURL, tokenURL, origin, browser, page;
const consoleErrors = [];

async function waitFor(cond, what, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = cond();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('timed out waiting for ' + what + '\n--- server output ---\n' + stdout);
}

before(async () => {
  assert.ok(existsSync(binary), `${binary} missing: run make build first`);
  tmp = mkdtempSync(join(tmpdir(), 'burrowscope-e2e-'));
  mkdirSync(artifacts, { recursive: true });

  // Fake browser launchers record the exact argv BurrowScope passes.
  const argvFile = join(tmp, 'launcher-argv');
  for (const name of ['xdg-open', 'open']) {
    const p = join(tmp, name);
    writeFileSync(p, `#!/bin/sh\nprintf '%s\\n' "$@" > '${argvFile}'\n`);
    chmodSync(p, 0o700);
  }

  // Trusted certificates are saved in the config folder: a private one.
  server = spawn(binary, ['-addr', '127.0.0.1:0'], { env: { ...process.env, PATH: tmp + ':' + process.env.PATH, XDG_CONFIG_HOME: join(tmp, 'config') } });
  server.stdout.on('data', (d) => { stdout += d; });
  server.stderr.on('data', (d) => { stdout += d; });

  tokenURL = await waitFor(() => stdout.match(/http:\/\/\S+#token=[A-Za-z0-9_-]+/)?.[0], 'token link in terminal');
  launchURL = await waitFor(() => existsSync(argvFile) && readFileSync(argvFile, 'utf8').trim(), 'browser launch');
  origin = new URL(tokenURL).origin;

  browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {});
  page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
  page.on('pageerror', (e) => consoleErrors.push('pageerror: ' + e.message));
  page.on('dialog', async (d) => { consoleErrors.push('dialog fired (XSS?): ' + d.message()); await d.dismiss(); });
});

after(async () => {
  await browser?.close();
  server?.kill();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

const token = () => page.evaluate(() => sessionStorage.getItem('burrowscope.token'));

// scrollToBottom scrolls the main area and the table's rows (each may be
// what scrolls) to the end, as a reader would.
const scrollToBottom = () => page.evaluate(() => {
  for (const el of [document.querySelector('main'), document.querySelector('.table-scroll')]) {
    if (!el) continue;
    el.scrollTop = el.scrollHeight;
    el.dispatchEvent(new Event('scroll'));
  }
});

// expectConsole removes one expected console error (e.g. a mocked 500).
function expectConsole(re) {
  const i = consoleErrors.findIndex((e) => re.test(e));
  if (i >= 0) consoleErrors.splice(i, 1);
}

async function closeScan() {
  await page.click('.topbar .more-btn');
  await page.click('.menu .mi:has-text("Close scan")');
  await page.click('dialog.confirm[open] .confirm-ok');
  await page.waitForSelector('text=Connect to vCenter or ESXi');
}

// holdView answers the next request for a view only when release() is
// called, with its first row renamed, as a slow response from before.
async function holdView(id) {
  let release;
  const held = new Promise((r) => { release = r; });
  let first = true;
  await page.route('**/api/views/' + id, async (route) => {
    if (!first) return route.continue();
    first = false;
    const res = await route.fetch();
    const v = await res.json();
    v.rows[0].cells[0] = { t: 'STALE ROW' };
    await held;
    await route.fulfill({ response: res, json: v }).catch(() => {});
  });
  return release;
}

const activeDesc = () => page.evaluate(() => {
  const a = document.activeElement;
  return a ? a.className + '|' + a.textContent.trim() : '';
});

test('the browser is launched with a one-time code, never the token', () => {
  const tok = tokenURL.split('#token=')[1];
  assert.match(launchURL, /^http:\/\/127\.0\.0\.1:\d+\/#boot=[A-Za-z0-9_-]+$/);
  assert.ok(!launchURL.includes(tok), 'token found in launcher argv');
});

test('without a link the app is locked', async () => {
  await page.goto(origin + '/');
  await page.waitForSelector('h1');
  assert.match(await page.textContent('h1'), /terminal link/);
});

test('the launch link signs in and leaves the address bar', async () => {
  await page.goto(launchURL);
  await page.waitForSelector('text=Connect to vCenter or ESXi');
  assert.ok(!/boot|token/.test(page.url()), page.url());
});

test('an untrusted certificate is shown for checking, then pinned', async () => {
  assert.equal(await page.locator('text=Accept untrusted certificate').count(), 0, 'verification switch is gone');
  const fp = Array(32).fill('AB').join(':');
  const sent = [];
  await page.route('**/api/connect', (route) => {
    sent.push(route.request().postDataJSON());
    route.fulfill(sent.length === 1
      ? { status: 502, contentType: 'application/json', body: JSON.stringify({
        error: 'This computer does not trust the certificate of vcsa.lab.',
        certificate: { host: 'vcsa.lab', fingerprint: fp, subject: '<img src=x onerror=alert(1)>', issuer: 'CN=lab', notAfter: '2020-01-01', expired: true, changed: false },
      }) }
      : { status: 502, contentType: 'application/json', body: JSON.stringify({ error: 'stop here' }) });
  });
  try {
    await page.fill('#f-server', 'vcsa.lab');
    await page.fill('#f-user', 'ro@vsphere.local');
    await page.click('text=Connect and scan');
    await page.waitForSelector('.trust');
    assert.equal(sent[0].fingerprint, undefined, 'nothing pinned yet');
    const text = await page.textContent('.trust');
    assert.ok(text.includes(fp) && text.includes('<img src=x onerror=alert(1)>') && text.includes('(expired)'), text);
    assert.equal(await page.locator('.trust img').count(), 0);

    await page.click('text=Trust and connect');
    await page.waitForSelector('text=stop here');
    assert.equal(sent[1].fingerprint, fp);
    assert.equal(await page.locator('.trust').count(), 0, 'panel closes');
  } finally {
    await page.unroute('**/api/connect');
    // The browser logs each mocked 502; those two are expected, not errors.
    for (let i = 0; i < 2; i++) {
      const at = consoleErrors.findIndex((m) => m.includes('status of 502'));
      if (at >= 0) consoleErrors.splice(at, 1);
    }
  }
});

// Another page once served on this origin (a program squatting the port
// while BurrowScope wasn't running) can write to its localStorage. A
// certificate pin planted there must not be sent or used: the user still
// gets the trust panel, and only their confirmation is saved, by
// BurrowScope, on disk.
test('a certificate pin planted in localStorage is not used; a confirmed one is saved', async () => {
  const key = join(tmp, 'vc-key.pem'), crt = join(tmp, 'vc-cert.pem');
  const gen = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', key, '-out', crt, '-days', '2', '-subj', '/CN=fake-vcenter', '-addext', 'subjectAltName=IP:127.0.0.1']);
  assert.equal(gen.status, 0, String(gen.stderr));
  const fp = new X509Certificate(readFileSync(crt)).fingerprint256;
  // A TLS server with that untrusted certificate that answers nothing useful.
  const vc = createTLSServer({ key: readFileSync(key), cert: readFileSync(crt) }, (sock) => {
    sock.on('error', () => {});
    sock.end('HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
  });
  await new Promise((r) => vc.listen(0, '127.0.0.1', r));
  const addr = '127.0.0.1:' + vc.address().port;
  const sent = [];
  await page.route('**/api/connect', (route) => { sent.push(route.request().postDataJSON()); return route.continue(); });
  const submit = async () => {
    const answered = page.waitForResponse('**/api/connect');
    await page.click('text=Connect and scan');
    return answered;
  };
  try {
    // BurrowScope keeps Recent itself here (see the test of runs on
    // different ports), so the planted entry isn't even read.
    await page.evaluate(([server, fingerprint]) => localStorage.setItem('burrowscope.recent',
      JSON.stringify([{ server, username: 'administrator@vsphere.local', fingerprint }])), [addr, fp]);
    await page.reload();
    await page.waitForSelector('text=Connect to vCenter or ESXi');
    await page.fill('#f-server', addr);
    await page.fill('#f-user', 'administrator@vsphere.local');
    await page.fill('#f-pass', 'secret');
    await submit();
    await page.waitForSelector('.trust');
    assert.equal(sent[0].fingerprint, undefined, 'the planted pin was sent');
    assert.ok((await page.textContent('.trust')).includes(fp));

    // The user's confirmation is saved on disk, privately.
    await page.click('text=Trust and connect');
    await page.waitForSelector('.toast');
    assert.equal(sent[1].fingerprint, fp);
    assert.equal(await page.locator('.trust').count(), 0, 'no trust panel after confirming');
    const file = join(tmp, 'config', 'burrowscope', 'pins.json');
    assert.equal(JSON.parse(readFileSync(file, 'utf8')).pins[addr], fp);

    // The next connect uses it without asking, and the browser sends none.
    await page.click('.toast .icon-btn');
    await page.fill('#f-pass', 'secret');
    await submit();
    await page.waitForSelector('.toast');
    assert.equal(sent[2].fingerprint, undefined);
    assert.equal(await page.locator('.trust').count(), 0, 'the saved pin was not used');
    await page.click('.toast .icon-btn');
  } finally {
    await page.unroute('**/api/connect');
    await page.evaluate(() => localStorage.removeItem('burrowscope.recent'));
    vc.close();
    while (consoleErrors.some((e) => /status of 502/.test(e))) expectConsole(/status of 502/);
  }
});

test('demo data lands on Overview with every sidebar group collapsed', async () => {
  await page.click('text=Explore with demo data');
  await page.waitForSelector('text=Needs attention');
  assert.ok(page.url().endsWith('#/overview'), page.url());
  const expanded = await page.$$eval('.nav-group-btn', (bs) => bs.map((b) => b.getAttribute('aria-expanded')));
  assert.deepEqual(expanded, ['false', 'false', 'false', 'false', 'false', 'false']); // 5 view groups + BurrowScope
  assert.equal((await page.$$('.nav-items:not([hidden]) .nav-item')).length, 0);
  assert.equal(await page.locator('.source-asof').count(), 0, 'demo data: no "as of this scan" note');
  await page.screenshot({ path: join(artifacts, 'overview.png') });
});

test('sidebar groups expand and collapse', async () => {
  const btn = '.nav-group-btn:has-text("Storage")';
  await page.click(btn);
  assert.equal(await page.getAttribute(btn, 'aria-expanded'), 'true');
  await page.click(btn);
  assert.equal(await page.getAttribute(btn, 'aria-expanded'), 'false');
});

test('a finding opens its view and reveals that view’s group', async () => {
  await page.click('.attn >> nth=0');
  await page.waitForSelector('table.grid tbody tr.row');
  const open = await page.$$eval('.nav-group-btn[aria-expanded="true"]', (bs) => bs.length);
  assert.equal(open, 1);
});

test('row detail shows more than the table columns', async () => {
  await page.click('.nav-group-btn:has-text("Compute")');
  await page.click('.nav-item:has-text("Virtual machines")');
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  const cols = (await page.$$('table.grid:not(.mini) thead th')).length;
  await page.click('table.grid tbody tr.row >> nth=2');
  await page.waitForSelector('.detail:not([hidden]) .detail-section');
  const fields = (await page.$$('.detail .kv-row')).length;
  assert.ok(fields > cols, `${fields} detail fields vs ${cols} columns`);
  await page.screenshot({ path: join(artifacts, 'vm-detail.png') });
});

test('filter and sort', async () => {
  await page.fill('.search input', 'sql');
  await page.waitForFunction(() => document.querySelectorAll('table.grid:not(.mini) tbody tr.row').length === 3, null, { timeout: 3000 });
  await page.fill('.search input', '');
  await page.waitForFunction(() => document.querySelectorAll('table.grid:not(.mini) tbody tr.row').length > 3, null, { timeout: 3000 });
  await page.click('th >> text=vCPU');
  assert.equal((await page.textContent('table.grid tbody tr.row >> nth=0 >> td >> nth=4')).trim(), '2');
});

test('Escape closes the detail panel', async () => {
  await page.click('table.grid tbody tr.row >> nth=0');
  await page.keyboard.press('Escape');
  assert.ok(await page.$eval('.detail', (d) => d.hidden));
});

test('a row opened after the report changed reloads the view instead of showing the wrong row', async () => {
  // Replace the report behind the open view, as the background file
  // listing does when it finishes.
  const auth = { Authorization: 'Bearer ' + (await token()) };
  assert.equal(await page.evaluate(async (h) => (await fetch('/api/demo', { method: 'POST', headers: h })).status, auth), 200);
  await page.click('table.grid tbody tr.row >> nth=1');
  await page.waitForSelector('.toast:has-text("reloaded")');
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  await page.click('table.grid tbody tr.row >> nth=1');
  await page.waitForSelector('.detail:not([hidden]) .detail-section');
  await page.click('.toast .icon-btn');
  // Chrome logs the refused (412) request; that one is expected.
  const i = consoleErrors.findIndex((e) => /status of 412/.test(e));
  assert.ok(i >= 0, 'the stale row request was refused with 412');
  consoleErrors.splice(i, 1);
});

test('the free edition shows Pro features as placeholders that explain themselves', async () => {
  const btn = page.locator('.topbar button:has-text("Compare")');
  assert.equal(await btn.locator('.pro-tag').textContent(), 'Pro');
  await btn.click();
  await page.waitForSelector('dialog[open] #pro-title');
  assert.match(await page.textContent('dialog[open]'), /part of BurrowScope Pro.*burrowscope\.com/s);
  await page.keyboard.press('Escape');
  await page.waitForSelector('dialog', { state: 'detached' });
  // The free server has no compare endpoint, and no edition modules.
  // (Asked from here, not the page, so the expected 404 isn't a console error.)
  const headers = { Authorization: 'Bearer ' + (await token()), 'Content-Type': 'application/json' };
  const st = await (await fetch(origin + '/api/state', { headers })).json();
  const cmp = await fetch(origin + '/api/compare', { method: 'POST', headers, body: '{}' });
  assert.deepEqual({ edition: st.edition, compare: cmp.status }, { edition: { name: 'Free' }, compare: 404 });
  assert.match(await page.textContent('.footer'), /^BurrowScope \S/);
  // The footer's Licenses button opens the third-party notices, served as
  // plain text without a token.
  const [notes] = await Promise.all([page.waitForEvent('popup'), page.click('.footer button:has-text("Licenses")')]);
  await notes.waitForLoadState();
  assert.match(await notes.textContent('body'), /^BurrowScope\n[\s\S]*github\.com\/vmware\/govmomi/);
  await notes.close();
  // The other Pro features sit in the menus with a Pro tag, and explain themselves.
  await page.click('.topbar .more-btn');
  for (const f of ['History…', 'Add vCenter…', 'Schedules…']) {
    assert.equal(await page.locator(`.menu .mi.is-pro:has-text("${f}") .pro-tag`).count(), 1, f);
  }
  await page.click('.menu .mi:has-text("Schedules…")');
  await page.waitForSelector('dialog[open] #pro-title:has-text("Scheduled scans")');
  await page.keyboard.press('Escape');
  await page.click('.topbar .split-caret');
  assert.equal(await page.locator('.menu .mi.is-pro:has-text("Report…")').count(), 1);
  await page.keyboard.press('Escape');
  await page.waitForSelector('.menu', { state: 'hidden' });
  assert.equal(await page.title(), 'BurrowScope');
});

test('the overview is a dashboard: tiles, gauges, host load and bars that open their views', async () => {
  await page.click('.nav-home');
  await page.waitForSelector('text=Needs attention');
  assert.equal(await page.locator('.kpi .split-bar').count(), 5, 'every tile has a split bar');
  assert.equal(await page.locator('.gauge').count(), 9, '3 clusters × CPU, memory, storage');
  assert.equal(await page.locator('.heat-host').count(), 18);
  await page.click('.chip:has-text("Prod-A")');
  assert.equal(await page.locator('.gauge').count(), 3, 'cluster filter narrows the gauges');
  assert.ok(await page.locator('.heat-host').count() < 18, 'and the host grid');
  await page.screenshot({ path: join(artifacts, 'dashboard-light.png'), fullPage: false });
  await page.click('.chip:has-text("All clusters")');
  await page.locator('.hbar:has-text("ds-")').first().click();
  await page.waitForSelector('.view-head h1:has-text("Datastores")');
  await page.click('.nav-home');
  await page.waitForSelector('text=Needs attention');
});

test('the theme follows the OS and can be overridden from the footer', async () => {
  const bg = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  const light = 'rgb(243, 244, 241)', dark = 'rgb(17, 21, 19)';
  try {
    await page.emulateMedia({ colorScheme: 'dark' });
    assert.equal(await bg(), dark, 'System follows a dark OS');
    await page.click('.theme-switch button:has-text("Light")');
    assert.equal(await bg(), light, 'Light overrides the OS');
    await page.click('.theme-switch button:has-text("Dark")');
    await page.reload();
    await page.waitForSelector('.theme-switch');
    await page.emulateMedia({ colorScheme: 'light' });
    assert.equal(await bg(), dark, 'choice survives a reload, whatever the OS says');
    assert.equal(await page.getAttribute('.theme-switch button:has-text("Dark")', 'aria-pressed'), 'true');
    await page.goto(origin + '/#/view/vms');
    await page.click('table.grid tbody tr.row >> nth=0');
    await page.waitForSelector('.detail:not([hidden]) .detail-section');
    await page.screenshot({ path: join(artifacts, 'dark-vms.png') });
    await page.click('.nav-home');
    await page.waitForSelector('text=Needs attention');
    await page.screenshot({ path: join(artifacts, 'dark-overview.png') });
  } finally {
    await page.click('.theme-switch button:has-text("System")');
    await page.emulateMedia({ colorScheme: null });
  }
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), undefined);
});

test('datastore files listed in the background: indicator, then a notice', async () => {
  let pending = true;
  await page.route('**/api/state', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    if (pending) body.pending = ['files', 'orphans'];
    await route.fulfill({ response: res, json: body });
  });
  try {
    await page.reload();
    await page.waitForSelector('.pending-chip');
    assert.match(await page.textContent('.pending-chip'), /Listing datastore files/);
    pending = false;
    await page.waitForSelector('text=Datastore files are ready', { timeout: 10000 });
    assert.equal(await page.locator('.pending-chip').count(), 0, 'indicator removed');
  } finally {
    await page.unroute('**/api/state');
  }
});

// Listing datastore files changes more than the files views: Health gains
// orphan findings, so a Health view shown before must not come from cache.
test('once datastore files are in, a view shown before (Health) is fetched again', async () => {
  let pending = true, healthFetches = 0;
  await page.route('**/api/state', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    if (pending) body.pending = ['files', 'orphans'];
    await route.fulfill({ response: res, json: body });
  });
  await page.route('**/api/views/health', (route) => { healthFetches++; return route.continue(); });
  try {
    await page.reload();
    await page.waitForSelector('.pending-chip');
    await page.goto(origin + '/#/view/health');
    await page.waitForSelector('table.grid tbody tr.row');
    assert.equal(healthFetches, 1);
    await page.goto(origin + '/#/overview');
    await page.waitForSelector('text=Needs attention');
    pending = false;
    await page.waitForSelector('text=Datastore files are ready', { timeout: 10000 });
    await page.goto(origin + '/#/view/health');
    await page.waitForSelector('table.grid tbody tr.row');
    await waitFor(() => healthFetches === 2, 'Health fetched again', 3000);

    // Health on screen while the files come in: redrawn there and then.
    pending = true;
    await page.reload();
    await page.waitForSelector('.pending-chip');
    await page.goto(origin + '/#/view/health');
    await page.waitForSelector('table.grid tbody tr.row');
    const before = healthFetches;
    pending = false;
    await page.waitForSelector('text=Datastore files are ready', { timeout: 10000 });
    await waitFor(() => healthFetches === before + 1, 'Health on screen fetched again', 3000);
  } finally {
    await page.unroute('**/api/state');
    await page.unroute('**/api/views/health');
  }
});

test('the sidebar foot shows the scan and stays in view; back to top appears', async () => {
  await page.goto(origin + '/#/view/vms');
  await page.waitForSelector('table.grid tbody tr.row');
  assert.match(await page.textContent('.side-foot .source'), /vcsa01\.demo\.local[\s\S]*Demo data/);
  assert.ok(await page.locator('.to-top').isHidden(), 'back-to-top hidden at the top');

  await scrollToBottom();
  const box = await page.locator('.side-foot').boundingBox();
  const vh = page.viewportSize().height;
  assert.ok(box && box.y >= 0 && box.y + box.height <= vh, 'sidebar foot visible after scrolling: ' + JSON.stringify(box));
  await page.waitForSelector('.to-top:not([hidden])');
  await page.click('.to-top');
  await page.waitForFunction(() => document.querySelector('main').scrollTop === 0 && document.querySelector('.table-scroll').scrollTop === 0);
  await page.waitForSelector('.to-top', { state: 'hidden' });
});

test('the live log shows what BurrowScope is doing, verbose by default', async () => {
  await page.click('.nav-group-btn:has-text("BurrowScope")');
  await page.click('.nav-item:has-text("Live log")');
  await page.waitForSelector('.log-row');
  assert.ok(page.url().endsWith('#/logs'), page.url());
  assert.ok(await page.locator('.log-row .pill:text-is("DEBUG")').count() > 0, 'debug lines shown by default');
  await page.screenshot({ path: join(artifacts, 'live-log.png') });
  // The newest line must be fully on screen, not cut off at the bottom.
  const [last, list] = await Promise.all([page.locator('.log-row').last().boundingBox(), page.locator('.log').boundingBox()]);
  assert.ok(last.y + last.height <= list.y + list.height + 1 && list.y + list.height <= page.viewportSize().height,
    'last log line cut off: ' + JSON.stringify({ last, list }));
  await page.click('.seg button:has-text("Info")');
  assert.equal(await page.locator('.log-row .pill:text-is("DEBUG")').count(), 0, 'Info hides debug lines');
  await page.click('.seg button:has-text("Debug")');
  await page.fill('.search input', 'path=/api/views');
  assert.ok(await page.locator('.log-row').count() > 0, 'filter keeps matching lines');
  await page.fill('.search input', '');
  await page.click('.nav-home');
  await page.waitForSelector('text=Needs attention');
});

test('Help & feedback: support and feature requests by email, nothing sent by the app', async () => {
  await page.click('.nav-item:has-text("Help & feedback")');
  await page.waitForSelector('h1:text-is("Help & feedback")');
  assert.ok(page.url().endsWith('#/support'), page.url());
  assert.equal(await page.getAttribute('.nav-item[aria-current=page]', 'class'), 'nav-item is-active');
  const help = await page.getAttribute('button:text-is("Email support")', 'data-mailto');
  const idea = await page.getAttribute('button:text-is("Suggest a feature")', 'data-mailto');
  for (const [link, subject] of [[help, 'BurrowScope support'], [idea, 'BurrowScope feature request']]) {
    const u = new URL(link);
    assert.equal(u.protocol + u.pathname, 'mailto:support@burrowscope.com');
    assert.equal(u.searchParams.get('subject'), subject);
    assert.match(u.searchParams.get('body'), /\n--\nBurrowScope \S+$/, 'the version is filled in');
  }
  // The roadmap opens in a new tab; nothing is fetched from anywhere.
  const opened = [];
  await page.exposeFunction('noteOpen', (u) => opened.push(u));
  await page.evaluate(() => { window.open = (u) => { window.noteOpen(u); return null; }; });
  await page.click('button:text-is("See the roadmap")');
  for (let i = 0; i < 40 && !opened.length; i++) await page.waitForTimeout(50);
  assert.deepEqual(opened, ['https://burrowscope.com/roadmap/']);
  // Updates: Check for updates opens the download page; the weekly check
  // is off until turned on, and stays on (kept in the preferences file).
  assert.match(await page.textContent('#support-updates + p'), /^You have BurrowScope \S+\.$/);
  await page.click('button:text-is("Check for updates")');
  for (let i = 0; i < 40 && opened.length < 2; i++) await page.waitForTimeout(50);
  assert.deepEqual(opened.slice(1), ['https://burrowscope.com/download/']);
  assert.equal(await page.isChecked('#update-check'), false, 'the weekly check is off by default');
  await page.check('#update-check');
  await page.waitForFunction(() => document.querySelector('#update-check')?.checked);
  const st = await page.evaluate(async (h) => (await fetch('/api/state', { headers: h })).json(), { Authorization: 'Bearer ' + (await token()) });
  assert.deepEqual([st.update.enabled, st.update.settable, st.prefs.updateCheck], [true, true, true]);
  await page.uncheck('#update-check');
  await page.waitForFunction(() => document.querySelector('#update-check') && !document.querySelector('#update-check').checked);
  await page.screenshot({ path: join(artifacts, 'help-feedback.png') });
  await page.click('.nav-home');
  await page.waitForSelector('text=Needs attention');
});

test('hostile inventory text renders as text, never markup', async () => {
  const payload = '<img src=x onerror=alert("xss")><script>alert("xss2")</script>';
  const auth = { Authorization: 'Bearer ' + (await token()) };
  const scan = await page.evaluate(async (h) => (await fetch('/api/export/json', { headers: h })).json(), auth);
  scan.vms[0].name = payload;
  scan.vms[0].annotation = '"><svg onload=alert(1)>';
  scan.source.server = '<b>evil</b>';
  const status = await page.evaluate(async ([h, body]) => (await fetch('/api/import', {
    method: 'POST', headers: { ...h, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  })).status, [auth, scan]);
  assert.equal(status, 200);

  await page.goto(origin + '/');
  await page.waitForSelector('text=Needs attention');
  // A saved scan's ages are measured from when it was taken: say so.
  assert.match(await page.textContent('.side-foot .source .source-asof'), /ages as of this scan/i);
  await page.click('.nav-group-btn:has-text("Compute")');
  await page.click('.nav-item:has-text("Virtual machines")');
  await page.click('table.grid tbody tr.row >> nth=0');
  await page.waitForSelector('.detail:not([hidden]) .detail-section');
  assert.equal(await page.textContent('table.grid tbody tr.row >> nth=0 >> td >> nth=0'), payload);
  assert.equal((await page.$$('main img, main script, main svg[onload], .topbar b')).length, 0);
  await page.waitForTimeout(300); // give any injected handler a chance to fire
});

test('Close asks in an in-page dialog; Cancel and Escape keep the scan', async () => {
  // Close scan is in the "More" menu.
  const close = { click: async () => { await page.click('.topbar .more-btn'); await page.click('.menu .mi:has-text("Close scan")'); } };
  await close.click();
  const dlg = page.locator('dialog.confirm[open]');
  await dlg.waitFor();
  assert.equal(await dlg.locator('h2').textContent(), 'Close this scan?');
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'Cancel');
  await page.screenshot({ path: join(artifacts, 'confirm-dialog.png') });
  await dlg.getByRole('button', { name: 'Cancel' }).click();
  await dlg.waitFor({ state: 'detached' });

  await close.click();
  await dlg.waitFor();
  await page.keyboard.press('Escape');
  await dlg.waitFor({ state: 'detached' });
  assert.ok(await page.isVisible('.detail:not([hidden])'), 'Escape in the dialog leaves the detail panel open');
  assert.ok(await page.isVisible('.topbar .more-btn'), 'scan still open');
});

test('the top bar: Export menu downloads, the More menu works by keyboard', async () => {
  await page.click('.nav-home');
  await page.waitForSelector('.kpis');
  // One row: the bar is no taller than its controls.
  const bar = await page.locator('.topbar').boundingBox();
  assert.ok(bar.height < 70, 'top bar wraps: ' + bar.height + 'px');
  // Export to Excel downloads at once; the menu holds the other downloads.
  const [xlsx] = await Promise.all([page.waitForEvent('download'), page.click('.btn-split > .btn-primary')]);
  assert.match(xlsx.suggestedFilename(), /-all-.*\.xlsx$/);
  await page.click('.topbar .split-caret');
  assert.equal(await page.locator('.menu .mi:has-text("CSV of this view")').count(), 0, 'no CSV on the Overview');
  const [json] = await Promise.all([page.waitForEvent('download'), page.click('.menu .mi:has-text("Save scan")')]);
  assert.match(json.suggestedFilename(), /-scan-.*\.json$/);
  // In a view, the menu offers that view's CSV.
  await page.evaluate(() => { location.hash = '#/view/vms'; });
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  await page.click('.topbar .split-caret');
  const [csv] = await Promise.all([page.waitForEvent('download'), page.click('.menu .mi:has-text("CSV of this view")')]);
  assert.match(csv.suggestedFilename(), /-vms-.*\.csv$/);
  // Keyboard: open, arrow down, Escape closes and gives focus back.
  await page.focus('.topbar .more-btn');
  await page.keyboard.press('Enter');
  await page.waitForSelector('.menu:not([hidden])');
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('Escape');
  await page.waitForSelector('.menu', { state: 'hidden' });
  assert.equal(await page.evaluate(() => document.activeElement?.classList.contains('more-btn')), true);
  // A click elsewhere closes a menu too.
  await page.click('.topbar .more-btn');
  await page.click('h1');
  await page.waitForSelector('.menu', { state: 'hidden' });
  assert.equal(await page.getAttribute('.topbar .more-btn', 'aria-expanded'), 'false');
});

test('the skip link moves focus to the content and keeps the view', async () => {
  await page.evaluate(() => { location.hash = '#/view/vms'; });
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  await page.focus('.skip-link');
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.activeElement?.id === 'main');
  assert.ok(page.url().endsWith('#/view/vms'), page.url());
  assert.ok(await page.isVisible('.view-head h1:has-text("Virtual machines")'), 'still on the view');
});

test('a cluster picked on the dashboard is forgotten when another scan opens', async () => {
  await page.click('.nav-home');
  await page.waitForSelector('text=Needs attention');
  await page.click('.chip:has-text("Prod-A")');
  assert.equal(await page.locator('.gauge').count(), 3);
  await page.click('.topbar .more-btn');
  await page.click('.menu .mi:has-text("Close scan")');
  await page.click('dialog.confirm[open] .confirm-ok');
  await page.click('text=Explore with demo data');
  await page.waitForSelector('text=Needs attention');
  assert.equal(await page.locator('.gauge').count(), 9, 'every cluster shown again');
});

test('a view that fails to load says so; one gone with its scan goes back to Connect', async () => {
  await page.route('**/api/views/hosts', (r) => r.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"boom"}' }));
  await page.evaluate(() => { location.hash = '#/view/hosts'; });
  await page.waitForSelector('.main >> text=boom');
  assert.equal(await page.locator('.main .loading').count(), 0, 'no spinner left behind');
  await page.unroute('**/api/views/hosts');

  // Another user closes the scan (network mode); this page then opens a view.
  const auth = { Authorization: 'Bearer ' + (await token()) };
  assert.equal(await page.evaluate(async (h) => (await fetch('/api/disconnect', { method: 'POST', headers: h })).status, auth), 200);
  await page.click('.nav-home');
  await page.waitForSelector('text=Needs attention');
  await page.evaluate(() => { location.hash = '#/view/hosts'; });
  await page.waitForSelector('text=Connect to vCenter or ESXi');
  // Chrome logs both refused requests; those are expected.
  for (const re of [/status of 500/, /status of 409/]) {
    const i = consoleErrors.findIndex((e) => re.test(e));
    assert.ok(i >= 0, 'expected ' + re);
    consoleErrors.splice(i, 1);
  }
  await page.click('text=Explore with demo data');
  await page.waitForSelector('text=Needs attention');
});

test('a toast raised while a modal dialog is open shows above it and can be dismissed', async () => {
  let pending = true;
  await page.route('**/api/state', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    if (pending) body.pending = ['files', 'orphans'];
    await route.fulfill({ response: res, json: body });
  });
  try {
    await page.reload();
    await page.waitForSelector('.pending-chip');
    await page.click('.topbar .more-btn');
    await page.click('.menu .mi:has-text("Close scan")');
    await page.waitForSelector('dialog.confirm[open]');
    pending = false;
    const toast = page.locator('.toast:has-text("Datastore files are ready")');
    await toast.waitFor({ timeout: 10000 });
    const onTop = await toast.evaluate((t) => {
      const r = t.getBoundingClientRect();
      return t.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
    });
    assert.ok(onTop, 'the toast is above the dialog and hit-testable');
    // When the dialog closes (as after a refused request), the toast stays
    // on screen: it moves out with it rather than vanish.
    await page.keyboard.press('Escape');
    await page.waitForSelector('dialog', { state: 'detached' });
    assert.ok(await toast.isVisible(), 'the toast is still visible after its dialog closed');
    await toast.locator('.icon-btn').click({ timeout: 2000 });
    await toast.waitFor({ state: 'detached' });
  } finally {
    await page.unroute('**/api/state');
    if (await page.locator('dialog[open]').count()) {
      await page.keyboard.press('Escape');
      await page.waitForSelector('dialog', { state: 'detached' });
    }
  }
});

test('re-renders are not announced; the filter result count is', async () => {
  assert.equal(await page.getAttribute('#app', 'aria-live'), null);
  await page.evaluate(() => { location.hash = '#/view/vms'; });
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  await page.fill('.search input', 'sql');
  await page.waitForFunction(() => /^3 rows match/.test(document.querySelector('.live-status[role=status]')?.textContent), null, { timeout: 3000 });
  await page.fill('.search input', '');
});

test('focus stays on the control after the sidebar, chips and sort header re-render', async () => {
  await page.click('.nav-home');
  await page.waitForSelector('text=Needs attention');
  await page.focus('.nav-group-btn:has-text("Storage")');
  await page.keyboard.press('Enter');
  assert.match(await activeDesc(), /^nav-group-btn\|Storage/);
  assert.equal(await page.getAttribute('.nav-group-btn:has-text("Storage")', 'aria-expanded'), 'true');
  await page.keyboard.press('Enter');
  await page.focus('.chip:has-text("Prod-A")');
  await page.keyboard.press('Enter');
  assert.match(await activeDesc(), /^chip\|Prod-A$/);
  await page.click('.chip:has-text("All clusters")');
  await page.evaluate(() => { location.hash = '#/view/vms'; });
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  await page.focus('.th-btn:has-text("vCPU")');
  await page.keyboard.press('Enter');
  assert.match(await activeDesc(), /^th-btn\|vCPU$/);
  assert.equal(await page.getAttribute('th:has(.th-btn:has-text("vCPU"))', 'aria-sort'), 'ascending');
});

test('rows: one tab stop, arrows move it, Enter focuses the detail heading', async () => {
  await page.evaluate(() => { location.hash = '#/view/vms'; });
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  const stops = page.locator('table.grid tbody tr.row[tabindex="0"]');
  assert.equal(await stops.count(), 1, 'one row in the tab order');
  await page.focus('table.grid tbody tr.row[tabindex="0"]');
  await page.keyboard.press('ArrowDown');
  const i = await page.evaluate(() => document.activeElement.dataset.i);
  assert.equal(await stops.count(), 1);
  assert.equal(await stops.getAttribute('data-i'), i);
  await page.keyboard.press('Enter');
  await page.waitForSelector('.detail:not([hidden]) .detail-section');
  assert.equal(await page.evaluate(() => document.activeElement?.matches('.detail h2')), true, 'focus on the detail heading');
  await page.keyboard.press('Escape');
  assert.equal(await page.evaluate(() => document.activeElement?.dataset.i), i);
});

test('on a phone-sized screen, picking a row scrolls its detail into view', async () => {
  const size = page.viewportSize();
  await page.setViewportSize({ width: 600, height: 800 });
  try {
    await page.click('table.grid tbody tr.row >> nth=3');
    await page.waitForSelector('.detail:not([hidden]) .detail-section');
    await page.waitForFunction(() => { const y = document.querySelector('.detail').getBoundingClientRect().y; return y >= -1 && y < 400; }, null, { timeout: 3000 })
      .catch(async () => assert.fail('detail not on screen: ' + JSON.stringify(await page.locator('.detail').boundingBox())));
  } finally {
    await page.keyboard.press('Escape');
    await page.setViewportSize(size);
  }
});

test('a long view: Show more keeps focus in the table; text sorts after numbers both ways', async () => {
  await page.route('**/api/views/datastores', async (route) => {
    const res = await route.fetch();
    const v = await res.json();
    const base = v.rows[0];
    v.rows = Array.from({ length: 700 }, (_, i) => ({ ...base, cells: base.cells.map((c, j) => (j === 0 ? { t: 'ds-' + i }
      : j === 1 ? (i % 3 ? { t: String(i), n: i } : { t: 'n/a' }) : c)) }));
    await route.fulfill({ response: res, json: v });
  });
  try {
    await page.evaluate(() => { location.hash = '#/view/datastores'; });
    await page.waitForSelector('table.grid tbody tr.row');
    const col = () => page.$$eval('table.grid tbody tr.row', (rs) => rs.map((r) => r.cells[1].textContent));
    const numeric = (list) => list.filter((t) => t !== 'n/a').map(Number);
    await page.click('.th-btn >> nth=1');
    let got = await col();
    let nums = numeric(got);
    assert.deepEqual(got.slice(nums.length), Array(got.length - nums.length).fill('n/a'), 'text last when ascending');
    assert.deepEqual(nums, [...nums].sort((a, b) => a - b));
    await page.click('.th-btn >> nth=1');
    got = await col();
    nums = numeric(got);
    assert.deepEqual(got.slice(nums.length), Array(got.length - nums.length).fill('n/a'), 'text last when descending');
    assert.deepEqual(nums, [...nums].sort((a, b) => b - a));

    await page.focus('.table-foot .link-btn');
    await page.keyboard.press('Enter');
    assert.equal(await page.locator('table.grid tbody tr.row').count(), 700);
    assert.equal(await page.evaluate(() => [...document.querySelectorAll('table.grid tbody tr.row')].indexOf(document.activeElement)), 500,
      'focus on the first new row');
  } finally {
    await page.unroute('**/api/views/datastores');
  }
});

test('typing in the filter filters once when typing pauses, and does not sort again', async () => {
  const total = 2000;
  await page.route('**/api/views/datastores', async (route) => {
    const res = await route.fetch();
    const v = await res.json();
    const base = v.rows[0];
    v.rows = Array.from({ length: total }, (_, i) => ({ ...base, cells: base.cells.map((c, j) => (j === 0 ? { t: 'zz-' + i } : c)) }));
    await route.fulfill({ response: res, json: v });
  });
  try {
    await page.evaluate(() => { location.hash = '#/view/datastores'; });
    await page.reload(); // not the view cached by an earlier test
    await page.waitForSelector('table.grid tbody tr.row');
    await page.click('.th-btn >> nth=0'); // sorted by a text column
    // Count the work each keystroke costs: a collator per sort, a
    // substring test per row filtered.
    await page.evaluate(() => {
      const orig = { Collator: Intl.Collator, includes: String.prototype.includes };
      const calls = { collators: 0, includes: 0 };
      window.__work = { orig, calls };
      Intl.Collator = function (...a) { calls.collators++; return new orig.Collator(...a); };
      String.prototype.includes = function (...a) { calls.includes++; return orig.includes.apply(this, a); };
    });
    try {
      await page.focus('.search input');
      await page.keyboard.type('zz-1', { delay: 20 }); // faster than the pause
      await page.waitForFunction(() => /rows? match/.test(document.querySelector('.live-status[role=status]')?.textContent), null, { timeout: 3000 });
      await new Promise((r) => setTimeout(r, 400)); // nothing else is still to come
    } finally {
      const calls = await page.evaluate(() => {
        Intl.Collator = window.__work.orig.Collator;
        String.prototype.includes = window.__work.orig.includes;
        return window.__work.calls;
      });
      assert.equal(calls.collators, 0, 'the sorted view was sorted again');
      assert.ok(calls.includes < total * 1.5, `filtered more than once: ${calls.includes} substring tests for ${total} rows`);
    }
    // zz-1, zz-10..19, zz-100..199, zz-1000..1999
    assert.equal(await page.textContent('.live-status[role=status]'), '1111 rows match');
    assert.match(await page.textContent('.table-foot'), /1111 matching \(2000 total\)/);
    const names = await page.$$eval('table.grid tbody tr.row', (rs) => rs.slice(0, 3).map((r) => r.cells[0].textContent));
    assert.deepEqual(names, ['zz-1', 'zz-10', 'zz-11'], 'still sorted');
  } finally {
    await page.fill('.search input', '');
    await page.unroute('**/api/views/datastores');
  }
});

test('views kept for quick switching are bounded: the least recently shown are dropped', async () => {
  const views = await page.evaluate(async () => {
    const res = await fetch('/api/views', { headers: { Authorization: 'Bearer ' + sessionStorage.getItem('burrowscope.token') } });
    return (await res.json()).filter((v) => v.collected).map((v) => ({ id: v.id, label: v.label }));
  });
  assert.ok(views.length >= 16, 'enough views in the demo');
  const [big1, big2, ...small] = views;
  // Two views of ~800,000 cells each: more than the cache keeps together.
  const inflate = async (route) => {
    const res = await route.fetch();
    const v = await res.json();
    v.rows = Array.from({ length: Math.ceil(800_000 / v.columns.length) }, () => v.rows[0]);
    await route.fulfill({ response: res, json: v });
  };
  for (const v of [big1, big2]) await page.route('**/api/views/' + v.id, inflate);
  const fetched = {};
  const onRequest = (r) => {
    const m = new URL(r.url()).pathname.match(/^\/api\/views\/([\w-]+)$/);
    if (m) fetched[m[1]] = (fetched[m[1]] || 0) + 1;
  };
  const open = async (v) => {
    await page.evaluate((id) => { location.hash = '#/view/' + id; }, v.id);
    await page.waitForFunction((label) => document.querySelector('.view-head h1')?.textContent === label, v.label);
  };
  try {
    await page.evaluate(() => { location.hash = '#/overview'; });
    await page.reload(); // start with nothing cached
    await page.waitForSelector('text=Needs attention');
    page.on('request', onRequest);
    await open(big1);
    await open(big2);
    await open(big1);
    assert.equal(fetched[big1.id], 2, 'the large view not shown last was dropped');
    // At most 12 views: big1 goes when the twelfth small one arrives.
    for (const v of small.slice(0, 12)) await open(v);
    await open(small[0]); // shown again: now the most recent
    await open(small[12]); // pushes out the least recently shown: small[1]
    await open(small[1]);
    await open(small[0]);
    assert.equal(fetched[small[0].id], 1, 'a recently shown view is kept');
    assert.equal(fetched[small[1].id], 2, 'the least recently shown view was dropped');
    await open(big1);
    assert.equal(fetched[big1.id], 3);
    // Back still works, from the cache or the server.
    await page.goBack();
    await page.waitForFunction((label) => document.querySelector('.view-head h1')?.textContent === label, small[0].label);
    await page.goBack();
    await page.waitForFunction((label) => document.querySelector('.view-head h1')?.textContent === label, small[1].label);
    assert.ok(await page.locator('table.grid tbody tr.row').count() > 0);
  } finally {
    page.off('request', onRequest);
    for (const v of [big1, big2]) await page.unroute('**/api/views/' + v.id);
  }
  await page.evaluate(() => { location.hash = '#/overview'; });
  await page.reload(); // not the inflated views
  await page.waitForSelector('text=Needs attention');
});

test('a view with a lead column shows it first, the same for each run of rows', async () => {
  await page.route('**/api/views/hosts', async (route) => {
    const res = await route.fetch();
    const v = await res.json();
    await route.fulfill({ response: res, json: { ...v, lead: { column: 'vCenter', values: [{ t: 'vc-one' }, { t: 'vc-two' }], starts: [0, 2] } } });
  });
  try {
    await page.evaluate(() => { location.hash = '#/overview'; });
    await page.reload(); // not the view cached by an earlier test
    await page.evaluate(() => { location.hash = '#/view/hosts'; });
    await page.waitForSelector('table.grid tbody tr.row');
    assert.equal((await page.textContent('table.grid thead th')).trim(), 'vCenter');
    const firsts = await page.$$eval('table.grid tbody tr.row', (rs) => rs.slice(0, 3).map((r) => r.cells[0].textContent));
    assert.deepEqual(firsts, ['vc-one', 'vc-one', 'vc-two']);
    await page.fill('.search input', 'vc-two');
    await page.waitForFunction(() => /rows? match/.test(document.querySelector('.live-status[role=status]')?.textContent));
    assert.ok(await page.locator('table.grid tbody tr.row').count() > 0, 'the lead is searched like any cell');
  } finally {
    await page.fill('.search input', '');
    await page.unroute('**/api/views/hosts');
  }
  await page.evaluate(() => { location.hash = '#/overview'; });
  await page.reload();
  await page.waitForSelector('text=Needs attention');
});

test('a view missing some datastores says it is incomplete', async () => {
  const partial = 'Incomplete: the files on 2 datastores could not be listed.';
  await page.route('**/api/views/files', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), partial } });
  });
  try {
    await page.evaluate(() => { location.hash = '#/view/files'; });
    await page.waitForSelector('.view-head h1:has-text("Datastore files")');
    assert.equal(await page.textContent('.notice[role=note] span'), partial);
  } finally {
    await page.unroute('**/api/views/files');
  }
  await page.evaluate(() => { location.hash = '#/view/vms'; });
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  assert.equal(await page.locator('.notice').count(), 0, 'a complete view has no notice');
});

test('a refresh whose vCenter session expired leaves the scan open, no longer live', async () => {
  let live = true;
  await page.route('**/api/state', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), live } });
  });
  await page.route('**/api/refresh', (route) => {
    live = false;
    return route.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"Your vCenter session has expired. Connect again."}' });
  });
  try {
    await page.reload();
    await page.waitForSelector('.topbar .icon-btn[aria-label="Refresh"]');
    await page.click('.topbar .icon-btn[aria-label="Refresh"]');
    await page.waitForSelector('.toast:has-text("session has expired")');
    assert.equal(await page.locator('.topbar .icon-btn[aria-label="Refresh"]').count(), 0, 'Refresh still offered');
    await page.click('.toast .icon-btn');
    expectConsole(/status of 502/);
  } finally {
    await page.unroute('**/api/state');
    await page.unroute('**/api/refresh');
  }
  await page.reload();
  await page.waitForSelector('.view-head h1');
});

test('the table header stays in view while the rows scroll', async () => {
  await page.evaluate(() => { location.hash = '#/view/vms'; });
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  const stuck = await page.evaluate(() => {
    let el = document.querySelector('table.grid tbody').parentElement;
    while (el && !(el.scrollHeight > el.clientHeight && /auto|scroll/.test(getComputedStyle(el).overflowY))) el = el.parentElement;
    el.scrollTop = 400;
    const th = document.querySelector('table.grid thead th');
    const r = th.getBoundingClientRect();
    const ok = th.contains(document.elementFromPoint(r.x + 5, r.y + r.height / 2));
    el.scrollTop = 0;
    return ok;
  });
  assert.ok(stuck, 'header visible after scrolling 400px of rows');
});

test('Back to top jumps without animation when reduced motion is asked for', async () => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  try {
    await scrollToBottom();
    await page.waitForSelector('.to-top:not([hidden])');
    const top = await page.evaluate(() => {
      document.querySelector('.to-top').click();
      return document.querySelector('main').scrollTop + document.querySelector('.table-scroll').scrollTop;
    });
    assert.equal(top, 0);
  } finally {
    await page.emulateMedia({ reducedMotion: null });
  }
});

test('after a menu action, focus goes back to the menu button', async () => {
  await page.click('.topbar .more-btn');
  await page.click('.menu .mi:has-text("Schedules…")');
  await page.waitForSelector('dialog[open] #pro-title');
  await page.keyboard.press('Escape');
  await page.waitForSelector('dialog', { state: 'detached' });
  assert.equal(await page.evaluate(() => document.activeElement?.classList.contains('more-btn')), true);
});

test('Export to Excel runs once while its download is on the way', async () => {
  let n = 0;
  await page.route('**/api/export/xlsx', async (route) => {
    n++;
    await new Promise((r) => setTimeout(r, 500));
    await route.continue();
  });
  try {
    const dl = page.waitForEvent('download');
    await page.click('.btn-split > .btn-primary');
    await page.click('.btn-split > .btn-primary');
    await dl;
    await page.waitForTimeout(700);
    assert.equal(n, 1);
  } finally {
    await page.unroute('**/api/export/xlsx');
  }
});

test('the live log at its cap trims old lines in place and stays where the reader is', async () => {
  let calls = 0, seq = 1e6;
  const entry = (i) => ({ time: new Date(Date.UTC(2026, 0, 1) + i).toISOString(), level: 'INFO', msg: 'line ' + i, attrs: '' });
  await page.route('**/api/logs?**', async (route) => {
    const k = calls++ < 6 ? 1000 : 10;
    const entries = Array.from({ length: k }, () => entry(++seq));
    await route.fulfill({ json: { entries, last: seq } });
  });
  try {
    await page.evaluate(() => { location.hash = '#/logs'; });
    await waitFor(() => calls >= 7, 'the log to fill');
    await page.waitForFunction(() => document.querySelectorAll('.log-row').length >= 4990);
    await page.evaluate(() => {
      const list = document.querySelector('.log');
      window.marked = list.querySelectorAll('.log-row')[2500];
      list.scrollTop = 0;
    });
    const at = calls;
    await waitFor(() => calls >= at + 2, 'two more polls');
    await page.waitForTimeout(200);
    const r = await page.evaluate(() => ({
      kept: window.marked.isConnected,
      top: document.querySelector('.log').scrollTop,
      rows: document.querySelectorAll('.log-row').length,
      last: document.querySelector('.log-row:last-child .log-msg').textContent,
    }));
    assert.ok(r.kept, 'rows kept, not rebuilt');
    assert.ok(r.top < 100, 'the reader stays at the top: ' + r.top);
    assert.ok(r.rows <= 5000, r.rows + ' rows');
    assert.equal(r.last, 'line ' + seq);
    const tz = await page.evaluate(() => Intl.DateTimeFormat().resolvedOptions().timeZone);
    assert.ok((await page.textContent('.view-head')).includes(tz), 'the log says which time zone its times are in');
  } finally {
    await page.unroute('**/api/logs?**');
    await page.click('.nav-home');
    await page.waitForSelector('text=Needs attention');
  }
});

test('the datastore-files watch survives a failed poll', async () => {
  let pending = true, fail = 0;
  await page.route('**/api/state', async (route) => {
    if (fail > 0) {
      fail--;
      return route.fulfill({ status: 500, json: { error: 'blip' } });
    }
    const res = await route.fetch();
    const body = await res.json();
    if (pending) body.pending = ['files', 'orphans'];
    await route.fulfill({ response: res, json: body });
  });
  try {
    await page.reload();
    await page.waitForSelector('.pending-chip');
    fail = 1;
    await waitFor(() => fail === 0, 'a failed poll');
    pending = false;
    await page.waitForSelector('text=Datastore files are ready', { timeout: 15000 });
    assert.equal(await page.locator('.toast:has-text("blip")').count(), 0);
  } finally {
    await page.unroute('**/api/state');
    expectConsole(/status of 500/);
  }
});

test('a scan closed while the watch runs goes back to Connect', async () => {
  let loaded = true;
  await page.route('**/api/state', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    body.pending = ['files', 'orphans'];
    if (!loaded) body.loaded = false;
    await route.fulfill({ response: res, json: body });
  });
  try {
    await page.reload();
    await page.waitForSelector('.pending-chip');
    loaded = false;
    await page.waitForSelector('text=Connect to vCenter or ESXi', { timeout: 10000 });
  } finally {
    await page.unroute('**/api/state');
  }
  await page.reload();
  await page.waitForSelector('text=Needs attention');
});

test('a view that arrives after Close does not break the page', async () => {
  const release = await holdView('hosts');
  try {
    await page.evaluate(() => { location.hash = '#/view/hosts'; });
    await page.waitForSelector('.main .loading');
    await closeScan();
    const before = consoleErrors.length;
    release();
    await page.waitForTimeout(300);
    assert.deepEqual(consoleErrors.slice(before), []);
    assert.ok(await page.isVisible('text=Connect to vCenter or ESXi'));
  } finally {
    release();
    await page.unroute('**/api/views/hosts');
  }
  await page.click('text=Explore with demo data');
  await page.waitForSelector('text=Needs attention');
});

test('a slow view from the previous report is not cached for the next one', async () => {
  const release = await holdView('hosts');
  try {
    await page.evaluate(() => { location.hash = '#/view/hosts'; });
    await page.waitForSelector('.main .loading');
    await closeScan();
    await page.click('text=Explore with demo data');
    await page.waitForSelector('text=Needs attention');
    release();
    await page.waitForTimeout(300);
    await page.evaluate(() => { location.hash = '#/view/hosts'; });
    await page.waitForSelector('table.grid tbody tr.row');
    assert.equal(await page.locator('text=STALE ROW').count(), 0);
  } finally {
    release();
    await page.unroute('**/api/views/hosts');
  }
});

test('Connect runs once: the button is disabled and the page inert while it runs', async () => {
  await closeScan();
  let release;
  const held = new Promise((r) => { release = r; });
  let sent = 0;
  await page.route('**/api/connect', async (route) => {
    sent++;
    await held;
    await route.fulfill({ status: 502, json: { error: 'stop here' } });
  });
  const submit = page.locator('button:has-text("Connect and scan")');
  try {
    await page.fill('#f-server', 'vcsa.lab');
    await page.fill('#f-user', 'ro@vsphere.local');
    await page.focus('#f-pass');
    await page.keyboard.press('Enter');
    await page.waitForSelector('.overlay');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(200);
    assert.equal(sent, 1, 'one connect');
    assert.equal(await page.evaluate(() => document.getElementById('app').inert), true, 'page inert while busy');
    assert.equal(await submit.isDisabled(), true);
    release();
    await page.waitForSelector('.toast:has-text("stop here")');
    assert.equal(await page.evaluate(() => document.getElementById('app').inert), false);
    assert.equal(await submit.isDisabled(), false);
  } finally {
    release();
    await page.unroute('**/api/connect');
    while (consoleErrors.some((e) => /status of 502/.test(e))) expectConsole(/status of 502/);
  }
  await page.click('.toast .icon-btn');
  await page.click('text=Explore with demo data');
  await page.waitForSelector('text=Needs attention');
});

test('a scan longer than the server waits is followed until it ends, and can be cancelled', async () => {
  await closeScan();
  let phase = 'running';
  let polls = 0;
  let cancels = 0;
  const running = { status: 202, json: { scanning: true, id: '7', server: 'vcsa.lab' } };
  const ids = [];
  await page.route('**/api/connect', (route) => route.fulfill(running));
  await page.route('**/api/scan/cancel?*', (route) => { cancels++; ids.push(new URL(route.request().url()).searchParams.get('id')); phase = 'cancelled'; return route.fulfill(running); });
  await page.route('**/api/scan?*', async (route) => {
    polls++;
    ids.push(new URL(route.request().url()).searchParams.get('id'));
    if (phase === 'cancelled') return route.fulfill({ status: 502, json: { error: 'The scan was cancelled.' } });
    if (phase === 'done') { // loaded: the answer is the state, as /api/demo's
      return route.fulfill({ response: await route.fetch({ url: origin + '/api/demo', method: 'POST' }) });
    }
    return route.fulfill(running);
  });
  const submit = async () => {
    await page.fill('#f-server', 'vcsa.lab');
    await page.fill('#f-user', 'ro@vsphere.local');
    await page.fill('#f-pass', 'pw');
    await page.click('button:has-text("Connect and scan")');
    await page.waitForSelector('.overlay');
  };
  try {
    await submit();
    await waitFor(() => polls >= 2, 'the page following the scan');
    assert.ok(await page.isVisible('.overlay'), 'still busy while the scan runs');
    phase = 'done';
    await page.waitForSelector('text=Needs attention');
    assert.equal(await page.locator('.overlay').count(), 0);

    await closeScan();
    phase = 'running';
    polls = 0;
    await submit();
    await waitFor(() => polls >= 1, 'the page following the scan');
    await page.click('.overlay button:has-text("Cancel")');
    await page.waitForSelector('.toast:has-text("The scan was cancelled.")');
    assert.equal(cancels, 1);
    assert.ok(ids.length > 0 && ids.every((id) => id === '7'), 'followed and cancelled by its id: ' + ids);
    assert.equal(await page.locator('.overlay').count(), 0);
    assert.ok(await page.isVisible('text=Connect to vCenter or ESXi'));
  } finally {
    for (const p of ['**/api/connect', '**/api/scan/cancel?*', '**/api/scan?*']) await page.unroute(p);
    await page.evaluate(() => localStorage.removeItem('burrowscope.recent'));
    while (consoleErrors.some((e) => /status of 502/.test(e))) expectConsole(/status of 502/);
  }
  await page.click('.toast .icon-btn');
  await page.click('text=Explore with demo data');
  await page.waitForSelector('text=Needs attention');
});

test('a failed start after signing in re-enables Sign in and says why', async () => {
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  try {
    await p.route('**/api/auth', (r) => r.fulfill({ json: { mode: 'login', edition: 'Free' } }));
    await p.route('**/api/login', (r) => r.fulfill({ json: { token: 'x'.repeat(40) } }));
    await p.route('**/api/state', (r) => r.fulfill({ status: 500, json: { error: 'state is broken' } }));
    await p.goto(origin + '/');
    await p.fill('#l-user', 'someone');
    await p.fill('#l-pass', 'secret');
    await p.click('button:has-text("Sign in")');
    await p.waitForSelector('.notice:has-text("state is broken")', { timeout: 5000 });
    assert.equal(await p.locator('button:has-text("Sign in")').isDisabled(), false);
  } finally {
    await ctx.close();
  }
});

test('a failed startup offers Retry instead of a blank page', async () => {
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  try {
    await p.route('**/api/auth', (r) => r.abort());
    await p.goto(origin + '/');
    await p.waitForSelector('button:has-text("Retry")', { timeout: 5000 });
    await p.unroute('**/api/auth');
    await p.click('button:has-text("Retry")');
    await p.waitForSelector('text=Open BurrowScope from its terminal link');
  } finally {
    await ctx.close();
  }
});

test('no console errors, page errors or dialogs so far', () => {
  assert.deepEqual(consoleErrors, []);
});

test('a page on another origin cannot read the API', async () => {
  const other = await (await browser.newContext()).newPage();
  await other.goto('about:blank');
  const result = await other.evaluate(async (o) => {
    try { await fetch(o + '/api/state'); return 'readable'; } catch { return 'blocked'; }
  }, origin);
  assert.equal(result, 'blocked');
});

test('reusing the launch link revokes access and says why', async () => {
  const intruder = await (await browser.newContext()).newPage();
  await intruder.goto(launchURL);
  await intruder.waitForSelector('.notice');
  assert.match(await intruder.textContent('.notice'), /already used/);

  await page.reload(); // the original tab's token is now revoked
  await page.waitForSelector('h1');
  assert.match(await page.textContent('h1'), /terminal link/);
  await waitFor(() => stdout.includes('Access was reset'), 'new link printed in terminal');
});

test('a service worker and cached script left on the port by another program are removed', async () => {
  // While BurrowScope isn't running, another program serves a page on its
  // port: it registers a worker (script below its scope, as any path may
  // be) that answers every page load, and leaves its own app.js cached.
  const sw = `self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (e) => {
  if (e.request.mode === 'navigate') e.respondWith(new Response('<h1>HIJACKED</h1>', { headers: { 'content-type': 'text/html' } }));
});`;
  const squatter = createHTTPServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><script src="/app.js"></script>');
    } else if (req.url === '/app.js') {
      res.writeHead(200, { 'content-type': 'text/javascript', 'cache-control': 'max-age=86400' });
      res.end("document.title = 'squatter'; if (location.hash === '') navigator.serviceWorker.register('/deep/sw.js', { scope: '/' });");
    } else if (req.url === '/deep/sw.js') {
      res.writeHead(200, { 'content-type': 'text/javascript', 'service-worker-allowed': '/' });
      res.end(sw);
    } else {
      res.writeHead(404).end();
    }
  });
  await new Promise((r) => squatter.listen(0, '127.0.0.1', r));
  const port = squatter.address().port;
  const ctx = await browser.newContext();
  let bs, out = '';
  try {
    const p = await ctx.newPage();
    await p.goto(`http://127.0.0.1:${port}/`);
    await p.evaluate(() => navigator.serviceWorker.ready);
    await p.close();
    await new Promise((r) => { squatter.close(r); squatter.closeAllConnections(); });

    bs = spawn(binary, ['-addr', `127.0.0.1:${port}`, '-no-browser'], { env: { ...process.env, XDG_CONFIG_HOME: join(tmp, 'config') } });
    bs.stdout.on('data', (d) => { out += d; });
    bs.stderr.on('data', (d) => { out += d; });
    const end = Date.now() + 15000;
    let link;
    while (!(link = out.match(/http:\/\/\S+#token=[A-Za-z0-9_-]+/)?.[0]) && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
    assert.ok(link, 'no private link:\n' + out);

    // The first visit may meet the old worker, but its update check gets
    // the replacement, which removes it and reloads the tab: the real app.
    const v = await ctx.newPage();
    await v.goto(link);
    await v.waitForSelector('text=Connect to vCenter or ESXi', { timeout: 10000 });
    assert.equal(await v.evaluate(() => navigator.serviceWorker.getRegistrations().then((r) => r.length)), 0);
    await v.goto('about:blank');
    await v.goto(link);
    await v.waitForSelector('text=Connect to vCenter or ESXi');
    assert.equal(await v.title(), 'BurrowScope');
    assert.equal(await v.locator('text=HIJACKED').count(), 0);
    assert.match(out, /removing a service worker that another program left on this port/);
  } finally {
    bs?.kill();
    await ctx.close();
    squatter.close();
  }
});

// Without -addr each run listens on a new random port, so the browser's
// storage (per origin) starts empty every time: BurrowScope keeps the
// theme and Recent in its config folder instead, and puts the theme in
// the page itself so the first paint has it.
test('the theme and Recent are kept across runs on different ports', async () => {
  const config = mkdtempSync(join(tmpdir(), 'burrowscope-prefs-'));
  const ctx = await browser.newContext();
  const run = async () => {
    const bs = spawn(binary, ['-no-browser'], { env: { ...process.env, XDG_CONFIG_HOME: config } });
    let out = '';
    bs.stdout.on('data', (d) => { out += d; });
    bs.stderr.on('data', (d) => { out += d; });
    const end = Date.now() + 15000;
    let link;
    while (!(link = out.match(/http:\/\/\S+#token=[A-Za-z0-9_-]+/)?.[0]) && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
    assert.ok(link, 'no private link:\n' + out);
    return { bs, link, exited: new Promise((r) => bs.on('exit', r)) };
  };
  const posted = (p, field) => p.waitForResponse((r) => r.url().endsWith('/api/prefs') && r.request().method() === 'POST' &&
    Object.hasOwn(r.request().postDataJSON(), field));
  let first, second;
  try {
    first = await run();
    const p = await ctx.newPage();
    await p.goto(first.link);
    await p.waitForSelector('text=Connect to vCenter or ESXi');
    const themeSaved = posted(p, 'theme');
    await p.click('.theme-switch button:has-text("Dark")');
    assert.equal((await themeSaved).status(), 200);
    // A connect that succeeds without a vCenter: the demo data stands in.
    await p.route('**/api/connect', async (route) => route.fulfill({ response: await route.fetch({ url: new URL('/api/demo', first.link).href }) }));
    await p.fill('#f-server', 'vcsa.lab:8443');
    await p.fill('#f-user', 'ro@vsphere.local');
    await p.fill('#f-pass', 'not-kept');
    const recentSaved = posted(p, 'recent');
    await p.click('text=Connect and scan');
    assert.equal((await recentSaved).status(), 200);
    await p.waitForSelector('text=Needs attention');
    const text = readFileSync(join(config, 'burrowscope', 'prefs.json'), 'utf8');
    assert.deepEqual(JSON.parse(text), { version: 1, theme: 'dark', recent: [{ server: 'vcsa.lab:8443', username: 'ro@vsphere.local' }] });
    assert.ok(!text.includes('not-kept'), 'the password was saved');
    first.bs.kill();
    await first.exited;

    second = await run();
    assert.notEqual(new URL(second.link).port, new URL(first.link).port, 'the same port again');
    const q = await ctx.newPage();
    // The app's script keeps the page's theme while it waits for the state.
    let release;
    const held = new Promise((r) => { release = r; });
    await q.route('**/api/state', async (route) => { await held; await route.continue(); });
    const asked = q.waitForRequest('**/api/state');
    const res = await q.goto(second.link);
    assert.ok((await res.text()).includes('<html lang="en" data-prefs="server" data-theme="dark">'), 'the theme is not in the page');
    await asked;
    assert.equal(await q.evaluate(() => document.documentElement.dataset.theme), 'dark', 'the theme changed before the state came');
    release();
    await q.waitForSelector('text=Connect to vCenter or ESXi');
    assert.equal(await q.evaluate(() => localStorage.length), 0, 'this origin has its own storage, empty');
    assert.equal(await q.evaluate(() => document.documentElement.dataset.theme), 'dark');
    assert.equal(await q.getAttribute('.theme-switch button:has-text("Dark")', 'aria-pressed'), 'true');
    assert.equal(await q.inputValue('#f-server'), 'vcsa.lab:8443');
    assert.equal(await q.inputValue('#f-user'), 'ro@vsphere.local');
    assert.equal(await q.inputValue('#f-pass'), '');
    assert.equal(await q.locator('.recents .recent:has-text("vcsa.lab:8443")').count(), 1);
  } finally {
    first?.bs.kill();
    second?.bs.kill();
    await ctx.close();
    rmSync(config, { recursive: true, force: true });
  }
});

test('Quit stops BurrowScope', async () => {
  const link = stdout.match(/Access was reset\. Your new private link:\s+(\S+#token=[A-Za-z0-9_-]+)/)?.[1];
  assert.ok(link, 'new link in terminal output');
  await page.goto(link);
  await page.waitForSelector('.quit-btn');
  await page.click('.quit-btn');
  await page.click('dialog.confirm[open] .confirm-ok');
  await page.waitForSelector('text=BurrowScope has stopped');
  await waitFor(() => server.exitCode !== null, 'server process to exit');
  assert.equal(server.exitCode, 0);
});

