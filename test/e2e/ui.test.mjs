// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// End-to-end tests: start the real binary, drive the real browser launch
// flow, and exercise the UI, including the XSS and session-takeover guards.
//
// Run with `make e2e` (first time: `make e2e-setup`). POSIX only: the
// browser launch is intercepted with a fake xdg-open / open on PATH.

import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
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

  server = spawn(binary, ['-addr', '127.0.0.1:0'], { env: { ...process.env, PATH: tmp + ':' + process.env.PATH } });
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

test('demo data lands on Overview with every sidebar group collapsed', async () => {
  await page.click('text=Explore with demo data');
  await page.waitForSelector('text=Needs attention');
  assert.ok(page.url().endsWith('#/overview'), page.url());
  const expanded = await page.$$eval('.nav-group-btn', (bs) => bs.map((b) => b.getAttribute('aria-expanded')));
  assert.deepEqual(expanded, ['false', 'false', 'false', 'false', 'false', 'false']); // 5 view groups + BurrowScope
  assert.equal((await page.$$('.nav-items:not([hidden]) .nav-item')).length, 0);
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
  assert.equal((await page.$$('table.grid:not(.mini) tbody tr.row')).length, 3);
  await page.fill('.search input', '');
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

test('the sidebar foot shows the scan and stays in view; back to top appears', async () => {
  await page.goto(origin + '/#/view/vms');
  await page.waitForSelector('table.grid tbody tr.row');
  assert.match(await page.textContent('.side-foot .source'), /vcsa01\.demo\.local[\s\S]*Demo data/);
  assert.ok(await page.locator('.to-top').isHidden(), 'back-to-top hidden at the top');

  await page.$eval('main', (m) => { m.scrollTop = m.scrollHeight; m.dispatchEvent(new Event('scroll')); });
  const box = await page.locator('.side-foot').boundingBox();
  const vh = page.viewportSize().height;
  assert.ok(box && box.y >= 0 && box.y + box.height <= vh, 'sidebar foot visible after scrolling: ' + JSON.stringify(box));
  await page.waitForSelector('.to-top:not([hidden])');
  await page.click('.to-top');
  await page.waitForFunction(() => document.querySelector('main').scrollTop === 0);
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

