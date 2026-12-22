// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// The static demo site (make demo-site): served from a subpath, as GitHub
// Pages would, with no BurrowScope server behind it.

import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const here = dirname(fileURLToPath(import.meta.url));
const site = resolve(here, '../../dist/demo-site');
const artifacts = join(here, 'artifacts');
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml' };

let http, base, browser, page;
const errors = [];

before(async () => {
  assert.ok(existsSync(join(site, 'index.html')), `${site} missing: run make demo-site first`);
  mkdirSync(artifacts, { recursive: true });
  http = createServer((req, res) => {
    const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    if (!path.startsWith('/burrowscope/')) return res.writeHead(404).end();
    const file = normalize(join(site, path.slice('/burrowscope/'.length) || 'index.html'));
    if (!file.startsWith(site + sep) || !existsSync(file)) return res.writeHead(404).end();
    res.writeHead(200, { 'Content-Type': TYPES[extname(file)] || 'application/octet-stream' }).end(readFileSync(file));
  });
  await new Promise((r) => http.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${http.address().port}/burrowscope/`;
  browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {});
  page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true });
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
  page.on('dialog', async (d) => { errors.push('native dialog: ' + d.message()); await d.dismiss(); });
});

after(async () => {
  await browser?.close();
  http?.close();
});

test('the demo opens on Overview with the demo banner, no server needed', async () => {
  await page.goto(base);
  await page.waitForSelector('text=Needs attention');
  await page.waitForSelector('.demo-banner');
  assert.match(await page.textContent('.demo-banner'), /Demo/);
  assert.match(await page.getAttribute('.demo-link', 'href'), /^https:\/\//);
  await page.screenshot({ path: join(artifacts, 'demo-overview.png') });
});

test('views and row details load from the recorded data', async () => {
  await page.click('.nav-group-btn:has-text("Compute")');
  await page.click('.nav-item:has-text("Virtual machines")');
  await page.waitForSelector('.view-head h1:has-text("Virtual machines")');
  await page.click('table.grid tbody tr.row >> nth=1');
  await page.waitForSelector('.detail:not([hidden]) .detail-section');
  assert.ok((await page.$$('.detail .kv-row')).length > 5);
  await page.screenshot({ path: join(artifacts, 'demo-vm-detail.png') });
});

test('exports download real files', async () => {
  const [dl] = await Promise.all([page.waitForEvent('download'), page.click('button:has-text("Export CSV")')]);
  assert.match(dl.suggestedFilename(), /^burrowscope-.*-vms-.*\.csv$/);
  const text = readFileSync(await dl.path(), 'utf8');
  assert.match(text.split('\n')[0], /Name/);
});

test('the live log shows the recorded lines', async () => {
  await page.goto(base + '#/logs');
  await page.waitForSelector('.log-row');
});

async function leavesForHome(button, word) {
  const home = await page.getAttribute('.demo-link', 'href');
  await page.route(home + '**', (r) => r.fulfill({ contentType: 'text/html', body: '<title>home</title>' }));
  await button();
  await page.click('dialog.confirm[open] .confirm-ok'); // the app's own confirm dialog first
  await page.waitForSelector('.overlay:has-text("Taking you back to the home page")');
  assert.match(await page.textContent('.overlay'), new RegExp('nothing to ' + word));
  await page.waitForURL(home, { timeout: 10000 });
}

test('Close confirms, says it is going home, then goes to the home page', async () => {
  await page.goto(base);
  await page.waitForSelector('text=Needs attention');
  await leavesForHome(async () => {
    await page.click('.topbar .more-btn'); // Close scan is in the "⋯" menu
    await page.click('.menu:not([hidden]) .mi:has-text("Close scan")');
  }, 'close');
});

test('Quit confirms, says it is going home, then goes to the home page', async () => {
  await page.goto(base);
  await page.waitForSelector('text=Needs attention');
  await leavesForHome(() => page.click('.quit-btn'), 'quit');
});

test('Compare is shown as a Pro feature that explains itself, with no file picker', async () => {
  await page.goto(base);
  await page.waitForSelector('text=Needs attention');
  let picker = false;
  page.once('filechooser', () => { picker = true; });
  await page.click('.topbar button:has-text("Compare")');
  await page.waitForSelector('dialog[open] #pro-title');
  assert.match(await page.textContent('dialog[open]'), /part of BurrowScope Pro/);
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);
  assert.equal(picker, false, 'no file picker opened');
});

test('anything that would open a file says the demo can\u2019t, with no file picker', async () => {
  await page.goto(base);
  await page.waitForSelector('text=Needs attention');
  let picker = false;
  page.on('filechooser', () => { picker = true; });
  // How every "open a file" in the app works: a hidden file input, clicked.
  await page.evaluate(() => {
    const input = document.createElement('input');
    input.type = 'file';
    input.hidden = true;
    document.body.append(input);
    input.click();
  });
  await page.waitForSelector('.toast');
  assert.match(await page.textContent('.toast'), /can’t open files from your computer/);
  // A visible one, clicked by the user, is stopped too.
  await page.evaluate(() => {
    document.querySelector('.toast')?.remove();
    const input = document.createElement('input');
    input.type = 'file';
    input.id = 'visible-file';
    document.body.append(input);
  });
  await page.click('#visible-file');
  await page.waitForSelector('.toast');
  await page.waitForTimeout(300);
  assert.equal(picker, false, 'no file picker opened');
});

test('opened from disk, it says to use a web server instead of a blank page', async () => {
  const disk = await browser.newPage();
  await disk.goto('file://' + join(site, 'index.html'));
  await disk.waitForSelector('.demo-file h1');
  assert.match(await disk.textContent('.demo-file'), /make demo-serve/);
  await disk.screenshot({ path: join(artifacts, 'demo-file.png') });
  await disk.close();
});

test('a deep link opens its view, not the Overview', async () => {
  const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  try {
    await p.goto(base + '#/view/vms');
    await p.waitForSelector('.view-head h1:has-text("Virtual machines")', { timeout: 5000 });
    assert.ok(p.url().endsWith('#/view/vms'), p.url());
  } finally {
    await p.close();
  }
});

test('the sample data failing to load once can be retried', async () => {
  const p = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  try {
    let failed = false;
    await p.route('**/demo-data.json', (r) => {
      if (failed) return r.continue();
      failed = true;
      return r.abort();
    });
    await p.goto(base);
    await p.waitForSelector('button:has-text("Retry")', { timeout: 5000 });
    await p.click('button:has-text("Retry")');
    await p.waitForSelector('text=Needs attention', { timeout: 5000 });
    await p.waitForSelector('.demo-banner');
  } finally {
    await p.close();
  }
});

test('the demo has Check for updates but no weekly check to turn on', async () => {
  const p = await browser.newPage();
  try {
    await p.goto(base + '#/support');
    await p.waitForSelector('#support-updates');
    assert.equal(await p.locator('button:text-is("Check for updates")').count(), 1);
    assert.equal(await p.locator('#update-check').count(), 0);
    const card = await p.textContent('#support-updates + p');
    assert.match(card, /^You have BurrowScope /);
    assert.doesNotMatch(await p.textContent('main'), /weekly update check|Off unless you turn it on/);
  } finally {
    await p.close();
  }
});

test('the demo banner never covers the footer', async () => {
  for (const width of [390, 900]) {
    const p = await browser.newPage({ viewport: { width, height: 800 } });
    try {
      await p.goto(base);
      await p.waitForSelector('text=Needs attention');
      await p.waitForSelector('.demo-banner');
      await p.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
      const banner = await p.locator('.demo-banner').boundingBox();
      // Every control in the footer: Quit, Licenses, the theme switch.
      const controls = p.locator('.footer-actions > *');
      assert.ok(await controls.count() >= 3, 'footer controls');
      for (let i = 0; i < await controls.count(); i++) {
        const b = await controls.nth(i).boundingBox();
        const overlap = b.y < banner.y + banner.height && banner.y < b.y + b.height && b.x < banner.x + banner.width && banner.x < b.x + b.width;
        assert.ok(!overlap, `${width}px: footer control ${i} ${JSON.stringify(b)} under the banner ${JSON.stringify(banner)}`);
      }
    } finally {
      await p.close();
    }
  }
});

test('no console errors or native dialogs', () => {
  assert.deepEqual(errors, []);
});
