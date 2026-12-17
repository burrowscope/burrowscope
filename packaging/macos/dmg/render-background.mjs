// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Renders background.svg to background.png (1x) and background@2x.png
// (Retina) with Chromium, the browser the e2e tests already install:
// `make dmg-background`. dmgbuild finds the @2x file next to the 1x one.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const here = dirname(fileURLToPath(import.meta.url));
const svg = readFileSync(join(here, 'background.svg'), 'utf8');
const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {});
for (const [scale, file] of [[1, 'background.png'], [2, 'background@2x.png']]) {
  const page = await browser.newPage({ viewport: { width: 640, height: 400 }, deviceScaleFactor: scale });
  await page.setContent(`<!doctype html><style>html,body{margin:0}svg{display:block}</style>${svg}`);
  await page.screenshot({ path: join(here, file), clip: { x: 0, y: 0, width: 640, height: 400 } });
  await page.close();
}
await browser.close();
