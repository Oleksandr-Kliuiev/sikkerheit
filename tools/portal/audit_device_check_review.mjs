/** Synthetic, isolated headless Chrome only. No Atera/Microsoft account traffic or downloads. */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const out = resolve('.dev/agent-checks-20261028/visual');
const base = 'http://127.0.0.1:5198';
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const results = [], errors = [];
const combinations = [];
for (const platform of ['windows', 'macos']) for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) combinations.push({ platform, theme, width, language: 'en' });
for (const language of ['nb', 'nn']) for (const platform of ['windows', 'macos']) combinations.push({ platform, theme: 'dark', width: 320, language });
try {
  for (const { platform, theme, width, language } of combinations) {
    const api = createSyntheticApi();
    const org = api.orgs[0].organization.id;
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme, reducedMotion: 'reduce' });
    await context.addInitScript(({ theme, language }) => { localStorage.setItem('sikkerheit.language', language); localStorage.setItem('sikkerheit.theme', theme); }, { theme, language });
    await context.route(url => url.origin !== base, route => route.abort());
    await context.route('**/api/v1/**', async route => {
      const path = new URL(route.request().url()).pathname;
      const now = new Date().toISOString();
      if (path.endsWith('/check-review')) {
        const windows = platform === 'windows';
        const review = { deviceId: api.id(900), informationalOnly: true,
          software: windows ? { status: 'updates_reported', observedAt: now, catalogFetchedAt: now, inventoryComplete: true, otherProducts: 31,
            products: [{ name: 'Google Chrome', installedVersion: '156.0.8078.48', targetVersion: '157.0.8103.15', architecture: 'unknown', scope: 'machine', status: 'outdated', reason: null },
              { name: 'Microsoft Edge', installedVersion: '156.0.4314.50', targetVersion: '156.0.4314.50', architecture: 'unknown', scope: 'machine', status: 'current', reason: null }] } : null,
          updates: { status: 'updates_reported', sourceAt: now, rawCount: windows ? 1 : 7,
            groups: windows ? [{ kind: 'definitions', count: 1, names: ['Security intelligence update — KB2267602'] }]
              : [{ kind: 'os_choices', count: 6, names: ['macOS 27 Golden Gate (27.2)', 'macOS 27 Golden Gate (27.0.1)', 'macOS 27 Golden Gate (27.0)', 'macOS Tahoe (26.7.2)', 'macOS Tahoe (26.7.1)', 'macOS Tahoe (26.7)'] }, { kind: 'other', count: 1, names: ['Safari (27.2)'] }],
            rebootRequired: windows ? false : null, rebootObservedAt: windows ? now : null },
          xProtect: windows ? null : { status: 'receipts_unavailable', observedAt: now,
            configurationReceiptVersion: null, payloadReceiptVersion: null, configurationBundleVersion: null, payloadBundleVersion: null,
            automaticUpdatesEnabled: true, historySourceAt: now, history: [{ family: 'XProtectPlistConfigData', version: '5368', installedAt: '2026-10-22T17:22:32Z' },
              { family: 'XProtectPayloads', version: '170', installedAt: '2026-10-22T17:22:35Z' }], historyError: null, currentProtectionConfirmed: false } };
        return route.fulfill({ contentType: 'application/json', body: JSON.stringify(review) });
      }
      if (!path.endsWith('/devices')) return api.handle(route);
      const device = { id: api.id(900), platform, displayName: 'Laboratory device', status: 'active', identityState: 'ok',
        enrolledAt: now, lastSeenAt: now, lastFullScanAt: now, agentVersion: '0.3.9', clockStatus: 'ok', keyProtection: 'software', atera: null };
      return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ items: [device], nextCursor: null }) });
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(`${base}/organizations/${org}/devices`);
    await page.evaluate(() => { document.documentElement.dataset.motion = 'reduced'; });
    await page.getByRole('button', { name: 'Laboratory device', exact: true }).click();
    await page.locator('.device-review-part').first().waitFor();
    await page.getByRole('dialog').evaluate(async element => Promise.all(element.getAnimations({ subtree: true })
      .filter(a => a.effect?.getComputedTiming().iterations !== Infinity).map(a => a.finished.catch(() => {}))));
    await page.locator('.device-check-review').scrollIntoViewIfNeeded();
    const raw = await auditPage(page);
    const verticalTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
      const icon = tab.querySelector('svg'); if (!icon) return true;
      const box = tab.getBoundingClientRect(), mark = icon.getBoundingClientRect();
      return !mark.width || (getComputedStyle(tab).flexDirection === 'column' && Math.abs(mark.x + mark.width / 2 - box.x - box.width / 2) < 1.5
        && mark.top >= box.top && mark.bottom <= box.bottom);
    }));
    const reviewed = raw.filter(f => verticalTabs && f.rule === 'icon-off-center' && f.where.includes('.tab-link'));
    const findings = raw.filter(f => !reviewed.includes(f));
    const name = `${platform}-${language}-${theme}-${width}`;
    await page.screenshot({ path: resolve(out, name + '-top.png') });
    await page.getByRole('dialog').evaluate(element => element.scrollTo(0, element.scrollHeight));
    await page.screenshot({ path: resolve(out, name + '-bottom.png') });
    results.push({ platform, language, theme, width, findings, reviewed });
    await context.close();
  }
} finally { await browser.close(); }
await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
console.log(JSON.stringify({ layouts: results.length, errors, issues: results.flatMap(r => r.findings.filter(f => f.level !== 'info').map(f => ({ ...r, reviewed: undefined, findings: undefined, issue: f }))) }));
if (errors.length || results.some(r => r.findings.some(f => f.level === 'error'))) process.exitCode = 1;
