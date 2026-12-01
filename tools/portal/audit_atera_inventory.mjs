/** Synthetic local API only; never uses the owner's browser profile or an external service. */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const out = resolve('.dev/atera/regular-import-20261027/visual');
await mkdir(out, { recursive: true });
const base = 'http://127.0.0.1:5196';
const browser = await chromium.launch({ headless: true, executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const results = [];
try {
  for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    const api = createSyntheticApi();
    const org = api.orgs[0].organization.id;
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
    await context.addInitScript(theme => { localStorage.setItem('sikkerheit.language', 'en'); localStorage.setItem('sikkerheit.theme', theme); }, theme);
    await context.route(url => url.origin !== base, route => route.abort());
    await context.route('**/api/v1/**', async route => {
      const path = new URL(route.request().url()).pathname;
      if (!path.endsWith('/devices')) return api.handle(route);
      const now = new Date().toISOString();
      const id = api.id(900);
      const device = { id, platform: 'macos', displayName: 'Laboratory Mac mini', status: 'active', identityState: 'ok',
        enrolledAt: now, lastSeenAt: now, lastFullScanAt: now, agentVersion: '0.3.9', clockStatus: 'ok', keyProtection: 'software',
        atera: { deviceId: id, agentId: 894, customerId: 20, deviceGuid: api.id(901), status: 'imported', errorCode: null,
          importedAt: now, name: 'Laboratory Mac mini', operatingSystem: 'macOS Tahoe', online: true, lastSeenAt: now,
          patches: { availableAt: now, installedAt: now, installedCount: 55, installedSha256: null,
            available: Array.from({ length: 7 }, (_, i) => ({ name: 'Software update ' + (i + 1), class: 'Recommended', kbId: null, status: null })) } } };
      return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ items: [device], nextCursor: null }) });
    });
    const page = await context.newPage();
    await page.goto(base + '/organizations/' + org + '/devices');
    await page.getByRole('button', { name: 'Laboratory Mac mini', exact: true }).click();
    await page.getByText('Atera data', { exact: true }).waitFor();
    const findings = await auditPage(page);
    const verticalTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
      const icon = tab.querySelector('svg');
      if (!icon || !icon.getBoundingClientRect().width) return true;
      const box = tab.getBoundingClientRect(), mark = icon.getBoundingClientRect();
      return getComputedStyle(tab).flexDirection === 'column' && Math.abs(mark.x + mark.width / 2 - box.x - box.width / 2) <= 1.5
        && mark.top >= box.top && mark.bottom <= box.bottom;
    }));
    const reviewed = findings.filter(item => verticalTabs && item.rule === 'icon-off-center' && item.where.includes('.tab-link'));
    await page.screenshot({ path: resolve(out, theme + '-' + width + '.png'), fullPage: true });
    await page.getByRole('dialog').evaluate(element => element.scrollTo(0, element.scrollHeight));
    await page.screenshot({ path: resolve(out, theme + '-' + width + '-bottom.png'), fullPage: true });
    results.push({ theme, width, findings: findings.filter(item => !reviewed.includes(item)), reviewed });
    await context.close();
  }
} finally { await browser.close(); }
await writeFile(resolve(out, 'audit.json'), JSON.stringify(results, null, 2));
console.log(JSON.stringify(results));
