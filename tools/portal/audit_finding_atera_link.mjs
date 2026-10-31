/** Local synthetic API, isolated headless browser. Never contacts Atera or the owner's browser profile. */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const base = 'http://127.0.0.1:5197';
const out = resolve('.dev/atera/finding-link-20261028/visual');
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const results = [], errors = [];
try {
  for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    const api = createSyntheticApi();
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme, reducedMotion: 'reduce' });
    await context.addInitScript(theme => { localStorage.setItem('sikkerheit.language', 'en'); localStorage.setItem('sikkerheit.theme', theme); }, theme);
    await context.route(url => url.origin !== base, route => route.abort());
    await context.route('**/api/v1/**', async route => {
      const path = new URL(route.request().url()).pathname;
      const match = path.match(/\/findings\/([^/]+)\/atera-link$/);
      if (!match) return api.handle(route);
      const finding = api.findings.find(item => item.id === match[1]);
      const body = route.request().postDataJSON();
      finding.ateraTicket = body.url ? { url: body.url, linkedAt: new Date().toISOString(), linkedBy: api.id(999) } : null;
      finding.revision++;
      return route.fulfill({ status: 204, headers: { ETag: `"${finding.revision}"` } });
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(base + '/findings');
    await page.evaluate(() => { document.documentElement.dataset.motion = 'reduced'; });
    await page.getByRole('button', { name: api.findings[0].title, exact: true }).click();
    await page.getByRole('button', { name: 'Link existing ticket', exact: true }).click();
    await page.getByRole('textbox', { name: 'Ticket page URL', exact: true }).fill('https://app.atera.com/new/ticket/12345');
    await page.getByRole('checkbox', { name: 'I checked that this ticket belongs to this customer and this finding.', exact: true }).check();
    await page.locator('.atera-finding-link').scrollIntoViewIfNeeded();
    for (const state of ['form', 'saved']) {
      if (state === 'saved') {
        await page.getByRole('button', { name: 'Save link', exact: true }).click();
        await page.getByRole('link', { name: 'Open linked Atera page', exact: true }).waitFor();
        await page.locator('.atera-finding-link').scrollIntoViewIfNeeded();
      }
      await page.getByRole('dialog').evaluate(async element => {
        await Promise.all(element.getAnimations({ subtree: true }).filter(animation =>
          animation.effect?.getComputedTiming().iterations !== Infinity).map(animation => animation.finished.catch(() => {})));
      });
      const raw = await auditPage(page);
      const verticalTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
        const icon = tab.querySelector('svg');
        if (!icon) return true;
        const box = tab.getBoundingClientRect(), mark = icon.getBoundingClientRect();
        return !mark.width || (getComputedStyle(tab).flexDirection === 'column'
          && Math.abs(mark.x + mark.width / 2 - box.x - box.width / 2) <= 1.5
          && mark.top >= box.top && mark.bottom <= box.bottom);
      }));
      const reviewed = raw.filter(item => verticalTabs && item.rule === 'icon-off-center' && item.where.includes('.tab-link'));
      const findings = raw.filter(item => !reviewed.includes(item));
      await page.screenshot({ path: resolve(out, `${theme}-${width}-${state}.png`), fullPage: true });
      results.push({ theme, width, state, findings, reviewed });
    }
    await context.close();
  }
} finally { await browser.close(); }
await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
console.log(JSON.stringify({ layouts: results.length, errors, findings: results.flatMap(r => r.findings.map(f => ({ theme: r.theme, width: r.width, state: r.state, ...f }))) }));
if (errors.length) process.exitCode = 1;
