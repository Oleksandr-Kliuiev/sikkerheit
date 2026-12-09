/** Local synthetic API and generated test reports only. No deployed portal, user vault or external requests. */
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const root = resolve(import.meta.dirname, '../..');
const out = resolve(root, process.env.UI_AUDIT_OUT || '.dev/customer-value-20261025/visual');
const reportRoot = resolve(root, process.env.UI_REPORT_ROOT || '.dev/customer-value-20261025/reports');
const base = process.env.UI_AUDIT_BASE || 'http://127.0.0.1:5193';
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)) throw new Error('Local preview required');
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true,
  executablePath: process.env.CHROMIUM_EXECUTABLE || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const results = [];
const errors = [];
try {
  for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    const api = createSyntheticApi();
    const organizationId = api.orgs[0].organization.id;
    const previousAt = '2026-10-25T01:18:00Z';
    const completedAt = '2026-10-25T10:56:46Z';
    let run = null;
    let reads = 0;
    let oldConnectionReads = 0;
    let newConnectionReads = 0;
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
    await context.addInitScript(theme => {
      localStorage.setItem('sikkerheit.language', 'en');
      localStorage.setItem('sikkerheit.theme', theme);
    }, theme);
    await context.route(url => url.origin !== base, route => route.abort());
    await context.route('**/api/v1/**', async route => {
      const path = new URL(route.request().url()).pathname;
      let body;
      let status = 200;
      if (path.endsWith('/collection-runs')) {
        if (route.request().method() === 'POST') {
          run = { id: '00000000-0000-4000-8000-000000000001', trigger: 'manual', state: 'queued', queuedAt: completedAt,
            startedAt: null, completedAt: null, failureCode: null, capabilities: [], progress: null };
          body = run; status = 202;
        } else {
          if (run && ++reads > 1) run = { ...run, state: 'completed', startedAt: completedAt, completedAt };
          body = { items: run ? [run] : [], nextCursor: null };
        }
      } else if (path.endsWith('/m365-connection')) {
        const done = run?.state === 'completed';
        if (done) newConnectionReads++; else oldConnectionReads++;
        body = { status: 'active', entraTenantId: organizationId, tenantDisplayName: 'Synthetic customer', primaryDomain: 'example.test',
          connectedAt: previousAt, lastCollectedAt: done ? completedAt : previousAt, lastCollectionState: 'completed',
          entraP1: true, capabilities: [], pendingTenantId: null, pendingExpiresAt: null };
      } else return api.handle(route);
      await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(`${base}/organizations/${organizationId}`);
    await page.getByRole('button', { name: 'Request a new collection', exact: true }).click();
    await page.getByText('Collection is queued.', { exact: true }).waitFor();
    await page.getByText('Collection is queued.', { exact: true }).waitFor({ state: 'hidden', timeout: 6000 });
    const fact = page.locator('.fact').filter({ has: page.getByText('Last collection', { exact: true }) });
    if (!(await fact.textContent()).includes('11:56') || !oldConnectionReads || !newConnectionReads)
      throw new Error('The collection timestamp did not refresh');
    const findings = await auditPage(page);
    // The shared audit assumes icon+text in one horizontal row. Mobile bottom tabs intentionally stack them.
    // Review only those exact hits, after independently checking their geometry and actual flex direction.
    const columnTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
      const icon = tab.querySelector('svg');
      if (!icon || !icon.getBoundingClientRect().width) return true;
      const style = getComputedStyle(tab);
      const box = tab.getBoundingClientRect(), mark = icon.getBoundingClientRect();
      return style.flexDirection === 'column' && Math.abs(mark.x + mark.width / 2 - box.x - box.width / 2) <= 1.5
        && mark.top >= box.top && mark.bottom <= box.bottom;
    }));
    const reviewed = findings.filter(item => columnTabs && item.rule === 'icon-off-center' && item.where.includes('.tab-link'));
    results.push({ kind: 'overview', theme, width, findings: findings.filter(item => !reviewed.includes(item)),
      reviewedFindings: reviewed, oldConnectionReads, newConnectionReads });
    await page.screenshot({ path: resolve(out, `overview-${theme}-${width}.png`), fullPage: true });
    await context.close();
  }
  // Report print files deliberately have a fixed paper palette; browser appearance must not affect their readability.
  for (const language of ['nb', 'nn', 'en']) for (const width of [1440, 768, 390, 320]) {
    const page = await browser.newPage({ viewport: { width, height: 1100 } });
    await page.route('**/*', route => route.abort());
    const content = await readFile(resolve(reportRoot, `executive-${language}.html`), 'utf8');
    await page.setContent(content);
    const findings = await auditPage(page);
    results.push({ kind: 'report', language, width, findings });
    await page.screenshot({ path: resolve(out, `report-${language}-${width}.png`), fullPage: true });
    await page.locator('.executive').screenshot({ path: resolve(out, `executive-${language}-${width}.png`) });
    await page.close();
  }
} finally {
  await browser.close();
  await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
}
const findings = results.flatMap(item => item.findings);
console.log(JSON.stringify({ variants: results.length, errors, findings }));
if (errors.length || findings.some(item => item.level === 'error')) process.exitCode = 1;
