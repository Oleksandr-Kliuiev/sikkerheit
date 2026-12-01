/** Local QA for the production monthly renderer and built portal. Synthetic data only; no cloud/browser sessions. */
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const root = resolve(import.meta.dirname, '../..');
const output = resolve(process.env.MONTHLY_QA_ROOT || resolve(root, '.dev/monthly-integration-20261027'));
const fixtures = resolve(output, 'rendered');
const policies = JSON.parse(await readFile(resolve(fixtures, 'metadata.json'), 'utf8'));
const req = createRequire(import.meta.url);
const pw = req(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const engine = process.env.MONTHLY_QA_ENGINE || 'chromium';
const widths = process.env.MONTHLY_QA_SECONDARY ? [1440, 390] : [1440, 768, 390, 320];
const themes = process.env.MONTHLY_QA_SECONDARY ? ['light'] : ['light', 'dark'];
const resultName = engine !== 'chromium' ? engine + '-results.json' : process.env.MONTHLY_QA_PORTAL_ONLY ? 'portal-results.json' : 'results.json';
const result = [];
const issues = [];
await mkdir(resolve(output, 'qa'), { recursive: true });
const mime = { '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.woff2': 'font/woff2', '.html': 'text/html' };
const server = createServer(async (request, response) => {
  try {
    const path = new URL(request.url, 'http://127.0.0.1').pathname;
    const report = path.match(/^\/qa\/(travel|rolig)-(nb|nn|en)\.html$/);
    const file = report ? resolve(fixtures, `${report[1]}-${report[2]}.html`)
      : resolve(output, 'portal', path.startsWith('/assets/') ? '.' + path : 'index.html');
    response.writeHead(200, { 'Content-Type': mime[extname(file)] || 'application/octet-stream',
      'Content-Security-Policy': report ? policies.downloadPolicy : policies.portalPolicy });
    response.end(await readFile(file));
  } catch { response.writeHead(404); response.end(); }
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
const base = `http://127.0.0.1:${server.address().port}`;
let browser;
try {
  browser = await pw[engine].launch({ headless: true, ...((process.env.QA_BROWSER || process.env.QA_CHROMIUM) ? { executablePath: process.env.QA_BROWSER || process.env.QA_CHROMIUM } : {}) });
  if (!process.env.MONTHLY_QA_PORTAL_ONLY) for (const scenario of ['travel', 'rolig']) for (const language of ['nb', 'nn', 'en']) {
    for (const width of widths) for (const theme of themes) {
      const page = await browser.newPage({ viewport: { width, height: 1000 }, colorScheme: theme });
      await page.goto(`${base}/qa/${scenario}-${language}.html`);
      await page.evaluate(() => document.fonts.ready);
      const name = `${engine === "chromium" ? "" : engine + "-"}${scenario}-${language}-${width}-${theme}`;
      const findings = await auditPage(page);
      const errors = findings.filter(f => f.level !== 'info');
      const geometry = await page.locator('main.report > article.sheet').evaluateAll(sheets => sheets.map(sheet => {
        const rect = sheet.getBoundingClientRect();
        return { width: rect.width, height: rect.height, scrollWidth: sheet.scrollWidth, clientWidth: sheet.clientWidth };
      }));
      for (let sheet = 0; sheet < 3; sheet++) await page.locator('article.sheet').nth(sheet)
        .screenshot({ path: resolve(output, 'qa', `${name}-sheet${sheet + 1}.png`) });
      if (errors.length) issues.push({ name, errors });
      result.push({ name, findings, geometry });
      await page.close();
    }
    if (engine === "chromium") {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    await page.goto(`${base}/qa/${scenario}-${language}.html`);
    await page.emulateMedia({ media: 'print' });
    const printSheets = await page.locator('article.sheet').evaluateAll(sheets => sheets.map(sheet => ({
      height: sheet.getBoundingClientRect().height,
      overflow: sheet.scrollHeight > sheet.clientHeight + 2,
    })));
    await page.pdf({ path: resolve(output, 'qa', `${scenario}-${language}.pdf`), printBackground: true, preferCSSPageSize: true });
    result.push({ name: `${scenario}-${language}-print`, printSheets });
    await page.close();
    }
  }
  if (!process.env.MONTHLY_QA_REPORT_ONLY) for (const width of widths) for (const theme of themes) {
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
    const api = createSyntheticApi();
    const org = api.orgs[0].organization;
    const monthly = { id: '00000000-0000-4000-8000-000000000002', kind: 'monthly', periodStart: '2026-09-30T22:00:00Z',
      periodEnd: '2026-10-31T23:00:00Z', timezone: 'Europe/Oslo', language: 'en', state: 'ready', format: 'html', failureCode: null, summary: null,
      version: 1, replacesReportId: null, replacedByReportId: null, composition: null, createdAt: '2026-11-01T06:00:00Z', createdBy: null };
    await context.addInitScript(theme => {
      localStorage.setItem('sikkerheit.language', 'en');
      localStorage.setItem('sikkerheit.theme', theme);
      window.__monthlyPrintCalls = 0; window.print = () => { window.__monthlyPrintCalls++; };
    }, theme);
    await context.route('**/api/**', async route => {
      const path = new URL(route.request().url()).pathname;
      const delivery = path.match(/\/reports\/([0-9a-f-]{36})\/(print|download)$/);
      if (delivery) {
        const printing = delivery[2] === 'print';
        const csv = !printing && new URL(route.request().url()).searchParams.get('format') === 'csv';
        return route.fulfill({ body: await readFile(resolve(fixtures, `travel-en.${csv ? 'csv' : 'html'}`)),
          headers: { 'Content-Type': csv ? 'text/csv; charset=utf-8' : 'text/html; charset=utf-8',
            'Content-Disposition': `${printing ? 'inline' : 'attachment'}; filename="report-${delivery[1]}.${csv ? 'csv' : 'html'}"`,
            'Content-Security-Policy': printing ? policies.printPolicy : policies.downloadPolicy,
            'X-Frame-Options': printing ? 'SAMEORIGIN' : 'DENY', 'Cache-Control': 'private, no-store' } });
      }
      if (path === '/api/v1/me') return route.fulfill({ json: { entraUserId: 'synthetic', displayName: 'Test technician', roles: ['Technician'], csrfToken: 'synthetic', reportAutomation: { processingEnabled: true, scheduledReportsEnabled: true } } });
      if (path === `/api/v1/organizations/${org.id}/reports`) return route.fulfill({ status: route.request().method() === 'POST' ? 202 : 200,
        contentType: 'application/json', body: JSON.stringify(route.request().method() === 'POST'
          ? { ...monthly, ...route.request().postDataJSON(), state: 'queued' }
          : { items: [monthly, { ...monthly, id: '00000000-0000-4000-8000-000000000003', kind: 'weekly', periodStart: '2026-10-18T22:00:00Z', periodEnd: '2026-10-25T23:00:00Z' }], nextCursor: null }) });
      return api.handle(route);
    });
    const page = await context.newPage();
    await page.goto(`${base}/organizations/${org.id}/reports`);
    await page.getByLabel('Month', { exact: true }).waitFor();
    // A monthly report is made in the builder; this script only needs the way there and the delivery of a ready report.
    await page.getByRole('link', { name: 'New monthly report', exact: true }).waitFor();
    const findings = await auditPage(page);
    const name = `portal-${width}-${theme}`;
    await page.screenshot({ path: resolve(output, 'qa', name + '.png'), fullPage: true });
    const columnTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
      const icon = tab.querySelector('svg'); if (!icon?.getBoundingClientRect().width) return true;
      const a = tab.getBoundingClientRect(), b = icon.getBoundingClientRect();
      return getComputedStyle(tab).flexDirection === 'column' && Math.abs(a.x + a.width / 2 - b.x - b.width / 2) <= 1.5
        && b.top >= a.top && b.bottom <= a.bottom;
    }));
    const reviewedFindings = findings.filter(f => f.level === 'info' || columnTabs && f.rule === 'icon-off-center' && f.where.includes('.tab-link'));
    const remaining = findings.filter(f => !reviewedFindings.includes(f));
    const overflowNodes = await page.evaluate(() => [...document.querySelectorAll('body *')]
      .filter(e => e.getBoundingClientRect().right > innerWidth + 1)
      .map(e => ({ tag: e.tagName, cls: typeof e.className === 'string' ? e.className : 'svg',
        text: e.textContent.trim().slice(0, 45), right: e.getBoundingClientRect().right, width: e.getBoundingClientRect().width,
        minWidth: getComputedStyle(e).minWidth, position: getComputedStyle(e).position })).slice(0, 15));
    if (remaining.length) issues.push({ name, errors: remaining, overflowNodes });
    result.push({ name, findings: remaining, reviewedFindings, overflowNodes });
    for (const format of ['HTML report', 'CSV table']) {
      await page.getByRole('button', { name: 'Download', exact: true }).first().click();
      const download = page.waitForEvent('download');
      await page.getByRole('link', { name: new RegExp('^' + format) }).first().click();
      const received = await download;
      await received.saveAs(resolve(output, 'qa', name + (format.startsWith('HTML') ? '-download.html' : '-download.csv')));
    }
    await page.getByRole('button', { name: 'Download', exact: true }).first().click();
    await page.getByRole('button', { name: /^PDF/ }).first().click();
    await page.waitForFunction(() => document.querySelector('iframe.report-print-frame')?.contentWindow?.__monthlyPrintCalls === 1);
    const printed = await page.locator('iframe.report-print-frame').evaluate(frame => ({
      sheets: frame.contentDocument.querySelectorAll('article.sheet').length,
      styled: [...frame.contentDocument.styleSheets].some(sheet => sheet.cssRules.length > 0),
    }));
    if (printed.sheets !== 3 || !printed.styled) throw new Error('Monthly print frame lost sheets or styles');
    result.push({ name: name + '-print-download', printed });
    await context.close();
  }
} finally {
  await browser?.close();
  await new Promise(done => server.close(done));
  await writeFile(resolve(output, 'qa', resultName), JSON.stringify({ result, issues }, null, 2));
}
console.log(JSON.stringify({ engine, cases: result.length, errorCases: issues.length, output: resolve(output, 'qa', resultName) }));
if (issues.length) process.exitCode = 1;
