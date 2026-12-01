/** Local synthetic report/download/print QA; uses the compiled portal and exact backend response policies. */
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';

const root = resolve(import.meta.dirname, '../..');
const fixtures = resolve(process.env.REPORT_QA_FIXTURES);
const out = resolve(process.env.REPORT_QA_OUT);
const require = createRequire(import.meta.url);
const pw = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const metadata = JSON.parse(await readFile(resolve(fixtures, 'metadata.json'), 'utf8'));
const staticRoot = process.env.REPORT_QA_STATIC_ROOT ? resolve(process.env.REPORT_QA_STATIC_ROOT)
  : resolve(root, 'src/Sikkerheit.Host/wwwroot');
const fixtureKinds = ['legacy', 'report-nb', 'report-nn', 'report-en', 'blocked'];
const fixtureId = kind => `00000000-0000-4000-8000-${String(fixtureKinds.indexOf(kind) + 2).padStart(12, '0')}`;
await mkdir(out, { recursive: true });
const types = { '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.woff2': 'font/woff2', '.html': 'text/html' };
const server = createServer(async (req, res) => {
  try {
    const path = new URL(req.url, 'http://127.0.0.1').pathname;
    if (path === '/qa-frame.css') {
      res.writeHead(200, { 'Content-Type': 'text/css' });
      res.end('iframe.report-print-frame{position:fixed!important;inset:0!important;width:100vw!important;height:100vh!important;visibility:visible!important;border:0!important;z-index:9999!important;background:white}');
      return;
    }
    const reportRequest = path.match(/\/reports\/([0-9a-f-]{36})\/(download|print)$/);
    if (reportRequest) {
      const kind = fixtureKinds.find(k => fixtureId(k) === reportRequest[1]);
      if (!kind) throw new Error('Unknown fixture');
      const printing = reportRequest[2] === 'print';
      const csv = !printing && new URL(req.url, 'http://127.0.0.1').searchParams.get('format') === 'csv';
      const language = kind.startsWith('report-') ? kind.slice(7) : 'nb';
      res.writeHead(200, { 'Content-Type': csv ? 'text/csv; charset=utf-8' : 'text/html; charset=utf-8',
        'Content-Disposition': `${printing ? 'inline' : 'attachment'}; filename="report-${reportRequest[1]}.${csv ? 'csv' : 'html'}"`,
        'Content-Security-Policy': printing ? metadata.printPolicy : metadata.downloadPolicy,
        'X-Frame-Options': printing ? 'SAMEORIGIN' : 'DENY', 'Cache-Control': 'private, no-store' });
      res.end(await readFile(resolve(fixtures, csv ? `report-${language}.csv` : `${kind}.html`)));
      return;
    }
    const file = resolve(staticRoot, '.' + (path.startsWith('/assets/') ? path : '/index.html'));
    if (!file.startsWith(staticRoot + '/')) throw new Error('invalid path');
    res.writeHead(200, { 'Content-Type': types[extname(file)] || 'application/octet-stream',
      'Content-Security-Policy': metadata.portalPolicy });
    res.end(await readFile(file));
  } catch { res.writeHead(404); res.end(); }
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${server.address().port}`;
const results = [];
const downloads = [];
const errors = [];
const cases = ['legacy', 'report-nb', 'report-nn', 'report-en'];

async function contextFor(browser, kind, width = 1440, theme = 'light') {
  const api = createSyntheticApi();
  const org = api.orgs[0].organization;
  const id = fixtureId(kind);
  const html = await readFile(resolve(fixtures, `${kind}.html`));
  const language = kind.startsWith('report-') ? kind.slice(7) : 'nb';
  const csv = await readFile(resolve(fixtures, `report-${language}.csv`));
  const report = { id, periodStart: '2026-10-04T22:00:00Z', periodEnd: '2026-10-11T22:00:00Z',
    timezone: 'Europe/Oslo', language, state: 'ready', format: 'html', failureCode: null, summary: null };
  const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
  await context.addInitScript(theme => {
    localStorage.setItem('sikkerheit.language', 'en'); localStorage.setItem('sikkerheit.theme', theme);
    window.__printCalls = 0; window.print = () => { window.__printCalls++; };
  }, theme);
  await context.route(url => url.origin !== base, r => { errors.push('unexpected external request'); return r.abort(); });
  await context.route('**/api/v1/**', async route => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/v1/me') return route.fulfill({ json: {
      entraUserId: '00000000-0000-4000-8000-000000000099', displayName: 'Kari Nordmann', roles: ['Technician'], csrfToken: 'synthetic',
      reportAutomation: { processingEnabled: true, scheduledReportsEnabled: true },
    } });
    if (url.pathname === `/api/v1/organizations/${org.id}/reports`)
      return route.fulfill({ json: { items: [report], nextCursor: null } });
    if (url.pathname.endsWith(`/reports/${id}/print`))
      return route.fulfill({ body: html, headers: { 'Content-Type': 'text/html; charset=utf-8',
        'Content-Disposition': `inline; filename="report-${id}.html"`,
        'Content-Security-Policy': metadata.printPolicy, 'X-Frame-Options': 'SAMEORIGIN', 'Cache-Control': 'private, no-store' } });
    if (url.pathname.endsWith(`/reports/${id}/download`)) {
      const format = url.searchParams.get('format');
      const body = format === 'csv' ? csv : html;
      return route.fulfill({ body, headers: { 'Content-Type': format === 'csv' ? 'text/csv; charset=utf-8' : 'text/html; charset=utf-8',
        'Content-Disposition': `attachment; filename="report-${id}.${format}"`, 'Content-Security-Policy': metadata.downloadPolicy } });
    }
    return api.handle(route);
  });
  const page = await context.newPage();
  page.on('pageerror', e => errors.push(e.message));
  const csp = [];
  const reviewedCspWarnings = [];
  page.on('console', m => {
    if (!/Content.Security.Policy|Refused to|blocked.*policy/i.test(m.text())) return;
    // Firefox says CSP frame-ancestors takes precedence over the equivalent legacy SAMEORIGIN header.
    if (/Ignoring .x-frame-options. because of .frame-ancestors. directive/.test(m.text())) reviewedCspWarnings.push(m.text());
    else csp.push(m.text());
  });
  await page.goto(`${base}/organizations/${org.id}/reports`);
  await page.getByRole('button', { name: 'Download', exact: true }).waitFor();
  return { context, page, csp, reviewedCspWarnings, html, csv, org };
}

try {
  for (const engine of (process.env.REPORT_QA_ENGINES || 'chromium,webkit,firefox').split(',')) {
    const browser = await pw[engine].launch({ headless: true });
    try {
      for (const kind of cases) {
        const { context, page, csp, reviewedCspWarnings, html, csv } = await contextFor(browser, kind);
        // Real headless browser downloads, not the user's Chrome session or the CUA download-event wrapper.
        for (const format of ['html', 'csv']) {
          await page.getByRole('button', { name: 'Download', exact: true }).click();
          const [download] = await Promise.all([page.waitForEvent('download', { timeout: 10_000 }),
            page.getByRole('link', { name: format === 'html' ? /HTML report/ : /CSV table/ }).click()]);
          const actual = await readFile(await download.path());
          if (!actual.equals(format === 'csv' ? csv : html)) throw new Error(`${engine}/${kind}/${format}: download bytes differ ${actual.length}/${(format === 'csv' ? csv : html).length}`);
          downloads.push({ engine, kind, format, bytes: actual.length, filename: download.suggestedFilename() });
        }
        await page.getByRole('button', { name: 'Download', exact: true }).click();
        await page.getByRole('button', { name: /^PDF/ }).click();
        await page.waitForFunction(() => [...document.querySelectorAll('iframe')].some(f => f.contentWindow?.__printCalls === 1));
        const frame = await page.locator('iframe').contentFrame();
        const proof = await frame.locator('body').evaluate(body => ({
          cssRules: document.querySelector('style')?.sheet?.cssRules.length || 0,
          width: getComputedStyle(body).maxWidth, h1: getComputedStyle(document.querySelector('h1')).fontSize,
          scriptsRan: window.__badScriptRan === true,
        }));
        if (!proof.cssRules || proof.scriptsRan || csp.length) throw new Error(`${engine}/${kind}: style/CSP/print failed ${JSON.stringify({proof,csp})}`);
        const hiddenFrame = await page.locator('iframe').evaluate(f => ({ width: getComputedStyle(f).width, visibility: getComputedStyle(f).visibility }));
        if (hiddenFrame.width !== '0px' || hiddenFrame.visibility !== 'hidden') throw new Error('Print frame was not hidden');
        // Reveal only for QA through an allowed same-origin stylesheet, not a CSP-blocked inline style mutation.
        await page.addStyleTag({ url: base + '/qa-frame.css' });
        await page.evaluate(() => getComputedStyle(document.querySelector('iframe')).width);
        if (csp.length) throw new Error(`${engine}/${kind}: reveal CSP ${JSON.stringify(csp)}`);
        await page.emulateMedia({ media: 'print' });
        if (csp.length) throw new Error(`${engine}/${kind}: media CSP ${JSON.stringify(csp)}`);
        // Do not request additional caret styling; isolate capture-only messages from the tested print path.
        await page.screenshot({ path: resolve(out, `${engine}-${kind}-print.png`), caret: 'initial' });
        // This WebKit build attempts an internal inline stylesheet only during screenshot().
        // Keep the strict parent CSP: require zero violations before capture and unchanged applied report CSS after it.
        const screenshotWarnings = [...csp];
        if (screenshotWarnings.length && (engine !== 'webkit' || screenshotWarnings.some(m =>
          m !== "Refused to apply a stylesheet because its hash, its nonce, or 'unsafe-inline' does not appear in the style-src directive of the Content Security Policy."))) {
          throw new Error(`${engine}/${kind}: screenshot CSP ${JSON.stringify(csp)}`);
        }
        const rulesAfterCapture = await frame.locator('style').evaluate(s => s.sheet?.cssRules.length || 0);
        if (rulesAfterCapture !== proof.cssRules) throw new Error('Report styles changed during capture');
        results.push({ engine, kind, ...proof, cspErrors: 0, screenshotWarnings, reviewedCspWarnings,
          srcdoc: await page.locator('iframe').getAttribute('srcdoc') });
        await context.close();
      }
      // Negative proof: inherited page access for printing must not permit report scripts or external pixels.
      const blocked = await contextFor(browser, 'blocked');
      await blocked.page.getByRole('button', { name: 'Download', exact: true }).click();
      await blocked.page.getByRole('button', { name: /^PDF/ }).click();
      await blocked.page.waitForFunction(() => [...document.querySelectorAll('iframe')].some(f => f.contentWindow?.__printCalls === 1));
      const doc = await blocked.page.locator('iframe').contentFrame();
      if (await doc.locator('body').evaluate(() => window.__badScriptRan === true)) throw new Error('Report script ran');
      results.push({ engine, kind: 'blocked', scriptBlocked: true, expectedCspViolations: blocked.csp.length });
      await blocked.context.close();
      if (engine === 'chromium') {
        for (const language of ['nb', 'nn', 'en']) for (const width of [1440, 768, 390, 320]) {
          const kind = `report-${language}`;
          const { context, page, org } = await contextFor(browser, kind, width);
          await page.goto(`${base}/api/v1/organizations/${org.id}/reports/${fixtureId(kind)}/print`);
          const findings = await auditPage(page);
          await page.screenshot({ path: resolve(out, `report-${language}-${width}.png`), fullPage: true, caret: 'initial' });
          await page.locator('.executive').screenshot({ path: resolve(out, `summary-${language}-${width}.png`), caret: 'initial' });
          results.push({ engine, kind: 'report-layout', language, width,
            findings: findings.filter(f => f.rule !== 'off-scale-spacing'),
            reviewedFindings: findings.filter(f => f.rule === 'off-scale-spacing') });
          await context.close();
        }
        for (const surface of ['customer', 'weekly']) for (const width of [1440, 768, 390, 320]) for (const theme of ['light', 'dark']) {
          const { context, page, csp } = await contextFor(browser, 'report-en', width, theme);
          if (surface === 'weekly') {
            await page.goto(`${base}/reports`);
            await page.getByRole('button', { name: /Ready$/ }).first().click();
          }
          await page.getByRole('button', { name: 'Download', exact: true }).click();
          const findings = await auditPage(page);
          const columnTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
            const icon = tab.querySelector('svg');
            if (!icon?.getBoundingClientRect().width) return true;
            const a = tab.getBoundingClientRect(), b = icon.getBoundingClientRect();
            return getComputedStyle(tab).flexDirection === 'column' && Math.abs(a.x+a.width/2-b.x-b.width/2)<=1.5
              && b.top>=a.top && b.bottom<=a.bottom;
          }));
          const reviewed = findings.filter(f => f.rule === 'off-scale-spacing'
            || columnTabs && f.rule === 'icon-off-center' && f.where.includes('.tab-link'));
          const remaining = findings.filter(f => !reviewed.includes(f));
          const menu = await page.locator('.download-list').boundingBox();
          if (!menu || menu.x < 0 || menu.x + menu.width > width || csp.length) throw new Error('Download menu outside viewport or CSP error');
          await page.screenshot({ path: resolve(out, `${surface === 'weekly' ? 'weekly-' : ''}menu-${theme}-${width}.png`), fullPage: surface !== 'weekly', caret: 'initial' });
          results.push({ engine, kind: 'menu', surface, width, theme, findings: remaining, reviewedFindings: reviewed });
          await context.close();
        }
      }
    } finally { await browser.close(); }
  }
} finally {
  server.close();
  await writeFile(resolve(out, 'proof.json'), JSON.stringify({ results, downloads, errors }, null, 2));
}
const findings = results.flatMap(r => r.findings || []).filter(f => f.level !== 'info');
if (errors.length || findings.length) throw new Error(JSON.stringify({ errors, findings }));
console.log(JSON.stringify({ printCases: results.filter(r => cases.includes(r.kind)).length,
  blockedCases: results.filter(r => r.kind === 'blocked').length, downloads: downloads.length,
  reportLayouts: results.filter(r => r.kind === 'report-layout').length,
  menuLayouts: results.filter(r => r.kind === 'menu').length, errors: 0, findings: findings.length }));
