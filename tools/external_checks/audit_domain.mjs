/** Synthetic DNS policy and report QA. Own headless browser/context only, with external requests blocked. */
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from '../portal/synthetic_queue_api.mjs';

const root = resolve(import.meta.dirname, '../..');
const output = resolve(process.argv[2]);
const req = createRequire(import.meta.url);
const { chromium } = req(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const config = JSON.parse(await readFile(resolve(root, 'src/Portal/src/lib/policy-defaults.g.json'), 'utf8'));
const messages = JSON.parse(await readFile(resolve(root, 'src/Portal/src/i18n/en.json'), 'utf8'));
const snapshots = [], errors = [];
await mkdir(resolve(output, 'qa'), { recursive: true });
const server = createServer(async (request, response) => {
  try {
    const path = new URL(request.url, 'http://127.0.0.1').pathname;
    const file = /^\/dns-(monthly-)?(nb|nn|en)\.html$/.test(path) ? resolve(output, 'rendered', path.slice(1))
      : path.startsWith('/assets/') ? resolve(output, 'portal', '.' + path) : resolve(output, 'portal/index.html');
    const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2' };
    response.writeHead(200, { 'Content-Type': types[extname(file)] || 'application/octet-stream' });
    response.end(await readFile(file));
  } catch { response.writeHead(404); response.end(); }
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
const origin = `http://127.0.0.1:${server.address().port}`;
let browser;
try {
  browser = await chromium.launch({ headless: true, ...(process.env.QA_CHROMIUM ? { executablePath: process.env.QA_CHROMIUM } : {}) });
  for (const width of [1440, 768, 390, 320]) for (const theme of ['light', 'dark']) {
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
    const api = createSyntheticApi(), org = api.orgs[0].organization;
    const finding = api.findings[0];
    Object.assign(finding, { organizationId: org.id, checkId: 'DNS-001', severity: 'warning', title: messages['check.DNS-001'], subject: { type: 'domain', key: 'synthetic-asset', displayName: 'synthetic.example.test', deviceId: null },
      explanation: 'A confirmed authorized IP range is broader than the policy allows.', recommendation: 'Review the approved SPF senders.' });
    api.findings.splice(1);
    await context.addInitScript(theme => {
      localStorage.setItem('sikkerheit.language', 'en'); localStorage.setItem('sikkerheit.theme', theme);
    }, theme);
    await context.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) return route.abort('blockedbyclient');
      const path = url.pathname;
      if (path === '/api/v1/me') return route.fulfill({ json: { entraUserId: 'synthetic', displayName: 'Test administrator', roles: ['Admin'], csrfToken: 'synthetic',
        reportAutomation: { processingEnabled: false, scheduledReportsEnabled: false } } });
      if (path === `/api/v1/organizations/${org.id}/policy-revisions`) return route.fulfill({ json: { items: [{ version: 2, effectiveFrom: '2026-10-29T12:00:00Z',
        createdAt: '2026-10-29T12:00:00Z', createdBy: 'synthetic', configuration: config }], nextCursor: null } });
      if (path.endsWith('/m365-connection')) return route.fulfill({ json: { status: 'not_connected', entraTenantId: null, tenantDisplayName: null, primaryDomain: null,
        capabilities: [], consentStatus: 'unknown', connectedAt: null, lastFullCollectionAt: null } });
      if (path === `/api/v1/organizations/${org.id}/findings/${finding.id}`) return route.fulfill({ json: finding,
        headers: { 'Content-Language': 'en', ETag: '"1"' } });
      if (path.startsWith('/api/')) return api.handle(route);
      return route.continue();
    });
    const page = await context.newPage(); page.on('pageerror', error => errors.push(error.message));
    async function capture(name) {
      await page.evaluate(() => Promise.all(document.getAnimations().filter(animation =>
        animation.effect?.getComputedTiming().iterations !== Infinity).map(animation => animation.finished.catch(() => {}))));
      const findings = await auditPage(page);
      // The shared audit truncates raw-text findings after five. Independently inspect every visible hit
      // before reviewing its aggregate warning; only these two readable synthetic hostnames are allowed.
      const machineText = await page.evaluate(() => {
        const hits = [], unexpected = [], walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        const raw = text => /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(text)
          || /\b[a-z]+(?:_[a-z]+)?\.[a-z_]+\.[a-z_]+\b/.test(text) || /\b(?:round|round_client|client|seminar|entra):[\w-]/.test(text);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
          const element = node.parentElement, text = node.textContent.trim();
          if (!element || !text || element.closest('script, style, svg, code, pre, input, textarea, [aria-hidden="true"], [data-raw], .raw')) continue;
          const box = element.getBoundingClientRect(), style = getComputedStyle(element);
          if (!box.width || !box.height || style.visibility === 'hidden' || style.display === 'none' || !raw(text)) continue;
          hits.push(text);
          if (raw(text.replace(/\b(?:synthetic|verified)\.example\.test\b/g, ''))) unexpected.push(text);
        }
        return { hits, unexpected };
      });
      const columnTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
        const icon = tab.querySelector('svg'); if (!icon?.getBoundingClientRect().width) return true;
        const a = tab.getBoundingClientRect(), b = icon.getBoundingClientRect();
        return getComputedStyle(tab).flexDirection === 'column' && Math.abs(a.x + a.width / 2 - b.x - b.width / 2) <= 1.5
          && b.top >= a.top && b.bottom <= a.bottom;
      }));
      const reviewed = findings.filter(f => f.level === 'info' || columnTabs && f.rule === 'icon-off-center' && f.where.includes('.tab-link')
        || f.rule === 'raw-id-in-text' && !machineText.unexpected.length && machineText.hits.length > 0
          && (/(?:synthetic|verified)\.example\.test/.test(f.detail) || /^\.\.\.and \d+ more$/.test(f.detail)));
      const unresolved = findings.filter(f => !reviewed.includes(f));
      if (machineText.unexpected.length) unresolved.push({ level: 'warn', rule: 'full-machine-text', detail: machineText.unexpected });
      snapshots.push({ name, findings, reviewed, unresolved, columnTabs, machineText,
        reviewNote: 'synthetic.example.test is the readable canonical domain, not an opaque identifier; column tab icons are checked geometrically.' });
      await page.screenshot({ path: resolve(output, 'qa', name + '.png'), fullPage: true });
      await page.screenshot({ path: resolve(output, 'qa', name + '-viewport.png') });
    }
    for (const kind of ['weekly', 'monthly']) for (const language of ['nb', 'nn', 'en']) {
      await page.goto(`${origin}/dns-${kind === 'monthly' ? 'monthly-' : ''}${language}.html`); await page.evaluate(() => document.fonts.ready);
      const assessed = page.locator('.external-assessments');
      await assessed.locator('h2').scrollIntoViewIfNeeded();
      if (await assessed.locator(':scope > ul > li').count() !== 5) throw new Error('Missing assessed domain fixture rows');
      if (language === 'en') await page.getByText('Operator import, unverified', { exact: true }).last().waitFor();
      await capture(`report-${kind}-${language}-${width}-${theme}`);
      if (language === 'en') {
        await assessed.getByText('Previous result is stale', { exact: true }).scrollIntoViewIfNeeded();
        await page.screenshot({ path: resolve(output, 'qa', `report-${kind}-${language}-${width}-${theme}-stale-viewport.png`) });
      }
    }
    await page.goto(`${origin}/organizations/${org.id}/policy`);
    const domain = page.locator('fieldset').filter({ has: page.locator('legend', { hasText: messages['domain.settings'] }) });
    await domain.waitFor();
    for (const details of await domain.locator('details').all()) await details.locator('summary').click();
    await domain.scrollIntoViewIfNeeded();
    await domain.getByLabel(messages['policy.param.minimumIpv4PrefixLength']).waitFor();
    await domain.screenshot({ path: resolve(output, 'qa', `policy-domain-${width}-${theme}.png`) });
    await capture(`policy-${width}-${theme}`);
    await page.goto(`${origin}/organizations/${org.id}/findings`);
    await page.getByText(messages['check.DNS-001'], { exact: true }).first().click();
    await page.getByText(messages['domain.verify'], { exact: true }).waitFor();
    if (await page.getByRole('button', { name: messages['verify.request'], exact: true }).count()) throw new Error('Domain finding offered the wrong verification source');
    await capture(`finding-${width}-${theme}`);
    await context.close();
  }
} finally {
  await browser?.close(); await new Promise(done => server.close(done));
  await writeFile(resolve(output, 'qa/results.json'), JSON.stringify({ syntheticOnly: true, errors, snapshots }, null, 2));
}
console.log(JSON.stringify({ pages: snapshots.length, errors, unresolved: snapshots.flatMap(s => s.unresolved).length }));
if (errors.length || snapshots.some(s => s.unresolved.length)) process.exitCode = 1;
