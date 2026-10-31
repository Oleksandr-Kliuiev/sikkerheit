/** Isolated loopback UI qualification. Synthetic APIs only; never persists a policy or template. */
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import { pathToFileURL } from 'node:url';

const root = resolve(import.meta.dirname, '../..'), out = resolve(process.argv[2]);
const req = createRequire(import.meta.url), { chromium } = req(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const config = JSON.parse(await readFile(resolve(root, 'src/Portal/src/lib/policy-defaults.g.json'), 'utf8'));
const catalogBytes = process.argv[3] ? await readFile(resolve(process.argv[3])) : null;
const catalog = catalogBytes ? JSON.parse(catalogBytes) : null;
const org = '11111111-1111-4111-8111-111111111111', user = '22222222-2222-4222-8222-222222222222';
const now = '2026-10-30T08:00:00Z', results = [], errors = [], proposals = [];
let mutations = 0, browser;
await mkdir(out, { recursive: true });
const server = createServer(async (request, response) => {
  try {
    const path = new URL(request.url, 'http://127.0.0.1').pathname;
    if (path.includes('..')) throw new Error('unsafe static path');
    const file = path.startsWith('/assets/') ? resolve(root, 'src/Sikkerheit.Host/wwwroot', '.' + path) : resolve(root, 'src/Sikkerheit.Host/wwwroot/index.html');
    const bytes = await readFile(file);
    response.writeHead(200, { 'Content-Type': { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' }[extname(file)] || 'application/octet-stream' });
    response.end(bytes);
  } catch { response.writeHead(404); response.end(); }
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
const origin = `http://127.0.0.1:${server.address().port}`;
try {
  browser = await chromium.launch({ executablePath: process.env.QA_CHROMIUM, headless: true });
  for (const language of ['en', 'nb', 'nn']) for (const width of [1440, 768, 390, 320]) for (const theme of ['light', 'dark']) {
    const t = JSON.parse(await readFile(resolve(root, `src/Portal/src/i18n/${language}.json`), 'utf8'));
    const context = await browser.newContext({ viewport: { width, height: 960 }, colorScheme: theme });
    await context.addInitScript(({ language, theme }) => {
      localStorage.setItem('sikkerheit.language', language); localStorage.setItem('sikkerheit.theme', theme);
    }, { language, theme });
    await context.route('**/*', async route => {
      const request = route.request(), url = new URL(request.url());
      if (url.origin !== origin) return route.abort('blockedbyclient');
      if (!url.pathname.startsWith('/api/')) return route.continue();
      const path = url.pathname;
      let body = { items: [], nextCursor: null };
      if (path.endsWith('/policy-impact') && request.method() === 'POST') {
        const value = request.postDataJSON().configuration;
        const expected = structuredClone(config); expected.checks['WIN-025'].parameters.requireLsaProtection = false;
        if (catalog) expected.checks['WIN-016'].parameters.catalog = catalog;
        if (JSON.stringify(value) !== JSON.stringify(expected)) throw new Error('Proposal changed unrelated policy fields');
        proposals.push({ language, width, theme, ifMatch: request.headers()['if-match'], parameters: value.checks['WIN-025'].parameters });
        const counts = { critical: 0, warning: 0, unknown: 0, pass: 1, informational: 1, notApplicable: 0, inactive: 0 };
        body = { policyVersion: 1, ruleVersion: 'synthetic', evaluatedAt: now, subjects: 1, pairs: 2, stalePairs: 0, before: counts, after: counts, transitions: [] };
      } else if (request.method() !== 'GET') { mutations++; return route.abort('blockedbyclient'); }
      else if (path.endsWith('/me')) body = { entraUserId: user, displayName: 'Synthetic administrator', roles: ['Admin'], csrfToken: 'synthetic' };
      else if (path === `/api/v1/organizations/${org}`) body = { id: org, name: 'Synthetic Windows lab', timezone: 'Europe/Oslo', reportLanguage: language, status: 'active', createdAt: now };
      else if (path.endsWith('/policy-revisions')) body.items = [{ organizationId: org, version: 1, effectiveFrom: now, createdAt: now, createdBy: user, configuration: config }];
      else if (path.endsWith('/m365-connection')) body = { status: 'not_connected', entraP1: null, capabilities: [] };
      await route.fulfill({ status: 200, contentType: 'application/json', headers: { 'Content-Language': language, ETag: '"1"' }, body: JSON.stringify(body) });
    });
    const page = await context.newPage(); page.on('pageerror', error => errors.push(error.message));
    async function capture(name) {
      await page.evaluate(async () => {
        await new Promise(requestAnimationFrame);
        await Promise.all(document.getAnimations().filter(a => a.effect?.getComputedTiming().iterations !== Infinity).map(a => a.finished.catch(() => {})));
      });
      const findings = await auditPage(page);
      const columnTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
        const icon = tab.querySelector('svg'); if (!icon?.getBoundingClientRect().width) return true;
        const a = tab.getBoundingClientRect(), b = icon.getBoundingClientRect();
        return getComputedStyle(tab).flexDirection === 'column' && Math.abs(a.x + a.width / 2 - b.x - b.width / 2) <= 1.5 && b.top >= a.top && b.bottom <= a.bottom;
      }));
      const reviewed = findings.filter(f => f.level === 'info' || columnTabs && f.rule === 'icon-off-center' && f.where.includes('.tab-link'));
      results.push({ name, language, width, theme, title: await page.title(), findings, reviewed, unresolved: findings.filter(f => !reviewed.includes(f)) });
      await page.screenshot({ path: resolve(out, `${name}-${language}-${width}-${theme}.png`) });
    }
    await page.goto(`${origin}/organizations/${org}/policy`);
    const section = page.locator('details.template-check').filter({ has: page.locator('summary').filter({ hasText: 'WIN-025' }) });
    await section.locator('summary').click(); await section.scrollIntoViewIfNeeded();
    for (const key of ['requireLsaProtection', 'requireWdigestDisabled']) {
      const checkbox = section.getByLabel(t[`policy.param.${key}`], { exact: true });
      if (!await checkbox.isChecked()) throw new Error('Credential protection default is not enabled');
    }
    await capture('policy');
    if (catalog) {
      const malformed = structuredClone(catalog); malformed.kev.entries = null;
      await page.getByLabel(t['security.catalogImport'], { exact: true }).setInputFiles({ name: 'invalid-kev-catalog.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(malformed)) });
      const invalid = page.getByText(t['security.catalogInvalid'], { exact: true }); await invalid.waitFor();
      await invalid.scrollIntoViewIfNeeded(); await capture('invalid-catalog');
      await page.getByLabel(t['security.catalogImport'], { exact: true }).setInputFiles({ name: 'synthetic-reviewed-catalog.json', mimeType: 'application/json', buffer: catalogBytes });
      await page.getByText(t['security.catalogLoaded'].replace('{count}', String(catalog.products.length)), { exact: true }).waitFor();
      const summary = page.locator('p.help').filter({ hasText: `CISA KEV ${catalog.kev.catalogVersion}` });
      await summary.waitFor(); await summary.scrollIntoViewIfNeeded(); await capture('catalog');
    }
    await section.getByLabel(t['policy.param.requireLsaProtection'], { exact: true }).uncheck();
    await page.getByRole('button', { name: t['policy.save'], exact: true }).click();
    const dialog = page.getByRole('dialog'); await dialog.waitFor();
    await dialog.getByText(new RegExp('WIN-025')).waitFor();
    if (catalog) await dialog.getByText(new RegExp(`CISA KEV ${catalog.kev.catalogVersion}`)).waitFor();
    await dialog.getByRole('table').locator('tbody tr').first().waitFor();
    await capture('review');
    await dialog.getByRole('button', { name: t['common.cancel'], exact: true }).click();
    await context.close();
  }
} catch (error) { errors.push(String(error)); }
finally {
  await browser?.close(); await new Promise(done => server.close(done));
  await writeFile(resolve(out, 'results.json'), JSON.stringify({ syntheticOnly: true, errors, mutations, proposals, results }, null, 2));
}
console.log(JSON.stringify({ states: results.length, proposals: proposals.length, mutations, errors, unresolved: results.flatMap(r => r.unresolved).length }));
if (errors.length || mutations || proposals.length !== 24 || results.length !== (catalog ? 96 : 48) || results.some(r => r.unresolved.length)) process.exitCode = 1;
