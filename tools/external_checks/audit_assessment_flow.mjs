/** Isolated browser QA of the guided assessment. All API traffic is synthetic; no scanner or external destination. */
import { createRequire } from 'node:module';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomUUID } from 'node:crypto';
import { createSyntheticApi } from '../portal/synthetic_queue_api.mjs';
import { externalFixture } from './portal_fixture.mjs';

const output = resolve(process.argv[2]), origin = process.argv[3] ?? 'http://127.0.0.1:5284';
const root = resolve(import.meta.dirname, '../..');
const require = createRequire(import.meta.url), { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const snapshots = [], errors = [], exchanges = [];
await mkdir(output, { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: process.env.QA_CHROMIUM });
try {
  for (const language of ['en', 'nb', 'nn']) for (const width of [1440, 768, 390, 320]) for (const theme of ['light', 'dark']) {
    const copy = JSON.parse(await readFile(resolve(root, `src/Portal/src/i18n/${language}.json`), 'utf8'));
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
    const api = createSyntheticApi(), org = api.orgs[0].organization, external = externalFixture(org.id);
    external.asset.target = { kind: 'service', host: 'synthetic.example.test', service: 'https', port: 443 };
    Object.assign(external.profile, { adapter: 'testssl', toolVersion: '3.2.4+sikkerheit.1', checks: ['certificate_chain', 'certificate_hostname', 'certificate_expiry', 'tls_protocols', 'tls_ciphers'] });
    const web = { ...external.profile, id: randomUUID(), adapter: 'nuclei', toolVersion: '3.11.1',
      checks: ['sikkerheit-directory-index', 'sikkerheit-git-head', 'sikkerheit-docker-catalog'] };
    external.values.profiles.push(web);
    const webScope = { ...external.scope, id: randomUUID(), profileId: web.id, authorityReference: 'CHG-WEB-SYNTHETIC' };
    external.values.scopes.push(webScope);
    external.capabilities.profiles = [external.profile, web].map(profile => ({ ...external.capabilities.profiles[0],
      adapter: profile.adapter, toolVersion: profile.toolVersion, toolSha256: profile.toolSha256, rulesRevision: profile.rulesRevision, checks: profile.checks }));
    await context.addInitScript(({ theme, language }) => {
      localStorage.setItem('sikkerheit.language', language); localStorage.setItem('sikkerheit.theme', theme);
    }, { theme, language });
    await context.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) return route.abort('blockedbyclient');
      if (url.pathname === '/api/v1/me') return route.fulfill({ json: { entraUserId: org.id, displayName: 'Synthetic administrator', roles: ['Admin'], csrfToken: 'synthetic',
        reportAutomation: { processingEnabled: false, scheduledReportsEnabled: false } } });
      if (await external.handle(route)) return;
      if (url.pathname.startsWith('/api/')) return api.handle(route);
      return route.continue();
    });
    const page = await context.newPage(); page.on('pageerror', error => errors.push(error.message));
    const target = `${origin}/organizations/${org.id}/external-checks?view=audit`;
    const card = name => page.locator('.external-audit-cards > section').filter({ has: page.getByRole('heading', { name, exact: true }) });
    async function capture(name) {
      await page.evaluate(async () => { await new Promise(requestAnimationFrame); await Promise.all(document.getAnimations()
        .filter(a => a.effect?.getComputedTiming().iterations !== Infinity).map(a => a.finished.catch(() => {}))); });
      await page.waitForFunction(() => [...document.querySelectorAll('dialog[open]')].every(d => Number(getComputedStyle(d).opacity) >= .999));
      const findings = await auditPage(page);
      const columnTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
        const icon = tab.querySelector('svg'); if (!icon?.getBoundingClientRect().width) return true;
        const a = tab.getBoundingClientRect(), b = icon.getBoundingClientRect();
        return getComputedStyle(tab).flexDirection === 'column' && Math.abs(a.x + a.width / 2 - b.x - b.width / 2) <= 1.5;
      }));
      const reviewed = findings.filter(f => f.level === 'info' || columnTabs && f.rule === 'icon-off-center' && f.where.includes('.tab-link'));
      snapshots.push({ name, language, width, theme, title: await page.title(), findings, reviewed, unresolved: findings.filter(f => !reviewed.includes(f)) });
      const prefix = `${name}-${language}-${width}-${theme}`;
      await page.screenshot({ path: resolve(output, `${prefix}.png`), fullPage: true });
      await page.screenshot({ path: resolve(output, `${prefix}-viewport.png`) });
    }
    await page.goto(target);
    await page.getByLabel(copy['external.asset'], { exact: true }).selectOption(external.asset.id);
    await page.locator('.external-audit-choices input[type=checkbox]').nth(0).check();
    await page.locator('.external-audit-choices input[type=checkbox]').nth(1).check();
    await page.getByLabel(copy['external.authorityReference'], { exact: true }).fill('CHG-EXPLICIT-SECURITY-ASSESSMENT-SYNTHETIC-RESOURCE-ONLY');
    await capture('assessment-draft');
    if (external.exchanges.some(e => e.method === 'POST')) throw new Error('Draft unexpectedly created a mutation');
    await card(copy['external.adapter.testssl']).getByRole('button', { name: copy['external.auditCreateScope'], exact: true }).click();
    await capture('assessment-authorization-review');
    await page.getByRole('dialog').getByRole('button', { name: copy['external.confirm'], exact: true }).click();
    await page.getByRole('dialog').waitFor({ state: 'hidden' });
    if (external.exchanges.filter(e => e.method === 'POST').length !== 1 || external.executions.size !== 0) throw new Error('Authorization started a check');
    await card(copy['external.adapter.testssl']).getByRole('button', { name: copy['external.startManaged'], exact: true }).click();
    await capture('assessment-run-review');
    await page.getByRole('dialog').getByRole('button', { name: copy['external.confirm'], exact: true }).click();
    await page.getByRole('dialog').waitFor({ state: 'hidden' });
    await capture('assessment-partial-queued');
    if (external.executions.size !== 1) throw new Error('One confirmed check did not remain independent');
    const webCard = card(copy['external.adapter.nuclei']);
    await webCard.getByLabel(copy['external.authorization'], { exact: true }).selectOption(`${webScope.id}:1`);
    await webCard.getByRole('button', { name: copy['external.startManaged'], exact: true }).click();
    await page.getByRole('dialog').getByRole('button', { name: copy['external.confirm'], exact: true }).click();
    await page.getByRole('dialog').waitFor({ state: 'hidden' });
    await capture('assessment-both-queued');
    if (external.executions.size !== 2 || external.exchanges.filter(e => e.method === 'POST' && e.path === 'schedules').length) throw new Error('Unexpected assessment side effect');
    exchanges.push(...external.exchanges); await context.close();
  }
} catch (error) { errors.push(String(error)); }
finally {
  await browser.close();
  await writeFile(resolve(output, 'results.json'), JSON.stringify({ syntheticOnly: true, errors, snapshots, exchanges }, null, 2));
}
console.log(JSON.stringify({ pages: snapshots.length, errors, unresolved: snapshots.flatMap(s => s.unresolved).length }));
if (errors.length || snapshots.some(s => s.unresolved.length)) process.exitCode = 1;
