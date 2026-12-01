/** Own loopback server and isolated headless contexts. All API responses are explicitly synthetic. */
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { extname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from '../portal/synthetic_queue_api.mjs';
import { externalFixture } from './portal_fixture.mjs';

const root = resolve(import.meta.dirname, '../..'), output = resolve(process.argv[2]);
const req = createRequire(import.meta.url), { chromium } = req(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const snapshots = [], errors = [], exchanges = [];
await mkdir(resolve(output, 'qa'), { recursive: true });
const server = createServer(async (request, response) => {
  try {
    const path = new URL(request.url, 'http://127.0.0.1').pathname;
    const file = path.startsWith('/assets/') ? resolve(output, 'portal', '.' + path) : resolve(output, 'portal/index.html');
    response.writeHead(200, { 'Content-Type': { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2' }[extname(file)] || 'application/octet-stream' });
    response.end(await readFile(file));
  } catch { response.writeHead(404); response.end(); }
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
const origin = `http://127.0.0.1:${server.address().port}`;
let browser;
try {
  browser = await chromium.launch({ headless: true, executablePath: process.env.QA_CHROMIUM });
  for (const width of [1440, 768, 390, 320]) for (const theme of ['light', 'dark']) {
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
    const api = createSyntheticApi(), org = api.orgs[0].organization, external = externalFixture(org.id);
    await context.addInitScript(theme => {
      if (!localStorage.getItem('sikkerheit.language')) localStorage.setItem('sikkerheit.language', 'en');
      localStorage.setItem('sikkerheit.theme', theme);
    }, theme);
    await context.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) return route.abort('blockedbyclient');
      if (url.pathname === '/api/v1/me') return route.fulfill({ json: { entraUserId: org.id, displayName: 'Synthetic administrator', roles: ['Admin'], csrfToken: 'synthetic', reportAutomation: { processingEnabled: false, scheduledReportsEnabled: false } } });
      if (await external.handle(route)) return;
      if (url.pathname.startsWith('/api/')) return api.handle(route);
      return route.continue();
    });
    const page = await context.newPage(); page.on('pageerror', error => errors.push(error.message));
    const target = `${origin}/organizations/${org.id}/external-checks`;
    async function capture(name) {
      for (let pass = 0; pass < 3; pass++) await page.evaluate(async () => {
        await new Promise(requestAnimationFrame);
        await Promise.all(document.getAnimations().filter(a => a.effect?.getComputedTiming().iterations !== Infinity).map(a => a.finished.catch(() => {})));
      });
      await page.waitForFunction(() => [...document.querySelectorAll('dialog[open]')].every(d => Number(getComputedStyle(d).opacity) >= .999));
      const findings = await auditPage(page);
      const dialogs = await page.locator('dialog[open]').evaluateAll(items => items.map(d => ({ opacity: getComputedStyle(d).opacity,
        background: getComputedStyle(d).backgroundColor, transform: getComputedStyle(d).transform })));
      const columnTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
        const icon = tab.querySelector('svg'); if (!icon?.getBoundingClientRect().width) return true;
        const a = tab.getBoundingClientRect(), b = icon.getBoundingClientRect();
        return getComputedStyle(tab).flexDirection === 'column' && Math.abs(a.x + a.width / 2 - b.x - b.width / 2) <= 1.5 && b.top >= a.top && b.bottom <= a.bottom;
      }));
      const reviewed = findings.filter(f => f.level === 'info' || columnTabs && f.rule === 'icon-off-center' && f.where.includes('.tab-link'));
      const unresolved = findings.filter(f => !reviewed.includes(f));
      snapshots.push({ name, width, theme, title: await page.title(), findings, reviewed, unresolved, columnTabs, dialogs });
      await page.screenshot({ path: resolve(output, 'qa', `${name}-${width}-${theme}-viewport.png`) });
      await page.screenshot({ path: resolve(output, 'qa', `${name}-${width}-${theme}.png`), fullPage: true });
    }
    const go = view => page.goto(`${target}?view=${view}`);
    await go('assets'); await page.getByLabel('Hostname', { exact: true }).fill('new.example.test');
    await capture('assets'); await page.getByRole('button', { name: 'Review', exact: true }).click();
    await page.getByRole('dialog', { name: 'Add asset' }).waitFor(); await capture('asset-review');
    await page.getByRole('button', { name: 'Confirm', exact: true }).click(); await page.getByText('Asset saved.', { exact: true }).waitFor();
    await go('profiles'); await page.getByText('Advanced: manual import profile', { exact: true }).click();
    await page.getByLabel('Tool version', { exact: true }).fill('6.0.4');
    await page.getByLabel('Tool SHA-256', { exact: true }).fill(external.profile.toolSha256);
    await page.getByLabel('Rules SHA-256 revision', { exact: true }).fill(external.profile.rulesRevision); await capture('profiles');
    await go('scopes'); await page.getByLabel('Asset', { exact: true }).selectOption(external.asset.id);
    await page.getByLabel('Profile', { exact: true }).selectOption(`${external.profile.id}:1`);
    await page.getByLabel('Authorization reference', { exact: true }).fill('CHG-SYNTHETIC-02-APPROVED-RECURRING-DNS-CHECKS-UTC-WINDOW-20261029-REFERENCE'); await capture('scopes');
    await page.getByRole('button', { name: 'Review', exact: true }).click(); await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByText('Authorization saved.', { exact: true }).waitFor();
    await go('runs'); await page.getByLabel('Authorization', { exact: true }).selectOption(`${external.scope.id}:1`);
    await page.getByRole('button', { name: 'Start managed check', exact: true }).waitFor();
    await page.locator('.external-start').scrollIntoViewIfNeeded(); await capture('runs');
    await page.getByRole('button', { name: 'Start managed check', exact: true }).click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click(); await page.getByText('Run queued.', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Details', exact: true }).first().click();
    await page.getByRole('button', { name: 'Cancel run', exact: true }).waitFor(); await capture('execution');
    if ((await page.locator('body').innerText()).includes('987654321')) throw new Error('Execution lease token displayed');
    await page.getByRole('button', { name: 'Cancel run', exact: true }).click(); await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByText('Cancellation requested. Wait for the server to acknowledge the stop.', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Close', exact: true }).last().click();
    await page.getByRole('button', { name: 'Details', exact: true }).last().click();
    await page.getByRole('button', { name: 'Select normalized report', exact: true }).waitFor(); await capture('operator');
    const downloadEvent = page.waitForEvent('download'); await page.getByRole('button', { name: 'Download import template', exact: true }).click();
    const download = await downloadEvent; const file = resolve(output, 'qa', `template-${width}-${theme}.json`); await download.saveAs(file);
    const raw = await readFile(file, 'utf8'), template = JSON.parse(raw);
    if (template.organizationId !== org.id || template.runId !== external.run.id || template.checks.some(c => c.status !== 'skipped' || c.facts !== null)) throw new Error('Unsafe import template');
    await page.locator('input[type=file]').setInputFiles({ name: 'synthetic-report.json', mimeType: 'application/json', buffer: Buffer.from(raw) });
    await page.getByRole('dialog', { name: 'Select normalized report' }).waitFor(); await capture('import-review');
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByText('Report received.', { exact: true }).waitFor();
    await go('schedules'); const newScope = external.values.scopes.find(s => s.id !== external.scope.id);
    await page.getByLabel('Authorization', { exact: true }).selectOption(`${newScope.id}:1`);
    await page.getByLabel('Repeat', { exact: true }).selectOption('weekly');
    await page.getByRole('button', { name: 'Review', exact: true }).waitFor();
    await page.locator('.external-form').scrollIntoViewIfNeeded(); await capture('schedules');
    await page.getByRole('button', { name: 'Review', exact: true }).click();
    await page.getByRole('dialog', { name: 'Add schedule', exact: true }).waitFor(); await capture('schedule-review');
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByText('Schedule saved. No immediate scan was requested.', { exact: true }).waitFor();
    const runBeforeDisable = JSON.stringify([...external.executions]);
    await page.getByRole('button', { name: 'Disable schedule', exact: true }).first().click();
    await page.getByRole('dialog', { name: 'Disable schedule', exact: true }).waitFor(); await capture('schedule-disable-review');
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByText('Schedule disabled. Queued or running checks were not cancelled.', { exact: true }).waitFor();
    if (JSON.stringify([...external.executions]) !== runBeforeDisable) throw new Error('Disabling a schedule changed an execution');
    await page.locator('.external-list').scrollIntoViewIfNeeded(); await capture('schedule-disabled');
    for (const language of ['nb', 'nn']) {
      const copy = JSON.parse(await readFile(resolve(root, `src/Portal/src/i18n/${language}.json`), 'utf8'));
      await page.evaluate(language => localStorage.setItem('sikkerheit.language', language), language);
      await go('scopes');
      await page.getByLabel(copy['external.asset'], { exact: true }).selectOption(external.asset.id);
      await page.getByLabel(copy['external.profile'], { exact: true }).selectOption(`${external.profile.id}:1`);
      await page.getByLabel(copy['external.authorityReference'], { exact: true }).fill('CHG-MULTILINGUAL');
      await capture('scopes-' + language);
      await go('schedules');
      await page.getByLabel(copy['external.authorization'], { exact: true }).selectOption(`${newScope.id}:1`);
      await page.getByLabel(copy['external.cadence'], { exact: true }).selectOption('weekly');
      if (language === 'nn' && !/\d{2}\.\d{2}\.\d{4}/.test(await page.locator('.external-form > p.help').innerText()))
        throw new Error('Nynorsk dates fell back to an ambiguous foreign date format');
      await page.locator('.external-form').scrollIntoViewIfNeeded(); await capture('schedules-' + language);
    }
    exchanges.push(...external.exchanges); await context.close();
  }
} catch (error) { errors.push(String(error)); }
finally {
  await browser?.close(); await new Promise(done => server.close(done));
  await writeFile(resolve(output, 'qa/results.json'), JSON.stringify({ syntheticOnly: true, errors, snapshots, exchanges }, null, 2));
}
console.log(JSON.stringify({ pages: snapshots.length, errors, unresolved: snapshots.flatMap(s => s.unresolved).length }));
if (errors.length || snapshots.some(s => s.unresolved.length)) process.exitCode = 1;
