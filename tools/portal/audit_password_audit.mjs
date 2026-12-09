/** Local synthetic portal only. Imported fixture files contain no real accounts or secrets. */
import { createRequire } from 'node:module';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';

const require = createRequire(import.meta.url);
const playwright = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const engine = process.env.UI_AUDIT_BROWSER || 'chromium';
if (!['chromium', 'firefox', 'webkit'].includes(engine)) throw new Error('Unknown local browser engine');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const root = resolve(import.meta.dirname, '../..');
const out = resolve(root, process.env.UI_AUDIT_OUT || `.dev/password-audit-20261025/${engine}`);
const base = process.env.UI_AUDIT_BASE || 'http://127.0.0.1:5193';
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)) throw new Error('Local preview required');
const fixture = JSON.parse(await readFile(resolve(root, 'tools/password_audit/examples/multi-browser-demo.json'), 'utf8'));
await mkdir(out, { recursive: true });
const browser = await playwright[engine].launch(engine === 'chromium' ? { headless: true,
  executablePath: process.env.CHROMIUM_EXECUTABLE || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' } : { headless: true });
const results = [], errors = [], network = [];
async function audit(page, label) {
  await page.evaluate(() => {
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    window.scrollTo(0, 0);
  });
  await page.evaluate(() => new Promise(requestAnimationFrame));
  const findings = await auditPage(page);
  // Shared audit assumes horizontal icons; verify the intentional mobile bottom-tab geometry independently.
  const columnTabs = await page.locator('.tab-link').evaluateAll(tabs => tabs.every(tab => {
    const icon = tab.querySelector('svg');
    if (!icon || !icon.getBoundingClientRect().width) return true;
    const box = tab.getBoundingClientRect(), mark = icon.getBoundingClientRect();
    return getComputedStyle(tab).flexDirection === 'column'
      && Math.abs(mark.x + mark.width / 2 - box.x - box.width / 2) <= 1.5 && mark.top >= box.top && mark.bottom <= box.bottom;
  }));
  const reviewed = findings.filter(item => columnTabs && item.rule === 'icon-off-center' && item.where.includes('.tab-link'));
  results.push({ label, findings: findings.filter(item => !reviewed.includes(item)), reviewedFindings: reviewed });
  await page.screenshot({ path: resolve(out, `${label}.png`), fullPage: true });
}
try {
  for (const language of ['en', 'nb', 'nn']) for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    const strings = JSON.parse(await readFile(resolve(root, `src/Portal/src/i18n/${language}.json`), 'utf8'));
    const api = createSyntheticApi();
    const organizationId = api.orgs[0].organization.id;
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
    await context.addInitScript(({ language, theme }) => {
      localStorage.setItem('sikkerheit.language', language);
      localStorage.setItem('sikkerheit.theme', theme);
    }, { language, theme });
    await context.route(url => url.origin !== base, route => { network.push('external'); return route.abort(); });
    await context.route('**/api/v1/**', route => {
      if (route.request().method() !== 'GET') network.push('mutation');
      return api.handle(route);
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    const label = `${language}-${theme}-${width}`;
    await page.goto(`${base}/organizations/${organizationId}/password-audit`);
    await page.getByRole('button', { name: strings['passwordAudit.demo'] }).waitFor();
    if (!page.url().endsWith('/password-audit')) throw new Error('Wrong local page');
    await page.getByText(strings['passwordAudit.setup.configure'], { exact: true }).click();
    await page.getByRole('button', { name: strings['passwordAudit.setup.review'], exact: true }).click();
    await page.getByText(strings['passwordAudit.setup.reviewTitle'], { exact: true }).waitFor();
    await audit(page, `session-${label}`);
    const downloaded = page.waitForEvent('download');
    await page.getByRole('button', { name: strings['passwordAudit.setup.download'], exact: true }).click();
    const download = await downloaded;
    const requestPath = resolve(out, `session-${label}.json`);
    await download.saveAs(requestPath);
    const request = JSON.parse(await readFile(requestPath, 'utf8'));
    if (Object.keys(request).sort().join(',') !== 'language,minimumLength,organizationId,requestId,schemaVersion'
      || request.organizationId !== organizationId || request.language !== language || request.minimumLength !== 15
      || request.schemaVersion !== 'password-audit-session-request-v1') throw new Error('Invalid local session handoff');
    if (language === 'en') await audit(page, `empty-${label}`);
    await page.getByRole('button', { name: strings['passwordAudit.demo'] }).click();
    await page.getByText(strings['passwordAudit.summary'], { exact: true }).waitFor();
    if ((await page.locator('.password-audit-source').count()) !== 5) throw new Error('Missing source coverage');
    if ((await page.locator('.password-audit-entry').count()) !== 4) throw new Error('Missing review entries');
    await page.getByText(strings['passwordAudit.coverageHelp'], { exact: true }).click();
    await audit(page, `result-${label}`);
    for (const selector of ['.password-audit-sources', '.password-audit-entries']) {
      const region = page.locator(selector);
      const scrollable = await region.evaluate(element => element.scrollHeight > element.clientHeight);
      if (scrollable) {
        await region.focus();
        await page.keyboard.press('End');
        await page.waitForFunction(selector => {
          const element = document.querySelector(selector);
          return element && element.scrollTop + element.clientHeight >= element.scrollHeight - 2;
        }, selector);
        if (language === 'en' && width === 320) await region.screenshot({ path: resolve(out, `scrolled-${selector.slice(1)}-${label}.png`) });
      }
    }
    if (!page.viewportSize() || (await page.locator('body').textContent()).includes('worker@example.test')) throw new Error('Unexpected account disclosure');
    // Real File API: wrong-client rejection, closed-object rejection, successful local result, clear.
    const payload = { ...fixture, organizationId };
    const input = page.locator('input[type=file]');
    await input.setInputFiles({ name: 'wrong.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(fixture)) });
    if (fixture.organizationId !== organizationId) await page.getByText(strings['passwordAudit.error.wrongOrganization'], { exact: true }).waitFor();
    await input.setInputFiles({ name: 'private-name.json', mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify({ ...payload, password: 'SYNTHETIC-PRIVATE-CANARY' })) });
    await page.getByText(strings['passwordAudit.error.invalid'], { exact: true }).waitFor();
    if ((await page.locator('body').textContent()).includes('SYNTHETIC-PRIVATE-CANARY')) throw new Error('Raw content reached error UI');
    await input.setInputFiles({ name: 'local-result.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(payload)) });
    await page.getByText(strings['passwordAudit.summary'], { exact: true }).waitFor();
    await page.getByRole('button', { name: strings['passwordAudit.clear'] }).click();
    await page.getByText(strings['passwordAudit.summary'], { exact: true }).waitFor({ state: 'hidden' });
    const stored = await page.evaluate(() => Object.entries(localStorage));
    if (stored.some(([key]) => !['sikkerheit.language', 'sikkerheit.theme'].includes(key))) throw new Error('Unexpected local persistence');
    // Scoped CSS must leave another page usable. Includes the extended organization navigation.
    if (language === 'en') {
      await page.goto(`${base}/organizations/${organizationId}`);
      await page.getByRole('button', { name: 'Request a new collection', exact: true }).waitFor();
      await audit(page, `overview-${label}`);
    }
    await context.close();
  }
} finally {
  await browser.close();
  await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors, network }, null, 2));
}
const findings = results.flatMap(item => item.findings);
console.log(JSON.stringify({ engine, variants: results.length, errors, network, findings }));
if (errors.length || network.length || findings.some(item => item.level === 'error' || item.level === 'warn')) process.exitCode = 1;
