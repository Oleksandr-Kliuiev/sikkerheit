/** Isolated visual qualification of the SYS-010 list of unwanted programs on the policy page. */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const defaults = JSON.parse(readFileSync(resolve('src/Portal/src/lib/policy-defaults.g.json'), 'utf8'));
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const base = 'http://127.0.0.1:5199';
const out = resolve('.dev/unwanted-visual');
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_EXECUTABLE
  || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const configuration = structuredClone(defaults);
configuration.checks['SYS-010'].parameters.rules = [
  { name: 'PokerStars', publisher: null, severity: 'critical' },
  { name: 'LogMeIn', publisher: 'LogMeIn, Inc.', severity: 'warning' },
];
const results = [], errors = [];
const keep = f => f.level !== 'info' && !(f.rule === 'icon-off-center' && f.where.includes('.tab-link'));
try {
  for (const language of ['en', 'nb', 'nn']) for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    if (language !== 'en' && width !== 320) continue;
    const api = createSyntheticApi({ role: 'Admin' });
    const org = api.orgs[0].organization.id;
    const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme, reducedMotion: 'reduce' });
    await context.addInitScript(({ theme, language }) => {
      localStorage.setItem('sikkerheit.language', language);
      localStorage.setItem('sikkerheit.theme', theme);
    }, { theme, language });
    await context.route(url => url.origin !== base, route => route.abort());
    await context.route('**/api/v1/**', route => {
      const path = new URL(route.request().url()).pathname;
      if (path.endsWith('/policy-revisions')) return route.fulfill({ json: { items: [{ version: 3, configuration,
        createdAt: '2026-11-01T08:00:00Z', createdBy: '44444444-4444-4444-8444-444444444444' }], nextCursor: null } });
      return api.handle(route);
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(`${base}/organizations/${org}/policy`);
    const details = page.locator('details.template-check', { has: page.locator('summary', { hasText: 'SYS-010' }) });
    await details.locator('summary').click();
    await details.locator('.unwanted-row').first().scrollIntoViewIfNeeded();
    const issues = (await auditPage(page)).filter(keep);
    await details.screenshot({ path: resolve(out, `${language}-${theme}-${width}.png`) });
    results.push({ language, theme, width, issues });
    await context.close();
  }
} finally { await browser.close(); }
await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
console.log(JSON.stringify({ layouts: results.length, errors, issues: results.flatMap(r => r.issues.map(issue => ({ ...r, issues: undefined, issue }))) }));
if (errors.length || results.some(r => r.issues.length)) process.exitCode = 1;
