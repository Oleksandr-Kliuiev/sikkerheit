/** Isolated visual qualification of the new Windows registration approval card. */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const base = 'http://127.0.0.1:5198';
const out = resolve('.dev/pending-registration-visual');
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const results = [], errors = [];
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
      if (path === '/api/v1/pending-registrations') return route.fulfill({ json: { items: [{
        requestId: '12345678-1234-1234-1234-123456789abc', displayName: 'WINDOWS-TEST-01',
        keyThumbprint: 'abcdefghijklmnop012345678901234567890123456', keyProtection: 'tpm',
        createdAt: '2026-10-29T08:00:00Z', expiresAt: '2026-10-30T08:00:00Z',
      }] } });
      if (path.endsWith('/devices')) return route.fulfill({ json: { items: [], nextCursor: null } });
      if (path.endsWith('/enrollment-keys')) return route.fulfill({ json: { items: [], nextCursor: null } });
      return api.handle(route);
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(`${base}/organizations/${org}/devices`);
    await page.getByRole('button', { name: { en: 'Review', nb: 'Kontroller', nn: 'Kontroller' }[language] }).first().click();
    const raw = await auditPage(page);
    const issues = raw.filter(f => f.level !== 'info' && !(f.rule === 'icon-off-center' && f.where.includes('.tab-link')));
    await page.screenshot({ path: resolve(out, `${language}-${theme}-${width}.png`), fullPage: true });
    results.push({ language, theme, width, issues });
    await context.close();
  }
} finally { await browser.close(); }
await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
console.log(JSON.stringify({ layouts: results.length, errors, issues: results.flatMap(r => r.issues.map(issue => ({ ...r, issues: undefined, issue }))) }));
if (errors.length || results.some(r => r.issues.length)) process.exitCode = 1;
