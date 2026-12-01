/** Isolated visual qualification of the Backups tab (keys, jobs, restore test dialog). */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
import { readFileSync } from 'node:fs';
const defaults = JSON.parse(readFileSync(resolve('src/Portal/src/lib/policy-defaults.g.json'), 'utf8'));
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const base = 'http://127.0.0.1:5199';
const out = resolve('.dev/backups-visual');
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
      const now = '2026-11-03T05:00:00Z';
      if (path.endsWith('/policy-revisions')) return route.fulfill({ json: { items: [{ version: 3, configuration: defaults,
        createdAt: '2026-11-01T08:00:00Z', createdBy: '44444444-4444-4444-8444-444444444444' }], nextCursor: null } });
      if (path.endsWith('/backup-upload-keys')) return route.fulfill({ json: { items: [
        { id: '33333333-3333-4333-8333-333333333333', label: 'K3-HV01', keyPrefix: 'sikb_AbCd', createdAt: '2026-11-01T08:00:00Z',
          createdBy: '44444444-4444-4444-8444-444444444444', revokedAt: null, lastUsedAt: now, lastObservedAt: now, workloads: 3 },
        { id: '33333333-3333-4333-8333-333333333334', label: 'Gamal-tenar-med-eit-langt-namn-2014', keyPrefix: 'sikb_ZyXw', createdAt: '2026-10-01T08:00:00Z',
          createdBy: '44444444-4444-4444-8444-444444444444', revokedAt: '2026-10-20T08:00:00Z', lastUsedAt: null, lastObservedAt: null, workloads: 0 },
      ], nextCursor: null } });
      if (path.endsWith('/backup-workloads')) return route.fulfill({ json: { items: [
        { id: 'veeam-vbr:k3-hv01:daily-vms-til-synology-nas', keyId: '33333333-3333-4333-8333-333333333333', keyLabel: 'K3-HV01', observedAt: now, complete: true,
          lastAttemptAt: '2026-11-03T01:30:00Z', lastAttemptStatus: 'failed', lastSuccessAt: '2026-11-02T01:30:00Z', lastRestoreTestAt: null, lastRestoreTestResult: 'unknown' },
        { id: 'veeam-vbr:k3-hv01:immutable-repository', keyId: '33333333-3333-4333-8333-333333333333', keyLabel: 'K3-HV01', observedAt: now, complete: true,
          lastAttemptAt: '2026-11-02T18:30:00Z', lastAttemptStatus: 'success', lastSuccessAt: '2026-11-02T18:30:00Z', lastRestoreTestAt: '2026-10-08T10:00:00Z', lastRestoreTestResult: 'success' },
        { id: 'wsb:k3-hv01:scheduled', keyId: '33333333-3333-4333-8333-333333333333', keyLabel: 'K3-HV01', observedAt: now, complete: true,
          lastAttemptAt: null, lastAttemptStatus: 'unknown', lastSuccessAt: null, lastRestoreTestAt: null, lastRestoreTestResult: 'unknown' },
      ] } });
      return api.handle(route);
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(`${base}/organizations/${org}/backups`);
    await page.locator('#backup-workloads-title').waitFor();
    const row = page.locator('tbody tr:has(input[type=number]), li.backup-card:has(input[type=number])').first();
    await row.locator('input[type=checkbox]').first().check();
    await row.locator('input[type=checkbox]').nth(1).check();
    const keep = f => f.level !== 'info' && !(f.rule === 'icon-off-center' && f.where.includes('.tab-link'));
    const issues = (await auditPage(page)).filter(keep);
    await page.screenshot({ path: resolve(out, `${language}-${theme}-${width}.png`), fullPage: true });
    await page.locator('.form-row button').last().click();
    await page.getByRole('dialog').waitFor();
    const dialog = (await auditPage(page)).filter(keep).map(f => ({ ...f, state: 'restore-dialog' }));
    await page.screenshot({ path: resolve(out, `${language}-${theme}-${width}-dialog.png`) });
    results.push({ language, theme, width, issues: [...issues, ...dialog] });
    await context.close();
  }
} finally { await browser.close(); }
await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
console.log(JSON.stringify({ layouts: results.length, errors, issues: results.flatMap(r => r.issues.map(issue => ({ ...r, issues: undefined, issue }))) }));
if (errors.length || results.some(r => r.issues.length)) process.exitCode = 1;
