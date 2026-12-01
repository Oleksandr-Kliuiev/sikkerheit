/** Synthetic read/write API only; no production browser, device or tenant. */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const base = process.env.AUDIT_BASE || 'http://127.0.0.1:5199';
const output = resolve(process.env.AUDIT_OUTPUT || '.dev/patch-attestations-visual');
await mkdir(output, { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const results = [], errors = [];
try {
  for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) for (const view of ['branch', 'esu']) {
    const api = createSyntheticApi({ role: 'Admin' });
    const organization = api.orgs[0].organization.id;
    const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme, reducedMotion: 'reduce' });
    await context.addInitScript(theme => { localStorage.setItem('sikkerheit.language', 'en'); localStorage.setItem('sikkerheit.theme', theme); }, theme);
    await context.route(url => url.origin !== base, route => route.abort());
    await context.route('**/api/v1/**', async route => {
      const path = new URL(route.request().url()).pathname;
      const now = '2026-10-28T09:00:00Z';
      if (path.endsWith('/attestations')) return route.fulfill({ json: { items: [{ id: api.id(120), branchBuild: 19045, securityMonth: '2026-10', monthlyKb: '5126657', requiresEsu: true, source: 'Microsoft release information', verifiedBy: 'kari', verifiedAt: now, revokedAt: null, revokedBy: null }], nextAfter: null } });
      if (path.endsWith('/esu-evidence')) return route.fulfill({ json: { items: [{ id: api.id(121), deviceId: api.id(900), validFrom: '2026-10-01T00:00:00Z', validUntil: '2026-11-01T00:00:00Z', source: 'Reviewed test source', verifiedBy: 'kari', verifiedAt: now, revokedAt: null, revokedBy: null }], nextAfter: null } });
      if (path === '/api/v1/windows-releases') return route.fulfill({ json: { items: [], nextCursor: null } });
      if (path.endsWith('/check-review')) return route.fulfill({ json: { deviceId: api.id(900), informationalOnly: true, software: null, updates: { status: 'unavailable', sourceAt: null, rawCount: 0, groups: [], rebootRequired: null, rebootObservedAt: null }, xProtect: null } });
      if (path.endsWith('/devices')) return route.fulfill({ json: { items: [{ id: api.id(900), platform: 'windows', displayName: 'Laboratory device', status: 'active', identityState: 'ok', enrolledAt: now, lastSeenAt: now, lastFullScanAt: now, agentVersion: '0.3.7', clockStatus: 'ok', keyProtection: 'software', atera: null }], nextCursor: null } });
      if (path.endsWith('/enrollment-keys')) return route.fulfill({ json: { items: [], nextCursor: null } });
      return api.handle(route);
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(view === 'branch' ? `${base}/windows-releases` : `${base}/organizations/${organization}/devices`);
    if (view === 'esu') {
      await page.getByRole('button', { name: 'Laboratory device', exact: true }).click();
      await page.getByText('ESU eligibility evidence').click();
    }
    await page.locator('.patch-proofs').first().waitFor();
    await page.locator('.patch-proofs').first().scrollIntoViewIfNeeded();
    const raw = await auditPage(page);
    const issues = raw.filter(f => f.level !== 'info' && !((f.rule === 'icon-off-center') && f.where.includes('.tab-link')));
    await page.screenshot({ path: resolve(output, `${view}-${theme}-${width}.png`), fullPage: true });
    results.push({ view, theme, width, issues, info: raw.filter(f => f.level === 'info') });
    await context.close();
  }
} finally { await browser.close(); }
await writeFile(resolve(output, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
console.log(JSON.stringify({ layouts: results.length, errors, issues: results.flatMap(r => r.issues.map(issue => ({ view: r.view, theme: r.theme, width: r.width, issue }))) }));
if (errors.length || results.some(r => r.issues.length)) process.exitCode = 1;
