/** Local-only synthetic visual qualification. Requires existing Playwright and ui-layout-audit, no browser installation. */
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const root = resolve(import.meta.dirname, '../..');
const out = resolve(root, process.env.UI_AUDIT_OUT || '.dev/collection-quality-ui');
const base = process.env.UI_AUDIT_BASE || 'http://127.0.0.1:5186';
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)) throw new Error('Only a local portal may be audited');
await mkdir(out, { recursive: true });
const configuration = JSON.parse(await readFile(resolve(root, 'src/Portal/src/lib/policy-defaults.g.json'), 'utf8'));
const now = '2026-10-23T10:00:00Z'; const org = '11111111-1111-4111-8111-111111111111';
const organization = { id: org, name: 'Fjord AS', timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', createdAt: now };
const counts = { critical: 0, warning: 2, unknown: 4, pass: 12, informational: 6, notApplicable: 0, inactive: 0 };
const quality = { asOf: now, policyVersion: 1,
  checks: Object.keys(configuration.checks).map(checkId => ({ checkId, subjects: 10, collected: 7, missing: 2, unavailable: 1,
    stale: 4, lastObservedAt: now, reasons: [{ reasonCode: 'permission_denied', count: 1 }, { reasonCode: 'missing_observation', count: 2 }] })),
  devices: [{ deviceId: '22222222-2222-4222-8222-222222222222', displayName: 'LAB — shared workstation with a long device name',
    platform: 'windows', agentVersion: '0.3.3', configSchemaVersion: 1, lastSeenAt: now, capabilitiesObservedAt: null,
    capabilitiesDeclared: false, unsupportedCheckIds: ['WIN-012', 'WIN-017', 'WIN-021', 'WIN-024'] }],
  qualification: Object.keys(configuration.checks).map(checkId => ({ checkId, source: 'agent', positiveNativeCase: 'not_recorded',
    negativeNativeCase: 'not_recorded', missingNativeCase: 'recorded', contexts: [{ environment: 'macOS 26.6.2 / arm64',
      executionContext: 'root; console reads UID 501', evidence: 'synthetic-qualification-example' }] })),
};
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: true });
const results = [];
try {
  for (const language of ['nb', 'nn', 'en']) for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    const text = JSON.parse(await readFile(resolve(root, `src/Portal/src/i18n/${language}.json`), 'utf8'));
    const context = await browser.newContext({ viewport: { width, height: 1000 }, colorScheme: theme });
    await context.addInitScript(language => localStorage.setItem('sikkerheit.language', language), language);
    await context.route('**/api/v1/**', async route => {
      const path = new URL(route.request().url()).pathname;
      let body = {};
      if (path.endsWith('/me')) body = { entraUserId: org, displayName: 'Laboratory admin', roles: ['Admin'], csrfToken: 'synthetic' };
      else if (path.endsWith('/collection-quality')) body = quality;
      else if (path.endsWith('/policy-impact')) body = { policyVersion: 1, ruleVersion: '1.0.3', evaluatedAt: now, subjects: 10,
        pairs: 24, stalePairs: 4, before: counts, after: { ...counts, critical: 3, pass: 9 },
        transitions: [{ checkId: 'WIN-001', before: 'pass', after: 'critical', count: 3 }] };
      else if (path.endsWith('/policy-revisions')) body = { items: [{ version: 1, configuration, effectiveFrom: now }], nextCursor: null };
      else if (path.endsWith('/m365-connection')) body = { status: 'not_connected', entraP1: null, capabilities: [] };
      else if (path.endsWith('/collection-runs')) body = { items: [], nextCursor: null };
      else if (path === `/api/v1/organizations/${org}`) body = organization;
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
    });
    await context.route(url => url.origin !== base, route => route.abort());
    const page = await context.newPage(); const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    async function capture(name) {
      const findings = await auditPage(page);
      results.push({ name, language, theme, width, findings, errors: [...errors] });
      await page.screenshot({ path: resolve(out, `${name}-${language}-${width}-${theme}.png`), fullPage: true });
      await page.screenshot({ path: resolve(out, `${name}-${language}-${width}-${theme}-viewport.png`) });
      await writeFile(resolve(out, 'audit.json'), JSON.stringify(results, null, 2));
    }
    await page.goto(`${base}/organizations/${org}/quality`);
    await page.locator('.quality-row summary').first().click();
    await page.getByRole('heading', { name: text['quality.qualification'], exact: true }).waitFor();
    await capture('quality');
    await page.goto(`${base}/organizations/${org}/policy`);
    await page.getByLabel(text['policy.param.scanIntervalHours']).fill('48');
    await page.getByRole('button', { name: text['policy.save'], exact: true }).click();
    await page.getByRole('heading', { name: text['impact.title'], exact: true }).waitFor();
    await page.locator('.quality-stat strong').first().waitFor();
    await capture('policy-impact');
    await context.close();
  }
} finally { await browser.close(); }
const findings = results.flatMap(row => row.findings); const errors = results.flatMap(row => row.errors);
console.log(JSON.stringify({ variants: results.length, findings, errors }));
if (findings.some(f => f.severity === 'error') || errors.length) process.exitCode = 1;
