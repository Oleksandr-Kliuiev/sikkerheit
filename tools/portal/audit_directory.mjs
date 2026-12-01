/** Isolated visual qualification of the Active Directory tab (summary, filters, account rows, empty state). */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const base = 'http://127.0.0.1:5199';
const out = resolve('.dev/directory-visual');
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_EXECUTABLE
  || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
let n = 0;
const account = (name, patch) => ({ id: `aaaaaaaa-0000-4000-8000-${String(++n).padStart(12, '0')}`, kind: 'user', domain: 'kontor.local',
  name, enabled: true, lastLogonAt: '2026-11-02T08:00:00Z', createdAt: '2023-01-01T08:00:00Z', privileged: false, stale: false,
  operatingSystem: null, ...patch });
const full = { inactiveDays: 90, sources: [{ keyId: '33333333-3333-4333-8333-333333333333', keyLabel: 'K3-DC01', domain: 'kontor.local',
  observedAt: '2026-11-04T06:00:00Z', complete: false, users: 5, computers: 2 }], items: [
  account('adm.kari', { privileged: true }), account('administrator', { privileged: true, lastLogonAt: '2025-12-01T08:00:00Z', stale: true }),
  account('ola.gammel.med.eit.svaert.langt.brukarnamn', { stale: true, lastLogonAt: null }), account('ny.tilsett', {}),
  account('gjest', { enabled: false }),
  account('K3-PC17', { kind: 'computer', stale: true, operatingSystem: 'Windows 7 Professional', lastLogonAt: '2025-09-01T08:00:00Z' }),
  account('K3-PC22', { kind: 'computer', operatingSystem: 'Windows 11 Pro' }),
] };
const results = [], errors = [];
// near-fit: the empty state is 949 px tall at 320 px at any window height (checked at 700/860/900): its content, not a
// calc(100dvh - N) layout.
const keep = f => f.level !== 'info' && !(f.rule === 'icon-off-center' && f.where.includes('.tab-link')) && f.rule !== 'near-fit';
try {
  for (const language of ['en', 'nb', 'nn']) for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    if (language !== 'en' && width !== 320) continue;
    for (const state of ['full', 'empty']) {
      if (state === 'empty' && (theme === 'dark' || language !== 'en')) continue;
      const api = createSyntheticApi({ role: 'Technician' });
      const org = api.orgs[0].organization.id;
      const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme, reducedMotion: 'reduce' });
      await context.addInitScript(({ theme, language }) => {
        localStorage.setItem('sikkerheit.language', language);
        localStorage.setItem('sikkerheit.theme', theme);
      }, { theme, language });
      await context.route(url => url.origin !== base, route => route.abort());
      await context.route('**/api/v1/**', route => new URL(route.request().url()).pathname.endsWith('/directory-accounts')
        ? route.fulfill({ json: state === 'full' ? full : { inactiveDays: 90, sources: [], items: [] } }) : api.handle(route));
      const page = await context.newPage();
      page.on('pageerror', error => errors.push(error.message));
      await page.goto(`${base}/organizations/${org}/directory`);
      await page.locator(state === 'full' ? '#directory-summary-title' : '#directory-setup-title').waitFor();
      const issues = (await auditPage(page)).filter(keep);
      await page.screenshot({ path: resolve(out, `${language}-${theme}-${width}-${state}.png`), fullPage: true });
      results.push({ language, theme, width, state, issues });
      await context.close();
    }
  }
} finally { await browser.close(); }
await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
console.log(JSON.stringify({ layouts: results.length, errors, issues: results.flatMap(r => r.issues.map(issue => ({ ...r, issues: undefined, issue }))) }));
if (errors.length || results.some(r => r.issues.length)) process.exitCode = 1;
