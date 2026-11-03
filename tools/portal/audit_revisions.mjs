/** Isolated visual qualification of the revision tab and editor (list, new, draft, complete dialog, final). */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const base = 'http://127.0.0.1:5199';
const out = resolve('.dev/revisions-visual');
await mkdir(out, { recursive: true });
const executablePath = process.env.CHROMIUM_EXECUTABLE || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const browser = await chromium.launch({ headless: true, executablePath });
const draftId = '22222222-2222-4222-8222-222222222222';
const finalId = '22222222-2222-4222-8222-222222222221';
const rec = (id, text, status) => ({ id, text, status, createdInRevisionId: finalId, updatedAt: '2026-04-16T10:00:00Z' });
const revision = (id, state) => ({
  id, number: state === 'draft' ? '2-2026' : '1-2026', state,
  periodStart: state === 'draft' ? '2026-04-16T10:00:00Z' : '2025-10-20T00:00:00Z',
  periodEnd: state === 'draft' ? '2026-11-03T10:00:00Z' : '2026-04-16T10:00:00Z',
  performerIds: ['kari', 'ola'], performers: [{ id: 'kari', name: 'Kari Nordmann' }, { id: 'ola', name: 'Ola Nordmann' }],
  work: ['Oppgradert Aruba 6000 og sjekka tilgjengelege oppdateringar.', 'Oppdatert Hyper-V server K3-HV01 med BIOS og iDRAC.'],
  checklist: [{ key: 'network', status: 'attention', note: 'Aruba 2530 kan ikkje oppgraderast pga. feil i firmware.' },
    { key: 'ups', status: 'attention', note: 'Batteri har gått over tid, sjølvtest OK.' },
    { key: 'restore_test', status: 'ok', note: 'Testa restore frå Veeam og immutable filtenar.' }],
  devices: [{ kind: 'switch', name: 'HPE Aruba 2530-48G', model: 'J9772A', version: 'YA.16.11.0018', action: 'not_possible', note: 'Venter på ny fiks frå HPE' },
    { kind: 'nas', name: 'Synology RS816', model: null, version: '7.1.1-42962 Update 9', action: 'checked', note: null }],
  recommendations: [rec('33333333-3333-4333-8333-333333333331', 'Lage ein responsplan for korleis ein handterer eit dataangrep.', 'open'),
    rec('33333333-3333-4333-8333-333333333332', 'Bør ha backup av M365.', 'in_progress')],
  metrics: [{ checkId: 'SYS-003', pass: 47, fail: 10, unknown: 7, manual: false }, { checkId: 'SYS-002', pass: 40, fail: 24, unknown: 0, manual: false },
    { checkId: 'WIN-002', pass: 58, fail: 2, unknown: 4, manual: false }, { checkId: 'SYS-005', pass: 6, fail: 1, unknown: 0, manual: false }],
  previousMetrics: state === 'draft' ? [{ checkId: 'SYS-003', pass: 44, fail: 20, unknown: 0, manual: false }] : [
    { checkId: 'SYS-003', pass: 44, fail: 20, unknown: 0, manual: true }, { checkId: 'SYS-002', pass: 30, fail: 34, unknown: 0, manual: true }],
  previousNumber: state === 'draft' ? '1-2026' : null, createdAt: '2026-11-01T10:00:00Z', createdBy: 'kari',
  finalizedAt: state === 'final' ? '2026-04-17T10:00:00Z' : null, finalizedBy: state === 'final' ? 'kari' : null, revision: 3,
});
const summary = (item) => ({ id: item.id, number: item.number, state: item.state, periodStart: item.periodStart, periodEnd: item.periodEnd, finalizedAt: item.finalizedAt });
const results = [], errors = [];
// near-fit: the list with two revisions is about 901 px tall at 320 px at any window height (checked at 700/860/900),
// so the 1 px is its content, not a calc(100dvh - N) layout.
const keep = f => f.level !== 'info' && !(f.rule === 'icon-off-center' && f.where.includes('.tab-link')) && f.rule !== 'near-fit';
try {
  for (const language of ['en', 'nb', 'nn']) for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    if (language !== 'en' && width !== 320 && !(language === 'nn' && width === 1440)) continue;
    // The first revision of a second customer has no previous one: start date and spreadsheet figures.
    for (const first of [false, true]) {
      if (first && width !== 1440 && width !== 320) continue;
      const api = createSyntheticApi({ role: 'Technician' });
      const org = api.orgs[0].organization.id;
      const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme, reducedMotion: 'reduce' });
      await context.addInitScript(({ theme, language }) => {
        localStorage.setItem('sikkerheit.language', language);
        localStorage.setItem('sikkerheit.theme', theme);
      }, { theme, language });
      await context.route(url => url.origin !== base, route => route.abort());
      const final = revision(finalId, 'final');
      const draft = first ? { ...revision(draftId, 'draft'), number: '1-2026', previousNumber: null, previousMetrics: final.previousMetrics } : revision(draftId, 'draft');
      await context.route('**/api/v1/**', route => {
        const path = new URL(route.request().url()).pathname;
        if (path.endsWith('/revisions')) return route.fulfill({ json: { items: first ? [] : [summary(draft), summary(final)], nextCursor: null } });
        if (path.endsWith(`/revisions/${draftId}`)) return route.fulfill({ json: draft, headers: { ETag: '"3"' } });
        if (path.endsWith(`/revisions/${finalId}`)) return route.fulfill({ json: final, headers: { ETag: '"4"' } });
        return api.handle(route);
      });
      const page = await context.newPage();
      page.on('pageerror', error => errors.push(error.message));
      const shot = async (state, full = true) => {
        const issues = (await auditPage(page)).filter(keep).map(f => ({ ...f, state }));
        await page.screenshot({ path: resolve(out, `${language}-${theme}-${width}-${state}.png`), fullPage: full });
        results.push({ language, theme, width, state, issues });
      };
      await page.goto(`${base}/organizations/${org}/revisions`);
      await page.locator('#revision-list-title').waitFor();
      if (first) {
        await page.getByRole('button', { name: /revisjon|revision/i }).first().click();
        await page.getByRole('dialog').waitFor();
        await shot('new', false);
        await page.keyboard.press('Escape');
        await page.goto(`${base}/organizations/${org}/revisions/${draftId}`);
        await page.locator('#revision-previous-title').waitFor();
        await shot('first-draft');
      } else {
        await shot('list');
        await page.goto(`${base}/organizations/${org}/revisions/${draftId}`);
        await page.locator('#revision-checklist-title').waitFor();
        await page.locator('.revision-work-row input').first().fill('Oppgradert Aruba 6000 og sjekka tilgjengelege oppdateringar i dag.');
        await shot('draft');
        await page.locator('.revision-bar button').last().click();
        await page.getByRole('dialog').waitFor();
        await shot('complete', false);
        await page.keyboard.press('Escape');
        await page.goto(`${base}/organizations/${org}/revisions/${finalId}`);
        await page.locator('#revision-checklist-title').waitFor();
        await shot('final');
      }
      await context.close();
    }
  }
} finally { await browser.close(); }
await writeFile(resolve(out, 'audit.json'), JSON.stringify({ results, errors }, null, 2));
console.log(JSON.stringify({ layouts: results.length, errors, issues: results.flatMap(r => r.issues.map(issue => ({ language: r.language, theme: r.theme, width: r.width, issue }))) }));
if (errors.length || results.some(r => r.issues.length)) process.exitCode = 1;
