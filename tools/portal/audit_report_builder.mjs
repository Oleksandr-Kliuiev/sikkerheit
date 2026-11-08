/** Local walk through the report builder and the pages around it: new monthly report, draft in a frame, blocks, template switch with undo, comment, save as
 * template, create, new version, the weekly template of a customer and the template admin page. Then the layout audit of those pages at four widths in both themes.
 * Synthetic API only; no Azure, Graph or Atera traffic.
 * Portal: npm run dev -- --host 127.0.0.1 --port <port> (in src/Portal).
 * PLAYWRIGHT_MODULE=/absolute/path/to/playwright UI_AUDIT_MODULE=/absolute/path/to/audit.mjs UI_AUDIT_BASE=http://127.0.0.1:<port> node tools/portal/audit_report_builder.mjs
 */
import { createRequire } from 'node:module';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';

const require = createRequire(import.meta.url);
const playwright = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const root = resolve(import.meta.dirname, '../..');
const out = resolve(root, process.env.UI_AUDIT_OUT || '.dev/portal-report-builder');
const base = process.env.UI_AUDIT_BASE || 'http://127.0.0.1:5173';
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)) throw new Error('Only a local portal may be audited');
await mkdir(out, { recursive: true });

const dictionary = JSON.parse(await readFile(resolve(root, 'src/Portal/src/i18n/nb.json'), 'utf8'));
const keys = new Set(Object.keys(dictionary));
const rawBlocks = /\b(wsummary|wnew|wfixed|wopen|wunknown|wdecisions|glance|asks|appendix)\b/;
function unreadable(text) {
  const found = [];
  for (const token of text.match(/\b[a-z][a-zA-Z0-9]*(?:\.[a-zA-Z0-9_-]+)+\b/g) ?? []) if (keys.has(token)) found.push(`key ${token}`);
  for (const token of text.match(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi) ?? []) found.push(`id ${token}`);
  for (const token of text.match(/\[object Object\]|\bundefined\b|\bNaN\b/g) ?? []) found.push(`value ${token}`);
  const block = rawBlocks.exec(text);
  if (block) found.push(`block ${block[1]}`);
  return found;
}

const browser = await playwright.chromium.launch(process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {});
const checks = [];
const audits = [];
const runtimeErrors = [];
const check = (name, ok, detail = '') => checks.push({ name, ok: Boolean(ok), detail });

async function open(options, role = 'Admin', refusals = false, language = 'nb') {
  const api = createSyntheticApi({ role, reportAutomation: { processingEnabled: true, scheduledReportsEnabled: true } });
  const context = await browser.newContext(options);
  await context.addInitScript((chosen) => {
    try {
      localStorage.setItem('sikkerheit.language', chosen);
    } catch {
      // A frame without access to storage (a draft the browser refused to show).
    }
  }, language);
  await context.route('**/api/v1/**', (route) => api.handle(route));
  await context.route((url) => url.origin !== base, (route) => route.abort());
  const page = await context.newPage();
  page.on('pageerror', (error) => runtimeErrors.push(error.message));
  page.on('console', (message) => {
    if (message.type() !== 'error' || message.text().includes('status of 401')) return;
    // The browser reports a refused frame in the console; here the refusal is the point.
    if (refusals && /status of 410|X-Frame-Options/.test(message.text())) return;
    runtimeErrors.push(message.text().slice(0, 200));
  });
  return { api, context, page, org: api.orgs[0].organization.id };
}

/** Waits until the frame on screen shows a draft, and no next page is loading behind it. */
async function draftReady(page) {
  await page.waitForFunction(() => {
    const frames = [...document.querySelectorAll('iframe.builder-frame')];
    return frames.length === 1 && !frames[0].classList.contains('builder-frame-next') && frames[0].contentDocument?.querySelector('h1');
  });
}
const draftText = (page) => page.locator('iframe.builder-frame').evaluate((frame) => frame.contentDocument.body.innerText);

async function walk() {
  const { context, page, org } = await open({ viewport: { width: 1440, height: 900 } });
  await page.goto(`${base}/organizations/${org}/reports`, { waitUntil: 'networkidle' });
  check('the customer\'s reports list the current version first', await page.locator('tbody tr').first().getByText('Versjon 2').count() === 1);
  check('a replaced version says so and can still be downloaded', await page.locator('tbody tr').nth(1).getByText('Erstattet', { exact: true }).count() === 1
    && await page.locator('tbody tr').nth(1).getByRole('button', { name: 'Last ned' }).count() === 1);
  await page.getByRole('link', { name: 'Ny månedsrapport' }).click();
  await page.getByRole('heading', { level: 1, name: 'Ny månedsrapport' }).waitFor();
  await draftReady(page);
  check('the builder shows the draft in a frame with a title', Boolean(await page.locator('iframe.builder-frame').getAttribute('title')));
  check('the draft comes from the service and says so', (await draftText(page)).includes('Utkast') && await page.getByText('Utkast fra levende data').first().isVisible());
  check('the bar says the draft is locked when created and that nothing is sent', await page.getByText('Rapporten låses når du lager den. Ingenting blir sendt.').isVisible());
  check('questions that wait for an answer are locked', await page.getByRole('checkbox', { name: 'Trenger svar fra dere' }).isDisabled()
    && await page.getByText('Kan ikke tas ut så lenge det venter spørsmål').isVisible());
  check('counts stand next to the blocks', await page.locator('.builder-block').filter({ hasText: 'Dette ble gjort' }).locator('.builder-count').innerText() !== '');

  // A change refreshes the draft: the old page stays until the new one is there.
  await page.getByRole('checkbox', { name: 'Utvikling over tid' }).check();
  await page.waitForFunction(() => document.querySelector('iframe.builder-frame-next') !== null || document.querySelector('.builder-updating')?.textContent);
  await draftReady(page);
  await page.waitForFunction(() => /Utvikling over tid/.test(document.querySelector('iframe.builder-frame')?.contentDocument?.body.innerText ?? ''));
  check('turning a block on brings it into the draft', (await draftText(page)).includes('Utvikling over tid'));
  check('what is left out is listed above the draft', !(await page.locator('.builder-omitted').innerText()).includes('Utvikling over tid'));

  // An option and an order change go into the draft.
  await page.getByRole('button', { name: '8 uker' }).click();
  await page.waitForFunction(() => /\(8\)/.test(document.querySelector('iframe.builder-frame')?.contentDocument?.body.innerText ?? ''));
  check('an option reaches the draft', (await draftText(page)).includes('(8)'));
  await page.getByRole('button', { name: 'Flytt Dette ble gjort ned' }).click();
  check('the arrow keeps focus after the block has moved', await page.evaluate(() => document.activeElement?.getAttribute('aria-label')) === 'Flytt Dette ble gjort ned');

  // The reader keeps his place in the draft while it refreshes.
  await page.locator('iframe.builder-frame').evaluate((frame) => frame.contentWindow.scrollTo(0, 500));
  await page.getByRole('checkbox', { name: 'Slik leser du rapporten' }).uncheck();
  await page.waitForFunction(() => !/Slik leser du rapporten/.test(document.querySelector('iframe.builder-frame:not(.builder-frame-next)')?.contentDocument?.body.innerText ?? 'Slik leser du rapporten'));
  check('a refreshed draft keeps the place the reader had in it', await page.locator('iframe.builder-frame').evaluate((frame) => frame.contentWindow.scrollY) > 300);
  await page.getByRole('checkbox', { name: 'Slik leser du rapporten' }).check();
  await page.waitForFunction(() => /Slik leser du rapporten/.test(document.querySelector('iframe.builder-frame:not(.builder-frame-next)')?.contentDocument?.body.innerText ?? ''));
  await draftReady(page);

  // Template switch with undo; the comment stays.
  await page.getByLabel('Tekst til kunden').fill('Vi fikk rettet det viktigste denne måneden.');
  await page.getByRole('combobox', { name: 'Mal', exact: true }).selectOption({ label: 'Kort ledelsesrapport' });
  await page.getByText(/Malen «Kort ledelsesrapport» er valgt/).waitFor();
  check('switching template keeps the comment', await page.getByLabel('Tekst til kunden').inputValue() === 'Vi fikk rettet det viktigste denne måneden.');
  check('the template replaced the choices', !(await page.getByRole('checkbox', { name: 'Teknisk vedlegg' }).isChecked()));
  await page.screenshot({ path: resolve(out, 'walk-template-switched.png') });
  // The notice with «Angre» stands above the bar: its buttons can still be pressed.
  await page.waitForTimeout(400);
  check('the notice does not cover the buttons of the bar', await page.evaluate(() => [...document.querySelectorAll('.builder-bar button')].every((button) => {
    const box = button.getBoundingClientRect();
    const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    return button === hit || button.contains(hit);
  })));
  await page.getByRole('button', { name: 'Angre' }).click();
  check('«Angre» brings the choices back', await page.getByRole('checkbox', { name: 'Teknisk vedlegg' }).isChecked()
    && await page.getByRole('combobox', { name: 'Mal', exact: true }).evaluate((select) => select.selectedOptions[0].textContent) === 'Månedsrapport');
  await page.waitForFunction(() => /Vi fikk rettet/.test(document.querySelector('iframe.builder-frame')?.contentDocument?.body.innerText ?? ''));
  await draftReady(page);
  check('the comment is in the draft', (await draftText(page)).includes('Vi fikk rettet det viktigste'));

  // Keyboard: a block by the space bar; the frame can be reached.
  await page.getByRole('checkbox', { name: 'Daglig status' }).focus();
  await page.keyboard.press('Space');
  check('a block can be switched from the keyboard', await page.getByRole('checkbox', { name: 'Daglig status' }).isChecked());
  check('the block list is keyboard operable, the draft can be focused', await page.locator('iframe.builder-frame').evaluate((frame) => frame.tabIndex !== -1));
  await page.getByRole('checkbox', { name: 'Daglig status' }).uncheck();
  await page.waitForFunction(() => !document.querySelector('iframe.builder-frame-next'));
  await draftReady(page);

  // Save as template.
  await page.getByRole('button', { name: 'Lagre som mal …' }).click();
  const save = page.getByRole('dialog', { name: 'Lagre som mal' });
  audits.push({ path: 'builder (save as template)', width: 1440, theme: 'light', findings: await auditPage(page) });
  await page.screenshot({ path: resolve(out, 'walk-save-template.png') });
  check('the save dialog proposes a copy name', await save.getByLabel('Navn på malen').inputValue() === 'Månedsrapport – kopi');
  await save.getByLabel('Navn på malen').fill('Min kundemal');
  await save.getByRole('button', { name: 'Lagre malen' }).click();
  await page.getByText(/Malen «Min kundemal» er lagret/).waitFor();
  check('the saved template is selected', await page.getByRole('combobox', { name: 'Mal', exact: true }).evaluate((select) => select.selectedOptions[0].textContent) === 'Min kundemal');

  // Create.
  await page.getByRole('button', { name: 'Lag rapport' }).click();
  const confirm = page.getByRole('dialog', { name: 'Lage rapporten?' });
  await confirm.waitFor();
  check('the confirmation says that nothing is sent', await confirm.getByText('Sendes ikke. Last ned under Rapporter hos kunden.').isVisible());
  await page.screenshot({ path: resolve(out, 'walk-confirm.png') });
  audits.push({ path: 'builder (confirm)', width: 1440, theme: 'light', findings: await auditPage(page) });
  await confirm.getByRole('button', { name: 'Lag rapport' }).click();
  await page.getByRole('heading', { level: 2, name: 'Rapporter' }).waitFor();
  check('after creating the page is the customer\'s reports with a notice', await page.getByText(/Rapporten for .* lages nå/).first().isVisible() && page.url().endsWith('/reports'));
  await page.screenshot({ path: resolve(out, 'walk-created.png') });

  // A new version starts from what the report held.
  await page.locator('tbody tr').first().getByRole('link', { name: /Lag ny versjon/ }).waitFor({ timeout: 10_000 });
  await page.locator('tbody tr').first().getByRole('link', { name: /Lag ny versjon/ }).click();
  await page.getByRole('heading', { level: 1, name: 'Ny versjon av månedsrapporten' }).waitFor();
  await draftReady(page);
  check('a new version starts from the comment of the report', await page.getByLabel('Tekst til kunden').inputValue() === 'Vi fikk rettet det viktigste denne måneden.');
  check('a new version states which version it replaces', await page.getByText(/Det finnes allerede versjon 1/).isVisible());
  await page.screenshot({ path: resolve(out, 'walk-new-version.png') });
  const visible = await page.evaluate(() => document.body.innerText);
  check('the builder shows no raw ids or keys', unreadable(visible).length === 0, unreadable(visible).join(', '));
  await page.getByRole('button', { name: 'Lag rapport' }).click();
  await page.getByRole('dialog', { name: 'Lage rapporten?' }).getByRole('button', { name: 'Lag rapport' }).click();
  await page.getByRole('heading', { level: 2, name: 'Rapporter' }).waitFor();
  await page.waitForFunction(() => document.querySelector('tbody tr')?.innerText.includes('Versjon 2'), undefined, { timeout: 10_000 });
  check('the new version is listed first', (await page.locator('tbody tr').first().innerText()).includes('Versjon 2'));

  // The weekly page has its way into the builder.
  await page.goto(`${base}/reports`, { waitUntil: 'networkidle' });
  const firstReady = page.locator('.rep-rows button.rep-row').filter({ hasText: 'Klar' }).first();
  await firstReady.click();
  check('a ready weekly report offers a new version', await page.getByRole('link', { name: 'Lag ny versjon' }).first().isVisible());
  await page.locator('.rep-rows button.rep-row').filter({ hasText: 'Mangler' }).first().click();
  check('a missing weekly report can start from the builder', await page.getByRole('link', { name: 'Velg innhold' }).first().isVisible());
  await page.getByRole('link', { name: 'Velg innhold' }).first().click();
  await page.getByRole('heading', { level: 1, name: 'Ny ukerapport' }).waitFor();
  await draftReady(page);
  check('the weekly builder names the block with the glossary word', await page.getByRole('checkbox', { name: 'Verifisert løst' }).isVisible() && await page.getByText('ny innsamling').first().isVisible());

  // The weekly template of a customer.
  await page.goto(`${base}/organizations/${org}/settings`, { waitUntil: 'networkidle' });
  await page.getByLabel('Mal for ukerapporten').selectOption({ label: 'Kort uke for små kunder' });
  await page.locator('section', { has: page.getByLabel('Mal for ukerapporten') }).getByRole('button', { name: 'Lagre' }).click();
  await page.locator('section', { has: page.getByLabel('Mal for ukerapporten') }).getByText('Endringene er lagret.').waitFor();
  check('the customer\'s weekly template can be chosen', true);

  // Template admin.
  await page.keyboard.press('Control+k');
  await page.locator('dialog.palette[open]').waitFor();
  await page.locator('dialog.palette[open] input').fill('Rapportmaler');
  check('the command palette finds the report templates', await page.getByRole('option', { name: /Rapportmaler/ }).count() === 1);
  await page.keyboard.press('Enter');
  await page.getByRole('heading', { level: 1, name: 'Rapportmaler' }).waitFor();
  check('the admin menu links to the report templates', await page.locator('.rail-link', { hasText: 'Rapportmaler' }).count() === 1);
  await page.screenshot({ path: resolve(out, 'walk-templates.png'), fullPage: true });
  await page.getByRole('button', { name: 'Endre navn: Til styret' }).click();
  await page.getByRole('dialog', { name: 'Endre navn på malen' }).getByLabel('Navn på malen').fill('Til styremøtet');
  await page.getByRole('dialog', { name: 'Endre navn på malen' }).getByRole('button', { name: 'Lagre' }).click();
  await page.getByRole('heading', { level: 3, name: 'Til styremøtet' }).waitFor();
  check('a template can be renamed', true);
  await page.getByRole('button', { name: 'Arkiver: Til styremøtet' }).click();
  const archive = page.getByRole('dialog', { name: 'Arkivere «Til styremøtet»?' });
  await archive.waitFor();
  await page.screenshot({ path: resolve(out, 'walk-archive.png') });
  await archive.getByRole('button', { name: 'Arkiver' }).click();
  await page.getByRole('heading', { level: 3, name: 'Til styremøtet' }).waitFor({ state: 'detached' });
  check('after archiving focus is on the page heading', await page.evaluate(() => document.activeElement?.tagName) === 'H1');
  await page.getByLabel('Vis arkiverte maler').check();
  await page.getByRole('heading', { level: 3, name: 'Til styremøtet' }).waitFor();
  await page.getByRole('button', { name: 'Hent tilbake: Til styremøtet' }).click();
  await page.getByRole('button', { name: 'Endre navn: Til styremøtet' }).waitFor();
  check('an archived template can be restored', true);
  const words = await page.evaluate(() => document.body.innerText);
  check('the template page shows no raw ids or keys', unreadable(words).length === 0, unreadable(words).join(', '));
  await context.close();
}

/** A refused or run-out link in a real frame: the browser answers with an error page, and the portal has to notice. */
async function refusedFrames() {
  const { context, page, org } = await open({ viewport: { width: 1440, height: 900 } }, 'Admin', true);
  let answers = 0;
  let mode = 'expired';
  await page.route('**/reports/preview', async (route) => {
    if (route.request().method() !== 'POST') return route.fallback();
    answers += 1;
    if (answers !== 1) return route.fallback();
    // A link that cannot be read: the service answers it with a problem document that may not be framed.
    return route.fulfill({ json: { href: `/api/v1/organizations/${org}/reports/preview?token=gone`,
      expiresAt: mode === 'expired' ? new Date(Date.now() - 1000).toISOString() : new Date(Date.now() + 30 * 60_000).toISOString(), blocks: [] } });
  });
  await page.goto(`${base}/organizations/${org}/reports/new?kind=monthly`, { waitUntil: 'networkidle' });
  await draftReady(page);
  check('a link that has run out is replaced by a new draft without an error', answers === 2 && await page.locator('.builder-preview [role="alert"]').count() === 0, `answers ${answers}`);
  mode = 'refused';
  answers = 0;
  await page.reload({ waitUntil: 'networkidle' });
  await page.locator('.builder-preview [role="alert"]').waitFor();
  check('a draft the service refuses is shown as an error and blocks the report', await page.getByRole('button', { name: 'Lag rapport' }).isDisabled());
  await page.locator('.builder-preview [role="alert"]').getByRole('button', { name: 'Prøv igjen' }).click();
  await draftReady(page);
  check('«Prøv igjen» brings the draft back', await page.locator('.builder-preview [role="alert"]').count() === 0 && await page.getByRole('button', { name: 'Lag rapport' }).isEnabled());
  await context.close();
}

/** The two panes on a phone: content and preview take turns, the bar stays above the tab bar. */
async function phone() {
  const { context, page, org } = await open({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }, 'Technician');
  await page.goto(`${base}/organizations/${org}/reports/new?kind=monthly`, { waitUntil: 'networkidle' });
  await page.getByRole('heading', { level: 1, name: 'Ny månedsrapport' }).waitFor();
  check('on a phone the content comes first and the draft is not loaded yet', await page.locator('.builder-config').isVisible() && await page.locator('iframe').count() === 0);
  const bar = await page.locator('.builder-bar').boundingBox();
  const tabs = await page.locator('.tabbar').boundingBox();
  check('the action bar stands above the tab bar', bar.y + bar.height <= tabs.y + 1, JSON.stringify({ bar, tabs }));
  check('no «Lagre som mal» for a technician', await page.getByRole('button', { name: 'Lagre som mal …' }).count() === 0);
  await page.getByRole('button', { name: 'Forhåndsvisning' }).tap();
  await draftReady(page);
  check('the preview pane shows the draft', await page.locator('iframe.builder-frame').isVisible() && !(await page.locator('.builder-config').isVisible()));
  await page.screenshot({ path: resolve(out, 'phone-preview.png') });
  await page.getByRole('button', { name: 'Innhold' }).tap();
  await page.getByRole('checkbox', { name: 'Utvikling over tid' }).check();
  await page.waitForTimeout(900);
  await page.getByRole('button', { name: 'Forhåndsvisning' }).tap();
  await page.waitForFunction(() => /Utvikling over tid/.test(document.querySelector('iframe.builder-frame')?.contentDocument?.body.innerText ?? ''));
  check('a change made in the content pane is in the draft when the preview opens', true);
  await context.close();
}

async function layout() {
  const paths = (org) => [
    ['builder', `/organizations/${org}/reports/new?kind=monthly`],
    ['weekly-builder', `/organizations/${org}/reports/new?kind=weekly`],
    ['reports-tab', `/organizations/${org}/reports`],
    ['settings', `/organizations/${org}/settings`],
    ['report-templates', '/report-templates'],
    ['weekly-page', '/reports'],
  ];
  for (const theme of ['light', 'dark']) {
    for (const width of [1440, 768, 390, 320]) {
      const small = width < 600;
      const { context, page, org } = await open({ viewport: { width, height: small ? 844 : 900 }, colorScheme: theme, ...(small ? { isMobile: true, hasTouch: true } : {}) });
      for (const [name, path] of paths(org)) {
        await page.goto(`${base}${path}`, { waitUntil: 'networkidle' });
        await page.waitForTimeout(500);
        if (name.includes('builder') && width >= 1000) await draftReady(page);
        // Before the audit, which focuses fields and scrolls the page.
        await page.screenshot({ path: resolve(out, `${name}-${width}-${theme}.png`), fullPage: !name.includes('builder') || width < 1000 });
        audits.push({ path: name, width, theme, findings: await auditPage(page) });
        if (name.includes('builder') && width < 1000) {
          await page.getByRole('button', { name: 'Forhåndsvisning' }).click();
          await draftReady(page);
          await page.waitForTimeout(200);
          audits.push({ path: `${name} (preview pane)`, width, theme, findings: await auditPage(page) });
          await page.screenshot({ path: resolve(out, `${name}-preview-${width}-${theme}.png`) });
        }
        if (name === 'builder') {
          if (width < 1000) await page.getByRole('button', { name: 'Innhold' }).click();
          await draftReady(page).catch(() => undefined);
          await page.locator('.builder-bar').getByRole('button', { name: 'Lag rapport' }).click();
          await page.getByRole('dialog', { name: 'Lage rapporten?' }).waitFor();
          await page.waitForTimeout(200);
          audits.push({ path: 'builder (confirm)', width, theme, findings: await auditPage(page) });
          if (width === 390) await page.screenshot({ path: resolve(out, `confirm-${width}-${theme}.png`) });
          await page.keyboard.press('Escape');
        }
      }
      await context.close();
    }
  }
}

/** Nynorsk and English have longer words: the same pages at the widest and the narrowest width. */
async function languages() {
  for (const language of ['nn', 'en']) {
    for (const width of [1440, 320]) {
      const small = width < 600;
      const { context, page, org } = await open({ viewport: { width, height: small ? 844 : 900 }, ...(small ? { isMobile: true, hasTouch: true } : {}) }, 'Admin', false, language);
      for (const [name, path] of [['builder', `/organizations/${org}/reports/new?kind=monthly`], ['reports-tab', `/organizations/${org}/reports`], ['report-templates', '/report-templates']]) {
        await page.goto(`${base}${path}`, { waitUntil: 'networkidle' });
        await page.waitForTimeout(500);
        await page.screenshot({ path: resolve(out, `${name}-${language}-${width}.png`), fullPage: small || name !== 'builder' });
        audits.push({ path: `${name} (${language})`, width, theme: 'light', findings: await auditPage(page) });
      }
      await context.close();
    }
  }
}

await walk();
await refusedFrames();
await phone();
await layout();
await languages();
await browser.close();

const errors = audits.flatMap((a) => a.findings.filter((f) => f.level === 'error').map((f) => ({ ...f, at: `${a.path} ${a.width} ${a.theme}` })));
const warnings = audits.flatMap((a) => a.findings.filter((f) => f.level === 'warn').map((f) => ({ ...f, at: `${a.path} ${a.width} ${a.theme}` })));
await writeFile(resolve(out, 'result.json'), JSON.stringify({ checks, errors, warnings, runtimeErrors }, null, 1));
for (const c of checks) console.log(`${c.ok ? 'PASS' : 'FAIL'} ${c.name}${c.ok ? '' : ` -> ${c.detail}`}`);
for (const e of errors) console.log(`ERROR ${e.at} ${e.rule}: ${e.where} - ${e.detail}`);
for (const w of warnings) console.log(`WARN ${w.at} ${w.rule}: ${w.where} - ${w.detail}`);
for (const r of runtimeErrors) console.log(`RUNTIME ${r}`);
const failed = checks.filter((c) => !c.ok).length;
console.log(`${checks.length - failed}/${checks.length} checks, ${audits.length} layouts, ${errors.length} errors, ${warnings.length} warnings, ${runtimeErrors.length} runtime errors`);
process.exit(failed || errors.length || runtimeErrors.length ? 1 : 0);
