/** Local check of «Oversikt», «Problemkø», «Ukerapporter» and the finding panel with a synthetic API: the verified close
 * with the progress of the run, a notice above the modal panel, focus after a row leaves, theme and motion settings, the
 * weekly chart and its table, the reports of a week, the phone sheet, then the layout audit of ten screens (with the
 * palette, «Lag sak i Atera», sign-in and the consent return page) at four widths in both themes. No Azure, Graph or Atera traffic.
 * Portal: npm run dev -- --host 127.0.0.1 (in src/Portal). UI_AUDIT_BROWSER=webkit or firefox runs the same in that engine.
 * PLAYWRIGHT_MODULE=/absolute/path/to/playwright UI_AUDIT_MODULE=/absolute/path/to/audit.mjs node tools/portal/audit_overview_queue.mjs
 */
import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createSyntheticApi } from './synthetic_queue_api.mjs';

const require = createRequire(import.meta.url);
const playwright = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const engine = process.env.UI_AUDIT_BROWSER || 'chromium';
if (!['chromium', 'webkit', 'firefox'].includes(engine)) throw new Error(`Unknown browser ${engine}`);
const root = resolve(import.meta.dirname, '../..');
const out = resolve(root, process.env.UI_AUDIT_OUT || `.dev/portal-overview-queue/${engine}`);
const base = process.env.UI_AUDIT_BASE || 'http://127.0.0.1:5173';
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)) throw new Error('Only a local portal may be audited');
await mkdir(out, { recursive: true });

const browser = await playwright[engine].launch(engine === 'chromium' && process.env.CHROMIUM_EXECUTABLE
  ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {});
// Firefox has no mobile emulation; the phone checks then run at the phone width only.
const phone = engine === 'firefox' ? {} : { isMobile: true, hasTouch: true };
const checks = [];
const audits = [];
const runtimeErrors = [];
const check = (name, ok, detail = '') => checks.push({ name, ok: Boolean(ok), detail });

async function open(api, options, record = true) {
  const context = await browser.newContext(options);
  await context.addInitScript(() => localStorage.setItem('sikkerheit.language', 'nb'));
  await context.route('**/api/v1/**', (route) => api.handle(route));
  // Only Vite and the synthetic API are used.
  await context.route((url) => url.origin !== base, (route) => route.abort());
  const page = await context.newPage();
  if (record) {
    page.on('pageerror', (error) => runtimeErrors.push(error.message));
    // A 401 is how the portal learns that there is no session (the sign-in screens); anything else counts.
    page.on('console', (message) => {
      if (message.type() === 'error' && !message.text().includes('status of 401')) runtimeErrors.push(message.text().slice(0, 200));
    });
  }
  return { context, page };
}

/** The work of one finding on a desktop, with motion allowed. */
async function flow() {
  const api = createSyntheticApi();
  const { context, page } = await open(api, { viewport: { width: 1440, height: 900 } });
  const focused = () => page.evaluate(() => document.activeElement?.outerHTML.slice(0, 90));
  await page.goto(`${base}/findings`, { waitUntil: 'networkidle' });
  const title = 'Anders Berg mangler registrert MFA-metode';
  await page.getByRole('button', { name: title }).click();
  const drawer = page.locator('dialog[open]');
  await drawer.getByRole('heading', { name: title }).waitFor();
  check('focus starts inside the panel', await page.evaluate(() => document.activeElement?.closest('dialog[open]') !== null));
  check('no assignee, deadline or take controls in the panel', await drawer.locator('select, input[type="datetime-local"]').count() === 0
    && await drawer.getByRole('button', { name: /Ta saken|Start arbeid|Sett tilbake|Lagre oppfølging/ }).count() === 0);

  // «Lag sak i Atera»: the text to paste, the copy feedback, junk refused at the field, a number that becomes the link.
  const create = drawer.getByRole('button', { name: 'Lag sak i Atera' });
  check('«Lag sak i Atera» is the main action', (await create.getAttribute('class')).includes('button-primary'));
  await create.click();
  const ticket = page.getByRole('dialog', { name: 'Lag sak i Atera' });
  await ticket.waitFor();
  const text = ticket.getByRole('textbox', { name: 'Tekst til saken' });
  await page.waitForFunction(() => document.querySelector('.atera-ticket-text')?.value.includes('Ingen godkjent metode'));
  check('focus starts on «Kopier teksten»', await page.evaluate(() => document.activeElement?.textContent === 'Kopier teksten'), await focused());
  const value = await text.inputValue();
  check('the text starts with the customer and the problem, and names the account',
    value.split('\n')[0] === 'Breheim Bygg AS: Anders Berg mangler registrert MFA-metode' && value.includes('Gjelder: Anders Berg'), value.split('\n')[0]);
  check('the text says what is wrong, what to do and how it is confirmed', ['Hva er galt: Ingen godkjent metode', 'Slik retter du det: Rett innstillingen', 'Slik bekreftes rettingen: Problemet lukkes']
    .every((part) => value.includes(part)), value);
  check('the text has no GUID and no check id', !/[0-9a-f]{8}-[0-9a-f]{4}-/i.test(value) && !/\b(M365|WIN|SYS)-\d{3}\b/.test(value), value);
  check('the text is read-only', await text.evaluate((box) => box.readOnly));
  const back = value.trim().split('\n').at(-1).replace('Problemet i Sikkerheit: ', '');
  if (engine === 'chromium') {
    await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: base });
    await ticket.getByRole('button', { name: 'Kopier teksten' }).click();
    await ticket.getByRole('button', { name: 'Kopiert' }).waitFor();
    check('«Kopier teksten» copies the text and says so', await page.evaluate(() => navigator.clipboard.readText()) === value);
    await page.screenshot({ path: resolve(out, 'flow-1-ticket-copied.png') });
  }
  const field = ticket.getByRole('textbox', { name: 'Lenke eller saksnummer fra Atera' });
  await field.fill('https://example.com/ticket/48213');
  await ticket.getByRole('checkbox').check();
  await ticket.getByRole('button', { name: 'Koble saken' }).click();
  await ticket.locator('.atera-link-error').waitFor();
  check('junk is refused at the field, nothing is saved', await field.getAttribute('aria-invalid') === 'true'
    && api.findings.find((finding) => finding.title === title).ateraTicket === null);
  await page.screenshot({ path: resolve(out, 'flow-1-ticket-invalid.png') });
  await field.fill('48213');
  check('the message goes with the first change', await ticket.locator('.atera-link-error').count() === 0);
  await ticket.getByRole('button', { name: 'Koble saken' }).click();
  await page.locator('.toast', { hasText: 'Atera-sak #48213 er koblet.' }).waitFor();
  await drawer.getByRole('link', { name: 'Åpne Atera-sak #48213 i Atera (ny fane)' }).waitFor();
  check('a number becomes the ticket page', api.findings.find((finding) => finding.title === title).ateraTicket.url === 'https://app.atera.com/new/ticket/48213');
  check('the dialog closes, the panel stays', await page.locator('dialog[open]').count() === 1 && await drawer.getByRole('heading', { name: title }).count() === 1);
  check('«Lag sak i Atera» is gone, a new collection is the main action', await drawer.getByRole('button', { name: 'Lag sak i Atera' }).count() === 0
    && (await drawer.getByRole('button', { name: /Be om ny innsamling/ }).getAttribute('class')).includes('button-primary'));
  // Focus goes back one frame after the dialog is gone.
  const focusInPanel = () => page.waitForFunction(() => document.activeElement?.closest('dialog[open]') !== null, null, { timeout: 2000 }).then(() => true, () => false);
  check('focus is back in the panel', await focusInPanel(), await focused());
  check('the panel says the work is followed in Atera', /Arbeidet følges i Atera-sak #48213.*Ansvarlig, frist og status står i Atera/s.test(await drawer.locator('.atera-finding-link').innerText()));
  await page.waitForTimeout(450);
  await page.screenshot({ path: resolve(out, 'flow-1-linked.png') });
  check('the notice is on top of the panel', await page.evaluate(() => {
    const button = document.querySelector('.toast .icon-button');
    const box = button.getBoundingClientRect();
    return document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2)?.closest('button') === button;
  }));

  // Change: the link is offered, the confirmation is asked again. Remove: back to «Lag sak i Atera», then link it again.
  await drawer.getByRole('button', { name: 'Endre eller fjern lenken' }).click();
  const change = page.getByRole('dialog', { name: 'Endre eller fjern lenken til Atera-saken' });
  await change.waitFor();
  check('changing offers the saved link and no steps', await change.getByRole('textbox').inputValue() === 'https://app.atera.com/new/ticket/48213'
    && await change.locator('.atera-steps').count() === 0);
  await change.getByRole('button', { name: 'Fjern lenken' }).click();
  await drawer.getByRole('button', { name: 'Lag sak i Atera' }).waitFor();
  check('removing keeps the panel and offers a new ticket', await page.locator('dialog[open]').count() === 1 && api.findings.find((finding) => finding.title === title).ateraTicket === null);
  check('focus stays in the panel after a removal', await focusInPanel(), await focused());
  await drawer.getByRole('button', { name: 'Lag sak i Atera' }).click();
  await ticket.waitFor();
  await page.keyboard.press('Escape');
  await page.waitForTimeout(100);
  check('Escape closes only the dialog, focus back on its button', await page.locator('dialog[open]').count() === 1
    && await page.evaluate(() => document.activeElement?.textContent === 'Lag sak i Atera'), await focused());

  // A new collection proves the fix; the panel closes the case only on a passing result (cause source_change).
  await drawer.getByRole('button', { name: /Be om ny innsamling/ }).click();
  await drawer.locator('.verify-running').waitFor();
  // The run reads its modules one by one: the trail names the module and counts what is done.
  await drawer.locator('.trail-detail', { hasText: /^Leser .+\s· \d+ av 14 moduler$/ }).waitFor({ timeout: 6000 });
  check('the trail names the module being read', true, await drawer.locator('.trail-detail').textContent());
  check('only the phase is in the live region', (await drawer.locator('.verify-running [role="status"]').textContent()) === 'Innsamlingen: Samler inn.');
  await page.screenshot({ path: resolve(out, 'flow-2-collecting.png') });
  await drawer.locator('.verify-good').waitFor({ timeout: 15000 });
  await page.waitForTimeout(500);
  await page.screenshot({ path: resolve(out, 'flow-3-verified.png') });
  check('verified banner', (await drawer.locator('.verify-good').textContent()).startsWith('Verifisert løst'));
  // «Lukket» on the badge; «Verifisert løst» is said only by the verify card and the history.
  check('badge turns to «Lukket»', (await drawer.locator('.drawer-badges').textContent()).includes('Lukket'));
  check('the drawer says the fix is verified', (await drawer.textContent()).includes('Verifisert løst'));
  check('no empty action bar once closed', await drawer.locator('.dialog-footer').count() === 0);
  check('verified notice', (await page.locator('.toast').textContent()).includes('Verifisert løst'));

  // Escape: the panel plays its exit, the row leaves the open queue and focus goes to the next row.
  const before = await page.locator('tbody tr').count();
  await page.keyboard.press('Escape');
  await page.waitForTimeout(120);
  check('panel plays its exit', await page.evaluate(() => document.querySelector('dialog.dialog-closing') !== null));
  await page.waitForTimeout(250);
  check('row plays out of the queue', await page.locator('tbody tr.row-leaving').count() === 1);
  await page.waitForTimeout(900);
  const after = await page.locator('tbody tr').count();
  check('row removed after the re-read', after === before - 1, `${before} → ${after}`);
  check('focus on the next row', await page.evaluate(() => document.activeElement?.matches('tbody tr .link-button') === true), await focused());
  await page.screenshot({ path: resolve(out, 'flow-4-queue-after.png') });

  // Account menu: theme and motion survive a reload; Escape closes the menu.
  await page.locator('.rail-account').click();
  const menu = page.locator('#account-menu');
  await menu.waitFor();
  await menu.getByRole('button', { name: 'Mørk' }).click();
  await page.waitForTimeout(600);
  await menu.getByRole('button', { name: 'Redusert' }).click();
  const chosen = () => page.evaluate(() => document.documentElement.dataset.theme === 'dark' && document.documentElement.dataset.motion === 'reduced');
  check('dark theme and reduced motion on <html>', await chosen());
  check('dark logo file instead of the light one', await page.locator('.rail .logo-dark').isVisible() && !(await page.locator('.rail .logo-light').isVisible()));
  check('Manrope for text, IBM Plex Mono for identifiers', await page.evaluate(() => {
    const family = (element) => getComputedStyle(element).fontFamily.replace(/["']/g, '');
    const mono = document.querySelector('.mono');
    return document.fonts.check('600 16px Manrope') && document.fonts.check('400 13px "IBM Plex Mono"')
      && family(document.body).startsWith('Manrope') && mono !== null && family(mono).startsWith('IBM Plex Mono');
  }));
  await page.keyboard.press('Escape');
  await page.waitForTimeout(200);
  check('menu closed by Escape', !(await menu.isVisible()));
  await page.reload({ waitUntil: 'networkidle' });
  check('choices survive a reload', await chosen());

  // Overview (reduced motion now): a verified finding leaves «Trenger oppmerksomhet», focus goes to its neighbour.
  await page.goto(`${base}/overview`, { waitUntil: 'networkidle' });
  // A Graph check: a new Microsoft 365 collection can prove the fix (mail checks wait for their hourly assessment).
  const mfa = 'MFA er ikke påkrevd for alle brukere';
  await page.locator('.attention-item', { hasText: mfa }).first().click();
  const panel = page.locator('dialog[open]');
  await panel.getByRole('button', { name: /Be om ny innsamling/ }).click();
  await panel.locator('.verify-good').waitFor({ timeout: 15000 });
  await page.keyboard.press('Escape');
  await page.waitForTimeout(1500);
  check('overview: the finding left the list', await page.locator('.attention-item', { hasText: mfa }).count() === 0);
  check('overview: focus on the neighbour item', await page.evaluate(() => document.activeElement?.matches('.attention-item') === true), await focused());
  await page.screenshot({ path: resolve(out, 'flow-5-overview-dark.png') });
  check('overview: no personal queue and no deadlines', await page.getByRole('link', { name: /^Mine/ }).count() === 0
    && await page.locator('.attention').getByText(/frist/i).count() === 0);

  // The link in a ticket opens the panel over the queue; closing it leaves the queue with a clean address.
  await page.goto(`${base}${new URL(back).pathname}${new URL(back).search}`, { waitUntil: 'networkidle' });
  const linked = page.locator('dialog[open]');
  await linked.getByRole('heading', { name: title }).waitFor();
  check('the link back from a ticket opens the finding', true);
  await page.keyboard.press('Escape');
  await page.waitForFunction(() => !location.search.includes('finding='));
  check('closing the panel cleans the address', await page.locator('tbody tr').count() > 0);

  // A figure opens its queue preset.
  await page.goto(`${base}/overview`, { waitUntil: 'networkidle' });
  await page.getByRole('link', { name: /^Kritiske problemer/ }).click();
  await page.waitForURL('**/findings?view=critical');
  await page.locator('tbody tr').first().waitFor();
  const critical = api.findings.filter((finding) => finding.severity === 'critical' && finding.technicalState === 'open').length;
  const rows = await page.locator('tbody tr').count();
  check('«Kritiske problemer» opens the critical queue', rows === critical, `${rows} of ${critical}`);
  await context.close();
}

/** «Søk eller gå til», the queue order and its «Arbeid» column, a Reader, and the customer cards that open into the customer page. */
async function concept() {
  const api = createSyntheticApi();
  const { context, page } = await open(api, { viewport: { width: 1440, height: 900 } });
  const palette = page.locator('dialog.palette[open]');
  await page.goto(`${base}/overview`, { waitUntil: 'networkidle' });
  await page.keyboard.press('Control+k');
  await palette.waitFor();
  check('Ctrl+K opens the palette with focus in the field', await page.evaluate(() => document.activeElement?.getAttribute('role') === 'combobox'));
  await page.keyboard.type('fjellro');
  await palette.getByRole('option', { name: /Fjellro Hytteutleie/ }).waitFor();
  await page.screenshot({ path: resolve(out, 'palette.png') });
  await page.keyboard.press('Enter');
  await page.locator('.customer-hero h1', { hasText: 'Fjellro Hytteutleie' }).waitFor();
  check('Enter opens the chosen customer', !(await palette.count()));
  await page.keyboard.press('Control+k');
  await palette.waitFor();
  await page.keyboard.type('m365-002');
  await page.keyboard.press('Enter');
  await page.waitForURL('**/findings?check=M365-002');
  await page.locator('tbody tr').first().waitFor();
  const checks = await page.locator('tbody tr .id .mono').allTextContents();
  check('a check opens the queue for that check', checks.length > 0 && checks.every((id) => id === 'M365-002'), checks.join(','));
  await page.keyboard.press('Control+k');
  await palette.waitFor();
  await page.keyboard.press('Escape');
  await page.waitForTimeout(200);
  check('Esc closes the palette', !(await palette.count()));

  // «Nyeste»: the rows move to their places; there is no deadline to sort by any more.
  await page.goto(`${base}/findings`, { waitUntil: 'networkidle' });
  await page.locator('tbody tr').first().waitFor();
  await page.getByRole('button', { name: 'Nyeste', exact: true }).click();
  await page.waitForTimeout(700);
  const order = await page.locator('tbody tr .id .mono').allTextContents();
  check('«Nyeste» puts the newest first', order[0] === 'SYS-009' && order[1] === 'M365-002', order.slice(0, 4).join(','));
  await page.getByRole('button', { name: 'Alvorlighet', exact: true }).click();

  // The work is followed in Atera: nothing in the queue assigns, schedules or selects.
  check('no selection, deadline or personal views in the queue', await page.locator('tbody input, .bulk-bar').count() === 0
    && await page.getByRole('columnheader', { name: 'Frist' }).count() === 0
    && await page.getByRole('button', { name: /^(Frist|Mine oppgaver|Forfalte|Arbeid pågår)$/ }).count() === 0);
  const work = async (id) => (await page.locator('tbody tr', { has: page.locator('.id .mono', { hasText: id }) }).locator('td').nth(-2).innerText()).trim();
  check('«Arbeid»: the ticket when there is one', await work('M365-004') === 'Atera-sak #48213', await work('M365-004'));
  check('«Arbeid»: the decision words', await work('M365-005') === 'Risiko akseptert' && await work('WIN-021') === 'Undertrykt');
  check('«Arbeid»: the existing word otherwise', await work('M365-003') === 'Ingen sak' && await work('WIN-001') === 'Under arbeid', `${await work('M365-003')} / ${await work('WIN-001')}`);
  const ticketLink = page.getByRole('link', { name: 'Åpne Atera-sak #48213 i Atera (ny fane)' });
  check('the ticket opens in a new tab', await ticketLink.getAttribute('target') === '_blank' && await ticketLink.getAttribute('rel') === 'noopener noreferrer');
  // The address is blocked by the local route, so a click only tests that the row does not open its panel.
  const [tab] = await Promise.all([context.waitForEvent('page'), ticketLink.click()]);
  await tab.close();
  check('a click on the ticket does not open the panel', await page.locator('dialog[open]').count() === 0);

  // Customers: the gap filter, and a card that becomes the customer page header and back.
  await page.goto(`${base}/organizations`, { waitUntil: 'networkidle' });
  await page.locator('.customer-card').first().waitFor();
  await page.getByRole('button', { name: /Mangler ferske data/ }).click();
  await page.waitForURL('**/organizations?state=gap');
  await page.waitForFunction(() => document.querySelectorAll('.customer-card').length === 3);
  check('the gap filter shows the customers without fresh data', true);
  const card = page.locator('.customer-card').first();
  const name = (await card.locator('.cc-name').textContent()).trim();
  await card.click();
  await page.locator('.customer-hero h1', { hasText: name }).waitFor();
  await page.locator('.crumbs a').click();
  await page.locator('.customer-card[data-hero]').waitFor();
  check('back on the customers the same card holds the transition name',
    (await page.locator('.customer-card[data-hero] .cc-name').textContent()).trim() === name);
  await context.close();
}

/** «Åpnet og verifisert løst» on the overview and «Ukerapporter»: a week of every customer, reservations, a new report. */
async function reports() {
  const api = createSyntheticApi();
  const { context, page } = await open(api, { viewport: { width: 1440, height: 900 } });
  await page.goto(`${base}/overview`, { waitUntil: 'networkidle' });
  const chart = page.locator('.chart-card');
  await chart.locator('.chart-line-opened').waitFor();
  check('the chart has a week label for each of 8 weeks', await chart.locator('text.chart-axis').evaluateAll((labels) =>
    labels.filter((label) => /^Uke \d+$/.test(label.textContent)).length) === 8);
  check('«Verifisert løst» tile counts this week', (await page.getByRole('link', { name: /^Verifisert løst:\s3\./ }).count()) === 1);
  await chart.locator('.chart').focus();
  await page.keyboard.press('ArrowLeft');
  check('the arrow keys move the crosshair to the week before', /^Uke \d+$/.test((await chart.locator('.chart-tip strong').textContent()).trim()));
  await page.screenshot({ path: resolve(out, 'chart.png') });
  await chart.getByRole('button', { name: 'Vis tabell' }).click();
  check('the table shows the same 8 weeks', await chart.locator('tbody tr').count() === 8);
  await chart.getByRole('button', { name: 'Vis graf' }).click();

  await page.getByRole('link', { name: /^Verifisert løst/ }).click();
  await page.waitForURL('**/reports');
  await page.locator('.rep-row').first().waitFor();
  check('every active customer has a row', await page.locator('.rep-row').count() === 40);
  const labels = await page.locator('.report-filters button').allTextContents();
  check('the filters count ready reports, incomplete data, failures and missing documents',
    labels.includes('Mangler data · 2') && labels.includes('Mislyktes · 1') &&
    labels.some(label => /^Klar · \d+$/.test(label)) && labels.some(label => /^Ingen rapport · \d+$/.test(label)));
  await page.getByRole('button', { name: /Nordlys Fysioterapi/ }).click();
  check('a report with reservations says why', (await page.locator('.paper-note').textContent()).includes('manglet ferske svar'), (await page.locator('.paper-note').textContent()).trim());
  await page.screenshot({ path: resolve(out, 'reports-reserved.png') });
  await page.getByRole('button', { name: /Solbakken Barnehage/ }).click();
  await page.locator('.rep-preview').getByRole('button', { name: 'Lag rapport' }).click();
  await page.locator('.toast', { hasText: 'Rapporten for Solbakken Barnehage er satt i kø.' }).waitFor();
  await page.locator('.rep-row', { hasText: 'Solbakken Barnehage' }).locator('.badge', { hasText: 'Klar' }).waitFor({ timeout: 12000 });
  check('an asked report becomes ready in the list', true);
  // The download menu offers the HTML report and the CSV table; both go through the service.
  check('a ready report downloads through the service', /^\/api\/v1\/organizations\/[^/]+\/reports\/[^/]+\/download\?format=html$/
    .test(await page.locator('.rep-preview a[download][href*="format=html"]').getAttribute('href')));
  const week = new URL(page.url()).searchParams.get('week');
  await page.getByRole('link', { name: 'Forrige uke' }).click();
  await page.waitForURL(/week=\d{4}-W\d{2}/);
  check('«Forrige uke» moves one week back', new URL(page.url()).searchParams.get('week') !== week);
  await context.close();
}

/** A malformed record (a finding without a subject) fails only its page: the menu stays and the next page works. */
async function brokenRecord() {
  const api = createSyntheticApi({ brokenFinding: true });
  // React reports the caught error to the console on purpose; this context does not count it.
  const { context, page } = await open(api, { viewport: { width: 1440, height: 900 } }, false);
  await page.goto(`${base}/findings`, { waitUntil: 'networkidle' });
  const failed = page.getByRole('alert').filter({ hasText: 'Denne siden kunne ikke vises.' });
  await failed.waitFor();
  check('a malformed record fails only its page', await page.locator('.rail-nav').isVisible());
  await page.screenshot({ path: resolve(out, 'broken-record.png') });
  await page.locator('.rail-nav').getByRole('link', { name: /^Oversikt/ }).click();
  await page.waitForURL('**/overview');
  await page.locator('.stat').first().waitFor();
  check('the next page starts clean', await failed.count() === 0);
  await context.close();
}

/** A Reader sees where the work is followed and has nothing to press. */
async function reader() {
  const api = createSyntheticApi({ role: 'Reader' });
  const { context, page } = await open(api, { viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' });
  await page.goto(`${base}/findings`, { waitUntil: 'networkidle' });
  await page.getByRole('button', { name: 'Eldre autentisering er ikke blokkert' }).click();
  const drawer = page.locator('dialog[open]');
  await drawer.getByRole('link', { name: 'Åpne Atera-sak #48213 i Atera (ny fane)' }).waitFor();
  check('a Reader sees the ticket and no actions', await drawer.locator('.atera-finding-link button:not(.term)').count() === 0
    && await drawer.locator('.dialog-footer').count() === 0);
  await page.screenshot({ path: resolve(out, 'reader-linked.png') });
  await page.keyboard.press('Escape');
  await page.waitForTimeout(100);
  await page.getByRole('button', { name: 'Anders Berg mangler registrert MFA-metode' }).click();
  await drawer.getByRole('heading', { name: 'Anders Berg mangler registrert MFA-metode' }).waitFor();
  await drawer.getByText('Ingen Atera-sak ennå.').waitFor();
  check('a Reader is not offered «Lag sak i Atera»', await drawer.getByRole('button', { name: 'Lag sak i Atera' }).count() === 0);
  await context.close();
}

/** On a phone the notice sits above the sheet's actions, clear of its title and close button. */
async function sheet() {
  for (const width of [390, 320]) {
    const api = createSyntheticApi();
    const { context, page } = await open(api, { viewport: { width, height: 800 }, ...phone });
    await page.goto(`${base}/findings`, { waitUntil: 'networkidle' });
    await page.getByRole('button', { name: 'Anders Berg mangler registrert MFA-metode' }).click();
    await page.locator('dialog[open]').getByRole('button', { name: 'Lag sak i Atera' }).click();
    const ticket = page.getByRole('dialog', { name: 'Lag sak i Atera' });
    await ticket.getByRole('textbox', { name: 'Lenke eller saksnummer fra Atera' }).fill('48213');
    await ticket.getByRole('checkbox').check();
    await page.waitForTimeout(450);
    await page.screenshot({ path: resolve(out, `sheet-${width}-ticket.png`) });
    await ticket.getByRole('button', { name: 'Koble saken' }).click();
    await page.locator('.toast').waitFor();
    await page.waitForTimeout(500);
    const place = await page.evaluate(() => {
      const toast = document.querySelector('.toast').getBoundingClientRect();
      const close = document.querySelector('dialog[open] .dialog-close').getBoundingClientRect();
      const bar = document.querySelector('dialog[open] .dialog-footer').getBoundingClientRect();
      const dismiss = document.querySelector('.toast .icon-button').getBoundingClientRect();
      return { aboveActions: toast.bottom <= bar.top, clearOfClose: toast.top >= close.bottom || toast.bottom <= close.top,
        onTop: document.elementFromPoint(dismiss.left + dismiss.width / 2, dismiss.top + dismiss.height / 2)?.closest('.toast') !== null };
    });
    check(`${width}px sheet: notice above the actions, clear of the close button`, place.aboveActions && place.clearOfClose && place.onTop, JSON.stringify(place));
    await page.screenshot({ path: resolve(out, `sheet-${width}.png`) });
    await context.close();
  }
}

function withInactiveCustomers() {
  const api = createSyntheticApi();
  for (const [index, status, name] of [[9001, 'disabled', 'Deaktivert laboratorium'],
    [9002, 'deletion_scheduled', 'Tidligere kunde']]) {
    api.orgs.push({ ...api.orgs[0], organization: { ...api.orgs[0].organization, id: api.id(index), name, status },
      lastCollectedAt: null, openCritical: 99, openWarning: 99 });
  }
  return api;
}

async function customerLifecycle() {
  const api = withInactiveCustomers();
  const { context, page } = await open(api, { viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' });
  await page.goto(`${base}/organizations`, { waitUntil: 'networkidle' });
  const cards = page.locator('.customer-card');
  const toggle = page.getByRole('checkbox', { name: 'Vis inaktive kunder (2)' });
  check('inactive customers hidden by default', await cards.count() === 40 && !await toggle.isChecked());
  const gap = page.getByRole('button', { name: /^Mangler ferske data\s*3$/ });
  const critical = page.getByRole('button', { name: /^Kritisk\s*6$/ });
  check('monitoring counters exclude inactive customers', await gap.count() === 1 && await critical.count() === 1);
  await gap.click();
  await page.waitForURL(url => url.searchParams.get('state') === 'gap');
  await page.waitForFunction(() => document.querySelectorAll('.customer-card').length === 3);
  await toggle.click();
  await page.waitForURL(url => url.searchParams.get('includeInactive') === '1' && !url.searchParams.has('state'));
  await page.waitForFunction(() => document.querySelectorAll('.customer-card').length === 42);
  check('including inactive resets the state filter', await cards.count() === 42 && !new URL(page.url()).searchParams.has('state'));
  check('active customers precede inactive customers', await cards.nth(39).getAttribute('class') !== 'customer-card customer-card-inactive'
    && await page.locator('.customer-card-inactive').count() === 2 && (await cards.last().getAttribute('class')).includes('inactive'));
  const inactive = page.locator('.customer-card-inactive');
  check('inactive cards show lifecycle status without a monitoring alarm',
    (await inactive.allTextContents()).every(text => !text.includes('Mangler ferske data') && text.includes('Overvåkingen er stoppet'))
      && await inactive.locator('meter').count() === 0 && await inactive.getByText('Deaktivert', { exact: true }).count() === 1
      && await inactive.getByText('Planlagt sletting', { exact: true }).count() === 1);
  const neutral = page.locator('.customer-card-ok').first();
  check('zero findings have a neutral badge', await neutral.locator('.badge-neutral', { hasText: 'Ingen åpne problemer' }).count() === 1
    && await neutral.locator('.badge-good').count() === 0);
  await critical.click();
  await page.waitForURL(url => url.searchParams.get('state') === 'critical');
  await page.waitForFunction(() => document.querySelectorAll('.customer-card').length === 6);
  check('severity filters include only active customers', await cards.count() === 6 && await inactive.count() === 0);
  await page.goto(`${base}/organizations/${api.id(9001)}`, { waitUntil: 'networkidle' });
  check('inactive header does not show a freshness alarm', !((await page.locator('.customer-hero').textContent()).includes('Mangler ferske data'))
    && await page.locator('.customer-hero .badge', { hasText: 'Deaktivert' }).count() === 1);
  await context.close();
}

async function layout() {
  for (const theme of ['light', 'dark']) for (const width of [1440, 768, 390, 320]) {
    const api = withInactiveCustomers();
    const { context, page } = await open(api, { viewport: { width, height: 900 }, colorScheme: theme, reducedMotion: 'reduce' });
    const screens = [
      ['overview', '/overview', null],
      ['queue', '/findings', null],
      ['drawer', '/findings', async () => {
        await page.locator('tbody .link-button').first().click();
        await page.locator('dialog[open] h2').waitFor();
      }],
      ['customers', '/organizations', null],
      ['customers-archive', '/organizations?includeInactive=1', async () => {
        await page.locator('.search-field input').fill('laboratorium');
      }],
      ['customer-inactive', `/organizations/${api.id(9001)}`, null],
      ['reports', '/reports', null],
      ['customer', `/organizations/${api.id(1)}`, null],
      ['palette', '/overview', async () => {
        await page.keyboard.press('Control+k');
        await page.locator('dialog.palette[open] [role="option"]').first().waitFor();
      }],
      ['ticket-dialog', '/findings', async () => {
        await page.locator('tbody .link-button').first().click();
        await page.locator('dialog[open]').getByRole('button', { name: 'Lag sak i Atera' }).click();
        await page.getByRole('dialog', { name: 'Lag sak i Atera' }).getByRole('textbox', { name: 'Tekst til saken' }).waitFor();
        await page.waitForFunction(() => document.querySelector('.atera-ticket-text')?.value.includes('Ingen godkjent metode'));
      }],
      ['ticket-invalid', '/findings', async () => {
        await page.locator('tbody .link-button').first().click();
        await page.locator('dialog[open]').getByRole('button', { name: 'Lag sak i Atera' }).click();
        const dialog = page.getByRole('dialog', { name: 'Lag sak i Atera' });
        await dialog.getByRole('textbox', { name: 'Lenke eller saksnummer fra Atera' }).fill('hei');
        await dialog.getByRole('checkbox').check();
        await dialog.getByRole('button', { name: 'Koble saken' }).click();
        await dialog.locator('.atera-link-error').waitFor();
      }],
      ['ticket-linked', '/findings', async () => {
        await page.getByRole('button', { name: 'Eldre autentisering er ikke blokkert' }).click();
        await page.locator('.atera-finding-link').getByRole('link').waitFor();
      }],
      ['ticket-change', '/findings', async () => {
        await page.getByRole('button', { name: 'Eldre autentisering er ikke blokkert' }).click();
        await page.locator('.atera-finding-link').getByRole('button', { name: 'Endre eller fjern lenken' }).click();
        await page.getByRole('dialog', { name: 'Endre eller fjern lenken til Atera-saken' }).waitFor();
      }],
    ];
    for (const [name, path, act] of screens) {
      await page.goto(base + path, { waitUntil: 'networkidle' });
      await page.waitForTimeout(300);
      if (act) await act();
      audits.push({ name, width, theme, findings: await auditPage(page) });
      await page.screenshot({ path: resolve(out, `${name}-${width}-${theme}.png`), fullPage: true });
      if (act) await page.keyboard.press('Escape');
    }
    // The pages before a session: the consent return page and sign-in (the session check answers 401).
    await page.route('**/api/v1/me', (route) => route.fulfill({ status: 401, contentType: 'application/json', body: '{"code":"session_required"}' }));
    for (const [name, path] of [['consent', '/consent-complete'], ['signin', '/overview']]) {
      await page.goto(base + path, { waitUntil: 'networkidle' });
      await page.locator('.signin-card h1').waitFor();
      audits.push({ name, width, theme, findings: await auditPage(page) });
      await page.screenshot({ path: resolve(out, `${name}-${width}-${theme}.png`), fullPage: true });
    }
    await context.close();
  }
}

try {
  await flow();
  await concept();
  await reports();
  await brokenRecord();
  await reader();
  await sheet();
  await customerLifecycle();
  await layout();
} finally {
  await browser.close();
}
await writeFile(resolve(out, 'audit.json'), JSON.stringify({ checks, audits, runtimeErrors }, null, 2));
const counts = {};
for (const audit of audits) for (const item of audit.findings) counts[`${item.level} ${item.rule}`] = (counts[`${item.level} ${item.rule}`] || 0) + 1;
for (const item of checks) console.log(`${item.ok ? 'PASS' : 'FAIL'}  ${item.name}${item.detail ? `  (${item.detail})` : ''}`);
console.log(JSON.stringify({ checks: `${checks.filter((item) => item.ok).length}/${checks.length}`, captures: audits.length, counts,
  runtimeErrors, report: resolve(out, 'audit.json') }, null, 2));
if (checks.some((item) => !item.ok) || audits.some((audit) => audit.findings.some((item) => item.level === 'error')) || runtimeErrors.length) {
  process.exitCode = 1;
}
