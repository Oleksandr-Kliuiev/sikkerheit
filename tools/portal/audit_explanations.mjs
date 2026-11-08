/** Local check of the explanations: dotted words open their glossary text next to the word (a sheet on phones), close on
 * Escape with focus back on the word, follow the word while the page scrolls, open above an open dialog and lead to the
 * glossary; page intros hide and come back; «Hjelp og ordliste» lists every word. Then the layout audit of the pages with
 * intros and the help page at four widths in both themes. Synthetic API only; no Azure, Graph or Atera traffic.
 * Portal: npm run dev -- --host 127.0.0.1 (in src/Portal).
 * PLAYWRIGHT_MODULE=/absolute/path/to/playwright UI_AUDIT_MODULE=/absolute/path/to/audit.mjs node tools/portal/audit_explanations.mjs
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
const out = resolve(root, process.env.UI_AUDIT_OUT || '.dev/portal-explanations');
const base = process.env.UI_AUDIT_BASE || 'http://127.0.0.1:5173';
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)) throw new Error('Only a local portal may be audited');
await mkdir(out, { recursive: true });

// The same rules as src/Portal/src/lib/readable-text.ts: no dictionary keys, ids, contract codes or empty values.
const dictionary = JSON.parse(await readFile(resolve(root, 'src/Portal/src/i18n/nb.json'), 'utf8'));
const keys = new Set(Object.keys(dictionary));
const codes = new Set([...keys].flatMap((key) => {
  const match = /^(?:reason|cause|event|workflow|audit\.action)\.(.+)$/.exec(key);
  return match && /[_.]/.test(match[1]) ? [match[1]] : [];
}));
function unreadable(text) {
  const found = [];
  for (const token of text.match(/\b[a-z][a-zA-Z0-9]*(?:\.[a-zA-Z0-9_-]+)+\b/g) ?? []) if (keys.has(token)) found.push(`key ${token}`);
  for (const token of text.match(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi) ?? []) found.push(`id ${token}`);
  for (const token of text.match(/\b[a-z][a-z0-9]*(?:[_.][a-z0-9]+)+\b/g) ?? []) if (codes.has(token)) found.push(`code ${token}`);
  for (const token of text.match(/\[object Object\]|\bundefined\b|\bNaN\b/g) ?? []) found.push(`value ${token}`);
  return found;
}

const browser = await playwright.chromium.launch(process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {});
const checks = [];
const audits = [];
const runtimeErrors = [];
const check = (name, ok, detail = '') => checks.push({ name, ok: Boolean(ok), detail });

async function open(options, storage = {}, role = 'Technician') {
  const api = createSyntheticApi({ role });
  const context = await browser.newContext(options);
  await context.addInitScript((items) => {
    localStorage.setItem('sikkerheit.language', 'nb');
    for (const [key, value] of Object.entries(items)) localStorage.setItem(key, value);
  }, storage);
  await context.route('**/api/v1/**', (route) => api.handle(route));
  await context.route((url) => url.origin !== base, (route) => route.abort());
  const page = await context.newPage();
  page.on('pageerror', (error) => runtimeErrors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error' && !message.text().includes('status of 401')) runtimeErrors.push(message.text().slice(0, 200));
  });
  return { context, page };
}

/** The open explanation, its box and the box of its word. */
async function bubbleState(page, word, scope = 'body') {
  return page.evaluate(([name, within]) => {
    const trigger = [...document.querySelectorAll(`${within} button.term`)].find((b) => b.textContent === name);
    const bubble = trigger ? document.getElementById(trigger.getAttribute('popovertarget')) : null;
    const open = Boolean(bubble?.matches(':popover-open'));
    const b = bubble?.getBoundingClientRect();
    const w = trigger?.getBoundingClientRect();
    return { open, placed: bubble?.hasAttribute('data-placed'), visibility: bubble ? getComputedStyle(bubble).visibility : null,
      box: b && { top: b.top, left: b.left, right: b.right, bottom: b.bottom, width: b.width }, word: w && { top: w.top, bottom: w.bottom, left: w.left },
      text: bubble?.textContent ?? '', focused: document.activeElement === trigger, height: innerHeight, width: innerWidth };
  }, [word, scope]);
}

async function desktop() {
  const { context, page } = await open({ viewport: { width: 1440, height: 900 } });
  await page.goto(`${base}/overview`, { waitUntil: 'networkidle' });
  const intro = page.getByRole('region', { name: 'Om siden' });
  check('overview opens with what the page is for', await intro.getByText('Oversikten viser dagens arbeid hos alle kunder.').count() === 1);
  check('fresh customers are a count, not a share', await page.getByRole('link', { name: /^Kunder med ferske data: \d+ av \d+\./ }).count() === 1);

  await intro.getByRole('button', { name: 'ferske data' }).click();
  await page.waitForTimeout(120);
  let state = await bubbleState(page, 'ferske data');
  check('a dotted word opens its explanation', state.open && state.visibility === 'visible' && state.text.includes('48 timer for Microsoft 365'), JSON.stringify(state.box));
  check('the explanation sits under its word', state.box && Math.abs(state.box.top - (state.word.bottom + 8)) < 2 && state.box.left >= 12 && state.box.right <= state.width - 12,
    JSON.stringify({ box: state.box, word: state.word }));
  await page.screenshot({ path: resolve(out, 'term-open.png') });
  await page.mouse.wheel(0, 60);
  await page.waitForTimeout(250);
  state = await bubbleState(page, 'ferske data');
  check('it follows its word while the page scrolls', state.open && Math.abs(state.box.top - (state.word.bottom + 8)) < 2, JSON.stringify({ box: state.box, word: state.word }));
  await page.keyboard.press('Escape');
  await page.waitForTimeout(120);
  state = await bubbleState(page, 'ferske data');
  check('Escape closes it', !state.open);

  // Keyboard: Enter on the word opens it, Tab reaches the link to the glossary, the link lands on the word.
  await intro.getByRole('button', { name: 'verifisert løst' }).focus();
  await page.keyboard.press('Enter');
  await page.waitForTimeout(120);
  check('Enter opens it from the keyboard', (await bubbleState(page, 'verifisert løst')).open);
  await page.getByRole('link', { name: 'Se i ordlisten' }).filter({ visible: true }).click();
  await page.waitForURL('**/help#ord-verifisert');
  await page.waitForTimeout(200);
  check('«Se i ordlisten» lands on the word', await page.evaluate(() => {
    const entry = document.getElementById('ord-verifisert');
    const box = entry?.getBoundingClientRect();
    return document.activeElement === entry && box.top >= 0 && box.bottom <= innerHeight;
  }));
  check('the help page lists every word', await page.locator('.glossary-entry').count() === 20);
  check('the help page has six steps and eight questions', await page.locator('.help-step').count() === 6 && await page.locator('.help-faq details').count() === 8);

  // The intro hides, is remembered after a reload and comes back.
  await page.goto(`${base}/findings`, { waitUntil: 'networkidle' });
  await page.getByRole('button', { name: 'Skjønner, skjul' }).click();
  check('the intro hides into a small link', await page.getByRole('button', { name: 'Hva viser denne siden?' }).count() === 1);
  await page.reload({ waitUntil: 'networkidle' });
  check('a hidden intro stays hidden after a reload', await page.getByRole('region', { name: 'Om siden' }).count() === 0);
  await page.getByRole('button', { name: 'Hva viser denne siden?' }).click();
  check('the intro comes back', await page.getByRole('region', { name: 'Om siden' }).count() === 1);

  // The two columns that are easy to mix up explain themselves in the table header.
  const header = page.locator('thead').getByRole('button', { name: 'Arbeid' });
  await header.click();
  await page.waitForTimeout(120);
  state = await bubbleState(page, 'Arbeid', 'thead');
  check('«Arbeid» in the table header explains itself', state.open && state.text.includes('Arbeidet endrer ikke statusen'));
  await page.keyboard.press('Escape');

  // A word on the customer page: the summary figures.
  await page.goto(`${base}/organizations`, { waitUntil: 'networkidle' });
  const first = page.locator('.customer-grid a').first();
  await first.click();
  await page.getByRole('button', { name: 'Dekning' }).waitFor();
  await page.getByRole('button', { name: 'Dekning' }).click();
  await page.waitForTimeout(120);
  check('«Dekning» on the customer page explains itself', (await bubbleState(page, 'Dekning')).open);
  await page.keyboard.press('Escape');
  await context.close();
}

async function phone() {
  const { context, page } = await open({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  await page.goto(`${base}/overview`, { waitUntil: 'networkidle' });
  await page.getByRole('region', { name: 'Om siden' }).getByRole('button', { name: 'ferske data' }).tap();
  await page.waitForTimeout(150);
  const state = await bubbleState(page, 'ferske data');
  check('on a phone the explanation is a sheet above the tab bar', state.open && state.box.left >= 12 && state.box.right <= state.width - 12
    && state.box.bottom <= state.height - 66 - 12 + 1, JSON.stringify(state.box));
  await page.screenshot({ path: resolve(out, 'phone-sheet.png') });
  await page.getByRole('button', { name: 'Lukk forklaringen' }).filter({ visible: true }).tap();
  await page.waitForTimeout(120);
  check('the sheet closes with its button', !(await bubbleState(page, 'ferske data')).open);
  await page.getByRole('button', { name: 'Meny' }).tap();
  check('help is in the phone menu', await page.locator('#account-menu').getByRole('link', { name: 'Hjelp og ordliste' }).isVisible());
  check('«Siden sist» is in the phone menu', await page.locator('#account-menu').getByRole('link', { name: 'Siden sist' }).isVisible());
  check('«Kontrollene» is in the phone menu', await page.locator('#account-menu').getByRole('link', { name: 'Kontrollene' }).isVisible());
  await context.close();
}

async function layout() {
  const pages = ['/overview', '/since', '/findings', '/organizations', '/controls', '/reports', '/help'];
  for (const theme of ['light', 'dark']) {
    for (const width of [1440, 768, 390, 320]) {
      const small = width < 600;
      const { context, page } = await open({ viewport: { width, height: small ? 844 : 900 }, colorScheme: theme, ...(small ? { isMobile: true, hasTouch: true } : {}) });
      for (const path of pages) {
        await page.goto(`${base}${path}`, { waitUntil: 'networkidle' });
        await page.waitForTimeout(400);
        const findings = await auditPage(page);
        if (width === 1440 && theme === 'light') {
          const problems = unreadable(await page.evaluate(() => document.body.innerText));
          check(`${path} shows no dictionary keys, ids, codes or empty values`, problems.length === 0, problems.join(', '));
        }
        audits.push({ path, width, theme, findings });
        if (width === 1440 || width === 390) await page.screenshot({ path: resolve(out, `${path.slice(1)}-${width}-${theme}.png`), fullPage: false });
      }
      await context.close();
    }
  }
}

async function customer() {
  const { context, page } = await open({ viewport: { width: 1440, height: 900 } }, {}, 'Admin');
  const api = createSyntheticApi();
  const org = api.orgs[0].organization.id;
  await page.goto(`${base}/organizations/${org}/assessments`, { waitUntil: 'networkidle' });
  await page.getByRole('button', { name: 'Klokken på enheten er feil' }).click();
  await page.waitForTimeout(150);
  check('a reason without an answer explains itself', (await bubbleState(page, 'Klokken på enheten er feil')).open);
  await page.keyboard.press('Escape');
  check('assessments show no keys, ids or codes', unreadable(await page.evaluate(() => document.body.innerText)).length === 0,
    unreadable(await page.evaluate(() => document.body.innerText)).join(', '));
  audits.push({ path: '/organizations/:id/assessments', width: 1440, theme: 'light', findings: await auditPage(page) });
  await page.goto(`${base}/organizations/${org}/settings`, { waitUntil: 'networkidle' });
  await page.getByText('Detaljer').last().click();
  await page.getByRole('cell', { name: 'Policyversjon fornyet etter gjenoppretting' }).waitFor();
  const log = await page.locator('table').last().innerText();
  check('the activity log is in words', log.includes('Rapport lastet ned') && log.includes('Agent på PC') && log.includes('Avvist'), log.slice(0, 200));
  check('the activity log shows no keys, ids or codes', unreadable(log).length === 0, unreadable(log).join(', '));
  audits.push({ path: '/organizations/:id/settings', width: 1440, theme: 'light', findings: await auditPage(page) });
  await page.screenshot({ path: resolve(out, 'customer-settings-1440.png'), fullPage: true });
  await context.close();
}

/** The policy of a new customer: the core by area, the rest collapsed, and the reason a check outside the core asks for. */
async function policy() {
  const configuration = JSON.parse(await readFile(resolve(root, 'src/Portal/src/lib/policy-defaults.g.json'), 'utf8'));
  for (const id of ['SYS-007', 'SYS-008', 'SYS-009', 'SYS-010', 'SYS-011', 'SYS-012']) delete configuration.checks[id];
  const org = createSyntheticApi().orgs[0].organization.id;
  const revision = { version: 1, effectiveFrom: new Date().toISOString(), createdAt: new Date().toISOString(), createdBy: null, configuration };
  async function opened(options) {
    const session = await open(options, {}, 'Admin');
    await session.context.route('**/policy-revisions*', (route) => route.fulfill({ json: { items: [revision], nextCursor: null } }));
    await session.page.goto(`${base}/organizations/${org}/policy`, { waitUntil: 'networkidle' });
    await session.page.getByRole('group', { name: 'Kjernen: 18 kontroller' }).waitFor();
    await session.page.waitForTimeout(400);
    return session;
  }
  for (const theme of ['light', 'dark']) {
    for (const width of [1440, 768, 390, 320]) {
      const small = width < 600;
      const { context, page } = await opened({ viewport: { width, height: small ? 844 : 900 }, colorScheme: theme, ...(small ? { isMobile: true, hasTouch: true } : {}) });
      audits.push({ path: '/organizations/:id/policy', width, theme, findings: await auditPage(page) });
      if (width === 1440 || width === 390) await page.screenshot({ path: resolve(out, `policy-${width}-${theme}.png`), fullPage: true });
      await page.locator('details.policy-more > summary').click();
      await page.waitForTimeout(200);
      audits.push({ path: '/organizations/:id/policy (more)', width, theme, findings: await auditPage(page) });
      if (width === 1440 || width === 390) await page.screenshot({ path: resolve(out, `policy-more-${width}-${theme}.png`), fullPage: true });
      await page.getByLabel(/^Aktiv: .*\(WIN-009\)$/).click({ force: true });
      await page.getByRole('heading', { name: 'Slå på Secure Boot' }).waitFor();
      await page.waitForTimeout(200);
      audits.push({ path: '/organizations/:id/policy (reason)', width, theme, findings: await auditPage(page) });
      if (width === 1440 || width === 390) await page.screenshot({ path: resolve(out, `policy-reason-${width}-${theme}.png`) });
      // The draft that is not saved: the bar follows the page, and a link asks first.
      await page.getByLabel('Hvorfor skal den være på?').fill('Revisjon hos kunden');
      await page.getByRole('dialog').getByRole('button', { name: 'Slå på i utkastet', exact: true }).click();
      await page.waitForTimeout(200);
      audits.push({ path: '/organizations/:id/policy (unsaved)', width, theme, findings: await auditPage(page) });
      if (width === 1440 || width === 390) await page.screenshot({ path: resolve(out, `policy-unsaved-${width}-${theme}.png`) });
      const covered = await page.evaluate(() => {
        // WCAG 2.4.11: the field that gets focus is not hidden behind the bar.
        const field = [...document.querySelectorAll('.policy-more input[type="number"]')].at(-1);
        field.focus();
        field.scrollIntoView({ block: 'nearest' });
        const bar = document.querySelector('.policy-savebar-unsaved').getBoundingClientRect();
        const box = field.getBoundingClientRect();
        return box.bottom > bar.top && box.top < bar.bottom;
      });
      check(`a focused field is not behind the bar (${width} ${theme})`, !covered);
      await page.locator('a[href$="/reports"]:visible').first().click();
      await page.getByRole('dialog', { name: 'Gå fra siden uten å lagre?' }).waitFor();
      await page.waitForTimeout(200);
      audits.push({ path: '/organizations/:id/policy (leaving)', width, theme, findings: await auditPage(page) });
      if (width === 1440 || width === 390) await page.screenshot({ path: resolve(out, `policy-leaving-${width}-${theme}.png`) });
      await context.close();
    }
  }
  const { context, page } = await opened({ viewport: { width: 1440, height: 900 } });
  // Through another tab and back, so the browser's back button has a step inside the portal to take.
  await page.getByRole('link', { name: 'Rapporter', exact: true }).first().click();
  await page.waitForURL(/\/reports$/);
  await page.getByRole('link', { name: 'Policy', exact: true }).first().click();
  await page.getByRole('group', { name: 'Kjernen: 18 kontroller' }).waitFor();
  check('the policy shows the four areas of the core', await page.locator('.policy-area h4').count() === 4);
  check('the data checks are no decision', await page.getByLabel(/^Aktiv: .*\(WIN-011\)$/).count() === 0 && await page.getByLabel(/^Aktiv: .*\(WIN-015\)$/).count() === 0);
  const more = page.locator('details.policy-more');
  check('«Tilleggskontroller» starts collapsed', !(await more.evaluate((element) => element.open)));
  await page.locator('details.policy-more > summary').click();
  check('what is outside the core is marked off by default', await more.getByText('Av som standard').first().isVisible());
  await page.getByLabel(/^Aktiv: .*\(WIN-009\)$/).click({ force: true });
  const confirm = page.getByRole('dialog').getByRole('button', { name: 'Slå på i utkastet', exact: true });
  check('turning on a check outside the core asks for a reason first', await confirm.isDisabled());
  await page.getByLabel('Hvorfor skal den være på?').fill('Revisjon hos kunden');
  await confirm.click();
  check('the check is on with its reason in the row', await page.getByLabel(/^Aktiv: .*\(WIN-009\)$/).isChecked() && await page.getByText('Begrunnelse: Revisjon hos kunden').first().isVisible());
  check('the policy shows no keys, ids or codes', unreadable(await page.evaluate(() => document.body.innerText)).length === 0, unreadable(await page.evaluate(() => document.body.innerText)).join(', '));
  const bar = page.locator('.policy-savebar-unsaved');
  check('a change that is not saved says so in a bar that follows the page', await bar.isVisible() && await bar.evaluate((element) => getComputedStyle(element).position) === 'sticky'
    && (await bar.innerText()).includes('Ikke lagret'));
  const leaving = page.getByRole('dialog', { name: 'Gå fra siden uten å lagre?' });
  await page.getByRole('link', { name: 'Oversikt', exact: true }).first().click();
  await leaving.waitFor();
  check('a link asks before unsaved work is lost', /\/policy$/.test(page.url()));
  await leaving.getByRole('button', { name: 'Bli her' }).click();
  check('staying keeps the draft', await page.getByLabel(/^Aktiv: .*\(WIN-009\)$/).isChecked());
  await page.goBack().catch(() => undefined);
  await leaving.waitFor();
  await page.waitForTimeout(200);
  check('the back button asks, and the address stays', /\/policy$/.test(page.url()), page.url());
  await leaving.getByRole('button', { name: 'Gå uten å lagre' }).click();
  await page.waitForURL(/\/reports$/);
  check('leaving after all takes the step the back button asked for', /\/reports$/.test(page.url()), page.url());
  await context.close();
}

async function since() {
  const { context, page } = await open({ viewport: { width: 1440, height: 900 } });
  await page.goto(`${base}/since`, { waitUntil: 'networkidle' });
  const headings = await page.locator('.since-block h2').allInnerTexts();
  check('«Siden sist» shows the four figures of the weekly report', headings.length === 4, headings.join(' | '));
  const numbers = await page.locator('.since-number').allInnerTexts();
  check('every figure is a number', numbers.every((value) => /^\d+\+?$/.test(value.trim())), numbers.join(' | '));
  await page.getByRole('button', { name: /^Forrige uke/ }).click();
  check('the period switches to last week', (await page.getByRole('button', { name: /^Forrige uke/ }).getAttribute('aria-pressed')) === 'true');
  // The highlight moves in 240 ms; capture after it.
  await page.waitForTimeout(300);
  await page.screenshot({ path: resolve(out, 'since-last-week.png') });
  await context.close();
}

await desktop();
await since();
await customer();
await phone();
await layout();
await policy();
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
