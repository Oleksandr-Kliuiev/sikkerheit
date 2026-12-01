/** Actual v6 replay HTML: 48 paper states, 24 monthly dark-desk states, 24 print-emulation stress states. No PDF or external requests. */
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile, readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { structureInPage, openReportDetails, credentialTarget, phoneScrolling,
  STRESS_NAME, stressNamesInPage, printInPage } from './report_layout_checks.mjs';

const fixtures = resolve(process.argv[2]), output = resolve(process.argv[3]);
const require = createRequire(import.meta.url), { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const files = ['en', 'nb', 'nn'].flatMap(language => ['informational', 'assessed'].flatMap(mode => ['weekly', 'monthly']
  .map(kind => ({ language, mode, kind, name: `native-credential-${language}-${mode}-${kind}` }))));
const results = [], darkResults = [], printResults = [], errors = [], inputs = []; let browser;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const qaFiles = ['audit_reports.mjs', 'report_layout_checks.mjs'];
const qaSources = Object.fromEntries(await Promise.all(qaFiles.map(async name =>
  [name, hash(await readFile(resolve(import.meta.dirname, name)))])));
let browserVersion;
// No old screenshots or partial reruns may be mixed into a new result set.
await mkdir(output);
for (const { name, language, kind } of files) {
  const [html, json] = await Promise.all([readFile(resolve(fixtures, name + '.html')), readFile(resolve(fixtures, name + '.json'))]);
  const snapshot = JSON.parse(json);
  if (snapshot.snapshotVersion !== 6 || snapshot.language !== language || snapshot.kind !== kind) throw new Error(`wrong_v6_input_${name}`);
  inputs.push({ name, htmlSha256: hash(html), snapshotSha256: hash(json), snapshotVersion: snapshot.snapshotVersion });
}
const server = createServer(async (request, response) => {
  try {
    const name = new URL(request.url, 'http://127.0.0.1').pathname.slice(1).replace(/\.html$/, '');
    if (!files.some(file => file.name === name)) throw new Error('Unregistered report');
    const bytes = await readFile(resolve(fixtures, name + '.html'));
    if (hash(bytes) !== inputs.find(input => input.name === name).htmlSha256) throw new Error('Changed report input');
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); response.end(bytes);
  } catch { response.writeHead(404); response.end(); }
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
const origin = `http://127.0.0.1:${server.address().port}`;

async function contextFor(width, colorScheme = 'light') {
  // Paper stays light; monthly reports additionally support a dark surrounding desk.
  const context = await browser.newContext({ viewport: { width, height: 960 }, colorScheme });
  await context.route(url => url.protocol !== 'data:' && url.origin !== origin, route => route.abort());
  return context;
}

async function screen(file, width, theme = 'light') {
  const context = await contextFor(width, theme);
  try {
    const page = await context.newPage(); page.on('pageerror', () => errors.push('report_page_error'));
    await page.goto(`${origin}/${file.name}.html`); await page.evaluate(() => document.fonts.ready);
    await openReportDetails(page, file.kind === 'monthly');
    const structure = await page.evaluate(structureInPage);
    if (structure.problems.length || structure.bodyOverflow > 1) throw new Error(`structure_${structure.problems.join('_') || 'body_overflow'}`);
    const target = credentialTarget(page, file.mode === 'assessed'); await target.waitFor();
    if (file.mode === 'assessed' && await target.locator('thead th').count() !== 5) throw new Error('assessed_target_not_five_columns');
    const scrolling = width <= 600 ? await phoneScrolling(page) : [];
    await target.scrollIntoViewIfNeeded();
    // A wide table may be horizontally centered by scrollIntoView; primary shots must show column one.
    await page.locator('.table-scroll').evaluateAll(regions => regions.forEach(region => { region.scrollLeft = 0; }));
    if (await page.locator('.table-scroll').evaluateAll(regions => regions.some(region => region.scrollLeft !== 0)))
      throw new Error('primary_screenshot_not_at_first_column');
    const findings = await auditPage(page), stem = `${file.name}-${width}${theme === 'dark' ? '-dark' : ''}`;
    await page.screenshot({ path: resolve(output, `${stem}.png`) });
    await page.screenshot({ path: resolve(output, `${stem}-full.png`), fullPage: true });
    if (width <= 600 && file.mode === 'assessed') {
      await target.locator('..').evaluate(region => { region.scrollLeft = region.scrollWidth; });
      await page.screenshot({ path: resolve(output, `${stem}-last-column.png`) });
      await target.locator('..').evaluate(region => { region.scrollLeft = 0; });
    }
    if (file.kind === 'monthly') {
      await page.locator('details.numbers').scrollIntoViewIfNeeded();
      await page.screenshot({ path: resolve(output, `${stem}-monthly-numbers.png`) });
    }
    (theme === 'dark' ? darkResults : results).push({ ...file, width, theme, title: await page.title(), structure, scrolling, findings,
      unresolved: findings.filter(f => f.level !== 'info') });
  } finally { await context.close(); }
}

async function printStress(file, width) {
  const context = await contextFor(width);
  try {
    const page = await context.newPage(); await page.goto(`${origin}/${file.name}.html`);
    await openReportDetails(page, file.kind === 'monthly');
    const changed = await page.evaluate(stressNamesInPage, { assessed: file.mode === 'assessed', stress: STRESS_NAME });
    if (changed < 1) throw new Error('print_stress_no_target');
    await page.emulateMedia({ media: 'print' });
    const measured = await page.evaluate(printInPage, STRESS_NAME);
    await credentialTarget(page, file.mode === 'assessed').scrollIntoViewIfNeeded();
    await page.screenshot({ path: resolve(output, `${file.name}-print-${width}.png`) });
    printResults.push({ ...file, width, printEmulation: true, syntheticNameMutationOnly: true, measured });
    if (measured.problems.length) throw new Error(`print_${measured.problems.join('_')}`);
  } finally { await context.close(); }
}

try {
  browser = await chromium.launch({ executablePath: process.env.QA_CHROMIUM, headless: true });
  browserVersion = browser.version();
  for (const file of files) {
    for (const width of [1440, 768, 390, 320]) {
      try { await screen(file, width); } catch (error) { errors.push({ name: file.name, width, phase: 'screen', error: String(error) }); }
      if (file.kind === 'monthly') {
        try { await screen(file, width, 'dark'); } catch (error) { errors.push({ name: file.name, width, phase: 'monthly-dark', error: String(error) }); }
      }
    }
    for (const width of [794, 320]) {
      try { await printStress(file, width); } catch (error) { errors.push({ name: file.name, width, phase: 'print-emulation', error: String(error) }); }
    }
  }
} catch (error) { errors.push({ phase: 'browser', error: String(error) }); }
finally {
  await browser?.close(); await new Promise(done => server.close(done));
  const screenshots = {};
  for (const name of (await readdir(output)).filter(name => name.endsWith('.png')).sort())
    screenshots[name] = hash(await readFile(resolve(output, name)));
  for (const name of qaFiles)
    if (hash(await readFile(resolve(import.meta.dirname, name))) !== qaSources[name]) errors.push('qa_source_changed_during_run');
  await writeFile(resolve(output, 'results.json'), JSON.stringify({ nativeFactsReplay: true, nativeTransport: false,
    pdfGenerated: false, browserVersion, qaSources, screenshots, inputs, errors, results, darkResults, printResults }, null, 2));
}
console.log(JSON.stringify({ states: results.length, monthlyDarkStates: darkResults.length, printStates: printResults.length, errors,
  unresolved: [...results, ...darkResults].flatMap(r => r.unresolved).length }));
if (errors.length || results.length !== 48 || darkResults.length !== 24 || printResults.length !== 24
  || [...results, ...darkResults].some(r => r.unresolved.length)) process.exitCode = 1;
