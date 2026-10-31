/** Negative controls for the report QA harness, using synthetic inline HTML only. Not renderer qualification. */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { structureInPage, phoneScrolling, credentialTarget, STRESS_NAME, stressNamesInPage, printInPage } from './report_layout_checks.mjs';

const require = createRequire(import.meta.url), { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const source = await readFile(resolve(import.meta.dirname, '../../src/Sikkerheit.Host/Reports/ReportHtml.Responsive.cs'), 'utf8');
const css = source.match(/private const string ResponsiveTableCss = """([\s\S]*?)""";/)[1];
const table = '<table><thead><tr><th>Check</th><th>Applies to</th><th>Severity</th><th>Status</th><th>Opened</th></tr></thead>'
  + '<tbody><tr><td>Review credential protection WIN-025</td><td>QA-PC</td><td>Critical</td><td>New</td><td>2026-10-30 09:28</td></tr></tbody></table>';
const frame = `<div class="table-frame"><p class="table-scroll-hint" aria-hidden="true">Scroll sideways.</p>`
  + `<div class="table-scroll" tabindex="0" role="region" aria-label="Scroll sideways.">${table}</div></div>`;
const html = (body = frame, styles = css) => '<!doctype html><html lang="en"><head><title>Report layout negative controls</title><style>'
  + 'body{margin:0;padding:16px;font:14px/1.5 sans-serif}*{box-sizing:border-box}table{width:100%;border-collapse:collapse}'
  + 'th,td{padding:8px;overflow-wrap:anywhere} :root{--ink:#222;--muted:#555;--line:#ddd}'
  + styles + '</style></head><body><main>' + body + '</main></body></html>';
const browser = await chromium.launch({ executablePath: process.env.QA_CHROMIUM, headless: true });
const cases = [];
try {
  const context = await browser.newContext({ viewport: { width: 320, height: 960 } });
  await context.route('**/*', route => route.abort());
  const page = await context.newPage();
  await page.setContent(html());
  assert.deepEqual((await page.evaluate(structureInPage)).problems, []);
  assert.equal(await credentialTarget(page, true).locator('thead th').count(), 5);
  const scrolling = await phoneScrolling(page);
  assert.equal(scrolling.length, 1); assert.equal(scrolling[0].moved, true); assert.equal(scrolling[0].lastReachable, true);
  cases.push('valid_five_column_keyboard_scroll');
  for (const width of [794, 320]) {
    await page.setViewportSize({ width, height: 960 }); await page.setContent(html());
    assert.equal(await page.evaluate(stressNamesInPage, { assessed: true, stress: STRESS_NAME }), 1);
    await page.emulateMedia({ media: 'print' });
    assert.deepEqual((await page.evaluate(printInPage, STRESS_NAME)).problems, []);
    cases.push(`valid_print_stress_${width}`); await page.emulateMedia({ media: 'screen' });
  }
  for (const [name, body, expected] of [
    ['old_unwrapped_table', table, 'one_scroll_region_per_qualified_table'],
    ['nested_monthly_wrapper', `<div class="table-wrap">${frame}</div>`, 'legacy_monthly_overflow_wrapper_remains'],
    ['duplicate_hint', frame.replace('<div class="table-scroll"', '<p class="table-scroll-hint">Duplicate</p><div class="table-scroll"'), 'one_hint_per_region'],
    ['missing_keyboard_focus', frame.replace('tabindex="0"', ''), 'table_0_keyboard_region'],
  ]) {
    await page.setContent(html(body));
    assert.ok((await page.evaluate(structureInPage)).problems.includes(expected), name); cases.push(name);
  }
  await page.setContent(html(frame, css.replace('@media print {', '@media never {')));
  await page.evaluate(stressNamesInPage, { assessed: true, stress: STRESS_NAME }); await page.emulateMedia({ media: 'print' });
  assert.ok((await page.evaluate(printInPage, STRESS_NAME)).problems.length > 0);
  cases.push('missing_print_reset_rejected'); await context.close();
} finally { await browser.close(); }
const result = { passed: true, syntheticInlineHarnessControlsOnly: true, actualRendererQualified: false, cases };
if (process.argv[2]) await writeFile(resolve(process.argv[2]), JSON.stringify(result, null, 2));
console.log(JSON.stringify(result));
