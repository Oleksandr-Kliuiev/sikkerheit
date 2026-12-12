/** Compare the portal to the weekly and monthly documents from OneNumberReportFixture. Local synthetic data only. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { dir, session } from './finding_ux_fixture.mjs';

const samples = process.env.SIKKERHEIT_ONE_NUMBER_REPORT_ROOT;
assert(samples && !process.env.PORTAL_ORIGIN, 'Set SIKKERHEIT_ONE_NUMBER_REPORT_ROOT and unset PORTAL_ORIGIN');
const webkit = process.argv.includes('--webkit');

const periods = [
  { kind: 'weekly', key: 'week=2026-W49', file: 'week', periodStart: '2026-11-29T23:00:00Z', periodEnd: '2026-12-06T23:00:00Z' },
  { kind: 'monthly', key: 'month=2026-11', file: 'month', periodStart: '2026-10-31T23:00:00Z', periodEnd: '2026-11-30T23:00:00Z' },
];

async function compare(language, width, theme) {
  const summaries = await Promise.all(periods.map(async p =>
    JSON.parse(await readFile(join(samples, p.kind + '-' + language + '.summary.json'), 'utf8'))));
  const test = await session(width, 910, {
    language, theme, webkit,
    reportAutomation: { processingEnabled: true, scheduledReportsEnabled: true },
    prepare({ api }) {
      Object.assign(api.orgs[0].organization, { name: 'Kvist Elektro AS', reportLanguage: language });
    },
    async handle({ api, org, path, url, json, route }) {
      const organization = api.orgs[0].organization;
      const reports = periods.map(({ kind, periodStart, periodEnd }, i) => ({
        id: api.id(9702 + i), organizationId: org, language, kind, periodStart, periodEnd, timezone: 'Europe/Oslo',
        state: 'ready', format: 'html', version: 2, createdAt: new Date(Date.parse(periodEnd) + 7 * 3600000).toISOString(),
        summary: summaries[i], failureCode: null, replacesReportId: null, replacedByReportId: null,
      }));
      if (path === '/api/v1/reports') {
        const report = reports[periods.findIndex(p => url.searchParams.has(p.file))];
        const { periodStart, periodEnd } = report;
        await json({ items: [{ organization, periodStart, periodEnd, reports: [report] }], nextCursor: null });
      } else if (path.endsWith('/reports')) {
        await json({ items: reports, nextCursor: null });
      } else if (path.endsWith('/print')) {
        const { file } = periods[reports.findIndex(r => path.endsWith('/' + r.id + '/print'))];
        await route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8',
          body: await readFile(join(samples, file + '-' + language + '.html')) });
      } else {
        return false;
      }
      return true;
    },
  });
  const { page, org } = test;
  const fits = async () => assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  try {
    for (const { kind, key } of periods) {
      await test.visit('/reports?' + key);
      const preview = page.locator('.rep-preview');
      await preview.locator('.paper-facts').waitFor();
      await fits();
      const [opened, fixed] = await preview.locator('.paper-facts dd').allTextContents();
      const [critical, warnings] = await preview.locator('.paper-kpis dd').allTextContents();
      const [pcs, results] = await preview.locator('.paper-coverage dd').allTextContents();
      assert.deepEqual([critical, warnings, fixed, opened], ['0', '17', '2', kind === 'weekly' ? '7' : '14']);
      assert.deepEqual([pcs, results], language === 'en' ? ['6 of 7', '38 of 42'] : ['6 av 7', '38 av 42']);
      assert.match(await preview.locator('.paper-note').innerText(), /4 (av|of) 11/);
      // Scroll to the final line at phone height. The fixed navigation must leave it readable.
      const last = preview.locator('.paper-note li').last();
      await last.evaluate(node => node.scrollIntoView({ block: 'center', behavior: 'instant' }));
      assert(await last.evaluate(node => {
        const { left, top, width, height } = node.getBoundingClientRect();
        return node.contains(document.elementFromPoint(left + width / 2, top + height / 2));
      }));
      // Capture the entire sheet without either fixed bar crossing the screenshot.
      await page.setViewportSize({ width, height: 1250 });
      await preview.evaluate(node => node.scrollIntoView({ block: 'center', behavior: 'instant' }));
      await preview.screenshot({ path: join(dir, 'evidence', kind + '-' + width + '.png'), animations: 'disabled' });
      await page.setViewportSize({ width, height: 910 });
      await preview.locator('a.button-primary').click();
      const frame = page.locator('iframe.report-view-frame:not(.report-view-frame-hidden)').contentFrame();
      const figures = frame.locator('article.' + kind + ' .figures .fig > b');
      await figures.first().waitFor();
      const expected = kind === 'weekly' ? [fixed, opened, '7'] : [critical, fixed, opened, pcs];
      assert.deepEqual((await figures.allInnerTexts()).slice(0, expected.length), expected);
    }
    await test.visit('/organizations/' + org);
    await page.locator('.report-latest details summary').first().click();
    assert.equal(await page.locator('.report-latest').count(), 2);
    await fits();
    await test.visit('/organizations/' + org + '/reports');
    await page.locator('.report-period').first().waitFor();
    assert.equal(await page.locator('tr:has(.report-period) .badge-warn').count(), 2);
    await fits();
    assert.deepEqual(test.errors, []);
    assert.deepEqual(test.externals, []);
    console.log('PASS', webkit ? 'WebKit' : 'Chromium', width, language);
  } finally {
    await test.close();
  }
}

for (const [language, width, theme] of [['nb', 1440, 'light'], ['nn', 390, 'dark'], ['en', 320, 'light'], ['nb', 1180, 'dark']]) {
  await compare(language, width, theme);
}
