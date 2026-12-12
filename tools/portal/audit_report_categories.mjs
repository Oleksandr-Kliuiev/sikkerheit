/** Exercise both entries to Reports with synthetic documents and a cursor crossing. No live traffic. */
import assert from 'node:assert/strict';
import { session } from './finding_ux_fixture.mjs';

assert(!process.env.PORTAL_ORIGIN, 'Local UI and synthetic data only');
const webkit = process.argv.includes('--webkit');

async function inspect(language, width, theme, role) {
  const test = await session(width, 905, {
    language, theme, webkit, role,
    reportAutomation: { processingEnabled: true, scheduledReportsEnabled: true },
    async handle({ api, org, path, url, json, route }) {
      const customer = api.orgs[0].organization;
      const summary = { openCritical: 1, openWarning: 5, opened: 3, verified: 2, freshPairs: 28, requiredPairs: 30,
        coverageAt: 28 / 30, unavailable: 2, lastRunState: 'completed' };
      const month = { id: api.id(9500), organizationId: org, language: 'nb', kind: 'monthly', version: 2, state: 'ready',
        createdAt: '2026-12-01T05:00:00Z', periodStart: '2026-10-31T23:00:00Z', periodEnd: '2026-11-30T23:00:00Z',
        timezone: 'Europe/Oslo', format: 'html', summary, failureCode: null, replacesReportId: api.id(9502), replacedByReportId: null };
      const week = { ...month, id: api.id(9501), kind: 'weekly', version: 1, replacesReportId: null,
        periodStart: '2026-11-29T23:00:00Z', periodEnd: '2026-12-06T23:00:00Z', createdAt: '2026-12-07T05:00:00Z',
        summary: { ...summary, unavailable: 0, freshPairs: 30, coverageAt: 1 } };
      const old = { ...month, id: api.id(9502), version: 1, replacesReportId: null, replacedByReportId: month.id };
      if (path === '/api/v1/reports') {
        const report = url.searchParams.has('month') ? month : week;
        const items = api.orgs.slice(0, 7).map(({ organization }, i) => ({
          organization, periodStart: report.periodStart, periodEnd: report.periodEnd,
          reports: i === 1 ? [] : [{ ...report, state: i === 2 ? 'failed' : i === 3 ? 'queued' : 'ready' }],
        }));
        await json({ items, nextCursor: null });
      } else if (path.endsWith('/reports')) {
        await json(url.searchParams.get('cursor') === 'next' ? { items: [month, old], nextCursor: null } :
          { items: [week], nextCursor: 'next' });
      } else if (path.endsWith('/revisions')) {
        const previous = { id: api.id(9550), number: '1-2026', state: 'final', periodStart: '2026-01-01T00:00:00Z',
          periodEnd: '2026-06-30T21:59:59Z', finalizedAt: '2026-07-01T10:00:00Z' };
        const draft = { ...previous, id: api.id(9551), number: '2-2026', state: 'draft', periodStart: '2026-07-01T00:00:00Z',
          periodEnd: '2026-12-01T00:00:00Z', finalizedAt: null };
        await json({ items: path.includes(customer.id) ? [draft, previous] : path.includes(api.id(2)) ? [previous] : [], nextCursor: null });
      } else if (path.endsWith('/print')) {
        await route.fulfill({ status: 200, contentType: 'text/html', body: '<article class="paper monthly"><h1>November 2026</h1></article>' });
      } else return false;
      return true;
    },
  });
  const { page, org, capture } = test;
  page.setDefaultTimeout(9000);
  const fits = async label => {
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1), label);
    const clipped = await page.locator('.report-categories > *, .reports-table, .report-revision-list > li, .report-new, .rep-actions .button, .tab-link').evaluateAll(
      nodes => nodes.filter(el => el.scrollWidth > el.clientWidth + 2).map(el => el.className || el.tagName));
    assert.deepEqual(clipped, [], label);
    if (width < 760) {
      assert.ok(await page.locator('.tabbar .tab-link').evaluateAll(links =>
        links.length > 0 && links.every(link => parseFloat(getComputedStyle(link).fontSize) >= 12)), 'mobile text size');
      const brokenWords = await page.locator('.tabbar .tab-link, .rep-actions .button').evaluateAll(controls => {
        const split = [];
        for (const control of controls) {
          const walker = document.createTreeWalker(control, NodeFilter.SHOW_TEXT);
          for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            for (const word of node.data.matchAll(/\p{L}+/gu)) {
              const range = document.createRange();
              range.setStart(node, word.index);
              range.setEnd(node, word.index + word[0].length);
              if (new Set(Array.from(range.getClientRects(), rect => Math.round(rect.top))).size > 1) split.push(word[0]);
            }
          }
        }
        return split;
      });
      assert.deepEqual(brokenWords, [], 'words should not split inside mobile controls');
    }
    assert.doesNotMatch(await page.locator('main').innerText(), /reportNav\.|weekly\.state\.|undefined|NaN/);
  };
  try {
    await test.visit('/reports?month=2026-11&customer=' + org);
    await page.locator('.rep-preview .report-crosslink').waitFor();
    assert.equal(test.requests.some(r => r.path.endsWith('/revisions')), false);
    await fits('portfolio');
    await capture('portfolio-' + width);
    if (width < 760) {
      const states = page.locator('.rep-list .report-filters select');
      await states.selectOption('failed');
      await page.waitForURL(/status=failed/);
      await page.locator('.rep-row').nth(1).waitFor({ state: 'detached' });
      assert.equal(await page.locator('.rep-row').count(), 1);
      await states.selectOption('');
      await page.locator('.rep-preview .report-crosslink').waitFor();
      await page.locator('.rep-row').nth(6).waitFor();
      assert.equal(await page.locator('.rep-row').count(), 7);
    }
    await page.locator('.report-crosslink').click();
    const rows = page.locator('tr:has(.report-period)');
    await rows.first().waitFor();
    assert.equal(await rows.count(), 1);
    assert.match(page.url(), /reports\?month=2026-11/);
    await fits('filtered archive');
    assert.equal(await page.locator('.report-archive .report-filters').count(), 0);
    assert.ok(await rows.first().evaluate(el => el.getBoundingClientRect().top < innerHeight - 70), 'first period visible');
    await capture('archive-month-' + width);
    await page.locator('.report-archive button[aria-expanded=false].button-link').first().click();
    await page.locator('.report-replaced').waitFor();
    assert.equal(await rows.count(), 2);
    await page.locator('.report-categories > button').first().click();
    await page.locator('.report-categories > button[aria-pressed=true]').first().waitFor();
    await rows.nth(1).waitFor();
    assert.equal(await rows.count(), 2);
    await fits('combined archive');
    if (role === 'Reader') assert.equal(await page.locator('.report-new').count(), 0);
    await capture('archive-' + width);
    await rows.nth(1).locator('.report-period-link').click();
    await page.waitForURL('**/reports?month=2026-11&customer=' + org);
    await page.locator('.rep-preview a.button-primary').click();
    const back = page.locator('.report-view-page .crumbs a').last();
    await back.waitFor();
    assert.equal(await back.getAttribute('href'), '/reports?month=2026-11&customer=' + org);
    await back.click();
    await page.locator('.report-categories > button').last().click();
    await page.locator('.report-revision-docs a').nth(1).waitFor();
    await fits('revision');
    await capture('revisions-' + width);
    await page.locator('.report-revision-list .button-secondary').first().click();
    await page.locator('.revision-list li').nth(1).waitFor();
    assert.equal(await page.locator('.report-categories a[aria-current=page]').count(), 1);
    await fits('customer revision');
    assert.deepEqual(test.errors, []);
    assert.deepEqual(test.externals, []);
    console.log('PASS', webkit ? 'WebKit' : 'Chromium', width, language, role);
  } finally { await test.close(); }
}

for (const args of [['nb', 1440, 'light', 'Technician'], ['nn', 390, 'dark', 'Reader'], ['en', 320, 'light', 'Technician']]) await inspect(...args);
