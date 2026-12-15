/** Layout of rare portal states that once broke, at the four looks the portal is checked in: a page whose list could not
 *  be read, a replaced report version, long PC names in the table and in the approval notice, the phone-sized overview
 *  hero, the names on the reports page, the same tools on both report pages, and the collection runs on a phone.
 *  Synthetic data only, no live traffic. Run after `npm run build` (or point PORTAL_DIST at a build). */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { session } from './finding_ux_fixture.mjs';

assert(!process.env.PORTAL_ORIGIN, 'Local UI and synthetic data only');
const root = resolve(import.meta.dirname, '../..');
const ago = (hours) => new Date(Date.now() - hours * 3600000).toISOString();
const words = (language) => {
  const dictionary = JSON.parse(readFileSync(join(root, `src/Portal/src/i18n/${language}.json`), 'utf8'));
  return (key, params = {}) => String(dictionary[key] ?? key).replace(/\{(\w+)\}/g, (_, name) => String(params[name] ?? ''));
};

/** The names that a browser put on two lines inside the box: half a name at a line's end («MacBook-DESIGN-», «2») reads
 *  as another one. Measured on the text as drawn, whatever markup holds it. */
const brokenNames = (box, names) => box.evaluate((root, names) => {
  const broken = new Set(), walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    for (const name of names) {
      for (let at = node.data.indexOf(name); at >= 0; at = node.data.indexOf(name, at + 1)) {
        const range = document.createRange();
        range.setStart(node, at);
        range.setEnd(node, at + name.length);
        const tops = [...range.getClientRects()].filter((rect) => rect.width > 1).map((rect) => rect.top).sort((x, y) => x - y);
        if (tops.length && tops.at(-1) - tops[0] > 4) broken.add(name);
      }
    }
  }
  return [...broken];
}, names);

async function inspect(language, width, theme) {
  const t = words(language);
  const state = {};
  const test = await session(width, 900, {
    language, theme, role: 'Admin',
    reportAutomation: { processingEnabled: true, scheduledReportsEnabled: true },
    prepare({ api, devices, reviews }) {
      for (const [n, name] of [[982, 'MacBook-DESIGN-2'], [983, 'RESEPSJON-PC-03']]) {
        devices.push({ ...devices[0], id: api.id(n), displayName: name });
        reviews.push({ ...reviews[0], deviceId: api.id(n) });
      }
    },
    async handle(request) { return Boolean(state.handle && await state.handle(request)); },
  });
  const { page, org, api } = test;
  const look = `${language} ${width} ${theme}`;
  const main = page.locator('main');
  // Every state is measured before the look fails, so one run names each defect that came back.
  const problems = [];
  const expect = (ok, message) => { if (!ok) problems.push(message); };
  const fits = async (label) => expect(await page.evaluate(() =>
    document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1), `${label}: the page scrolls sideways`);
  try {
    // The page's own action ends its header line also when the list beside it could not be read (503).
    state.handle = async ({ path, json }) => {
      if (path !== '/api/v1/organizations') return false;
      await json({ code: 'temporarily_unavailable' }, 503);
      return true;
    };
    for (const path of ['/organizations', '/overview']) {
      await test.visit(path);
      await main.locator('.message').first().waitFor();
      const gap = await page.evaluate(() => {
        const header = document.querySelector('main .page-header');
        const action = header && [...header.querySelectorAll('.button')].at(-1);
        if (!header || !action) return null;
        return header.getBoundingClientRect().right - parseFloat(getComputedStyle(header).paddingRight) - action.getBoundingClientRect().right;
      });
      expect(gap !== null && Math.abs(gap) <= 1.5, `${path}: the header's action stands ${gap?.toFixed(0)} px from the line end`);
      await fits(path);
    }

    // A replaced report version: its toggle keeps 8 px to the table it opens.
    const month = { id: api.id(9500), organizationId: org, language: 'nb', kind: 'monthly', version: 2, state: 'ready',
      createdAt: '2026-12-01T05:00:00Z', periodStart: '2026-10-31T23:00:00Z', periodEnd: '2026-11-30T23:00:00Z', timezone: 'Europe/Oslo',
      format: 'html', summary: null, failureCode: null, replacesReportId: api.id(9502), replacedByReportId: null };
    const week = { ...month, id: api.id(9501), kind: 'weekly', version: 1, replacesReportId: null, createdAt: '2026-12-07T05:00:00Z',
      periodStart: '2026-11-29T23:00:00Z', periodEnd: '2026-12-06T23:00:00Z' };
    const old = { ...month, id: api.id(9502), version: 1, replacesReportId: null, replacedByReportId: month.id };
    state.handle = async ({ path, json }) => {
      if (path !== `/api/v1/organizations/${org}/reports`) return false;
      await json({ items: [week, month, old], nextCursor: null });
      return true;
    };
    await test.visit(`/organizations/${org}/reports`);
    const toggle = main.locator('.report-archive button.button-link[aria-expanded]').first();
    await toggle.click();
    await main.locator('.report-replaced').first().waitFor();
    const toggleGap = await toggle.evaluate((button) => {
      const table = button.parentElement?.querySelector('.reports-table');
      return table ? table.getBoundingClientRect().top - button.getBoundingClientRect().bottom : null;
    });
    expect(toggleGap !== null && toggleGap >= 8, `replaced versions: ${toggleGap?.toFixed(0)} px between the toggle and its table`);
    await fits('customer reports');

    // PC names keep their hyphenated parts together, the table keeps its last column in view, and so does the approval notice.
    state.handle = async ({ path, json }) => {
      if (path !== '/api/v1/pending-registrations') return false;
      await json({ items: [{ requestId: api.id(855), displayName: 'LAB-TEST-01', keyProtection: 'tpm', createdAt: ago(1), expiresAt: ago(-24) }],
        nextCursor: null });
      return true;
    };
    await test.visit(`/organizations/${org}/devices`);
    await main.locator('.device-table').getByText('RESEPSJON-PC-03').waitFor();
    const splitNames = await brokenNames(main.locator('.device-table'), ['MacBook-DESIGN-2', 'RESEPSJON-PC-03']);
    expect(!splitNames.length, `PC names broken at a hyphen: ${splitNames.join(', ')}`);
    if (width >= 760) {
      expect(await main.locator('.device-table').evaluate((wrap) => wrap.scrollWidth <= wrap.clientWidth + 1),
        'the PC table hides its last column behind a sideways scroll');
    }
    await main.getByRole('button', { name: t('pendingRegistration.action'), exact: true }).first().click();
    const notice = main.locator('.message', { hasText: 'LAB-TEST-01' }).first();
    await notice.waitFor();
    const splitNotice = await brokenNames(notice, ['LAB-TEST-01']);
    expect(!splitNotice.length, `names in the approval notice broken: ${splitNotice.join(', ')}`);
    await fits('devices');

    // Collection runs: the box that scrolls sideways on a phone is reachable by keyboard and has a name.
    state.handle = async ({ path, json }) => {
      if (path !== `/api/v1/organizations/${org}/collection-runs`) return false;
      await json({ items: [{ id: api.id(7100), trigger: 'scheduled', state: 'completed', queuedAt: ago(3), startedAt: ago(3),
        completedAt: ago(2.9), failureCode: null, capabilities: [], progress: null }], nextCursor: null });
      return true;
    };
    await test.visit(`/organizations/${org}`);
    const runs = main.locator('section:has(#runs-title) .table-wrap');
    await runs.waitFor();
    expect(await runs.getAttribute('tabindex') === '0', 'the runs table that scrolls sideways cannot take focus');
    expect(await runs.getAttribute('aria-label') === t('runs.title'), 'the runs table has no name');
    await fits('customer overview');

    // The phone-sized hero: its link stays on two lines at most, and drops its icon below 360 px.
    state.handle = null;
    await test.visit('/overview');
    if (width <= 660) {
      const cta = main.locator('.terrain-compact .terrain-cta');
      await cta.waitFor();
      const lines = await cta.evaluate((link) => {
        const tops = [], walker = document.createTreeWalker(link, NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
          const range = document.createRange();
          range.selectNodeContents(node);
          for (const rect of range.getClientRects()) if (rect.width > 1) tops.push(rect.top);
        }
        // Words of one line in two sizes (a bold count) start a few pixels apart.
        return tops.sort((a, b) => a - b).filter((top, index, all) => index === 0 || top - all[index - 1] > 6).length;
      });
      expect(lines <= 2, `the hero link takes ${lines} lines`);
      if (width < 360) expect(!await cta.locator('.icon').evaluateAll((icons) => icons.some((icon) => getComputedStyle(icon).display !== 'none')),
        'the hero link keeps its icon below 360 px');
    }
    await fits('overview');

    // The reports page: a customer's name keeps a readable width beside its badges, and its tools come in the same order
    // as on the revisions page (filters, then search).
    await test.visit('/reports');
    await main.locator('.rep-name').first().waitFor();
    const narrowNames = await main.locator('.rep-name').evaluateAll((names) => {
      const rem = parseFloat(getComputedStyle(document.documentElement).fontSize);
      return names.filter((name) => name.getBoundingClientRect().width + 1 < Math.min(6.5 * rem, name.parentElement.clientWidth)).map((name) => name.textContent);
    });
    expect(!narrowNames.length, `customer names squeezed on the reports page: ${narrowNames.join(', ')}`);
    const filtersFirst = (box, search) => main.locator(box).first().evaluate((tools, search) => {
      const filters = tools.querySelector('.report-filters'), field = tools.querySelector(search);
      return Boolean(filters && field && filters.compareDocumentPosition(field) & Node.DOCUMENT_POSITION_FOLLOWING);
    }, search);
    expect(await filtersFirst('.rep-list', '.report-search'), 'weekly page: filters do not come before the search');
    await fits('reports');
    state.handle = async ({ path, json }) => {
      if (!path.endsWith('/revisions')) return false;
      await json({ items: [], nextCursor: null });
      return true;
    };
    await test.visit('/reports?kind=revision');
    await main.locator('.report-archive-tools').first().waitFor();
    expect(await filtersFirst('.report-archive-tools', '.search-field'), 'revisions page: filters do not come before the search, as on the weekly page');
    await fits('revisions');

    expect(!test.errors.length, `runtime errors: ${test.errors.join(' | ')}`);
    expect(!test.externals.length, `external requests: ${test.externals.join(', ')}`);
    for (const problem of problems) console.log('FAIL', look, '·', problem);
    if (!problems.length) console.log('PASS', look);
    return problems.length;
  } finally { await test.close(); }
}

let failed = 0;
for (const look of [['nb', 1440, 'light'], ['nn', 768, 'dark'], ['nb', 390, 'dark'], ['en', 320, 'light']]) failed += await inspect(...look);
assert.equal(failed, 0, `${failed} layout problems in rare states`);
