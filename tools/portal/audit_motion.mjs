// Run against a local production build, using the synthetic API and the same environment variables as audit_finding_ux.
import assert from 'node:assert/strict';
import { session } from './finding_ux_fixture.mjs';

if (process.env.PORTAL_ORIGIN) throw new Error('This check uses local files only');

async function layout(page, label) {
  await page.evaluate(() => document.fonts.ready);
  const problems = await page.evaluate(() => {
    const issues = [];
    const root = document.documentElement;
    if (root.scrollWidth > root.clientWidth) issues.push('horizontal scroll');
    const selector = [
      '.portal-home', '.portal-nav a', '.portal-actions', '.tab-link', '.stat', '.terrain-total',
      '.terrain-cta', '.terrain-pin', '.chart-card', '.finding-row', '.customer-card', '.rep-row', '.group-dialog .dialog-body',
    ].join(', ');
    for (const el of document.querySelectorAll(selector)) {
      const rect = el.getBoundingClientRect();
      if (!rect.width || !rect.height) continue;
      if (rect.x < -1 || rect.right > root.clientWidth + 1 || el.scrollWidth > el.clientWidth + 1) {
        issues.push([el.className, el.clientWidth, el.scrollWidth]);
      }
    }
    const links = [...document.querySelectorAll('.terrain a, .terrain button')].map(el => el.getBoundingClientRect());
    for (const [i, a] of links.entries()) {
      for (const b of links.slice(i + 1)) {
        if (a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom) issues.push('overlapping terrain links');
      }
    }
    return issues;
  });
  assert.deepEqual(problems, [], label + ' ' + JSON.stringify(problems));
}

async function run(options, callback) {
  const s = await session(options.width, options.height, options);
  try {
    await callback(s);
    assert.deepEqual(s.errors, []);
    assert.deepEqual(s.externals, []);
  } finally {
    await s.close();
  }
}

await run({ width: 1440, height: 960, motion: true }, async ({ page, visit, capture, dialog }) => {
  await visit('/overview');
  const canvas = page.locator('.terrain canvas');
  const sample = () => canvas.evaluate(el => el.toDataURL());
  const tick = () => page.evaluate(() => new Promise(resolve => {
    let frames = 8;
    function next() { if (--frames > 0) requestAnimationFrame(next); else resolve(); }
    requestAnimationFrame(next);
  }));
  const count = page.locator('.terrain-total strong');
  await page.waitForFunction(() => document.querySelector('.terrain-total strong')?.textContent.startsWith('37/'));
  await capture('motion-desktop');
  const moving = await sample();
  await tick();
  assert.ok(moving !== await sample(), 'the terrain moves');
  await page.locator('.terrain-motion').click();
  await page.waitForSelector('html[data-motion="reduced"]');
  await tick();
  const still = await sample();
  await tick();
  assert.ok(still === await sample(), 'pause stops the terrain');
  await page.locator('.terrain-motion').click();
  await page.waitForSelector('html:not([data-motion])');
  await tick();
  assert.match(await count.textContent(), /^37\/ 40$/);
  assert.ok(still !== await sample(), 'resume restarts the terrain');
  await page.locator('.theme-toggle').click();
  await page.waitForSelector('html[data-theme="dark"]');
  await page.waitForFunction(() => document.getAnimations().some(a => a.animationName === 'theme-reveal'));
  await page.waitForSelector('html:not([data-theme-reveal])');
  await page.locator('.theme-toggle').click();
  await page.waitForSelector('html[data-theme="light"]:not([data-theme-reveal])');
  await page.locator('.account-button').click();
  await page.locator('.account-menu a[href="/staff"]').waitFor();
  await page.keyboard.press('Escape');
  await page.locator('.chart-period').selectOption('4');
  assert.equal(await page.locator('.chart .chart-axis[text-anchor="middle"]').count(), 4);
  await page.locator('.chart-period').selectOption('8');
  await page.locator('.attention-toggle').click();
  assert.equal(await page.locator('.attention-item').count(), 6);
  await page.locator('.attention-toggle').click();
  await page.locator('.terrain-cta').click();
  await page.waitForURL('**/organizations?state=gap');
  await page.locator('.customer-card').first().waitFor();
  assert.equal(await page.locator('.customer-card').count(), 3);
  await page.locator('.portal-home').click();
  await page.locator('.stat-bad').click();
  await page.locator('.finding-row').first().waitFor();
  assert.equal(await page.locator('.finding-row').count(), 4);
  await page.locator('.queue-options > summary').click();
  const filters = page.locator('.queue-groups .filter-scroll');
  await filters.getByRole('button', { name: /Advarsler/ }).click();
  await page.waitForURL('**/findings?view=warning');
  await page.locator('.finding-row-warning').first().waitFor();
  assert.equal(await page.locator('.finding-row').count(), 11);
  await filters.getByRole('button', { name: /Alle/ }).click();
  await page.locator('.finding-row-critical').first().waitFor();
  const first = page.locator('.finding-row').first();
  await first.click();
  await dialog().waitFor();
  const title = dialog().locator('.dialog-heading h2');
  const initial = await title.innerText();
  await page.keyboard.press('ArrowRight');
  await page.waitForFunction(text => document.querySelector('.group-dialog[open] h2')?.textContent !== text, initial);
  assert.notEqual(await title.innerText(), initial);
  await page.keyboard.press('ArrowLeft');
  await dialog().getByRole('heading', { name: initial, exact: true }).waitFor();
  assert.equal(await title.innerText(), initial);
  await page.keyboard.press('Escape');
  await dialog().waitFor({ state: 'hidden' });
  await page.waitForFunction(() => document.activeElement === document.querySelector('.finding-row'));
  await page.locator('.portal-nav a[href="/reports"]').click();
  await page.locator('.rep-row').first().waitFor();
  // Week and month are report categories since the reports navigation was unified.
  await page.locator('.report-categories').getByRole('button', {name: 'Måned'}).click();
  await page.waitForURL('**/reports?month=*');
  await page.locator('.portal-home').click();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.locator('.terrain').waitFor();
  await page.locator('.terrain-motion').waitFor({ state: 'hidden' });
  await tick();
  const system = await sample();
  await tick();
  assert.ok(system === await sample(), 'system reduced motion stops the terrain');
  await capture('motion-overview');
  console.log('PASS motion, themes, menu, filters, keyboard, focus and period controls');
});

for (const [width, height, theme, language] of [
  [320, 640, 'light', 'en'], [390, 844, 'dark', 'nb'], [768, 1024, 'light', 'nn'],
  [930, 800, 'dark', 'en'], [1080, 800, 'light', 'nb'], [1440, 960, 'dark', 'nn'],
]) {
  await run({width, height, theme, language}, async ({page, visit, capture, dialog, org}) => {
    for (const path of ['overview', 'organizations', 'findings', 'reports', 'organizations/' + org]) {
      const label = 'motion-' + (path.includes('/') ? 'customer' : path) + '-' + width;
      await visit('/' + path);
      await capture(label);
      await layout(page, label);
      if (path === 'findings') {
        await page.locator('.finding-row').first().click();
        await dialog().waitFor();
        await capture('motion-dialog-' + width);
        await layout(page, label + '-dialog');
      }
    }
    console.log('PASS', width, theme, language);
  });
}
