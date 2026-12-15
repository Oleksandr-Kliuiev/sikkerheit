/** Local synthetic queue, version confirmation and frozen v19 reports. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { session } from './finding_ux_fixture.mjs';

assert(!process.env.PORTAL_ORIGIN, 'This audit uses synthetic data only');
const webkit = process.argv.includes('--webkit');
const samples = process.env.SIKKERHEIT_CARE_SAMPLES;

async function inspect(language, width, theme) {
  const ago = hours => new Date(Date.now() - hours * 3600000).toISOString();
  const test = await session(width, 900, {
    webkit, language, theme,
    prepare({ api, devices }) {
      api.findings[3].reopenedAt = ago(2);
      devices[0].agentVersion = '0.3.15';
      devices[0].health = {
        version: '0.3.15', previousVersion: '0.3.14', versionSince: ago(60), checkedInAt: ago(2), measuredAt: ago(2),
        verifiedAt: ago(2), supportedScanAt: ago(2), missingChecks: [], timeouts: [], queueDepth: 1, cpuPercent: 7,
        cpuSeconds: 405, resourceAlert: null, memoryMiB: 64, abandoned: 0, dropped: 0, rejected: 0, starts: 1,
        configRejected: false, lastCrashAt: null, signals: [{ kind: 'battery', since: ago(110), before: 91, after: 83, days: null }],
      };
      devices[1].lastSeenAt = ago(100);
      devices[1].lastFullScanAt = ago(100);
      devices[0].timeoutHistory = [{
        checkId: 'WIN-024', attempts: 8, timeouts: 2, collected: 6, consecutiveTimeouts: 0,
        lastTimeoutVersion: '0.3.14', lastCollectedVersion: '0.3.15',
        lastAttemptAt: ago(2), lastCollectedAt: ago(2), lastTimeoutAt: ago(10), latest: 'collected',
      }];
      devices[1].timeoutHistory = [{
        checkId: 'WIN-024', attempts: 6, timeouts: 5, collected: 0, consecutiveTimeouts: 4,
        lastTimeoutVersion: null, lastCollectedVersion: null,
        lastAttemptAt: ago(100), lastCollectedAt: null, lastTimeoutAt: ago(100), latest: 'timeout',
      }];
    },
  });
  const { page, capture } = test;
  const fits = async () => {
    const excess = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.ok(excess <= 1, 'Horizontal overflow by ' + excess + ' pixels at ' + width);
  };
  try {
    await test.visit('/overview/today');
    const filters = page.locator('.today .agent-filter button');
    const rows = page.locator('.care-list > li');
    const choose = (index, name) => width > 720 ? filters.nth(index).click() :
      page.locator('.care-mobile select').selectOption(name);
    await rows.first().waitFor({ timeout: 9000 });
    assert.equal(await filters.count(), 10);
    assert.doesNotMatch(await page.locator('.today').innerText(), /(?:care|health|check|agentReport)\.[A-Za-z]/);
    await fits();
    await capture('today-' + width);
    await choose(5, 'cluster');
    await page.waitForURL('**/overview/today?view=cluster');
    await rows.filter({ hasText: 'Utdatert' }).locator('button').click({ timeout: 5000 });
    await page.locator('dialog[open]').first().waitFor();
    await page.keyboard.press('Escape');
    await page.locator('dialog[open]').first().waitFor({ state: 'hidden', timeout: 5000 });
    await choose(6, 'prevention');
    await rows.locator('h3').filter({ hasText: 'KONTOR-01' }).first().waitFor({ timeout: 5000 });
    assert.match(await rows.first().innerText(), /91.*83/);
    await choose(9, 'timeouts');
    await page.locator('.today .timeout-history').first().waitFor();
    assert.equal(await rows.count(), 2);
    assert.match(await rows.first().innerText(), /SALG-02/);
    const filter = page.locator('.care-tools select').last();
    await filter.selectOption('none');
    assert.equal(await rows.count(), 1);
    assert.match(await rows.first().innerText(), /SALG-02/);
    const search = page.locator('.today input[type=search]');
    await search.fill('WIN-003');
    assert.equal(await rows.count(), 0);
    await search.fill('win-024');
    await filter.selectOption('streak');
    assert.equal(await rows.count(), 1);
    await filter.selectOption('recovered');
    assert.match(await rows.first().innerText(), /KONTOR-01/);
    assert.match(await rows.first().locator('.timeout-history').innerText(), /0\.3\.14[\s\S]*0\.3\.15/);
    await search.fill('');
    await filter.selectOption('all');
    assert.doesNotMatch(await page.locator('.today').innerText(), /(?:care|check)\.[A-Za-z]|\{[a-z]+\}/);
    await fits();
    await capture('timeouts-' + width);
    await choose(8, 'versions');
    await page.locator('.today input[type=checkbox]').waitFor();
    await rows.nth(1).waitFor({ timeout: 3000 });
    assert.equal(await rows.count(), 2);
    await page.locator('.today input[type=checkbox]').check();
    assert.equal(await rows.count(), 1);
    assert.match(await rows.first().innerText(), /SALG-02/);
    await page.locator('.today input[type=checkbox]').uncheck();
    await page.locator('.today select').last().selectOption('0.3.15');
    assert.equal(await rows.count(), 1);
    assert.match(await rows.first().innerText(), /0.3.14\s→ 0.3.15/);
    await fits();
    await capture('versions-' + width);
    await rows.locator('a').click();
    const health = page.locator('dialog[open] .agent-health');
    await health.locator('summary').first().click({ timeout: 8000 });
    assert.match(await health.innerText(), /64\sMiB/);
    await health.locator('details:has(.timeout-history) summary').click();
    assert.match(await health.locator('.timeout-history').innerText(), /8.*2.*6/);
    await fits();
    const previous = test.devices[1];
    Object.assign(previous, {
      agentVersion: '0.3.12', lastSeenAt: ago(1), lastFullScanAt: null,
      health: { ...test.devices[0].health, version: '0.3.12', previousVersion: null, verifiedAt: null,
        missingChecks: ['WIN-025'], signals: [] },
    });
    previous.latestCollection = {
      agentVersion: previous.agentVersion, completedAt: ago(2), policyVersion: 7, currentPolicyVersion: 7,
      reported: 24, expected: 25, matchesRequest: true, missingChecks: ['WIN-025'],
      unsupportedChecks: ['WIN-025'], capabilitiesAt: ago(1),
      errors: [{ checkId: 'WIN-024', reasons: ['collector_timeout'], attempts: 6, failures: 6, consecutiveFailures: 6,
        lastCollectedAt: null }],
    };
    await test.visit('/organizations/' + test.org + '/devices?device=' + previous.id);
    const contact = page.locator('dialog[open] .agent-contact');
    await contact.waitFor({ timeout: 8000 });
    assert.equal(await page.locator('dialog[open] .timeout-history').isVisible(), true);
    assert.equal(await contact.locator('dt').count(), 3);
    assert.match(await contact.locator('.scan-counts').innerText(), /24.*25/);
    assert.match(await contact.locator('.scan-errors').innerText(), /WIN-024/);
    await contact.locator('.scan-coverage summary').click();
    assert.match(await contact.innerText(), /WIN-025/);
    assert.doesNotMatch(await contact.innerText(), /scan\.[a-zA-Z]/);
    assert.ok(await contact.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
    await capture('scan-coverage-' + width);
    assert.doesNotMatch(await contact.innerText(), /(?:care|agentReport)\./);
    await fits();
    // A limited agent can repeat supported checks. Only this device should have a pending request after reload.
    const dialog = page.locator('dialog[open]');
    const request = dialog.getByRole('button', { name: language === 'en' ? 'Request a new collection' : 'Be om ny innsamling', exact: true });
    const waiting = dialog.getByRole('button', { name: /^(Waiting for the agent|Vent[ae]r på agenten)$/ });
    const sent = () => test.requests.filter(r => r.method === 'POST' && r.path.endsWith('/scan-requests')).map(r => r.path);
    assert.deepEqual(sent(), []);
    await request.click({ timeout: 8000 });
    await waiting.waitFor({ timeout: 8000 });
    assert.ok(await waiting.isDisabled());
    await page.reload();
    await waiting.waitFor({ timeout: 8000 });
    assert.ok(await waiting.isDisabled());
    assert.deepEqual(sent(), ['/api/v1/organizations/' + test.org + '/devices/' + previous.id + '/scan-requests']);
    await fits();
    if (samples) {
      for (const kind of ['weekly', 'monthly']) {
        const report = await test.context.newPage();
        await report.setContent(await readFile(join(samples, kind + '-' + language + '.html'), 'utf8'));
        const insights = report.locator('.insights');
        assert.equal(await insights.count(), 1);
        assert.doesNotMatch(await insights.innerText(), /(?:ins|read)\.|\{[a-z]+\}/);
        assert.equal(await insights.locator('dt').count(), kind === 'weekly' ? 0 : 4);
        assert.ok(await insights.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
        await insights.scrollIntoViewIfNeeded();
        await insights.screenshot({ path: join(samples, kind + '-' + width + '.png') });
        await report.emulateMedia({ media: 'print' });
        assert.ok(await insights.isVisible());
        await report.close();
      }
    }
    assert.deepEqual(test.errors, []);
    assert.deepEqual(test.externals, []);
    console.log('PASS', webkit ? 'WebKit' : 'Chromium', width, language);
  } finally { await test.close(); }
}

for (const params of [['nb', 1440, 'light'], ['nn', 390, 'dark'], ['en', 320, 'light']]) await inspect(...params);
