import assert from 'node:assert/strict';
import { session } from './finding_ux_fixture.mjs';

assert(!process.env.PORTAL_ORIGIN, 'Only local synthetic device data is supported');
const webkit = process.argv.includes('--webkit');

async function inspect(platform, language, width, theme) {
  const mac = platform === 'macos';
  const test = await session(width, 890, { language, theme, webkit, prepare({ api, devices, assessments, reviews }) {
    const d = devices[0];
    const item = [...assessments.values()].find(a => a.subject.deviceId === d.id);
    d.platform = platform;
    for (const f of api.findings) if (f.subject?.deviceId === d.id) f.technicalState = 'resolved';
    assessments.clear();
    const stamp = d.lastFullScanAt;
    const since = new Date(new Date(stamp).valueOf() - 96 * 3600000).toISOString();
    const checks = mac ? ['MAC-012', 'MAC-006', 'MAC-014', 'MAC-002'] : ['WIN-026', 'WIN-029', 'WIN-015', 'WIN-003'];
    for (const [index, checkId] of checks.entries()) {
      assessments.set('test' + index, { ...item, id: 'row' + index, checkId, observedAt: stamp, result: 'pass',
        assessmentMode: 'assessed', freshness: 'fresh', reasonCode: null, severity: null, explanation: '' });
    }
    if (mac) reviews[0].software = null;
    reviews[0].diagnostics = {
      asOf: stamp, since, stale: false, scans: 10, totalChanges: 2,
      changes: [
        { at: stamp, kind: 'version', item: 'Example Browser', before: '1.0', after: '1.2' },
        { at: stamp, kind: mac ? 'automaticCheckEnabled' : 'publicEnabled', item: null, before: 'True', after: 'False' },
      ],
      correlations: mac ? [] : [{ at: stamp, name: 'Example Browser', before: '1.0', after: '1.2', additionalCrashes: 3 }],
      disk: { totalBytes: 256 * 1024 ** 3, freeBytes: 32 * 1024 ** 3, changeBytes: -4 * 1024 ** 3, since, samples: 10, estimatedDays: 32 },
      readings: [{ key: (mac ? 'MAC-012' : 'WIN-027') + '.capacityPercent', value: '81' },
        { key: (mac ? 'MAC-016' : 'WIN-036') + '.memoryMiB', value: '16384' }],
      applications: mac ? [
        { name: 'Example Browser', bundleId: 'example.test.browser', installed: '1.2', minimum: '1.3', status: 'outdated' },
        { name: 'Other', bundleId: 'example.' + 'x'.repeat(120), installed: null, minimum: null, status: 'unrated' },
      ] : [],
      applicationsComplete: mac ? false : null,
    };
  } });
  const { page, visit, devices, org, capture } = test;
  try {
    await visit('/organizations/' + org + '/devices?device=' + devices[0].id);
    const dialog = page.locator('dialog[open]').first();
    const filters = dialog.locator('.agent-filter button');
    await filters.last().waitFor();
    assert.equal(await filters.count(), 5);
    await filters.nth(3).click();
    assert.equal(await dialog.locator('.agent-results li').count(), 1);
    await filters.first().click();
    assert.equal(await dialog.locator('.agent-results li').count(), 4);
    const diagnostics = dialog.locator('.device-diagnostics');
    await diagnostics.waitFor();
    for (const detail of await diagnostics.locator('summary').all()) await detail.click();
    const text = await diagnostics.innerText();
    assert.match(text, /32\sGiB/);
    assert.match(text, /1.0\s→ 1.2/);
    assert.match(text, /81\s?%/);
    assert.match(text, /planlagt|planlagde|planned/);
    if (!mac) assert.equal(await diagnostics.locator('li strong').filter({ hasText: 'Example Browser' }).count(), 1);
    assert.doesNotMatch(text, /(?:health|agentReport|deviceReview|check|policy|care)\./);
    const overflows = await dialog.evaluate(el => [el, ...el.querySelectorAll('.agent-filter,.device-diagnostics,.device-diagnostics li')]
      .filter(node => node.scrollWidth - node.clientWidth > 2).map(node => node.className || node.tagName));
    assert.deepEqual(overflows, []);
    await diagnostics.locator('h3').evaluate(el => el.scrollIntoView({ block: 'center' }));
    await capture('diagnostics-' + platform + '-' + width);
    if (mac) {
      await diagnostics.locator('input[type=search]').fill('test.browser');
      const matches = diagnostics.locator('details:has(input[type=search]) ul li');
      assert.equal(await matches.count(), 1);
      assert.match(await matches.first().innerText(), /Example Browser/);
      await capture('applications-' + width);
    }
    assert.deepEqual(test.errors, []);
    assert.deepEqual(test.externals, []);
    console.log(platform, language, width, theme, 'ok');
  } finally { await test.close(); }
}

await inspect('windows', 'nb', 1440, 'light');
await inspect('windows', 'nn', 360, 'dark');
await inspect('macos', 'en', 390, 'light');
await inspect('macos', 'nb', 320, 'dark');
