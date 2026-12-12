// Exercise the exact public script in its own browser context with no portal or API session.
import { createRequire } from 'node:module';
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const file = new URL('../../src/Sikkerheit.Host/Installation/InvitePage.Assets.cs', import.meta.url);
const source = await readFile(file, 'utf8');
const script = source.split('public const string Script = """')[1].split('"""')[0];
const states = ['waiting', 'failed', 'requesting', 'expired', 'downloaded', 'installed', 'offline', 'paused'];
const html = `<body data-state="waiting" data-base="/i/lab">
  <button data-lang="nn">NN</button><button data-lang="en">EN</button>
  <div id="download"><a href="/i/lab/fil" id="download-link" download="test.msi">Download</a></div>
  <button hidden id="status-retry">Retry</button>
  <div id="status">${states.map(state => `<div data-s="${state}" hidden>${state}</div>`).join('')}</div>
  <script>${script}</script>`;
const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
try {
  for (const language of ['nn','en']) {
    const page = await browser.newPage({userAgent:'Windows NT 10.0', acceptDownloads:true});
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.clock.install();
    let status = 503;
    let installed = false;
    let offline = false;
    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      if (url.origin !== 'https://invite.test') throw new Error('Unexpected external request');
      if (url.pathname === '/i/lab') return route.fulfill({contentType:'text/html',body:html});
      if (url.pathname === '/i/lab/status') return offline ? route.abort('failed') : route.fulfill({json:{state:installed ? 'installed' : 'waiting'}});
      assert.equal(url.pathname, '/i/lab/fil');
      if (!status) return route.abort('failed');
      return route.fulfill({status, contentType:'application/x-msi', body:'synthetic sample'});
    });
    const ready = state => page.locator(`[data-s="${state}"]`).waitFor();
    const link = page.locator('#download-link');
    for (const result of [503, 0, 200, 404, 410]) {
      if (result === 503 || result >= 400 && result < 500) {
        installed = false;
        await page.goto('https://invite.test/i/lab');
        await page.locator(`[data-lang="${language}"]`).click();
        assert.equal(await page.locator('html').getAttribute('lang'), language);
      }
      status = result;
      const download = result === 200 && page.waitForEvent('download');
      await link.click();
      await ready(result === 200 ? 'downloaded' : result === 404 || result === 410 ? 'expired' : 'failed');
      assert.equal(await page.locator('[data-s="installed"]').isVisible(), false);
      if (download) {
        assert.equal((await download).suggestedFilename(), 'test.msi');
        installed = true;
        await page.clock.fastForward(11000);
        await ready('installed');
      } else assert.equal(await link.isVisible(), result === 503 || !result);
    }
    offline = true;
    await page.goto('https://invite.test/i/lab');
    await page.clock.fastForward(11000);
    await ready('offline');
    offline = false;
    await page.locator('#status-retry').click();
    await ready('waiting');
    await page.clock.fastForward(2 * 3600_000 + 11000);
    await ready('paused');
    installed = true;
    await page.locator('#status-retry').click();
    await ready('installed');
    assert.ok(await page.locator('#status-retry').isHidden());
    assert.deepEqual(errors, []);
    await page.close();
    console.log('PASS public download', language);
  }
} finally {
  await browser.close();
}
