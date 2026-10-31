/** Inspect actual synthetic integration-test HTML. Own loopback server; external requests are blocked. */
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const fixtures = resolve(process.argv[2]), output = resolve(process.argv[3]);
const req = createRequire(import.meta.url), { chromium } = req(process.env.PLAYWRIGHT_MODULE || 'playwright');
const { auditPage } = await import(pathToFileURL(process.env.UI_AUDIT_MODULE).href);
const files = ['weekly-en', 'weekly-nb', 'weekly-nn', 'monthly-en'];
const results = [], errors = []; let browser;
await mkdir(output, { recursive: true });
const server = createServer(async (request, response) => {
  try {
    const name = new URL(request.url, 'http://127.0.0.1').pathname.slice(1).replace(/\.html$/, '');
    if (!files.includes(name)) throw new Error('Unknown report');
    const bytes = await readFile(resolve(fixtures, name + '.html'));
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); response.end(bytes);
  } catch { response.writeHead(404); response.end(); }
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
const origin = `http://127.0.0.1:${server.address().port}`;
try {
  browser = await chromium.launch({ executablePath: process.env.QA_CHROMIUM, headless: true });
  // Reports intentionally use a fixed light print palette, independent of the portal theme.
  for (const name of files) for (const width of [1440, 768, 390, 320]) {
    const context = await browser.newContext({ viewport: { width, height: 960 }, colorScheme: 'light' });
    await context.route(url => url.protocol !== 'data:' && url.origin !== origin, route => route.abort());
    const page = await context.newPage(); page.on('pageerror', error => errors.push(error.message));
    await page.goto(`${origin}/${name}.html`);
    const section = page.locator('.external-assessments li').filter({ hasText: 'GOST' }).first(); await section.waitFor(); await section.scrollIntoViewIfNeeded();
    const findings = await auditPage(page);
    results.push({ name, width, title: await page.title(), findings, unresolved: findings.filter(f => f.level !== 'info') });
    await page.screenshot({ path: resolve(output, `${name}-${width}.png`) });
    await context.close();
  }
} catch (error) { errors.push(String(error)); }
finally {
  await browser?.close(); await new Promise(done => server.close(done));
  await writeFile(resolve(output, 'results.json'), JSON.stringify({ syntheticOnly: true, errors, results }, null, 2));
}
console.log(JSON.stringify({ states: results.length, errors, unresolved: results.flatMap(r => r.unresolved).length }));
if (errors.length || results.length !== 16 || results.some(r => r.unresolved.length)) process.exitCode = 1;
