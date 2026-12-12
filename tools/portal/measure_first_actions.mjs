import { session, base } from './finding_ux_fixture.mjs';
import { readFile } from 'node:fs/promises';
import { gzipSync } from 'node:zlib';
if (!process.env.PORTAL_DIST || process.env.PORTAL_ORIGIN) throw new Error('Use local PORTAL_DIST only');
// Count the JavaScript actually requested in a fresh profile. Local timings include Playwright interaction.
const runs = [];
for(let i=0;i<3;i++) {
  const s = await session(1440,960,{role:'Admin'});
  const p = s.page;
  const scripts = new Set();
  p.on('response',r=>{const path=new URL(r.url()).pathname;if (path.startsWith('/assets/') && path.endsWith('.js')) scripts.add(path);});
  try {
    await p.goto(base+'/organizations/'+s.org+'/findings');
    const btn = p.locator('#finding-group-M365-002');
    await btn.waitFor();
    await p.evaluate(()=>document.fonts.ready);
    const initial = [...scripts];
    const files = await Promise.all(initial.map(path=>readFile(process.env.PORTAL_DIST + path)));
    const js = files.reduce((n,file)=>n+file.length,0);
    const gzip = files.reduce((n,file)=>n+gzipSync(file).length,0);
    const mark=()=>p.evaluate(()=>performance.now());
    const start=await mark();
    await btn.click();
    await s.dialog().locator('tbody tr').first().waitFor();
    await s.dialog().getByText(/Ingen støttet phishing-resistent metode/).first().waitFor();
    const facts=Math.round((await mark())-start);
    await p.keyboard.press('Escape');
    await s.dialog().waitFor({state:'hidden'});
    const before=await mark();
    await p.keyboard.press('Control+k');
    await p.locator('.palette input').fill('KONTOR-01');
    await p.locator('.palette-item').filter({hasText:'KONTOR-01'}).first().waitFor();
    const search=Math.round((await mark())-before);
    runs.push({js,gzip,facts,search});
  } finally { await s.close(); }
}
console.log(JSON.stringify(runs));
