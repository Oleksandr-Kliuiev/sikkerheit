// Run with a local PORTAL_DIST only. See docs/dev/portal-ui.md.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { session, dir, base } from './finding_ux_fixture.mjs';
import { customerTools } from './synthetic_screens.mjs';

if (process.env.PORTAL_ORIGIN) throw new Error('Local build required');
const webkit = process.env.UI_ENGINE === 'webkit';
const failures = [];
const sizes = {320:['en','light'],390:['nb','dark'],768:['nn','light'],1024:['en','dark'],1440:['nb','light']};

function screens({org,api}) {
  const client = '/organizations/' + org;
  const views = Object.fromEntries(['findings','assessments','devices','backups','directory','revisions','external-checks',
    'reports','policy','settings'].map(tab => [tab, client + '/' + tab]));
  return {
    overview:'/overview', queue:'/findings', customers:'/organizations', weekly:'/reports', customer:client,
    ...views, editor:views.revisions + '/' + api.id(303), builder:views.reports + '/new', report:views.reports + '/' + api.id(9703),
    staff:'/staff', releases:'/windows-releases', installation:'/installation', help:'/help',
    signIn:'/overview', denied:'/overview?signin=failed&reason=no_role', unavailable:'/overview', consent:'/consent-complete', rejected:'/consent-complete?error=declined', missing:'/no-such-page',
    pending:views.devices, exceptions:views.policy+'#domain-settings', archive:views.revisions + '/' + api.id(304), rows:views.findings + '?view=rows', device:views.devices + '?device=' + api.id(980),
    ...Object.fromEntries(['audit','profiles','scopes','runs','schedules'].map(tab=>[tab,views['external-checks']+'?view='+tab])),
  };
}

function inspect(expectAlert) {
  const root = document.documentElement;
  const errors = [], scroll = [];
  if (root.scrollWidth > root.clientWidth + 1) errors.push('viewport ' + root.scrollWidth);
  const named = (node) => (node.className || node.nodeName).toString().slice(0,36);
  for(const node of document.querySelectorAll('main *,dialog[open] *')) {
    const box=node.getBoundingClientRect();
    if (!box.width || !box.height || node.closest('.visually-hidden, iframe, svg, .skip-link')) continue;
    const style = getComputedStyle(node);
    if (node.clientWidth && node.scrollWidth>node.clientWidth+2 && style.overflowX==='auto') scroll.push(named(node));
    if (node.matches('input:not([type=checkbox],[type=radio]),select,textarea') &&
        root.clientWidth<600 && parseFloat(style.fontSize)<16) errors.push('small input ' + named(node));
    if(node.matches('h1,h2,h3,button,a,.card,summary,textarea,input,select,td,th') &&
        (box.left < -2 || box.right > root.clientWidth+2) && !node.closest('.table-wrap, .tabs, .filters, .list-tools')) {
      errors.push('outside ' + named(node));
    }
  }
  const switcher = document.querySelector('.builder-switch')?.getBoundingClientRect();
  const config = document.querySelector('.builder-config')?.getBoundingClientRect();
  if (switcher?.width && config?.width && switcher.bottom > config.top + 1) errors.push('switch covers form');
  const footer = document.querySelector('.tabbar')?.getBoundingClientRect();
  const action = document.querySelector('.builder-bar,.revision-bar,.policy-savebar-unsaved')?.getBoundingClientRect();
  if (footer?.width && action?.height && action.top < footer.bottom && action.bottom > footer.top + 1) errors.push('action behind tabs');
  const preview = document.querySelector('.builder-preview')?.getBoundingClientRect();
  if (preview?.height && action && preview.bottom > action.top + 1) errors.push('covered report');
  const text=document.querySelector('main')?.innerText ?? '';
  if(/Invalid Date|\bNaN\b|\bundefined\b|\[object Object\]/.test(text)) errors.push('bad data');
  if (!text.trim()) errors.push('missing page');
  if (!!document.querySelector('.message-bad[role="alert"]') !== expectAlert) errors.push('unexpected alert state');
  const heading = document.querySelector('main h1');
  if(heading && (parseFloat(getComputedStyle(heading).fontSize) < 20 || !getComputedStyle(heading).fontFamily.includes('Manrope'))) errors.push('title font ' + getComputedStyle(heading).fontSize);
  for(const code of document.querySelectorAll('.id, .mono, code')) {
    if(code.getBoundingClientRect().width && !getComputedStyle(code).fontFamily.includes('IBM Plex Mono')) errors.push('identifier font');
  }
  if (!getComputedStyle(document.body).fontFamily.includes('Manrope')) errors.push('body font');
  if (scroll.length) errors.push('inner scroll ' + [...new Set(scroll)].join(' '));
  return {errors:[...new Set(errors)],scroll:[...new Set(scroll)],head:text.slice(0,48).replaceAll('\n',' '),length:text.length};
}

async function check(width) {
  const [language,theme] = sizes[width];
  let feeds, name;
  const s = await session(width, width<500?844:960, {webkit,language,theme,role:'Admin',
    reportAutomation:{processingEnabled:true,scheduledReportsEnabled:true},handle:async({path,json,method,api}) => {
    if (name==='unavailable' && path.endsWith('/me')) { await json({code:'forbidden'},403); return true; }
    if (name==='pending' && path.endsWith('/pending-registrations')) {
      await json({items:[{requestId:api.id(855),displayName:'LAB-TEST-01',expiresAt:new Date(Date.now()+3600000).toISOString()}]});
      return true;
    }
    if (['signIn','denied'].includes(name) && path.endsWith('/me')) {await json({code:'unauthenticated'},401); return true;}
    if (method!=='GET') return false;
    feeds ??= customerTools(api);
    const data=feeds.get(path.split('/').at(-1));
    if (!data) return false;
    await json(data); return true;
  }});
  const {page} = s;
  const selected=process.env.SCENES?.split(',');
  const snap=async (label,expectAlert=false) => {
    await page.evaluate(async()=>{await document.fonts.ready;});
    const info=await page.evaluate(inspect,expectAlert);
    if(info.errors.length) failures.push([label,info.errors]);
    console.log(info.errors.length ? 'FAIL':'PASS',label,info.length,JSON.stringify(info.errors));
    await page.screenshot({path:join(dir,'evidence',label+'.png'),animations:'disabled',fullPage:!!process.env.FULL_SCREENS});
  };
  try {
    for(const [key,url] of Object.entries(screens(s))) {
      if(selected && !selected.includes(key)) continue;
      name=key;
      const label = key+'-'+width;
      await page.goto(base+url, {waitUntil:'load'});
      await page.locator('main h1,main .message-bad').first().waitFor({timeout:2500}).catch(()=>{});
      await page.waitForSelector('main .loading-status', {state:'hidden'});
      await page.evaluate(async()=>{
        const faces = ['400 15px Manrope', '800 24px Manrope', '400 13px "IBM Plex Mono"', '500 13px "IBM Plex Mono"'];
        const fonts = await Promise.all(faces.map(font=>document.fonts.load(font,'Åse Øygård og Ægir 104')));
        if(fonts.some(list=>!list.length || list.some(face=>face.status!=='loaded'))) throw new Error('Font not loaded');
      });
      if (key==='report') await page.locator('iframe.report-view-frame:not(.report-view-frame-hidden)').waitFor();
      if (key==='builder' && width>=1000) await page.locator('iframe.builder-frame:not(.builder-frame-next)').waitFor();
      if (key==='device') await s.dialog().or(page.locator('dialog[open]')).first().waitFor();
      await page.waitForFunction(() => document.readyState === 'complete' &&
        !document.querySelector('main .loading-status, main [aria-busy="true"]'));
      await page.evaluate(() => document.fonts.ready.then(() => new Promise(resolve =>
        requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))));
      await snap(label,['unavailable','denied'].includes(key));
      if (key==='weekly') {
        const trigger = page.locator('.term:visible').first();
        await trigger.click();
        await page.locator('.hint:popover-open[data-placed]').waitFor();
        await snap('hint-'+width);
        await page.keyboard.press('Escape');
        await page.locator('.hint:popover-open').waitFor({state:'hidden'});
      }
      if (key==='settings') {
        await page.locator('.customer-workspace details summary').last().click();
        await page.locator('.audit-table tbody tr').first().waitFor();
        await page.locator('.audit-table').scrollIntoViewIfNeeded();
        await snap('history-'+width);
      }
      if (key==='devices') {
        await page.locator('details.tab-more summary').click();
        await page.locator('.tab-more-menu a').first().waitFor();
        await snap('menu-'+width);
        await page.keyboard.press('Escape');
        assert.ok(await page.locator('details.tab-more:not([open])').count());
        await page.locator('.registration-idle summary').click();
        await page.locator('.registration-idle[open] .help').waitFor();
      }
      if (key==='directory') {
        await page.locator('.directory-chip').last().click();
        assert.equal(await page.locator('.directory-row').count(),5);
      }
      if (key==='policy') {
        await page.locator('.policy-form textarea').first().fill('test');
        await page.locator('.policy-form textarea').first().blur();
        await page.locator('.policy-savebar-unsaved').waitFor();
        await snap('edited-'+width);
      }
      if (key==='assessments') {
        await page.locator('.assessment-scope button').last().click();
        await page.locator('.assessment-scope button:last-child[aria-pressed=true]').waitFor();
      }
      if (key==='builder' && width<1000) {
        await page.locator('.builder-comment textarea').fill('Kommentar til månedsrapporten.');
        await page.locator('.builder-switch button').last().click();
        await page.locator('iframe.builder-frame:not(.builder-frame-next)').waitFor();
        assert.equal(await page.locator('.builder-config').isVisible(),false);
        await page.locator('.builder-updating').waitFor({state:'hidden'});
        await snap('preview-'+width);
        await page.locator('.builder-switch button').first().click();
        await page.locator('.builder-config').waitFor();
        assert.equal(await page.locator('.builder-comment textarea').inputValue(), 'Kommentar til månedsrapporten.');
      }
      if (key==='installation') {
        await page.locator('.install-paste summary').click();
        await page.locator('.install-paste textarea').waitFor();
      }
    }
    assert.deepEqual(s.requests.filter(r=>r.method!=='GET'&&!r.path.endsWith('/reports/preview')),[]);
    assert.deepEqual(s.errors,[]);
    assert.deepEqual(s.externals,[]);
  } finally {await s.close();}
}
for(const width of (process.env.WIDTHS||'320,390,768,1024,1440').split(',').map(Number)) await check(width);
assert.deepEqual(failures,[]);
