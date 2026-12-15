// Run against a built portal. PLAYWRIGHT_MODULE, CHROMIUM_PATH, PORTAL_DIST and UX_OUTPUT can point to local installations.
// PORTAL_ORIGIN loads pages and assets from a deployed portal. API responses still come from the fixture.
import assert from 'node:assert/strict';
import {writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {session, dir, base} from './finding_ux_fixture.mjs';

function findingLinkIn(text) {
  const link = text.split(/\s+/).find(word => word.startsWith(base + '/findings?finding='));
  assert.ok(link, 'The draft must link back to a finding on this portal');
  return link;
}

const results = [];
async function scenario(label, run, options = {}, width = 1440, height = 900) {
  const s = await session(width, height, options);
  try {
    const detail = await run(s);
    assert.deepEqual(s.errors, []);
    assert.deepEqual(s.externals, []);
    results.push({label, passed:true, detail});
    console.log('PASS', label);
  } catch (error) {
    results.push({label, passed:false, error:String(error), url:s.page.url()});
    console.error('FAIL', label, String(error));
    await s.capture('failed-' + label);
  } finally {
    await s.close();
    await writeFile(join(dir, 'browser-results.json'), JSON.stringify(results, null, 2));
  }
}
const orgPath = s => '/organizations/' + s.org + '/findings';
async function openGroup(s, check) {
  await s.visit(orgPath(s));
  await s.page.locator('#finding-group-' + check).click();
  await s.dialog().waitFor();
}
async function draft(s) {
  await s.dialog().getByRole('button',{name:'Lag sak i Atera'}).click();
  const form = s.page.getByRole('dialog',{name:'Lag sak i Atera'});
  return {form, text:await form.getByRole('textbox',{name:'Tekst til saken'}).inputValue()};
}
const section = (d, title) => d.getByRole('heading',{name:title,exact:true}).locator('..');
const checks = s => s.api.findings.filter(f => f.organizationId === s.org && f.checkId === 'M365-002');
function collection(mode) {
  let started = 0, finished = false;
  const closes = new Map();
  return {handle:async ({api, assessments, path, method, json, org}) => {
    const rows = api.findings.filter(f => f.organizationId === org && f.checkId === 'M365-002');
    const detail = rows.find(f => path.endsWith('/' + f.id + '/events'));
    if (detail && closes.has(detail.id)) {
      await json({items:[closes.get(detail.id)],nextCursor:null}); return true;
    }
    if (!path.includes(org) || !path.endsWith('/collection-runs')) return false;
    if (method === 'POST') started = Date.now();
    if (!started) { await json({items:[],nextCursor:null}); return true; }
    const done = Date.now() >= started + 450;
    const end = new Date(started + 450).toISOString();
    const run = {id:api.id(7901), trigger:'manual', state:done ? (['partial','mixed'].includes(mode) ? 'partial':'completed') : 'queued',
      queuedAt:new Date(started).toISOString(), startedAt:done ? new Date(started+30).toISOString():null, completedAt:done ? end:null,
      failureCode:null, capabilities:done?[{module:'auth_methods', status:mode==='partial'?'permission_missing':'available'}]:[], progress:null};
    if (done && !finished) {
      for (const [i,f] of rows.entries()) {
        const result = mode === 'mixed' ? (i===0?'pass':'unknown') : {pass:'pass',fail:'fail',partial:'unknown',inapplicable:'not_applicable'}[mode];
        const a = assessments.get(f.id);
        Object.assign(a, {result, observedAt:end, receivedAt:end, severity:result==='fail'?f.severity:null});
        Object.assign(f, {assessmentResult:result, latestObservedAt:end, revision:f.revision+1});
        if (result==='unknown') Object.assign(a,{reasonCode:'permission_denied', evidence:null, explanation:'Microsoft 365 nektet tilgang til dataene.'});
        if (result==='pass' || result==='not_applicable') {
          f.technicalState='resolved';
          closes.set(f.id, {id:api.id(9900+i), occurredAt:end, eventType:'resolved', cause:result==='pass'?'source_change':'applicability_change',
            assessmentId:a.id, actorId:null, fromWorkflowState:null, toWorkflowState:null});
        }
      }
      finished=true;
    }
    await json(method==='POST'?run:{items:[run],nextCursor:null},method==='POST'?202:200); return true;
  }};
}
for (const mode of ['pass','fail','partial','inapplicable','mixed']) {
  await scenario('collection-' + mode, async s => {
    const d = s.dialog(), p = s.page;
    await openGroup(s,'M365-002');
    await d.getByText(/Ingen støttet phishing-resistent metode/).first().waitFor();
    const ticket = await draft(s);
    assert.match(ticket.text,/Hold saken åpen/);
    assert.match(ticket.text,/årsaken fra historikken/);
    const back = findingLinkIn(ticket.text);
    await ticket.form.getByRole('button',{name:'Avbryt'}).click();
    await d.getByRole('button',{name:'Be om ny innsamling'}).click();
    const verified = mode==='pass', gone = verified || mode==='inapplicable';
    const banner = gone ? p.locator('.toast').last() : d.locator('.verify-card');
    const phrase = {pass:'Verifisert løst',fail:'Fortsatt ikke bestått',partial:'Ingen ny bekreftelse',inapplicable:'Kontrollen gjelder ikke lenger',mixed:'Ingen ny bekreftelse'}[mode];
    await banner.filter({hasText:phrase}).waitFor({timeout:12000});
    const text=await banner.innerText();
    if (mode==='partial' || mode==='inapplicable') assert.doesNotMatch(text,/Verifisert løst|Fortsatt ikke bestått/);
    if (mode==='partial' || mode==='mixed') {
      const steps = section(d, 'Tiltak');
      await steps.getByText(/før du endrer MFA-metodene/).first().waitFor();
      assert.doesNotMatch(await steps.innerText(), /Registrer en FIDO2/);
    }
    if (mode==='mixed') for (const term of ['Verifisert løst','Liv Nord','Ada Vik','Ingen ny bekreftelse']) assert.ok(text.includes(term));
    await s.capture('collection-' + mode);
    if (gone) {
      await p.goto(back,{waitUntil:'networkidle'});
      const detail = p.locator('.finding .verify-card');
      await detail.filter({hasText:verified ? /Verifisert løst/i : /kontrollen gjelder ikke lenger/i}).waitFor();
      await s.capture('ticket-return-' + mode);
      await s.visit(orgPath(s) + '?check=M365-002');
      const history = p.getByRole('dialog',{name:/Historikk/});
      for (const f of checks(s)) await history.getByRole('link',{name:f.subject.displayName}).waitFor();
      await history.getByText(verified ? /Verifisert løst/ : /kontrollen gjelder ikke lenger/i).first().waitFor();
      assert.match(await history.innerText(), /\d{2}:\d{2}/);
      await s.capture('old-link-' + mode);
    }
    if (mode==='mixed') {
      await s.visit(orgPath(s) + '?check=M365-002');
      await d.locator('summary').filter({hasText:'Historikk'}).click();
      await d.getByRole('link',{name:'Vis lukkede avvik for denne kontrollen'}).click();
      const history=p.getByRole('dialog',{name:/Historikk/});
      await history.getByRole('link',{name:'Liv Nord'}).waitFor();
      await history.getByText(/Verifisert løst/).first().waitFor();
      assert.equal(await history.getByRole('link',{name:'Ada Vik'}).count(),0);
    }
    return text;
  }, collection(mode));
}
for (const cloud of [false,true]) {
  await scenario(cloud?'defender-pua':'defender-cloud',async s=>{
    await s.visit('/overview');
    await s.page.getByRole('link',{name:/^Kritiske avvik/}).click();
    await s.page.locator('.finding-row').filter({hasText:'Defender-beskyttelsen trenger gjennomgang'}).first().click();
    const d=s.dialog(), action=section(d,'Tiltak').locator('li').first();
    await action.filter({hasText:cloud?/PUA/:/skybasert/i}).waitFor();
    assert.doesNotMatch(await action.innerText(),cloud?/skybasert/i:/PUA/i);
    const reason = await section(d,'Risiko').innerText();
    assert.match(reason,cloud?/uønskede apper/:/Skybeskyttelsen/);
    await s.capture(cloud?'defender-pua':'defender-cloud');
    return await action.innerText();
  },{prepare:({api,assessments})=>{ const a=assessments.get(api.findings[13].id); a.evidence={...a.evidence, cloudProtection:cloud,puaProtection:!cloud};
    const field = cloud ? 'puaProtection' : 'cloudProtection';
    a.reasons = [{code:field,subject:field,actual:'off',required:'on'}]; }});
}
for (const strict of [true,false]) {
  await scenario(strict?'mfa-resistant':'mfa-standard',async s=>{
    await openGroup(s,'M365-002');
    const d=s.dialog(), steps=section(d,'Tiltak');
    await steps.getByText(strict?/Registrer en FIDO2/:/Microsoft Authenticator/).first().waitFor();
    const display=await steps.innerText(), note=await d.locator('.group-note').innerText(), ticket=await draft(s);
    for(const value of [display,ticket.text]){
      assert.match(value,strict?/Windows Hello for Business/:/Microsoft Authenticator/);
      if(strict) assert.doesNotMatch(value,/ellers Microsoft Authenticator|Telefon godtas|for eksempel Microsoft Authenticator/i);
    }
    assert.match(note,strict?/phishing-resistent/:/minst én godkjent/);
    await s.capture(strict?'mfa-resistant':'mfa-standard'); return {note,display};
  },{prepare:({api,assessments,baseline})=>{
    baseline.checks['M365-002'].parameters.phishingResistantRegistrationRequired=strict;
    if(!strict) for(const f of api.findings.filter(f=>f.checkId==='M365-002')){
      const a=assessments.get(f.id); if(a){a.evidence={...a.evidence,methodKinds:['password']};a.explanation='Ingen godkjent MFA-metode ble observert.';}
    }
  }});
}
await scenario('software-ticket',async s=>{
  const p=s.page,d=s.dialog();
  await s.visit('/findings?list=rows');
  await p.getByRole('row').filter({hasText:'KONTOR-01'}).filter({hasText:'WIN-016'}).getByRole('button').click();
  await d.getByText(/156.0.8078.48/).first().waitFor();
  const risk=await section(d,'Risiko').innerText();
  assert.match(risk,/ingen kjente CVE/i);
  const {form,text}=await draft(s);
  assert.match(text,/KONTOR-01\s· Google Chrome 156\.0\.8078\.48\s→ 157\.0\.8103\.15/);
  assert.match(text,/ingen kjente CVE/i);
  assert.doesNotMatch(text,/SALG-02|Microsoft Edge|brukes i angrep/i);
  await s.capture('software-ticket');
  await form.getByRole('textbox',{name:'Lenke eller saksnummer fra Atera'}).fill('90421');
  await form.getByRole('button',{name:'Koble saken'}).click(); await form.waitFor({state:'hidden'});
  assert.match(s.api.findings[3].ateraTicket.url,/90421$/);assert.match(s.api.findings[5].ateraTicket.url,/48197$/);
  assert.equal(s.requests.filter(r=>r.method==='POST' && r.path.endsWith('/atera-link')).length,1);
  const back=findingLinkIn(text);
  await p.goto(back,{waitUntil:'networkidle'}); await d.getByText(/156.0.8078.48/).first().waitFor();
  assert.deepEqual(await d.locator('tbody th > span').allTextContents(),['KONTOR-01']);
  return {linked:1,risk};
});
for(const [kind,explanation] of [['cve','Katalogen knytter CVE-2026-12345 til Google Chrome.'],['kev','CVE-2026-12345 er oppført som kjent utnyttet i den ferske katalogen.']]) {
  await scenario('software-'+kind,async s=>{
    await openGroup(s,'WIN-016');
    await section(s.dialog(),'Risiko').getByText(new RegExp(explanation.slice(0,20))).first().waitFor();
    const ticket=await draft(s); assert.ok(ticket.text.includes(explanation));
    if(kind==='cve') assert.doesNotMatch(ticket.text,/kjent utnyttet/i);
    return explanation;
  },{prepare:({assessments,api})=>{assessments.get(api.findings[3].id).explanation=explanation;}});
}

await scenario('mail-domain',async s=>{
  await openGroup(s,'SYS-009');
  const d=s.dialog(); await d.getByText('breheim.example',{exact:true}).waitFor();
  const commands=await section(d,'Slik kontrollerer du manuelt').locator('code').allTextContents();
  assert.deepEqual(commands,['nslookup -type=txt _dmarc.breheim.example']);
  const steps=await section(d,'Tiltak').locator('li').allTextContents();
  assert.equal(steps.length,1); assert.match(steps[0],/breheim\.example.*DMARC/);
  assert.doesNotMatch(steps[0],/SPF|DKIM|example\.no/i);
  await s.capture('mail-domain'); return {commands,steps};
});

await scenario('device-recheck',async s=>{
  await openGroup(s,'WIN-016');
  const d=s.dialog(), p=s.page;
  const request=d.getByRole('button',{name:'Be om ny innsamling'});
  const wait=d.getByRole('button',{name:'Venter på agenten'});
  await request.click();
  await wait.waitFor(); assert.equal(await wait.isDisabled(),true);
  await p.keyboard.press('Escape'); await d.waitFor({state:'hidden'});
  await p.locator('#finding-group-WIN-016').click();
  await wait.waitFor(); assert.equal(await wait.isDisabled(),true);
  await p.reload({waitUntil:'networkidle'});
  await wait.waitFor(); assert.equal(await wait.isDisabled(),true);
  assert.equal(await d.getByText(/Bestilt /).count(),2);
  await s.capture('device-requested-reloaded');
  s.devices[0].latestScanRequest.state='completed';
  s.devices[1].latestScanRequest.state='expired';
  await d.getByText(/Agenten har svart/).waitFor({timeout:12000});
  await d.getByText(/Forespørselen er utløpt/).waitFor();
  assert.equal(await request.isEnabled(),true);
  assert.equal(s.requests.filter(r=>r.method==='POST'&&r.path.endsWith('/scan-requests')).length,2);
  return s.devices.map(x=>[x.displayName,x.latestScanRequest.state]);
});

async function search(s, value) {
  await s.page.getByRole('button',{name:/Søk eller gå til/}).first().click();
  const box=s.page.getByRole('combobox',{name:'Søk og gå til'}); await box.fill(value);
  const option=s.page.getByRole('option').filter({hasText:value}).first(); await option.waitFor();
  const text=await option.innerText(); await box.press('Enter'); return text;
}
await scenario('account-and-pc-search',async s=>{
  const p=s.page;
  await s.visit('/overview');
  assert.match(await search(s,'Liv Nord'),/2 åpne avvik/);
  await p.getByRole('heading',{name:/Åpne avvik for Liv Nord/}).waitFor();
  assert.equal(await p.locator('.finding-rows .finding-row').count(),2);
  await s.capture('account-results');
  for(const check of ['M365-002','SYS-007']){
    await p.locator('#finding-group-'+check).click();
    await s.dialog().getByRole('rowheader',{name:'Liv Nord'}).waitFor();
    assert.deepEqual(await s.dialog().locator('tbody th > span').allTextContents(),['Liv Nord']);
    await p.keyboard.press('Escape'); await s.dialog().waitFor({state:'hidden'});
  }
  await search(s,'KONTOR-01');
  const pc=p.getByRole('dialog',{name:/KONTOR-01/}); await pc.waitFor();
  await pc.getByRole('button',{name:/Utdatert eller sårbar programvare/}).click();
  await s.dialog().getByText(/156.0.8078.48/).first().waitFor();
  assert.deepEqual(await s.dialog().locator('tbody th > span').allTextContents(),['KONTOR-01']);
  return ['M365-002','SYS-007'];
});
await scenario('verified-week-and-reports',async s=>{
  const p=s.page; await s.visit('/overview');
  const tile=p.getByRole('link',{name:/^Verifisert løst/});
  const metric=await tile.getAttribute('aria-label'), href=await tile.getAttribute('href');
  assert.match(metric,/3/); const week=new URL(href,p.url()).searchParams.get('verifiedWeek'); assert.ok(week);
  await tile.click(); await p.getByText(/Hvert avvik vises én gang/).waitFor();
  const target=p.locator('main li a');
  await target.first().waitFor(); assert.equal(await target.count(),3);
  assert.equal(new Set(await target.evaluateAll(links=>links.map(link=>link.href))).size,3);
  assert.ok(s.requests.some(r=>r.path.endsWith('/verified')&&new URLSearchParams(r.query).get('week')===week));
  const report=p.getByRole('link',{name:/Rapporter for siste avsluttede uke/}); await report.waitFor();
  const previous=new URL(await report.getAttribute('href'),p.url()).searchParams.get('week'); assert.ok(previous<week);
  await s.capture('verified-week');
  await target.first().click(); await s.dialog().waitFor();
  await p.goBack(); await report.click();
  await p.getByRole('button',{name:'Måned',exact:true}).click();
  assert.match(p.url(),/month=/); return {week,report:previous,count:3};
});
for (const [width,height] of [[320,640],[390,844],[768,1024]]) {
  await scenario('mobile-'+width,async s=>{
    const p=s.page; await s.visit('/overview');
    // The stable scrollbar gutter can reserve space even when the headless browser hides scrollbars.
    const viewport = await p.evaluate(() => ({
      width: innerWidth, content: document.documentElement.getBoundingClientRect().width,
      scroll: document.documentElement.scrollWidth,
    }));
    assert.equal(viewport.width, width);
    assert.ok(viewport.scroll >= Math.floor(viewport.content) && viewport.scroll <= width, JSON.stringify(viewport));
    await p.getByRole('link',{name:/^Kritiske avvik/}).click();
    await p.locator('.finding-row').filter({hasText:'Defender-beskyttelsen trenger gjennomgang'}).first().click();
    const cell=s.dialog().locator('td[data-label="Resultat"]');
    await cell.waitFor(); assert.match(await cell.textContent(), /Skybeskyttelse\s· Av\s· Krav På/); await cell.scrollIntoViewIfNeeded();
    const layout=await cell.evaluate(td=>{
      const range=document.createRange(); range.selectNodeContents(td);
      const value=range.getBoundingClientRect(), bounds=td.getBoundingClientRect(), before=getComputedStyle(td,'::before');
      const css=getComputedStyle(td);
      return {width:innerWidth,documentWidth:document.documentElement.scrollWidth,dialogBodyWidth:td.closest('.dialog-body').clientWidth,
        dialogScrollWidth:td.closest('.dialog-body').scrollWidth,valueOffsetY:value.top-bounds.top-parseFloat(css.paddingTop),
        valueHeight:value.height, labelLineHeight:parseFloat(before.lineHeight),columns:css.gridTemplateColumns};
    });
    assert.equal(layout.documentWidth,viewport.scroll); assert.ok(layout.dialogScrollWidth<=layout.dialogBodyWidth+1);
    if(width<=390) assert.ok(layout.valueOffsetY>=layout.labelLineHeight,JSON.stringify(layout));
    await s.capture('mobile-facts-'+width);
    await s.dialog().getByRole('heading',{name:'Tiltak'}).scrollIntoViewIfNeeded();
    return layout;
  },{},width,height);
}
// The label in «Arbeid» stays on one line: on the customer's page badges may break anywhere, and the column is as narrow as its content.
for (const [width,language] of [[1440,'nn'],[1000,'nb'],[901,'nb'],[768,'nb'],[390,'nn']]) {
  await scenario('work-column-'+width,async s=>{
    await openGroup(s,'M365-002');
    const layouts={};
    const measure=async name=>{
      const d=s.dialog(); await d.locator('td.fact-work .finding-work').first().waitFor();
      const layout=await d.evaluate(node=>{
        const lines=element=>{const range=document.createRange(); range.selectNodeContents(element);
          return new Set([...range.getClientRects()].filter(r=>r.width>1&&r.height>1).map(r=>Math.round(r.bottom/8))).size;};
        const wrap=node.querySelector('.facts-table-wrap'), body=node.querySelector('.dialog-body');
        return {inWorkspace:Boolean(node.closest('.customer-workspace')),
          heading:innerWidth>900?lines(node.querySelector('thead th:last-child')):1,
          labels:[...node.querySelectorAll('td.fact-work .badge')].map(x=>({text:x.textContent,lines:lines(x)})),
          column:Math.round(node.querySelector('td.fact-work').getBoundingClientRect().width),
          tableOverflow:wrap.scrollWidth-wrap.clientWidth, bodyOverflow:body.scrollWidth-body.clientWidth};
      });
      layouts[name]=layout; await s.capture('work-column-'+width+'-'+name);
      assert.ok(layout.inWorkspace,'The dialog must be measured inside the customer page');
      assert.equal(layout.heading,1,JSON.stringify(layout));
      assert.ok(layout.labels.every(x=>x.lines===1),JSON.stringify(layout));
      assert.ok(layout.tableOverflow<=1&&layout.bodyOverflow<=1,JSON.stringify(layout));
    };
    await measure('no-ticket');
    const [first,second]=checks(s);
    Object.assign(first,{workflowState:'risk_accepted',workflowReason:'Godkjent',reviewAt:new Date(Date.now()+9e8).toISOString(),workflowDecidedBy:'ola'});
    Object.assign(second,{ateraTicket:{url:'https://app.atera.com/new/ticket/48197',linkedAt:new Date(Date.now()-9e8).toISOString(),linkedBy:'ola'},
      reopenedAt:new Date(Date.now()-9e7).toISOString()});
    await openGroup(s,'M365-002');
    assert.equal(await s.dialog().getByText(/kom tilbake etter at/).first().isVisible(),true);
    await measure('decision-and-returned');
    return layouts;
  },{language},width,900);
}
if (results.some(r=>!r.passed)) process.exitCode=1;
