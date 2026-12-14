import { createRequire } from 'node:module';
import { join, extname, resolve } from 'node:path';
import { readFile, mkdir } from 'node:fs/promises';
import { createSyntheticApi } from './synthetic_queue_api.mjs';
const require = createRequire(import.meta.url);
const { chromium, webkit } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const root = resolve(import.meta.dirname, '../..');
export const dir = resolve(process.env.UX_OUTPUT || join(root, '.dev/portal-finding-ux'));
const dist = resolve(process.env.PORTAL_DIST || join(root, 'src/Portal/dist'));
const deployed = process.env.PORTAL_ORIGIN ? new URL(process.env.PORTAL_ORIGIN) : null;
export const base = deployed?.origin ?? 'https://sikkerheit.test';
const chrome = process.env.CHROMIUM_PATH;
export async function session(width = 1440, height = 900, opts = {}) {
  const api = createSyntheticApi({role:opts.role,reportAutomation:opts.reportAutomation});
  const org = api.id(1), now = new Date().toISOString();
  const iso = h => new Date(Date.now() - h * 3600000).toISOString();
  const newTicket = n => ({url: 'https://app.atera.com/new/ticket/' + n, linkedAt: iso(8), linkedBy: 'ola'});
  const device = (n, name) => ({id: api.id(n), displayName: name, platform: 'windows', status: 'active', dormant: false, identityState: 'ok',
    identityConflict: null, clockStatus: 'ok', keyProtection: 'tpm', agentVersion: '0.3.13', enrolledAt: iso(900), lastSeenAt: iso(1), lastFullScanAt: iso(4), enrollmentKeyId: null, atera: null});
  const devices = [device(980, 'KONTOR-01'), device(981, 'SALG-02')];
  const pc = i => ({type: 'device', key: devices[i].id, deviceId: devices[i].id, displayName: devices[i].displayName});
  const user = (i, name) => ({type:'user', key:api.id(i), displayName:name, deviceId:null});
  const liv = user(600, 'Liv Nord'), ada = user(601, 'Ada Vik');
  const assessments = new Map();
  function input(index, checkId, subject, title, evidence, explanation, opts = {}) {
    const f = api.findings[index];
    Object.assign(f, {checkId, organizationId:org, subject, title, technicalState:'open', workflowState:'new', ateraTicket:null,
      openedAt: iso(80), latestObservedAt:iso(4), workflowReason:null, reviewAt:null, workflowDecidedBy:null, severity:'critical'}, opts);
    assessments.set(f.id, {id:api.id(8900 + index), checkId, subject, evidence, explanation, result:'fail', severity:f.severity, freshness:'fresh',
      observedAt:f.latestObservedAt, receivedAt:f.latestObservedAt, ruleId:checkId, ruleVersion:'1.0.0',sourcePolicyVersion:3,evaluatedPolicyVersion:3,assessmentScope:'current', assessmentMode:'assessed', evidenceAvailability:'available', reasonCode:null});
    return f;
  }
  const mfa = 'Registrering av MFA-metoder for administratorer';
  const missing = 'Ingen støttet phishing-resistent metode ble observert blant registrerte metoder. Andre mekanismer og faktisk pålogging må undersøkes.';
  const mfaEvidence = {accountEnabled:true,userType:'Member',assignment:'direct',methodKinds:['password','microsoft_authenticator'],roleTemplateIds:['62e90394-69f5-4237-9190-012177145e10']};
  input(0, 'M365-002', liv, mfa, mfaEvidence, missing);
  input(1, 'M365-002', ada, mfa, mfaEvidence, missing);
  input(12, 'SYS-007', liv, 'Ekstern videresending', {externalForwarding:true}, 'Postboksen har ekstern videresending.', {severity:'warning'});
  const updateExplanation = product => 'Utdatert: '+product+'. Katalogen har ingen kjente CVE-er for disse versjonene. Katalog 2026-12-09.';
  input(3, 'WIN-016', pc(0), 'Utdatert eller sårbar programvare', {}, updateExplanation('Google Chrome 156.0.8078.48 → 157.0.8103.15'), {severity:'warning'});
  input(5, 'WIN-016', pc(1), 'Utdatert eller sårbar programvare', {}, updateExplanation('Microsoft Edge 155.0.4210.21 → 156.0.4314.50'), {severity:'warning',ateraTicket:newTicket(48197)});
  input(13, 'WIN-017', pc(0), 'Defender-beskyttelsen trenger gjennomgang',
    {tamperProtected:true, cloudProtection:false, blockAtFirstSeen:true, puaProtection:true, exclusionCount:0, asrRules:[]},
    'Minst én målt innstilling oppfyller ikke policyen.');
  assessments.get(api.findings[13].id).reasons = [{code:'cloudProtection',subject:'cloudProtection',actual:'off',required:'on'}];
  input(2, 'SYS-009', {type:'organization', key:org, displayName:null, deviceId:null}, 'SPF, DKIM og DMARC',
    {domains:[{name:'breheim.example', spf:'pass', dkim:'pass', dmarc:'fail', mtaSts:'missing', tlsRpt:'missing'}]},
    'Ett domene oppfyller ikke e-postpolicyen.');
  const baseline = JSON.parse(await readFile(join(root, 'src/Portal/src/lib/policy-defaults.g.json')));
  baseline.checks['M365-002'].parameters.phishingResistantRegistrationRequired = true;
  for (const summary of api.orgs) {
    const f = api.findings.filter(x => x.organizationId === summary.organization.id && x.technicalState === 'open');
    summary.openCritical = f.filter(x => x.severity === 'critical').length;
    summary.openWarning = f.filter(x => x.severity === 'warning').length;
  }
  Object.assign(api.orgs[0], {activeDevices:2, freshDevices:2, devicePlatforms:['windows']});
  const reviews = devices.map((d,i) => ({deviceId:d.id, informationalOnly:true,software:{status:'updates_reported',observedAt:iso(4),catalogFetchedAt:iso(2),inventoryComplete:true,otherProducts:3,
    products:[{name:i===0?'Google Chrome':'Microsoft Edge',installedVersion:i===0?'156.0.8078.48':'155.0.4210.21',targetVersion:i===0?'157.0.8103.15':'156.0.4314.50',architecture:'x64',scope:'machine',status:'outdated',reason:null}]},
    updates:{status:'none_reported',sourceAt:iso(4),rawCount:0,groups:[],rebootRequired:false,rebootObservedAt:iso(4)},xProtect:null}));
  opts.prepare?.({api, assessments, devices, baseline, reviews, org});
  const args = ['--disable-background-networking'];
  if (!deployed) args.push('--host-resolver-rules=MAP * ~NOTFOUND');
  const browser = opts.webkit
    ? await webkit.launch({executablePath:process.env.WEBKIT_PATH})
    : await chromium.launch({executablePath:chrome,args});
  const context = await browser.newContext({viewport:{width,height}, locale:'nb-NO', timezoneId:'Europe/Oslo',reducedMotion:opts.motion ? 'no-preference' : 'reduce',colorScheme:opts.theme ?? 'light',serviceWorkers:'block',...(width<500?{isMobile:true,hasTouch:true}:{})});
  await context.addInitScript(({ language, theme, motion }) => {
    localStorage.setItem('sikkerheit.language', language);
    localStorage.setItem('sikkerheit.theme', theme);
    if (!motion) localStorage.setItem('sikkerheit.motion', 'reduced');
  }, { language: opts.language ?? 'nb', theme: opts.theme ?? 'light', motion: Boolean(opts.motion) });
  const requests = [], externals = [], errors = [];
  const mime = {'.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.png':'image/png','.woff2':'font/woff2','.html':'text/html'};
  await context.route('**/*', async route => {
    const url = new URL(route.request().url()), path = url.pathname, method = route.request().method();
    if (url.origin !== base) {externals.push(path);return route.abort();}
    if (path.startsWith('/api/')) {
      requests.push({path,query:url.search,method});
      const json = (data,status=200) => route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
      if (opts.handle && await opts.handle({api,assessments,route,url,path,method,json,org})) return;
      if (path.endsWith('/policy-revisions')) return json({items:[{version:3,configuration:baseline,appliedAt:iso(20),effectiveFrom:iso(20)}],nextCursor:null});
      if (path.endsWith('/devices')) return json({items:path.includes(org)?devices:[],nextCursor:null});
      const dev = devices.findIndex(d => path.includes(d.id));
      if (dev >= 0 && path.endsWith('/scan-requests') && method === 'POST') {
        const request = {id: api.id(8100 + dev), createdAt: new Date().toISOString(), expiresAt: new Date(Date.now()+86400000).toISOString(), state:'requested'};
        devices[dev].latestScanRequest = request;
        return json(request, 202);
      }
      if (path === '/api/v1/findings/verified') {
        return json({items:[0,1,3].map((index, i) => ({id:api.id(8600+i), organizationId:org, findingId:api.findings[index].id,
          checkId:api.findings[index].checkId, subject:api.findings[index].subject.displayName, occurredAt:iso(i)})), nextCursor:null});
      }
      if (dev >= 0 && path.endsWith('/check-review')) return json(reviews[dev]);
      if (dev >= 0 && path.endsWith(devices[dev].id)) return json(devices[dev]);
      if (path.includes(org) && path.endsWith('/assessments')) {
        const check = url.searchParams.get('checkId');
        return json({items:[...assessments.values()].filter(a => !check || a.checkId === check),nextCursor:null});
      }
      return api.handle(route);
    }
    const isStatic = path.startsWith('/assets/') || path === '/favicon.svg';
    if (deployed) {
      if (method === 'GET' && (isStatic || route.request().isNavigationRequest())) return route.continue();
      errors.push('Unexpected portal resource: ' + method + ' ' + path);
      return route.abort();
    }
    const file = join(dist,isStatic?path.slice(1):'index.html');
    return route.fulfill({contentType:mime[extname(file)] || 'application/octet-stream',body:await readFile(file)});
  });
  const page = await context.newPage();
  page.setDefaultTimeout(5500);
  page.on('pageerror', e => errors.push(e.message));
  const evidenceDir = join(dir,'evidence');
  await mkdir(evidenceDir, {recursive:true});
  const capture = async name => {await page.screenshot({path:join(evidenceDir,name+'.png'),animations:'disabled'});};
  const visit = async path => {await page.goto(base + path,{waitUntil:'networkidle'});};
  const dialog = () => page.locator('dialog.group-dialog[open]');
  const close = async () => {console.log(JSON.stringify({runtimeErrors:errors,externalRequestsBlocked:externals}));await browser.close();};
  return {api,org,devices,assessments,page,browser,context,requests,capture,visit,dialog,close,errors,externals};
}
