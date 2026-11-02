/** Synthetic portal API for tools/portal/audit_overview_queue.mjs: 40 customers and 17 findings in Norwegian. A requested
 * collection reads its modules one by one for about 4.5 s (progress, then «Vurderer funn») and then resolves the
 * customer's Graph-checked findings (M365; the mail checks SYS-007..009 read a snapshot file), except M365-005, so both the verified close and «still
 * failing» can be played. The weekly summary and the reports of a week follow the contract shapes. No backend, no
 * Microsoft traffic.
 */
const MODULES = ['tenant', 'licenses', 'users', 'auth_methods', 'roles', 'security_defaults', 'conditional_access', 'authorization_policy',
  'sign_in_activity', 'per_user_mfa', 'intune_devices', 'defender_endpoint', 'secure_score', 'application_governance'];
const READ_ORDER = ['tenant', 'users', 'licenses', 'roles', 'auth_methods', 'security_defaults', 'conditional_access', 'authorization_policy',
  'per_user_mfa'];

/** ISO week of a calendar day given as a UTC date, and the key «YYYY-Www». */
function isoWeekOfDay(day) {
  const thursday = new Date(day);
  thursday.setUTCDate(day.getUTCDate() + 4 - (day.getUTCDay() || 7));
  const yearStart = Date.UTC(thursday.getUTCFullYear(), 0, 1);
  return { year: thursday.getUTCFullYear(), week: Math.ceil(((thursday.getTime() - yearStart) / 86_400_000 + 1) / 7) };
}
const weekKey = ({ year, week }) => `${year}-W${String(week).padStart(2, '0')}`;
function mondayOf(year, week) {
  const january4 = new Date(Date.UTC(year, 0, 4));
  const monday = new Date(january4);
  monday.setUTCDate(january4.getUTCDate() - (january4.getUTCDay() || 7) + 1 + (week - 1) * 7);
  return monday;
}
function shiftWeek(key, delta) {
  const [year, week] = key.split('-W').map(Number);
  const monday = mondayOf(year, week);
  monday.setUTCDate(monday.getUTCDate() + delta * 7);
  return weekKey(isoWeekOfDay(monday));
}
/** Local midnight in Oslo of a calendar day, as an instant. */
function osloMidnight(day) {
  const offset = (instant) => {
    const parts = new Intl.DateTimeFormat('en-US', { timeZone: 'Europe/Oslo', hourCycle: 'h23', year: 'numeric', month: '2-digit',
      day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).formatToParts(instant);
    const value = (type) => Number(parts.find((part) => part.type === type).value);
    return (Date.UTC(value('year'), value('month') - 1, value('day'), value('hour'), value('minute'), value('second')) - instant.getTime()) / 60_000;
  };
  const guess = day.getTime();
  return new Date(guess - offset(new Date(guess - offset(new Date(guess)) * 60_000)) * 60_000);
}

export function createSyntheticApi({ role = 'Technician', brokenFinding = false } = {}) {
  const now = Date.now();
  const iso = (hours) => new Date(now - hours * 3_600_000).toISOString();
  const names = ['Breheim Bygg AS', 'Skarvøy Tannhelse', 'Lysvik Regnskap', 'Myrhaug Transport', 'Granlund Advokater', 'Solbakken Barnehage',
    'Kvernes Elektro', 'Tindvik Eiendom', 'Havbris Sjømat', 'Fjellro Hytteutleie', 'Nordlys Fysioterapi', 'Aasmund Arkitekter',
    'Bjørkly Rørlegger', 'Strandheim Hotell', 'Vindåsen Montessori', 'Elvebredden Legesenter', 'Kollen Revisjon', 'Saltstein Marin',
    'Furulund Optikk', 'Høgli Gartneri', 'Sjøbris Kafé', 'Lauvhaug Snekkeri', 'Rimfrost Kjøleteknikk', 'Fossheim Maskin', 'Kystlys Media',
    'Bakketun Bakeri', 'Gråstein Entreprenør', 'Lerkevik Dyreklinikk', 'Moen og Vik Eiendom', 'Ospelia Barnehage', 'Tunet Frisør',
    'Sletta Regnskap', 'Brattli Transport', 'Hagelund Interiør', 'Sørvik Elektro', 'Kvitstein Sport', 'Åsmyra Gård', 'Nesbu Auto',
    'Lundeby Tannlege', 'Heggli Logistikk'];
  const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
  /** A report id of the contract (UUID) from the customer's place, the ISO week and whether it was asked for here. */
  const reportId = (index, week, asked = false) => {
    const [year, number] = week.split('-W');
    return `00000000-0000-4${number.padStart(3, '0')}-${asked ? 'b' : 'a'}${String(Number(year) % 1000).padStart(3, '0')}-${String(index + 1).padStart(12, '0')}`;
  };
  const orgs = names.map((name, index) => ({
    organization: { id: id(index + 1), name, timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', deletionDueAt: null, createdAt: iso(3000) },
    m365Status: 'active', lastCollectedAt: iso(6 + (index % 4)), openCritical: 0, openWarning: 0, activeDevices: 4 + (index * 7) % 20, coverageAt: 0.98,
    freshDevices: 4 + (index * 7) % 20, lastDeviceDataAt: iso(3 + (index % 5)), devicePlatforms: index % 3 === 0 ? ['windows', 'macos'] : ['windows'],
  }));
  orgs[10].m365Status = 'disconnected'; orgs[10].lastCollectedAt = iso(80);
  orgs[13].lastCollectedAt = iso(96);
  orgs[32].m365Status = 'consent_pending'; orgs[32].lastCollectedAt = null;
  const staff = [
    { entraUserId: 'kari', displayName: 'Kari Nordmann', active: true, roles: [role] },
    { entraUserId: 'ola', displayName: 'Ola Nordmann', active: true, roles: ['Technician'] },
    { entraUserId: 'siri', displayName: 'Siri Haugen', active: true, roles: ['Admin'] },
  ];
  const user = (key, name) => ({ type: 'user', key, displayName: name, deviceId: null });
  const tenant = () => ({ type: 'tenant', key: 'tenant', displayName: null, deviceId: null });
  const device = (n, name) => ({ type: 'device', key: id(900 + n), displayName: name, deviceId: id(900 + n) });
  const rows = [
    ['M365-002', 'critical', 1, 'Anders Berg mangler registrert MFA-metode', user('u1', 'Anders Berg'), 'new', null, null, 6],
    ['M365-003', 'critical', 15, 'MFA er ikke påkrevd for alle brukere', tenant(), 'new', null, null, 8],
    ['SYS-009', 'critical', 9, 'DMARC mangler for e-postdomenet', { type: 'organization', key: 'org', displayName: null, deviceId: null }, 'new', null, null, 5],
    ['WIN-002', 'critical', 2, 'BitLocker er av på RESEPSJON-02', { type: 'volume', key: 'C:', displayName: 'RESEPSJON-02 C:', deviceId: id(902) }, 'new', null, null, 30],
    ['M365-004', 'critical', 7, 'Eldre autentisering er ikke blokkert', tenant(), 'in_progress', 'ola', iso(-20), 60],
    ['SYS-002', 'critical', 4, 'Windows 10 uten sikkerhetsoppdateringer på LAGER-PC1', device(4, 'LAGER-PC1'), 'in_progress', 'kari', iso(72), 220],
    ['M365-005', 'warning', 1, '5 globale administratorer', tenant(), 'in_progress', 'kari', iso(-180), 170],
    ['WIN-007', 'warning', 3, 'Venter på omstart i 9 dager', device(3, 'KONTOR-03'), 'new', null, null, 32],
    ['WIN-001', 'warning', 12, '8 % ledig plass på systemdisken', { type: 'volume', key: 'C:', displayName: 'TEGNING-PC4 C:', deviceId: id(912) }, 'in_progress', 'siri', iso(-100), 100],
    ['M365-007', 'warning', 6, 'Inaktiv brukerkonto: vikar1', user('u6', 'vikar1'), 'new', null, null, 80],
    ['WIN-021', 'warning', 7, 'LAPS-passordet er ikke rotert på VERKSTED-01', device(7, 'VERKSTED-01'), 'new', null, null, 120],
    ['MAC-002', 'warning', 12, 'FileVault er av på MacBook-DESIGN-2', device(12, 'MacBook-DESIGN-2'), 'new', null, null, 140],
    ['SYS-007', 'warning', 10, 'Ekstern videresending i postboksen booking@', user('u10', 'booking@'), 'new', null, null, 160],
    ['WIN-004', 'warning', 4, 'Defender-signaturer er 6 dager gamle', device(41, 'LAGER-PC2'), 'new', null, null, 190],
    ['WIN-006', 'warning', 26, 'Windows Update har feilet i 12 dager', device(26, 'KASSE-1'), 'new', null, null, 290],
    ['M365-006', 'warning', 9, 'Brukere kan gi samtykke til apper', tenant(), 'new', null, null, 310],
    ['WIN-005', 'warning', 19, 'Brannmuren er av for offentlige nett', device(19, 'BUTIKK-PC'), 'new', null, null, 360],
  ];
  const findings = rows.map(([checkId, severity, org, title, subject, workflowState, assigneeId, dueAt, openedHours], index) => ({
    id: id(100 + index), organizationId: id(org), checkId, subject, technicalState: 'open', workflowState, assessmentResult: 'fail',
    freshness: 'fresh', severity, revision: 1, title, recommendation: 'Rett innstillingen hos kunden og be om ny innsamling for å bekrefte.',
    openedAt: iso(openedHours), latestObservedAt: iso(6), assigneeId, dueAt, workflowReason: null, reviewAt: null, workflowDecidedBy: null,
  }));
  // A record that breaks the contract (no subject), to show that only its page fails.
  if (brokenFinding) findings.push({ ...findings[findings.length - 1], id: id(199), subject: null, title: 'Ødelagt post' });
  const events = new Map(findings.map((f) => [f.id, [{ id: `${f.id}-o`, occurredAt: f.openedAt, eventType: 'opened', cause: 'source_change',
    assessmentId: null, actorId: null, fromWorkflowState: null, toWorkflowState: null }]]));
  const runs = new Map();
  // When each run was asked for: kept beside the run, which carries only the fields of the contract.
  const started = new WeakMap();
  const reports = new Map();
  let verifiedNow = 0;
  const today = new Date();
  const currentWeek = weekKey(isoWeekOfDay(new Date(Date.UTC(today.getFullYear(), today.getMonth(), today.getDate()))));
  for (const f of findings) {
    const o = orgs.find((item) => item.organization.id === f.organizationId);
    if (f.severity === 'critical') o.openCritical += 1; else o.openWarning += 1;
  }
  const me = { entraUserId: 'kari', displayName: 'Kari Nordmann', roles: [role], csrfToken: 'synthetic' };

  function list(q, orgId) {
    let items = findings.filter((f) => (!orgId || f.organizationId === orgId));
    const has = (name) => q.get(name)?.split(',') ?? null;
    if (has('technicalState')) items = items.filter((f) => has('technicalState').includes(f.technicalState));
    if (has('severity')) items = items.filter((f) => has('severity').includes(f.severity));
    if (has('workflowState')) items = items.filter((f) => has('workflowState').includes(f.workflowState));
    if (has('freshness')) items = items.filter((f) => has('freshness').includes(f.freshness));
    if (has('checkId')) items = items.filter((f) => has('checkId').includes(f.checkId));
    if (q.get('assignedTo') === 'me') items = items.filter((f) => f.assigneeId === 'kari');
    if (q.get('overdue') === 'true') items = items.filter((f) => f.dueAt && Date.parse(f.dueAt) < Date.now() && f.technicalState === 'open');
    return items;
  }

  function resolve(f) {
    if (f.technicalState === 'resolved') return;
    f.technicalState = 'resolved';
    f.revision += 1;
    const o = orgs.find((item) => item.organization.id === f.organizationId);
    if (f.severity === 'critical') o.openCritical -= 1; else o.openWarning -= 1;
    events.get(f.id).push({ id: `${f.id}-r`, occurredAt: new Date().toISOString(), eventType: 'resolved', cause: 'source_change',
      assessmentId: null, actorId: null, fromWorkflowState: null, toWorkflowState: null });
    verifiedNow += 1;
  }

  /** The run as it stands now: queued, then each module in its order, then «assessing», then the result. */
  function advance(run, orgId) {
    const age = Date.now() - started.get(run);
    const step = 3200 / READ_ORDER.length;
    const finished = (names) => MODULES.filter((module) => names.includes(module)).map((module) => ({ module, status: 'available' }));
    if (age < 400) return;
    run.startedAt = run.queuedAt;
    if (age < 3600) {
      const index = Math.min(READ_ORDER.length - 1, Math.floor((age - 400) / step));
      Object.assign(run, { state: 'running', capabilities: finished(READ_ORDER.slice(0, index)),
        progress: { phase: 'collecting', module: READ_ORDER[index], modulesTotal: MODULES.length } });
    } else if (age < 4500) {
      Object.assign(run, { state: 'running', capabilities: MODULES.map((module) => ({ module, status: READ_ORDER.includes(module) ? 'available' : 'skipped' })),
        progress: { phase: 'assessing', module: null, modulesTotal: MODULES.length } });
    } else if (run.state !== 'completed') {
      Object.assign(run, { state: 'completed', completedAt: new Date().toISOString(), progress: null });
      // The fix holds for the Graph-checked findings of this customer; SYS-007..009 wait for their scheduled assessment.
      for (const f of findings) if (f.organizationId === orgId && f.checkId.startsWith('M365-') && f.checkId !== 'M365-005') resolve(f);
    }
  }

  function weeklySummary(count) {
    const keys = [currentWeek];
    while (keys.length < count) keys.unshift(shiftWeek(keys[0], -1));
    return { generatedAt: new Date().toISOString(), weeks: keys.map((week, index) => {
      const current = week === currentWeek;
      return { week, complete: !current, opened: current ? 4 : 6 + ((index * 7) % 9), verified: current ? 3 + verifiedNow : 4 + ((index * 5) % 8),
        openedOther: index % 2, closedOther: current ? 2 : index % 3 };
    }) };
  }

  function summaryOf(index, over = {}) {
    const o = orgs[index];
    return { openCritical: o.openCritical, openWarning: o.openWarning, opened: (index * 3) % 5, verified: (index * 2) % 4,
      coverageAt: 0.92 + (index % 8) / 100, compliance: 0.7 + (index % 5) / 20, unavailable: 0, lastRunState: 'completed', ...over };
  }

  /** The reports of a week: most ready, two with reservations, one failed, a few missing; asked ones are generated. */
  function weekRows(week) {
    const [year, number] = week.split('-W').map(Number);
    const start = osloMidnight(mondayOf(year, number));
    const end = osloMidnight(new Date(mondayOf(year, number).getTime() + 7 * 86_400_000));
    return orgs.map((o, index) => {
      const base = { id: reportId(index, week), periodStart: start.toISOString(), periodEnd: end.toISOString(), timezone: 'Europe/Oslo',
        language: 'nb', format: 'html', failureCode: null };
      const asked = reports.get(`${o.organization.id}:${week}`);
      let list = [];
      if (asked) {
        list = [Date.now() - asked.createdMs < 2500 ? { ...asked.report, state: 'queued', summary: null }
          : { ...asked.report, state: 'ready', summary: summaryOf(index) }];
      } else if (week !== currentWeek && index % 13 !== 5) {
        list = [index === 21 ? { ...base, state: 'failed', failureCode: 'generation_error', summary: null }
          : { ...base, state: 'ready', summary: index === 10 ? summaryOf(index, { unavailable: 6, lastRunState: 'failed' })
            : index === 13 ? summaryOf(index, { unavailable: 2, lastRunState: 'partial' }) : summaryOf(index) }];
      }
      return { organization: o.organization, periodStart: base.periodStart, periodEnd: base.periodEnd, reports: list };
    });
  }

  async function handle(route) {
    const request = route.request();
    const url = new URL(request.url());
    const p = url.pathname;
    const method = request.method();
    const json = (body, status = 200, headers = {}) => route.fulfill({ status, contentType: 'application/json',
      headers: { 'Content-Language': 'nb', ...headers }, body: JSON.stringify(body) });
    if (p === '/api/v1/me') return json(me);
    if (p === '/api/v1/organizations') return json({ items: orgs, nextCursor: null });
    if (p === '/api/v1/findings') return json({ items: list(url.searchParams), nextCursor: null });
    if (p === '/api/v1/staff') return json({ items: staff, nextCursor: null });
    if (p === '/api/v1/findings/weekly-summary') {
      const count = Number(url.searchParams.get('weeks') ?? 8);
      if (!Number.isInteger(count) || count < 1 || count > 26) return json({ code: 'validation_failed' }, 422);
      return json(weeklySummary(count));
    }
    if (p === '/api/v1/reports') {
      const week = url.searchParams.get('week') ?? '';
      if (!/^\d{4}-W(0[1-9]|[1-4]\d|5[0-3])$/.test(week) || week > currentWeek) return json({ code: 'validation_failed' }, 422);
      return json({ items: weekRows(week), nextCursor: null });
    }
    let m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/findings\/([^/]+)\/events$/);
    if (m) return json({ items: events.get(m[2]) ?? [], nextCursor: null });
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/findings\/([^/]+)$/);
    if (m) {
      const f = findings.find((item) => item.id === m[2]);
      if (!f) return json({ code: 'not_found' }, 404);
      if (method === 'PATCH') {
        const body = request.postDataJSON();
        Object.assign(f, body);
        f.revision += 1;
      }
      return json(f, 200, { ETag: `"${f.revision}"` });
    }
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/findings$/);
    if (m) return json({ items: list(url.searchParams, m[1]), nextCursor: null });
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/collection-runs$/);
    if (m) {
      if (method === 'POST') {
        const run = { id: id(7000 + orgs.findIndex((item) => item.organization.id === m[1]) + 1), trigger: 'manual', state: 'queued',
          queuedAt: new Date().toISOString(), startedAt: null, completedAt: null, failureCode: null, capabilities: [], progress: null };
        runs.set(m[1], run);
        started.set(run, Date.now());
        return json(run, 202);
      }
      const run = runs.get(m[1]);
      if (run) advance(run, m[1]);
      return json({ items: run ? [run] : [], nextCursor: null });
    }
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/reports$/);
    if (m && method === 'POST') {
      const body = request.postDataJSON();
      const week = weekKey(isoWeekOfDay(new Date(Date.parse(body.periodStart) + 12 * 3_600_000)));
      const report = { id: reportId(orgs.findIndex((item) => item.organization.id === m[1]), week, true), periodStart: body.periodStart,
        periodEnd: body.periodEnd, timezone: 'Europe/Oslo',
        language: 'nb', state: 'queued', format: 'html', failureCode: null, summary: null };
      reports.set(`${m[1]}:${week}`, { report, createdMs: Date.now() });
      return json(report, 202);
    }
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/reports\/([^/]+)\/download$/);
    if (m) {
      return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Disposition': `attachment; filename="report-${m[2]}.html"` }, body: '<!doctype html><title>Ukerapport</title><p>Syntetisk</p>' });
    }
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/devices\/([^/]+)\/scan-requests$/);
    if (m) return json({ id: 'scan-1', state: 'requested', expiresAt: new Date(Date.now() + 86_400_000).toISOString() }, 202);
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)$/);
    if (m) return json(orgs.find((item) => item.organization.id === m[1])?.organization ?? { code: 'not_found' });
    if (p.endsWith('/m365-connection')) return json({ status: 'active', entraTenantId: 'synthetic', tenantDisplayName: 'Synthetic', primaryDomain: 'example.no',
      pendingTenantId: null, pendingExpiresAt: null, connectedAt: iso(900), lastCollectedAt: iso(6), lastCollectionState: 'completed', entraP1: true, capabilities: [] });
    return json({ items: [], nextCursor: null });
  }

  return { handle, orgs, findings, id };
}
