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

/** The report blocks of the contract in catalog order: id, lock, whether it is always last, options (05 «Состав отчёта»). */
const WEEKLY_BLOCKS = [['guide'], ['wsummary', 'always'], ['wnew'], ['wfixed'], ['wopen'], ['wunknown', 'always'], ['wdecisions'], ['limits', 'always', true]];
const MONTHLY_BLOCKS = [['guide'], ['glance', 'always'], ['asks', 'has_items'], ['comment'], ['trend', null, false, { weeks: ['12', '8'] }],
  ['done', null, false, { groups: ['all', 'tech'] }], ['open', null, false, { which: ['all', 'critical'] }], ['held'], ['coverage'], ['daily'], ['evidence'],
  ['limits', 'always', true], ['appendix', null, true, { size: ['full', 'short'] }]];
const WEEKLY_DEFAULT = ['guide', 'wsummary', 'wnew', 'wfixed', 'wopen', 'wunknown', 'wdecisions', 'limits'];
const MONTHLY_DEFAULT = ['guide', 'glance', 'asks', 'comment', 'done', 'open', 'held', 'evidence', 'limits', 'appendix'];
const PRINT_CSP = "sandbox allow-same-origin allow-modals; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";
const BLOCK_TITLE = { guide: 'Slik leser du rapporten', glance: 'Kort fortalt', asks: 'Trenger svar fra dere', comment: 'Kommentar fra teknikeren', trend: 'Utvikling over tid', done: 'Dette ble gjort',
  open: 'Fortsatt åpent', held: 'I orden hele måneden', coverage: 'Dette fulgte vi med på', daily: 'Daglig status', evidence: 'Til forsikringsselskapet', limits: 'Hva rapporten ikke sier', appendix: 'Teknisk vedlegg',
  wsummary: 'Kort fortalt', wnew: 'Nye problemer', wfixed: 'Verifisert løst', wopen: 'Fortsatt åpne', wunknown: 'Ukjent og datagrunnlag', wdecisions: 'Akseptert risiko' };
const escapeHtml = (text) => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
/** A small stand-in for the report document, with the look of a sheet: the block titles in order and the comment. */
function draftDocument(name, kind, composition) {
  const parts = composition.blocks.map(({ id, options }) => `<section><h2>${escapeHtml(BLOCK_TITLE[id] ?? id)}</h2>`
    + (id === 'comment' && composition.comment ? `<p class="comment">${escapeHtml(composition.comment)}</p>` : '')
    + `<p>Syntetisk tekst for denne delen av rapporten${options ? ` (${escapeHtml(Object.values(options).join(', '))})` : ''}. Tallene her er ikke ekte.</p>`
    + '<table><thead><tr><th>Kontroll</th><th>Status</th></tr></thead><tbody><tr><td>MFA for alle</td><td>I orden</td></tr><tr><td>Sikkerhetskopi</td><td>Ukjent</td></tr></tbody></table></section>').join('');
  return `<!doctype html><html lang="nb"><head><meta charset="utf-8"><title>Utkast</title><style>
:root { --desk: #e9edf0; } body { margin: 0; padding: 24px 12px; background: var(--desk); font: 15px/1.5 -apple-system, 'Segoe UI', Roboto, Arial, sans-serif; color: #3f3f42; }
@media (prefers-color-scheme: dark) { :root { --desk: #12171b; } } .paper { max-width: 794px; margin: 0 auto; padding: 40px 56px 32px; background: #fff; box-shadow: 0 1px 2px rgb(0 0 0 / 10%), 0 14px 36px rgb(0 0 0 / 14%); }
.stamp { display: inline-block; padding: 2px 10px; border-radius: 6px; background: #fdf3dc; color: #8a5700; font-weight: 700; } h1 { color: #1f2124; } h2 { color: #1f2124; font-size: 18px; margin: 28px 0 8px; } table { width: 100%; border-collapse: collapse; } th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #e2e6e9; } .comment { padding: 12px; background: #ebf3f8; }
@media (max-width: 720px) { .paper { padding: 20px 16px 24px; box-shadow: none; } body { padding: 0; } }
</style></head><body><main class="paper"><span class="stamp">Utkast</span><h1>${escapeHtml(kind === 'monthly' ? 'Månedsrapport' : 'Ukerapport')}</h1><p>${escapeHtml(name)}</p>${parts}</main></body></html>`;
}

export function createSyntheticApi({ role = 'Technician', brokenFinding = false, reportAutomation } = {}) {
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
    // The counts behind coverageAt: 49 of 50 check points have a fresh answer.
    freshPairs: 49, requiredPairs: 50,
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
  // Check, severity, customer, title, subject, work state, Atera ticket number, hours since opened. The portal holds no
  // assignee or deadline any more; the API keeps the fields, and old findings can still say «in_progress».
  const rows = [
    ['M365-002', 'critical', 1, 'Anders Berg mangler registrert MFA-metode', user('u1', 'Anders Berg'), 'new', null, 6],
    ['M365-003', 'critical', 15, 'MFA er ikke påkrevd for alle brukere', tenant(), 'new', null, 8],
    ['SYS-009', 'critical', 9, 'DMARC mangler for e-postdomenet', { type: 'organization', key: 'org', displayName: null, deviceId: null }, 'new', null, 5],
    ['WIN-002', 'critical', 2, 'BitLocker er av på RESEPSJON-02', { type: 'volume', key: 'C:', displayName: 'RESEPSJON-02 C:', deviceId: id(902) }, 'new', null, 30],
    ['M365-004', 'critical', 7, 'Eldre autentisering er ikke blokkert', tenant(), 'new', 48213, 60],
    ['SYS-002', 'critical', 4, 'Windows 10 uten sikkerhetsoppdateringer på LAGER-PC1', device(4, 'LAGER-PC1'), 'in_progress', 48197, 220],
    ['M365-005', 'warning', 1, '5 globale administratorer', tenant(), 'risk_accepted', null, 170],
    ['WIN-007', 'warning', 3, 'Venter på omstart i 9 dager', device(3, 'KONTOR-03'), 'new', null, 32],
    ['WIN-001', 'warning', 12, '8 % ledig plass på systemdisken', { type: 'volume', key: 'C:', displayName: 'TEGNING-PC4 C:', deviceId: id(912) }, 'in_progress', null, 100],
    ['M365-007', 'warning', 6, 'Inaktiv brukerkonto: vikar1', user('u6', 'vikar1'), 'new', null, 80],
    ['WIN-021', 'warning', 7, 'LAPS-passordet er ikke rotert på VERKSTED-01', device(7, 'VERKSTED-01'), 'suppressed', null, 120],
    ['MAC-002', 'warning', 12, 'FileVault er av på MacBook-DESIGN-2', device(12, 'MacBook-DESIGN-2'), 'new', null, 140],
    ['SYS-007', 'warning', 10, 'Ekstern videresending i postboksen booking@', user('u10', 'booking@'), 'new', null, 160],
    ['WIN-004', 'warning', 4, 'Defender-signaturer er 6 dager gamle', device(41, 'LAGER-PC2'), 'new', null, 190],
    ['WIN-006', 'warning', 26, 'Windows Update har feilet i 12 dager', device(26, 'KASSE-1'), 'new', null, 290],
    ['M365-006', 'warning', 9, 'Brukere kan gi samtykke til apper', tenant(), 'new', null, 310],
    ['WIN-005', 'warning', 19, 'Brannmuren er av for offentlige nett', device(19, 'BUTIKK-PC'), 'new', null, 360],
  ];
  const decided = (state) => state === 'risk_accepted' || state === 'suppressed';
  const findings = rows.map(([checkId, severity, org, title, subject, workflowState, ticket, openedHours], index) => ({
    id: id(100 + index), organizationId: id(org), checkId, subject, technicalState: 'open', workflowState, assessmentResult: 'fail',
    freshness: 'fresh', severity, revision: 1, title, recommendation: 'Rett innstillingen hos kunden og be om ny innsamling for å bekrefte.',
    openedAt: iso(openedHours), reopenedAt: null, latestObservedAt: iso(6), assigneeId: null, dueAt: null,
    workflowReason: decided(workflowState) ? 'Kunden har valgt dette skriftlig.' : null, reviewAt: decided(workflowState) ? iso(-2000) : null,
    workflowDecidedBy: decided(workflowState) ? 'siri' : null,
    ateraTicket: ticket ? { url: `https://app.atera.com/new/ticket/${ticket}`, linkedAt: iso(20), linkedBy: 'ola' } : null,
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
  const text = (value) => ({ nb: value, nn: value, en: value });
  const catalogKind = (kind, rows, defaults) => ({
    kind,
    blocks: rows.map(([block, lock = null, tail = false, options = {}]) => ({ id: block, name: text(BLOCK_TITLE[block]), description: text(BLOCK_TITLE[block]), lock, lockNote: lock ? text('Låst') : null, tail,
      options: Object.entries(options).map(([option, values]) => ({ id: option, label: text(option), values: values.map((value) => ({ value, label: text(value) })) })) })),
    defaultBlocks: defaults.map((block) => ({ id: block })),
  });
  const reportCatalog = { kinds: [catalogKind('weekly', WEEKLY_BLOCKS, WEEKLY_DEFAULT), catalogKind('monthly', MONTHLY_BLOCKS, MONTHLY_DEFAULT)] };
  const ids = (...blocks) => blocks.map((block) => ({ id: block }));
  const reportTemplate = (templateId, kind, name, description, blocks, builtIn = true, archived = false) => ({ id: templateId, kind, name, description, composition: { blocks }, builtIn, archived, revision: 1,
    createdAt: builtIn ? null : iso(400), createdBy: builtIn ? null : 'siri' });
  const reportTemplates = [
    reportTemplate('ffffffff-0000-4000-8000-000000000201', 'weekly', 'Ukerapport', 'Kort og teknisk: hva som er nytt, verifisert løst, fortsatt åpent og ukjent denne uken. Lages automatisk mandag kl. 06.', ids(...WEEKLY_DEFAULT)),
    reportTemplate('ffffffff-0000-4000-8000-000000000202', 'monthly', 'Månedsrapport', 'Til daglig leder: første side gir svaret, de neste forklarer. Teknisk vedlegg fra ny side.', ids(...MONTHLY_DEFAULT)),
    reportTemplate('ffffffff-0000-4000-8000-000000000203', 'monthly', 'Kort ledelsesrapport', 'Uten vedlegg, for kunder som bare vil ha hovedpunktene.', [...ids('glance', 'asks', 'comment'), { id: 'done', options: { groups: 'tech' } }, ...ids('open', 'limits')]),
    reportTemplate('ffffffff-0000-4000-8000-000000000204', 'monthly', 'Dokumentasjon til forsikring', 'Viser hvor lenge MFA, kryptering, oppdateringer og sikkerhetskopi har vært i orden.', ids('glance', 'held', 'daily', 'coverage', 'evidence', 'limits')),
    reportTemplate(id(9601), 'weekly', 'Kort uke for små kunder', 'Laget fra «Ukerapport».', ids('wsummary', 'wnew', 'wunknown', 'limits'), false),
    reportTemplate(id(9602), 'monthly', 'Til styret', 'Laget fra «Månedsrapport».', ids('guide', 'glance', 'asks', 'done', 'open', 'limits'), false),
    reportTemplate(id(9603), 'monthly', 'Gammel mal', 'Brukes ikke lenger.', ids('glance', 'limits'), false, true),
  ];
  const reportSettings = new Map();
  const previewDrafts = new Map();
  let previewNumber = 0;
  /** The reports of a customer: a monthly report with two versions and a finished week, for the first customer only. */
  const customerReports = new Map();
  const today = new Date();
  const monthStart = (shift) => osloMidnight(new Date(Date.UTC(today.getFullYear(), today.getMonth() + shift, 1)));
  const customerReport = (reportNumber, kind, start, end, over = {}) => ({ id: id(9700 + reportNumber), periodStart: start.toISOString(), periodEnd: end.toISOString(), timezone: 'Europe/Oslo', language: 'nb', state: 'ready', format: 'html',
    failureCode: null, summary: null, kind, version: 1, replacesReportId: null, replacedByReportId: null, composition: { blocks: ids(...(kind === 'monthly' ? MONTHLY_DEFAULT : WEEKLY_DEFAULT)) },
    createdAt: iso(200), createdBy: 'kari', ...over });
  const lastWeek = shiftWeek(weekKey(isoWeekOfDay(new Date(Date.UTC(today.getFullYear(), today.getMonth(), today.getDate())))), -1);
  const [lastWeekYear, lastWeekNumber] = lastWeek.split('-W').map(Number);
  customerReports.set(id(1), [
    customerReport(2, 'monthly', monthStart(-2), monthStart(-1), { version: 2, replacesReportId: id(9701), composition: { blocks: ids('guide', 'glance', 'asks', 'comment', 'done', 'open', 'limits', 'appendix'), comment: 'Vi fikk rettet det viktigste i september.' } }),
    customerReport(1, 'monthly', monthStart(-2), monthStart(-1), { replacedByReportId: id(9702) }),
    customerReport(3, 'weekly', osloMidnight(mondayOf(lastWeekYear, lastWeekNumber)), osloMidnight(new Date(mondayOf(lastWeekYear, lastWeekNumber).getTime() + 7 * 86_400_000))),
  ]);
  const settledReport = (report) => (report.state === 'queued' && Date.now() - report.createdMs > 2500 ? Object.assign(report, { state: 'ready', composition: report.composition ?? { blocks: [] } }) : report);
  /** A ready version that replaces this one, the way listReports names it. */
  const reportRows = (orgId) => {
    const rows = (customerReports.get(orgId) ?? []).map(settledReport);
    return rows.map((report) => {
      const next = rows.filter((row) => row.replacesReportId === report.id && row.state === 'ready').sort((a, b) => a.version - b.version)[0];
      return { ...report, replacedByReportId: next?.id ?? report.replacedByReportId ?? null };
    });
  };
  const currentWeek = weekKey(isoWeekOfDay(new Date(Date.UTC(today.getFullYear(), today.getMonth(), today.getDate()))));
  for (const f of findings) {
    const o = orgs.find((item) => item.organization.id === f.organizationId);
    if (f.severity === 'critical') o.openCritical += 1; else o.openWarning += 1;
  }
  const me = { entraUserId: 'kari', displayName: 'Kari Nordmann', roles: [role], csrfToken: 'synthetic', ...(reportAutomation ? { reportAutomation } : {}) };

  function list(q, orgId) {
    let items = findings.filter((f) => (!orgId || f.organizationId === orgId));
    const has = (name) => q.get(name)?.split(',') ?? null;
    if (has('technicalState')) items = items.filter((f) => has('technicalState').includes(f.technicalState));
    if (has('severity')) items = items.filter((f) => has('severity').includes(f.severity));
    if (has('workflowState')) items = items.filter((f) => has('workflowState').includes(f.workflowState));
    if (has('freshness')) items = items.filter((f) => has('freshness').includes(f.freshness));
    if (has('checkId')) items = items.filter((f) => has('checkId').includes(f.checkId));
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
      coverageAt: 1, compliance: 0.7 + (index % 5) / 20, freshPairs: 50, requiredPairs: 50, unavailable: 0, lastRunState: 'completed', ...over };
  }

  /** The reports of a week: most ready, two with reservations, one failed, a few missing; asked ones are generated. */
  function weekRows(week) {
    const [year, number] = week.split('-W').map(Number);
    const start = osloMidnight(mondayOf(year, number));
    const end = osloMidnight(new Date(mondayOf(year, number).getTime() + 7 * 86_400_000));
    return orgs.map((o, index) => {
      const base = { id: reportId(index, week), periodStart: start.toISOString(), periodEnd: end.toISOString(), timezone: 'Europe/Oslo',
        language: 'nb', format: 'html', kind: 'weekly', version: 1, failureCode: null };
      const asked = reports.get(`${o.organization.id}:${week}`);
      let list = [];
      if (asked) {
        list = [Date.now() - asked.createdMs < 2500 ? { ...asked.report, state: 'queued', summary: null }
          : { ...asked.report, state: 'ready', summary: summaryOf(index) }];
      } else if (week !== currentWeek && index % 13 !== 5) {
        list = [index === 21 ? { ...base, state: 'failed', failureCode: 'generation_error', summary: null }
          : { ...base, state: 'ready', summary: index === 10 ? summaryOf(index, { freshPairs: 44, coverageAt: 0.88, unavailable: 6, lastRunState: 'failed' })
            : index === 13 ? summaryOf(index, { freshPairs: 48, coverageAt: 0.96, unavailable: 2, lastRunState: 'partial' }) : summaryOf(index) }];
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
    if (p === '/api/v1/reports' && url.searchParams.has('month')) {
      // The monthly reports of every customer, as the service answers ?month= (INV-354): exactly one of week and month.
      const month = url.searchParams.get('month') ?? '';
      const currentMonth = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}`;
      if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month) || month > currentMonth || url.searchParams.has('week')) return json({ code: 'validation_failed' }, 422);
      const [year, number] = month.split('-').map(Number);
      const start = osloMidnight(new Date(Date.UTC(year, number - 1, 1))).toISOString();
      const end = osloMidnight(new Date(Date.UTC(year, number, 1))).toISOString();
      const monthOfReport = (report) => new Date(Date.parse(report.periodStart) + 12 * 3_600_000).toISOString().slice(0, 7);
      // As the service: one report per language, the newest ready version.
      const newest = (reports) => [...new Map(reports.sort((a, b) => (a.state === 'ready') - (b.state === 'ready') || a.version - b.version)
        .map((report) => [report.language, report])).values()];
      return json({ items: orgs.filter((item) => item.organization.status === 'active').map((item) => ({ organization: item.organization, periodStart: start, periodEnd: end,
        reports: newest(reportRows(item.organization.id).filter((report) => report.kind === 'monthly' && monthOfReport(report) === month)) })), nextCursor: null });
    }
    if (p === '/api/v1/reports') {
      const week = url.searchParams.get('week') ?? '';
      if (!/^\d{4}-W(0[1-9]|[1-4]\d|5[0-3])$/.test(week) || week > currentWeek) return json({ code: 'validation_failed' }, 422);
      return json({ items: weekRows(week), nextCursor: null });
    }
    if (p === '/api/v1/report-blocks') return json(reportCatalog);
    if (p === '/api/v1/report-templates') {
      if (method === 'POST') {
        const body = request.postDataJSON();
        if (reportTemplates.some((item) => item.name.toLowerCase() === body.name.toLowerCase() && !item.archived)) return json({ code: 'validation_failed' }, 422);
        const created = { ...reportTemplate(id(9610 + reportTemplates.length), body.kind, body.name, body.description, body.composition.blocks, false) };
        reportTemplates.push(created);
        return json(created, 201, { ETag: `"${created.revision}"` });
      }
      const kind = url.searchParams.get('kind');
      const archived = url.searchParams.get('includeArchived') === 'true';
      return json({ items: reportTemplates.filter((item) => (!kind || item.kind === kind) && (archived || !item.archived)), nextCursor: null });
    }
    let m = p.match(/^\/api\/v1\/report-templates\/([^/]+)$/);
    if (m) {
      const template = reportTemplates.find((item) => item.id === m[1]);
      if (!template) return json({ code: 'not_found' }, 404);
      if (method === 'PUT') {
        if (template.builtIn) return json({ code: 'workflow_transition_forbidden' }, 409);
        if (request.headers()['if-match'] !== `"${template.revision}"`) return json({ code: 'revision_mismatch' }, 412);
        Object.assign(template, request.postDataJSON());
        template.revision += 1;
      }
      return json(template, 200, { ETag: `"${template.revision}"` });
    }
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/report-settings$/);
    if (m) {
      if (method === 'PUT') reportSettings.set(m[1], request.postDataJSON().weeklyTemplateId);
      return json({ weeklyTemplateId: reportSettings.get(m[1]) ?? null });
    }
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/reports\/preview$/);
    if (m) {
      const customer = orgs.find((item) => item.organization.id === m[1]);
      if (method === 'POST') {
        const body = request.postDataJSON();
        const composition = body.composition ?? { blocks: ids(...(body.kind === 'monthly' ? MONTHLY_DEFAULT : WEEKLY_DEFAULT)) };
        // The first customer has questions waiting, so its block for answers is locked.
        const asks = m[1] === id(1) && body.kind === 'monthly' ? 2 : 0;
        const included = composition.blocks.map((block) => block.id);
        const applied = asks && !included.includes('asks') ? { ...composition, blocks: [composition.blocks[0], { id: 'asks' }, ...composition.blocks.slice(1)] } : composition;
        previewNumber += 1;
        const token = `t${previewNumber}`;
        previewDrafts.set(token, { kind: body.kind, composition: applied, name: customer?.organization.name ?? '' });
        const counts = { glance: 2, asks, done: 7, open: 4, coverage: 2, wnew: 3, wfixed: 2, wopen: 5, wunknown: 1, wdecisions: 1 };
        const catalog = (body.kind === 'monthly' ? MONTHLY_BLOCKS : WEEKLY_BLOCKS).map(([block, lock]) => ({ id: block, included: applied.blocks.some((item) => item.id === block),
          locked: lock === 'always' || (block === 'asks' && asks > 0), count: counts[block] ?? null }));
        return json({ href: `/api/v1/organizations/${m[1]}/reports/preview?token=${token}`, expiresAt: new Date(Date.now() + 30 * 60_000).toISOString(), blocks: catalog });
      }
      const draft = previewDrafts.get(url.searchParams.get('token'));
      if (!draft) return route.fulfill({ status: 410, contentType: 'application/problem+json', headers: { 'X-Frame-Options': 'DENY' }, body: JSON.stringify({ code: 'invalid_cursor' }) });
      return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', headers: { 'Content-Security-Policy': PRINT_CSP, 'X-Frame-Options': 'SAMEORIGIN', 'Referrer-Policy': 'no-referrer',
        'Content-Disposition': 'inline; filename="report-preview.html"', 'Cache-Control': 'private, no-store' }, body: draftDocument(draft.name, draft.kind, draft.composition) });
    }
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/findings\/([^/]+)\/events$/);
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
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/findings\/([^/]+)\/atera-link$/);
    if (m && method === 'POST') {
      const f = findings.find((item) => item.id === m[2]);
      if (request.headers()['if-match'] !== `"${f.revision}"`) return json({ code: 'revision_mismatch' }, 412);
      const body = request.postDataJSON();
      f.ateraTicket = body.url ? { url: body.url, linkedAt: new Date().toISOString(), linkedBy: 'kari' } : null;
      f.revision += 1;
      return route.fulfill({ status: 204, headers: { ETag: `"${f.revision}"` } });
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
      const kind = body.kind ?? 'weekly';
      const list = customerReports.get(m[1]) ?? [];
      const versions = list.filter((row) => row.kind === kind && Date.parse(row.periodStart) === Date.parse(body.periodStart));
      const latest = [...versions].sort((a, b) => b.version - a.version)[0];
      // As the service: a repeat returns the newest version; only a named correction makes the next one.
      if (latest && !body.replacesReportId) return json(latest, 202);
      const number = reportId(orgs.findIndex((item) => item.organization.id === m[1]), week, true).slice(0, -4) + String(list.length + 1).padStart(4, '0');
      const report = { id: number, kind, periodStart: new Date(body.periodStart).toISOString(), periodEnd: new Date(body.periodEnd).toISOString(), timezone: 'Europe/Oslo', language: 'nb', state: 'queued', format: 'html',
        failureCode: null, summary: null, version: latest ? latest.version + 1 : 1, replacesReportId: body.replacesReportId ?? null, replacedByReportId: null, composition: body.composition ?? null,
        createdAt: new Date().toISOString(), createdBy: 'kari', createdMs: Date.now() };
      customerReports.set(m[1], [report, ...list]);
      if (kind === 'weekly') reports.set(`${m[1]}:${week}`, { report, createdMs: Date.now() });
      return json(report, 202);
    }
    if (m) return json({ items: reportRows(m[1]), nextCursor: null });
    // A ready report read in the portal: the print endpoint's headers, as the service sends them.
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/reports\/([^/]+)\/print$/);
    if (m) {
      const customer = orgs.find((item) => item.organization.id === m[1]);
      return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', headers: { 'Content-Security-Policy': PRINT_CSP, 'X-Frame-Options': 'SAMEORIGIN', 'Referrer-Policy': 'no-referrer',
        'Content-Disposition': `inline; filename="report-${m[2]}.html"`, 'Cache-Control': 'private, no-store' },
        body: draftDocument(customer?.organization.name ?? '', 'weekly', { blocks: ids(...WEEKLY_DEFAULT) }).replace('<span class="stamp">Utkast</span>', '') });
    }
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/reports\/([^/]+)\/download$/);
    if (m) {
      return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Disposition': `attachment; filename="report-${m[2]}.html"` }, body: '<!doctype html><title>Ukerapport</title><p>Syntetisk</p>' });
    }
    // The activity log and current assessments of a customer, with codes the portal has to put in words.
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/audit-events$/);
    if (m) return json({ items: [
      { id: id(9101), occurredAt: iso(2), actorType: 'system', actorId: null, action: 'restore.policy_epoch', targetType: 'organization', targetId: m[1], outcome: 'success' },
      { id: id(9102), occurredAt: iso(3), actorType: 'staff', actorId: 'ola', action: 'report.download', targetType: 'report', targetId: id(9201), outcome: 'success' },
      { id: id(9103), occurredAt: iso(5), actorType: 'device', actorId: id(9301), action: 'device.enroll', targetType: 'device', targetId: id(9301), outcome: 'success' },
      { id: id(9104), occurredAt: iso(8), actorType: 'staff', actorId: id(9401), action: 'organization.update', targetType: 'organization', targetId: m[1], outcome: 'denied' },
    ], nextCursor: null });
    m = p.match(/^\/api\/v1\/organizations\/([^/]+)\/assessments$/);
    if (m) {
      const assessment = (n, checkId, result, reasonCode, subject) => ({ id: id(9500 + n), checkId, subject, result, severity: result === 'fail' ? 'warning' : null,
        freshness: 'fresh', reasonCode, observedAt: iso(4), evaluatedPolicyVersion: 3, assessmentMode: 'assessed', evidenceAvailability: 'available',
        explanation: 'Syntetisk forklaring.' });
      const pc = { type: 'device', key: 'KONTOR-01', displayName: 'KONTOR-01', deviceId: id(9301) };
      // One check on one subject: its explanation is the «Hva er galt» of the ticket text.
      if (url.searchParams.get('checkId')) {
        return json({ items: [{ ...assessment(9, url.searchParams.get('checkId'), 'fail', null, pc), explanation: 'Ingen godkjent metode er registrert. Se M365-003 for krav ved pålogging.' }], nextCursor: null });
      }
      return json({ items: [
        assessment(1, 'WIN-002', 'pass', null, pc),
        assessment(2, 'WIN-012', 'unknown', 'clock_inconsistent', pc),
        assessment(3, 'M365-001', 'unknown', 'permission_denied', { type: 'tenant', key: 'tenant', displayName: null, deviceId: null }),
      ], nextCursor: null });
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
