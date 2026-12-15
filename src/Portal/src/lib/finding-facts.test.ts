import { expect, it } from 'vitest';
import type { Assessment, Finding } from '../api/types';
import { translate } from '../i18n/i18n';
import schema from '../../../../development-package/specs/graph-observation.schema.json';
import { languages } from '../i18n/i18n';
import { entraObjectId, factTable, methodKinds } from './finding-facts';

const t = (key: string, values?: Record<string, string | number>) => translate('nb', key, values);
const finding = (id: string, checkId = 'WIN-018') => ({ id, organizationId: 'org', checkId,
  subject: { type: 'device', key: id, displayName: id, deviceId: id } } as Finding);
const assessment = (evidence: object | null, explanation = 'Forklaring', result = 'fail') =>
  ({ evidence, explanation, result } as unknown as Assessment);
const input = (findings: Finding[], assessments: [string, Assessment | null][], parameters: Record<string, unknown> = {}) => ({
  findings, assessments: new Map(assessments), parameters, subject: (item: Finding) => item.subject.displayName ?? '', t, locale: 'nb-NO',
});

it('WIN-018 marks the values below the standard and leaves the compliant ones plain', () => {
  const table = factTable('WIN-018', input([finding('NILS2022')], [['NILS2022', assessment({
    inactivitySeconds: 0, minimumPasswordLength: 7, lockoutThreshold: 10, uacEnabled: true, scope: 'machine_and_local_accounts' })]],
  { maxInactivitySeconds: 900, minimumPasswordLength: 14, maxLockoutThreshold: 10, requireUac: true }));
  expect(table.columns).toEqual(['Skjermlås ved inaktivitet', 'Min. passordlengde', 'Kontolåsing', 'UAC']);
  expect(table.rows[0]!.cells).toEqual([
    { text: 'Ikke satt', bad: true }, { text: '7 tegn', bad: true }, { text: 'Etter 10 forsøk', bad: false }, { text: 'På', bad: false },
  ]);
});

it('WIN-008 counts the members by kind without the allowed built-in administrator', () => {
  const table = factTable('WIN-008', input([finding('PC', 'WIN-008')], [['PC', assessment({ membershipScope: 'direct_members', members: [
    { sid: 'S-1-5-21-1-2-3-500', kind: 'builtin_administrator', relativeId: 500 },
    { sid: 'S-1-5-21-1-2-3-1001', kind: 'local_account', relativeId: 1001 },
    { sid: 'S-1-5-21-9-9-9-1105', kind: 'domain', relativeId: 1105 },
  ] })]]));
  expect(table.rows[0]!.cells[0]).toEqual({ text: '1 lokal konto, 1 domenekonto', bad: true });
  expect(table.rows[0]!.cells[1]!.text).toBe('S-1-5-21-1-2-3-1001\nS-1-5-21-9-9-9-1105');
});

it('WIN-008 says what a SID is when it can: a well-known domain group, an Entra object id', () => {
  // The id and SID pair is the worked example of Microsoft's own conversion.
  expect(entraObjectId('S-1-12-1-1943430372-1249052806-2496021943-3034400218')).toBe('73d664e4-0886-4a73-b745-c694da45ddb4');
  expect(entraObjectId('S-1-5-21-1-2-3-512')).toBeNull();
  const table = factTable('WIN-008', input([finding('PC', 'WIN-008')], [['PC', assessment({ membershipScope: 'direct_members', members: [
    { sid: 'S-1-5-21-9-9-9-512', kind: 'domain', relativeId: 512 },
    { sid: 'S-1-12-1-1943430372-1249052806-2496021943-3034400218', kind: 'entra', relativeId: 3034400218 },
  ] })]]));
  expect(table.rows[0]!.cells[1]!.text).toBe('S-1-5-21-9-9-9-512\nDomain Admins (gruppe i domenet)\n'
    + 'S-1-12-1-1943430372-1249052806-2496021943-3034400218\nEntra-objekt-ID 73d664e4-0886-4a73-b745-c694da45ddb4');
});

it('WIN-020 names the built-in guest account and numbers the others', () => {
  const table = factTable('WIN-020', input([finding('PC', 'WIN-020')], [['PC', assessment({ accounts: [
    { sid: 'S-1-5-21-1-2-3-501', disabled: false, passwordRequired: true },
    { sid: 'S-1-5-21-1-2-3-1002', disabled: false, passwordRequired: false },
    { sid: 'S-1-5-21-1-2-3-1003', disabled: true, passwordRequired: false },
  ], complete: true })]]));
  expect(table.rows[0]!.cells[0]).toMatchObject({ text: 'Gjest (innebygd konto)\nLokal konto (RID 1002)', bad: true });
  expect(table.rows[0]!.cells[0]!.facts).toEqual(['Gjest (innebygd konto)', 'Lokal konto (RID 1002)']);
});

it('M365-006 says in words what the users may consent to and marks a policy the customer policy does not allow', () => {
  const self = 'ManagePermissionGrantsForSelf.';
  const allowed = { allowedPermissionGrantPolicies: [`${self}microsoft-user-default-low`] };
  const tenant = { ...finding('tenant', 'M365-006'), subject: { type: 'tenant', key: 't', displayName: 'kunde.no', deviceId: null } } as Finding;
  const recommended = factTable('M365-006', input([tenant], [['tenant', assessment({ permissionGrantPolicies: [
    `${self}microsoft-user-default-recommended`, 'ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team',
  ] })]], allowed));
  expect(recommended.columns).toEqual(['Brukere kan gi samtykke til', 'Policy-ID i Entra']);
  expect(recommended.rows[0]!.cells[0]).toEqual({
    text: 'Microsoft-styrt standard: også apper fra ikke-verifiserte utgivere for mange tillatelser', bad: true });
  expect(recommended.rows[0]!.cells[1]!.text).toBe(
    'microsoft-user-default-recommended\nManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team');
  const low = factTable('M365-006', input([tenant], [['tenant', assessment({ permissionGrantPolicies: [
    `${self}microsoft-user-default-low`, `${self}microsoft-user-default-allow-consent-apps`] })]], allowed));
  expect(low.rows[0]!.cells[0]).toMatchObject({
    text: 'Apper fra verifiserte utgivere, bare tillatelser med lav påvirkning\nE-postklienter godkjent av Microsoft', bad: false });
});

it('a check that gave no answer in the latest collection says so; the reason is not shown as the deviation', () => {
  const timedOut = assessment(null, 'Innsamlingen tok for lang tid.', 'unknown');
  const expected = [{ text: 'Ikke kontrollert ved siste innsamling: Innsamlingen tok for lang tid. Avviket står åpent fra siste gjennomførte kontroll.' }];
  expect(factTable('WIN-024', input([finding('PC', 'WIN-024')], [['PC', timedOut]])).rows[0]!.cells).toEqual(expected);
  expect(factTable('WIN-001', input([finding('PC', 'WIN-001')], [['PC', timedOut]])).rows[0]!.cells).toEqual(expected);
  expect(factTable('WIN-016', input([finding('PC', 'WIN-016')], [['PC', timedOut]])).rows[0]!.cells).toEqual(expected);
});

it('WIN-016 without a software review shows the explanation that names the programs', () => {
  const table = factTable('WIN-016', input([finding('PC', 'WIN-016')], [['PC',
    assessment({ inventoryCheckId: 'WIN-015' }, 'Utdatert: Google Chrome 141.0.1 → 142.0.3. Katalog r1.')]]));
  expect(table.rows[0]!.cells).toEqual([{ text: 'Utdatert: Google Chrome 141.0.1 → 142.0.3. Katalog r1.' }]);
});

it('without evidence shows the explanation in one cell, and a check without columns shows the explanation', () => {
  const expired = factTable('WIN-018', input([finding('PC')], [['PC', assessment(null, 'Utløpt')]]));
  expect(expired.rows[0]!.cells).toEqual([{ text: 'Utløpt' }]);
  const plain = factTable('WIN-001', input([finding('PC', 'WIN-001')], [['PC', assessment({}, 'Ledig plass er lav')]]));
  expect(plain.columns).toEqual(['Resultat']);
  expect(plain.rows[0]!.cells[0]!.text).toBe('Ledig plass er lav');
});

it('SYS-004 lists every PC in Atera without current data from the agent, by the name Atera gives it', () => {
  const customer = { ...finding('org-check', 'SYS-004'), subject: { type: 'organization', key: 'o', displayName: 'Kunde AS', deviceId: null } } as Finding;
  const table = factTable('SYS-004', input([customer], [['org-check', assessment({ unmatchedAgentCount: 0, devices: [
    { ateraAgentId: '848', agent: 'missing' }, { ateraAgentId: '850', agent: 'present', name: 'PC-OK' },
    { ateraAgentId: '851', agent: 'stale', name: 'PC-STALE' }, { ateraAgentId: '852', agent: 'unmapped', name: 'PC-BJORN' },
  ] })]]));
  expect(table.columns).toEqual(['Sikkerheit-agent', 'Atera-agent-ID']);
  // The PC a customer most often lacks is «unmapped»: in Atera, and no PC of that name in Sikkerheit.
  expect(table.rows.map((row) => [row.subject, ...row.cells.map((cell) => cell.text)])).toEqual([
    ['PC-BJORN', 'Ikke installert', '852'], ['PC-STALE', 'Sender ikke data', '851'], ['Atera-agent 848', 'Registrert, ingen data mottatt', '848'],
  ]);
});

it('SYS-004 never shows an empty table: PCs outside Atera are counted, and a result without rows shows the explanation', () => {
  const customer = { ...finding('org-check', 'SYS-004'), subject: { type: 'organization', key: 'o', displayName: 'Kunde AS', deviceId: null } } as Finding;
  const outside = factTable('SYS-004', input([customer], [['org-check', assessment({ unmatchedAgentCount: 2, devices: [
    { ateraAgentId: '850', agent: 'present', name: 'PC-OK' }] })]]));
  expect(outside.rows.map((row) => [row.subject, row.cells[0]!.text])).toEqual([
    ['Kunde AS', 'PC-er med Sikkerheit-agent som ikke finnes i Atera:\u00a02']]);
  const expired = factTable('SYS-004', input([customer], [['org-check', assessment(null, 'Avvik fra policyen: 3.')]]));
  expect(expired.rows.map((row) => row.cells[0]!.text)).toEqual(['Avvik fra policyen: 3.']);
});

it('WIN-010 names the join in words', () => {
  const table = factTable('WIN-010', input([finding('GLENN', 'WIN-010')], [['GLENN', assessment({ joinType: 'not_joined', tenantId: null, entraDeviceId: null })]]));
  expect(table.rows[0]!.cells[0]).toEqual({ text: 'Ikke tilknyttet', bad: true });
});

it('SYS-009 shows one row per domain; MTA-STS and TLS reporting are facts and never marked as failing', () => {
  const customer = { ...finding('org-mail', 'SYS-009'), subject: { type: 'organization', key: 'o', displayName: null, deviceId: null } } as Finding;
  const table = factTable('SYS-009', input([customer], [['org-mail', assessment({ domains: [
    { name: 'kunde.no', spf: 'pass', dkim: 'pass', dmarc: 'fail', mtaSts: 'missing', tlsRpt: 'missing' },
    { name: 'parkert.no', spf: 'pass', dkim: 'pass', dmarc: 'pass', mtaSts: null, tlsRpt: null },
    { name: 'gammel.no', spf: 'unknown', dkim: 'pass', dmarc: 'pass' },
  ] })]]));
  expect(table.columns).toEqual(['SPF', 'DKIM', 'DMARC', 'MTA-STS', 'TLS-rapportering']);
  expect(table.rows.map((row) => row.subject)).toEqual(['kunde.no', 'parkert.no', 'gammel.no']);
  expect(table.rows[0]!.cells).toEqual([{ text: 'I orden', bad: false }, { text: 'I orden', bad: false },
    { text: 'Ikke i orden', bad: true }, { text: 'Ikke satt opp' }, { text: 'Ikke satt opp' }]);
  expect(table.rows[1]!.cells.slice(3)).toEqual([{ text: 'Ingen e-post' }, { text: 'Ingen e-post' }]);
  expect(table.rows[2]!.cells.map((cell) => cell.text)).toEqual(['Ukjent', 'I orden', 'I orden', '—', '—']);
});

it('M365-001 names every sign-in method the contract knows, in every language', () => {
  const found = new Set<string>();
  JSON.stringify(schema, (key, value: unknown) => {
    if (key === 'methodKinds' && value && typeof value === 'object') {
      for (const kind of (value as { items?: { enum?: string[] } }).items?.enum ?? []) found.add(kind);
    }
    return value;
  });
  expect([...methodKinds].sort()).toEqual([...found].sort());
  for (const language of languages) {
    for (const kind of methodKinds) expect(translate(language, `facts.method.${kind}`), `${kind} ${language}`).not.toContain('facts.');
  }
  const user = { ...finding('a', 'M365-001'), subject: { type: 'user', key: 'a', displayName: 'Ada Vik', deviceId: null } } as Finding;
  const table = factTable('M365-001', input([user], [['a', assessment({ accountEnabled: true, methodKinds: ['password', 'email'] })]]));
  expect(table.rows[0]!.cells[0]).toEqual({ text: 'Passord, E-post', bad: false });
});

it('says nothing about a PC whose result could not be read, instead of «Laster …» for good', () => {
  for (const check of ['WIN-001', 'WIN-010', 'WIN-016', 'SYS-004', 'SYS-009']) {
    const data = input([finding('PC', check)], []);
    expect(factTable(check as Finding['checkId'], data).rows[0]!.cells[0]!.text, check).toBe(t('common.loading'));
    expect(factTable(check as Finding['checkId'], { ...data, unread: true }).rows[0]!.cells[0]!.text, check).toBe('—');
  }
});

it('keeps several reasons apart, with the policy they were judged by under them', () => {
  const reasons = [{ code: 'minimumPasswordLength', subject: 'minimumPasswordLength', actual: '7', required: '14' },
    { code: 'lockoutThreshold', subject: 'lockoutThreshold', actual: '0', required: '10' }];
  const of = (count: number) => ({ ...assessment({}), evaluatedPolicyVersion: 3, reasons: reasons.slice(0, count) } as unknown as Assessment);
  const cell = (count: number) => factTable('WIN-018', { ...input([finding('PC')], [['PC', of(count)]]), evaluatedOnly: true }).rows[0]!.cells[0]!;
  expect(cell(2).facts).toHaveLength(2);
  expect(cell(2).note).toMatch(/^Policy\sv3$/);
  expect(cell(2).text).toMatch(/Policy\sv3$/);
  expect(cell(1).facts).toBeUndefined();
  expect(cell(1).text).toMatch(/Krav ≥ 14 · Policy\sv3$/);
});

it('WIN-007 and WIN-017 write what the service measured in words: a local time, the mode of a rule', () => {
  const waiting = { ...assessment({}), reasons: [{ code: 'rebootSince', subject: 'WIN-007', actual: '2026-12-06 07:14' }] } as unknown as Assessment;
  const since = factTable('WIN-007', { ...input([finding('PC', 'WIN-007')], [['PC', waiting]]), evaluatedOnly: true }).rows[0]!.cells[0]!.text;
  expect(since).toContain('2026');
  expect(since).not.toMatch(/UTC|2026-12-06/);
  expect(since).not.toContain(' · 0');
  const rule = { ...assessment({}), reasons: [{ code: 'asr', subject: 'r1', actual: 'audit', required: 'block' }] } as unknown as Assessment;
  const text = factTable('WIN-017', { ...input([finding('PC', 'WIN-017')], [['PC', rule]]), evaluatedOnly: true }).rows[0]!.cells[0]!.text;
  expect(text).toContain('Bare overvåking');
  expect(text).toContain('Blokkering');
});
