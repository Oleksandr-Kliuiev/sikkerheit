import { expect, it } from 'vitest';
import type { Assessment, Finding } from '../api/types';
import { translate } from '../i18n/i18n';
import { factTable } from './finding-facts';

const t = (key: string, values?: Record<string, string | number>) => translate('nb', key, values);
const finding = (id: string, checkId = 'WIN-018') => ({ id, organizationId: 'org', checkId,
  subject: { type: 'device', key: id, displayName: id, deviceId: id } } as Finding);
const assessment = (evidence: object | null, explanation = 'Forklaring') => ({ evidence, explanation } as unknown as Assessment);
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

it('without evidence shows the explanation in one cell, and a check without columns shows the explanation', () => {
  const expired = factTable('WIN-018', input([finding('PC')], [['PC', assessment(null, 'Utløpt')]]));
  expect(expired.rows[0]!.cells).toEqual([{ text: 'Utløpt' }]);
  const plain = factTable('WIN-001', input([finding('PC', 'WIN-001')], [['PC', assessment({}, 'Ledig plass er lav')]]));
  expect(plain.columns).toEqual(['Resultat']);
  expect(plain.rows[0]!.cells[0]!.text).toBe('Ledig plass er lav');
});

it('SYS-004 lists the Atera agents without a Sikkerheit agent', () => {
  const customer = { ...finding('org-check', 'SYS-004'), subject: { type: 'organization', key: 'o', displayName: null, deviceId: null } } as Finding;
  const table = factTable('SYS-004', input([customer], [['org-check', assessment({ devices: [
    { ateraAgentId: '848', agent: 'missing' }, { ateraAgentId: '850', agent: 'present' }, { ateraAgentId: '851', agent: 'stale' },
  ] })]]));
  expect(table.rows.map((row) => [row.subject, row.cells[0]!.text])).toEqual([['Atera-agent 848', 'Mangler'], ['Atera-agent 851', 'Sender ikke data']]);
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
