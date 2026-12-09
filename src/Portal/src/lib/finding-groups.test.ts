import { expect, it } from 'vitest';
import type { Finding } from '../api/types';
import { ageInDays, areaOf, groupFindings } from './finding-groups';

const finding = (id: string, checkId: string, patch: Partial<Finding> = {}) => ({
  id, organizationId: 'org', checkId, title: `Title ${checkId}`, severity: 'warning', openedAt: '2026-11-30T10:00:00Z',
  subject: { type: 'device', key: id, displayName: id, deviceId: id }, ...patch,
} as Finding);

it('groups by check, keeps the worst severity and the earliest opening, and sorts the subjects by name', () => {
  const groups = groupFindings([
    finding('PC-10', 'WIN-018'), finding('PC-2', 'WIN-018', { openedAt: '2026-11-01T10:00:00Z' }),
    finding('PC-3', 'WIN-008', { severity: 'critical' }), finding('PC-1', 'WIN-018', { severity: 'critical' }),
  ], (item) => item.subject.displayName ?? '');
  // Both critical: the rights of local administrators (WIN-008) come before the sign-in settings, as in the reports.
  expect(groups.map((group) => group.checkId)).toEqual(['WIN-008', 'WIN-018']);
  const login = groups[1]!;
  expect(login.severity).toBe('critical');
  expect(login.openedAt).toBe('2026-11-01T10:00:00Z');
  expect(login.findings.map((item) => item.id)).toEqual(['PC-1', 'PC-2', 'PC-10']);
});

it('orders critical first, then the priority of the reports, then the oldest deviation', () => {
  const groups = groupFindings([
    finding('a', 'WIN-007', { openedAt: '2026-12-01T00:00:00Z' }), finding('b', 'WIN-020', { openedAt: '2026-11-01T00:00:00Z' }),
    finding('c', 'M365-001', { severity: 'critical', subject: { type: 'user', key: 'u', displayName: 'u', deviceId: null } }),
    // Outside the priority list: after the named checks, the oldest first.
    finding('d', 'LIN-002', { openedAt: '2026-10-01T00:00:00Z' }), finding('e', 'LIN-001', { openedAt: '2026-09-01T00:00:00Z' }),
  ], () => '');
  expect(groups.map((group) => group.checkId)).toEqual(['M365-001', 'WIN-007', 'WIN-020', 'LIN-001', 'LIN-002']);
});

it('puts a deviation with the risk accepted on every PC after those someone has to fix', () => {
  const accepted = { workflowState: 'risk_accepted' } as const;
  const groups = groupFindings([
    finding('a', 'WIN-020', { severity: 'critical', ...accepted }), finding('b', 'WIN-020', { severity: 'critical', ...accepted }),
    finding('c', 'WIN-007', accepted), finding('d', 'WIN-007'), finding('e', 'WIN-018'),
  ], () => '');
  expect(groups.map((group) => group.checkId)).toEqual(['WIN-007', 'WIN-018', 'WIN-020']);
});

it('puts a deviation in the area where it is fixed', () => {
  expect(areaOf(finding('a', 'WIN-018'))).toBe('pc');
  expect(areaOf(finding('a', 'SYS-003'))).toBe('pc');
  expect(areaOf(finding('a', 'M365-006', { subject: { type: 'tenant', key: 't', displayName: null, deviceId: null } }))).toBe('m365');
  expect(areaOf(finding('a', 'SYS-004', { subject: { type: 'organization', key: 'o', displayName: null, deviceId: null } }))).toBe('cov');
});

it('counts whole days and never a negative age', () => {
  const now = Date.parse('2026-12-08T09:00:00Z');
  expect(ageInDays('2026-11-30T10:00:00Z', now)).toBe(7);
  expect(ageInDays('2026-12-09T10:00:00Z', now)).toBe(0);
});
