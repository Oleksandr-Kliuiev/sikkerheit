import { expect, it } from 'vitest';
import type { FindingWeek, OrganizationWeekReports, Report } from '../api/types';
import { chartModel, hasReservation, nearestPoint, parseWeekKey, reportGaps, shiftWeek, weekOf, weekRange, weekReportStatus } from './weekly';

const report = (over: Partial<Report> = {}): Report => ({
  id: 'r1', periodStart: '2026-10-11T22:00:00Z', periodEnd: '2026-10-18T22:00:00Z', timezone: 'Europe/Oslo', language: 'nb',
  state: 'ready', format: 'html', kind: 'weekly', failureCode: null,
  version: 1, replacesReportId: null, replacedByReportId: null, composition: null, createdAt: '2026-10-19T06:00:00Z', createdBy: null,
  summary: { openCritical: 1, openWarning: 2, opened: 3, verified: 1, coverageAt: 1, compliance: 0.8, freshPairs: 10, requiredPairs: 10, unavailable: 0, lastRunState: 'completed' },
  ...over,
});

const row = (reports: Report[], reportLanguage: 'nb' | 'nn' | 'en' = 'nb'): OrganizationWeekReports => ({
  organization: { id: 'o1', name: 'Fjord Regnskap AS', timezone: 'Europe/Oslo', reportLanguage, status: 'active', deletionDueAt: null,
    createdAt: '2026-01-01T00:00:00Z' },
  periodStart: '2026-10-11T22:00:00Z', periodEnd: '2026-10-18T22:00:00Z', reports,
});

it('reads and moves ISO weeks across a year with 53 weeks', () => {
  expect(parseWeekKey('2026-W53')).toEqual({ year: 2026, week: 53 });
  expect(parseWeekKey('2027-W53')).toBeNull();
  expect(parseWeekKey('2026-43')).toBeNull();
  expect(shiftWeek('2026-W53', 1)).toBe('2027-W01');
  expect(shiftWeek('2027-W01', -1)).toBe('2026-W53');
  expect(shiftWeek('2026-W43', -8)).toBe('2026-W35');
  expect(weekOf(new Date(2026, 9, 25, 23, 30))).toBe('2026-W43');
  expect(weekOf(new Date(2026, 9, 26, 0, 30))).toBe('2026-W44');
});

it('names a week by its Monday and Sunday', () => {
  expect(weekRange('2026-W42', 'nb')).toBe('12.–18. oktober 2026');
  expect(weekRange('2026-W53', 'en')).toContain('2026');
});

it('marks a report with reservations only when it names missing data', () => {
  expect(hasReservation(report().summary)).toBe(false);
  expect(hasReservation({ ...report().summary!, unavailable: 4 })).toBe(true);
  expect(hasReservation({ ...report().summary!, lastRunState: 'partial' })).toBe(true);
  // No connection, no run: nothing is said to be missing.
  expect(hasReservation({ ...report().summary!, lastRunState: null })).toBe(false);
  expect(hasReservation(null)).toBe(false);
});

it('detects stale answers and missing sources without guessing absent legacy counts', () => {
  const summary = report().summary!;
  const period = { newFindings: 0, fromCheckChanges: 0, confirmedFixes: 0, otherClosures: 0, devices: 3, freshDevices: 2,
    ateraPcs: 4, partialFrom: null, missingAgents: 1, noAnswers: false, cloudMissing: true, m365AssessmentDisabled: false, unknownBackups: 2 };
  expect(reportGaps({ ...summary, freshPairs: 8 })).toEqual([{ key: 'weekly.unavailable', count: 2 }]);
  expect(reportGaps({ ...summary, freshPairs: null, coverageAt: 0.8 })).toEqual([{ key: 'weekly.incomplete' }]);
  expect(reportGaps({ ...summary, freshPairs: null, coverageAt: null })).toEqual([]);
  expect(reportGaps({ ...summary, freshPairs: 0, requiredPairs: 0, coverageAt: null })).toEqual([{ key: 'weekly.noAnswers' }]);
  expect(reportGaps({ ...summary, period }).map(gap => gap.key)).toEqual([
    'weekly.silentPc', 'weekly.missingAgents', 'weekly.unknownBackups', 'weekly.cloudMissing',
  ]);
  expect(weekReportStatus(row([report({ summary: { ...summary, period } })]))).toBe('reserved');
});

it('does not call a report missing for a week before the customer was added', () => {
  const added = (createdAt: string): OrganizationWeekReports => ({ ...row([]), organization: { ...row([]).organization, createdAt } });
  expect(weekReportStatus(added('2026-11-05T11:00:00Z'))).toBe('notYet');
  expect(weekReportStatus(added('2026-10-18T22:00:00Z'))).toBe('notYet');
  expect(weekReportStatus(added('2026-10-18T21:59:59Z'))).toBe('missing');
  // A report someone made anyway keeps its state.
  expect(weekReportStatus({ ...added('2026-11-05T11:00:00Z'), reports: [report()] })).toBe('ready');
});

it('gives each customer one state for the week, in its report language first', () => {
  expect(weekReportStatus(row([]))).toBe('missing');
  expect(weekReportStatus(row([report({ state: 'queued', summary: null })]))).toBe('queued');
  expect(weekReportStatus(row([report({ state: 'failed', summary: null, failureCode: 'generation_error' })]))).toBe('failed');
  expect(weekReportStatus(row([report()]))).toBe('ready');
  expect(weekReportStatus(row([report({ summary: null })]))).toBe('ready');
  const english = report({ id: 'r2', language: 'en', summary: { ...report().summary!, unavailable: 2 } });
  expect(weekReportStatus(row([report(), english], 'en'))).toBe('reserved');
});

it('scales both lines on one axis with clean ticks from zero', () => {
  const weeks: FindingWeek[] = [
    { week: '2026-W41', complete: true, opened: 7, verified: 2, openedOther: 0, closedOther: 1 },
    { week: '2026-W42', complete: true, opened: 3, verified: 9, openedOther: 1, closedOther: 0 },
    { week: '2026-W43', complete: false, opened: 0, verified: 4, openedOther: 0, closedOther: 3 },
  ];
  const model = chartModel(weeks, 600, 200);
  expect(model.ticks).toEqual([0, 5, 10, 15, 20]);
  expect(model.points.map((point) => point.x)).toEqual([0, 300, 600]);
  expect(model.points[2]?.yOpened).toBe(200);
  expect(model.points[1]?.yVerified).toBeCloseTo(110);
  expect(model.opened.startsWith('M0.0,')).toBe(true);
  expect(nearestPoint(model.points, 420)).toBe(1);
  expect(nearestPoint(model.points, 480)).toBe(2);
  expect(chartModel([{ ...weeks[0]!, opened: 0, verified: 0 }], 600, 200).ticks).toEqual([0, 1, 2, 3, 4]);
});
