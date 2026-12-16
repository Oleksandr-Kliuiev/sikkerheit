import { describe, expect, it } from 'vitest';
import type { Report } from '../api/types';
import { inVersionOrder, newestVersions, periodFromKey, reportPeriodText, unsafeComment, versionsOf } from './report-builder';

describe('periods and versions', () => {
  const report = (id: string, version: number, over: Partial<Report> = {}) => ({ id, version, kind: 'monthly', language: 'nb', periodStart: '2026-08-31T22:00:00Z', state: 'ready', ...over }) as Report;

  it('uses the customer’s local calendar across a clock change, including the last day', () => {
    const oslo = report('a', 1, { kind: 'weekly', timezone: 'Europe/Oslo',
      periodStart: '2026-10-18T22:00:00Z', periodEnd: '2026-10-25T23:00:00Z' });
    // A line may end only after the dash: no date parts with its year, and no line begins with the dash.
    expect(reportPeriodText(oslo, 'en-GB')).toBe('19\u00a0Oct\u00a02026\u00a0– 25\u00a0Oct\u00a02026');
    const honolulu = report('b', 1, { kind: 'weekly', timezone: 'Pacific/Honolulu',
      periodStart: '2026-10-19T10:00:00Z', periodEnd: '2026-10-26T10:00:00Z' });
    expect(reportPeriodText(honolulu, 'en-GB')).toBe(reportPeriodText(oslo, 'en-GB'));
  });

  it('reads a finished month or week from its key and refuses one that is not finished', () => {
    const now = new Date('2026-11-08T12:00:00Z');
    expect(periodFromKey('monthly', '2026-10', 'Europe/Oslo', now)).toEqual({ key: '2026-10', periodStart: '2026-09-30T22:00:00.000Z', periodEnd: '2026-10-31T23:00:00.000Z' });
    expect(periodFromKey('monthly', '2026-11', 'Europe/Oslo', now)).toBeNull();
    expect(periodFromKey('weekly', '2026-W44', 'Europe/Oslo', now)).toEqual({ key: '2026-W44', periodStart: '2026-10-25T23:00:00.000Z', periodEnd: '2026-11-01T23:00:00.000Z' });
    expect(periodFromKey('weekly', '2026-W45', 'Europe/Oslo', now)).toBeNull();
    expect(periodFromKey('monthly', 'soon', 'Europe/Oslo', now)).toBeNull();
  });

  it('lists the newest version of a period first and keeps the periods in the order of the service', () => {
    const list = [report('a1', 1), report('b1', 1, { periodStart: '2026-07-31T22:00:00Z' }), report('a3', 3), report('a2', 2)];
    expect(inVersionOrder(list).map((item) => item.id)).toEqual(['a3', 'a2', 'a1', 'b1']);
    expect([...newestVersions(list)].sort()).toEqual(['a3', 'b1']);
  });

  it('finds the versions of one period by the moment it starts, whatever the offset it is written with', () => {
    const list = [report('a', 1), report('n', 2, { language: 'nn' }), report('w', 1, { kind: 'weekly' })];
    expect(versionsOf(list, 'monthly', '2026-09-01T00:00:00+02:00', 'nb').map((item) => item.id)).toEqual(['a']);
  });
});

describe('texts a person types', () => {
  it('accepts line breaks in a comment and refuses what the service refuses', () => {
    expect(unsafeComment('Første linje\nAndre linje')).toBe(false);
    expect(unsafeComment('<b>')).toBe(true);
    expect(unsafeComment('tekst\u202e')).toBe(true);
  });
});
