import { describe, expect, it } from 'vitest';
import type { OrganizationOverview } from '../api/types';
import { customerState, dueFirst, isNew, newestFirst, summarize } from './overview';

const now = Date.parse('2026-10-23T08:14:00Z');
const hoursAgo = (h: number) => new Date(now - h * 3_600_000).toISOString();

function customer(name: string, patch: Partial<OrganizationOverview> = {}): OrganizationOverview {
  return {
    organization: { id: name, name, timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', deletionDueAt: null, createdAt: hoursAgo(900) },
    m365Status: 'active', lastCollectedAt: hoursAgo(6), openCritical: 0, openWarning: 0, activeDevices: 10, coverageAt: 1,
    ...patch,
  } as OrganizationOverview;
}

describe('overview summary', () => {
  it('never calls a customer without fresh data «in order»', () => {
    expect(customerState(customer('A'), now)).toBe('ok');
    expect(customerState(customer('B', { lastCollectedAt: hoursAgo(49) }), now)).toBe('gap');
    expect(customerState(customer('C', { m365Status: 'not_connected', lastCollectedAt: null }), now)).toBe('gap');
    expect(customerState(customer('D', { openWarning: 2, lastCollectedAt: hoursAgo(80) }), now)).toBe('warning');
    expect(customerState(customer('E', { openCritical: 1, openWarning: 3 }), now)).toBe('critical');
  });

  it('counts only active customers and lists collection problems worst first', () => {
    const summary = summarize([
      customer('Fjord AS', { openCritical: 2, openWarning: 1 }),
      customer('Breheim', { m365Status: 'disconnected', lastCollectedAt: hoursAgo(80) }),
      customer('Alta', { lastCollectedAt: hoursAgo(72) }),
      customer('Venter', { m365Status: 'consent_pending', lastCollectedAt: null }),
      customer('Ikke koblet', { m365Status: 'not_connected', lastCollectedAt: null }),
      customer('Slettes', { openCritical: 5, organization: { ...customer('Slettes').organization, status: 'deletion_scheduled' } }),
    ], now);
    expect(summary.customers).toBe(5);
    expect(summary.critical).toBe(2);
    expect(summary.warning).toBe(1);
    expect(summary.connected).toBe(2);
    expect(summary.fresh).toBe(1);
    expect(summary.missingData).toBe(4);
    expect(summary.withFindings).toBe(1);
    expect(summary.byState).toEqual({ critical: 1, warning: 0, gap: 4, ok: 0 });
    expect(summary.issues.map((issue) => [issue.name, issue.kind])).toEqual([
      ['Breheim', 'disconnected'], ['Venter', 'consent_pending'], ['Alta', 'stale'],
    ]);
  });

  it('marks findings of the last day as new and sorts the attention lists', () => {
    expect(isNew({ openedAt: hoursAgo(6) }, now)).toBe(true);
    expect(isNew({ openedAt: hoursAgo(30) }, now)).toBe(false);
    expect(newestFirst([{ openedAt: hoursAgo(30) }, { openedAt: hoursAgo(2) }])[0]!.openedAt).toBe(hoursAgo(2));
    expect(dueFirst([{ dueAt: null }, { dueAt: hoursAgo(5) }, { dueAt: hoursAgo(50) }]).map((f) => f.dueAt)).toEqual([hoursAgo(50), hoursAgo(5), null]);
  });
});
