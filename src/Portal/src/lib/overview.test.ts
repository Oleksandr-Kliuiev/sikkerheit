import { describe, expect, it } from 'vitest';
import type { OrganizationOverview } from '../api/types';
import { customerState, isNew, newestFirst, summarize } from './overview';

const now = Date.parse('2026-10-23T08:14:00Z');
const hoursAgo = (h: number) => new Date(now - h * 3_600_000).toISOString();

function customer(name: string, patch: Partial<OrganizationOverview> = {}): OrganizationOverview {
  return {
    organization: { id: name, name, timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', deletionDueAt: null, createdAt: hoursAgo(900) },
    m365Status: 'active', lastCollectedAt: hoursAgo(6), openCritical: 0, openWarning: 0, activeDevices: 10, coverageAt: 1,
    freshDevices: 10, lastDeviceDataAt: hoursAgo(5), devicePlatforms: ['windows'],
    ...patch,
  } as OrganizationOverview;
}

describe('overview summary', () => {
  it('never calls a customer without fresh data «in order»', () => {
    expect(customerState(customer('A'), now)).toBe('ok');
    expect(customerState(customer('B', { lastCollectedAt: hoursAgo(49) }), now)).toBe('gap');
    expect(customerState(customer('D', { openWarning: 2, lastCollectedAt: hoursAgo(80) }), now)).toBe('warning');
    expect(customerState(customer('E', { openCritical: 1, openWarning: 3 }), now)).toBe('critical');
  });

  it('judges a customer by the sources it has, not by Microsoft 365 alone', () => {
    const pcOnly = { m365Status: 'not_connected', lastCollectedAt: null } as const;
    // PCs only, all of them fresh: the customer is watched and in order.
    expect(customerState(customer('PC', pcOnly), now)).toBe('ok');
    // One PC silent: data is missing although Microsoft 365 is not part of the agreement.
    expect(customerState(customer('PC-gap', { ...pcOnly, activeDevices: 4, freshDevices: 3 }), now)).toBe('gap');
    // Fresh PCs do not hide a stale tenant.
    expect(customerState(customer('M365-old', { lastCollectedAt: hoursAgo(60) }), now)).toBe('gap');
    // No tenant and no PC: nothing is watched yet.
    expect(customerState(customer('Ny', { ...pcOnly, activeDevices: 0, freshDevices: 0, lastDeviceDataAt: null, devicePlatforms: [] }), now))
      .toBe('setup');
  });

  it('counts only active customers and lists collection problems worst first', () => {
    const none = { m365Status: 'not_connected', lastCollectedAt: null } as const;
    const summary = summarize([
      customer('Fjord AS', { openCritical: 2, openWarning: 1 }),
      customer('Breheim', { m365Status: 'disconnected', lastCollectedAt: hoursAgo(80) }),
      customer('Alta', { lastCollectedAt: hoursAgo(72) }),
      customer('Venter', { m365Status: 'consent_pending', lastCollectedAt: null }),
      customer('Bare PC', none),
      customer('PC-stille', { ...none, activeDevices: 3, freshDevices: 1 }),
      customer('Tom', { ...none, activeDevices: 0, freshDevices: 0, lastDeviceDataAt: null, devicePlatforms: [] }),
      customer('Slettes', { openCritical: 5, organization: { ...customer('Slettes').organization, status: 'deletion_scheduled' } }),
    ], now);
    expect(summary.customers).toBe(7);
    expect(summary.critical).toBe(2);
    expect(summary.warning).toBe(1);
    expect(summary.monitored).toBe(6);
    expect(summary.fresh).toBe(2);
    expect(summary.missingData).toBe(4);
    expect(summary.unmonitored).toBe(1);
    expect(summary.withFindings).toBe(1);
    expect(summary.byState).toEqual({ critical: 1, warning: 0, gap: 4, setup: 1, ok: 1 });
    expect(summary.issues.map((issue) => [issue.name, issue.kind])).toEqual([
      ['Breheim', 'disconnected'], ['Venter', 'consent_pending'], ['Alta', 'stale'], ['PC-stille', 'devices_stale'], ['Tom', 'no_sources'],
    ]);
    expect(summary.issues.find((issue) => issue.kind === 'devices_stale')).toMatchObject({ staleDevices: 2, devices: 3 });
  });

  it('marks findings of the last day as new and puts the newest first', () => {
    expect(isNew({ openedAt: hoursAgo(6) }, now)).toBe(true);
    expect(isNew({ openedAt: hoursAgo(30) }, now)).toBe(false);
    expect(newestFirst([{ openedAt: hoursAgo(30) }, { openedAt: hoursAgo(2) }])[0]!.openedAt).toBe(hoursAgo(2));
  });
});

it.each(['partial', 'failed'] as const)('separates a %s attempt from a recent answer', state => {
  const row = customer('Lab', { lastCollectionState: state, lastCollectionAttemptAt: hoursAgo(1),
    lastFullCollectionAt: hoursAgo(12), requiredPairs: 8, freshPairs: 5 });
  expect(customerState(row, now)).toBe('gap');
  expect(summarize([row], now).issues).toMatchObject([{ kind: state, unchecked: 3, lastFullCollectionAt: hoursAgo(12),
    lastCollectionAttemptAt: hoursAgo(1), lastCollectedAt: hoursAgo(6) }]);
});
