import { expect, it } from 'vitest';
import type { Device, Finding } from '../api/types';
import { agentIssues, careItems, needsReview, versionState, type Health } from './device-care';

const now = Date.parse('2026-12-12T14:00:00Z');
const hoursAgo = (h: number) => new Date(now - h * 3600000).toISOString();
const pulse = { checkedInAt: hoursAgo(1), verifiedAt: hoursAgo(1), version: '0.3.15', previousVersion: '0.3.14',
  versionSince: hoursAgo(8), missingChecks: [], timeouts: [], signals: [], measuredAt: hoursAgo(1) } as unknown as Health;
const device = (changes: Partial<Health> = {}, props: Partial<Device> = {}) => ({
  id: 'A', status: 'active', lastSeenAt: hoursAgo(1), enrolledAt: hoursAgo(100), lastFullScanAt: hoursAgo(1),
  identityState: 'ok', clockStatus: 'ok', health: { ...pulse, ...changes }, ...props,
} as Device);

it('confirms only recent full scans of the installed version and rejects unreliable device time', () => {
  expect(versionState(device(), now)).toBe('verified');
  expect(versionState(device({ verifiedAt: null }), now)).toBe('pending');
  expect(versionState(device({ configRejected: true }), now)).toBe('rejected');
  expect(versionState(device({ checkedInAt: hoursAgo(96) }), now)).toBe('unconfirmed');
  expect(versionState(device({}, { clockStatus: 'inconsistent' }), now)).toBe('unconfirmed');
  expect(versionState(device({}, { health: null }), now)).toBe('unknown');
});

it('treats older versions as limited instead of silent when all supported checks were delivered', () => {
  const legacy = device({ supportedScanAt: hoursAgo(1), missingChecks: ['WIN-025'], verifiedAt: null }, { lastFullScanAt: null });
  expect(versionState(legacy, now)).toBe('limited');
  expect(agentIssues(legacy, now)).toEqual(['compatibility']);
  expect(agentIssues(device({ verifiedAt: null }), now)).toContain('pending');
  expect(agentIssues(device({ verifiedAt: null, versionSince: hoursAgo(1) }), now)).toEqual([]);
});

it('combines maintenance and operational warnings without counting a device twice or keeping old forecasts', () => {
  const row = { organizationId: 'A', device: device({ timeouts: ['WIN-001'], signals: [
    { kind: 'disk', days: 5, since: hoursAgo(120), before: 100, after: 50 },
  ] }) };
  expect(careItems([], [row], now)).toMatchObject([{ categories: ['agent', 'prevention'] }]);
  expect(careItems([], [row], now + 25 * 3600000)).toMatchObject([{ categories: ['agent'] }]);
  expect(careItems([], [{ ...row, device: device({}, { lastSeenAt: hoursAgo(80), lastFullScanAt: hoursAgo(80) }) }], now))
    .toMatchObject([{ categories: ['silent'] }]);
});

it('groups only actionable issues within one customer and counts a cluster by distinct device', () => {
  const item = (id: string, patch: Partial<Finding> = {}) => ({
    id, technicalState: 'open', workflowState: 'new', checkId: 'WIN-033', severity: 'critical', title: 'Backup',
    organizationId: 'A', subject: { type: 'device', displayName: id, key: id, deviceId: id }, openedAt: hoursAgo(100), ...patch,
  } as Finding);
  const rows = careItems([item('1', { reopenedAt: hoursAgo(2) }), item('2'), item('3', { workflowState: 'suppressed' }),
    item('4', { workflowState: 'risk_accepted' }), item('5', { technicalState: 'resolved' }),
    item('6', { organizationId: 'B', severity: 'warning' })], [], now);
  expect(rows).toMatchObject([
    { organizationId: 'A', affected: 2, returned: 1, categories: ['critical', 'backup', 'repeat', 'cluster'] },
    { organizationId: 'B', affected: 1, categories: ['backup'] },
  ]);
});

it('calls attention to a drop in protection or new administrators, without guessing from unavailable values', () => {
  expect(needsReview({ kind: 'MAC-002', before: 'True', after: 'False' })).toBe(true);
  expect(needsReview({ kind: 'count', before: '1', after: '2' })).toBe(true);
  expect(needsReview({ kind: 'publicEnabled', before: 'False', after: 'True' })).toBe(false);
  expect(needsReview({ kind: 'protectionStatus', before: 'unknown', after: 'off' })).toBe(false);
  expect(needsReview({ kind: 'version', before: '1', after: '2' })).toBe(false);
});

it('distinguishes a complete agent packet from usable data and removes recovered checks from attention', () => {
  const check = { checkId: 'WIN-024', attempts: 7, timeouts: 6, collected: 0, consecutiveTimeouts: 0,
    lastCollectedVersion: null, lastTimeoutVersion: null,
    lastAttemptAt: hoursAgo(1), lastTimeoutAt: hoursAgo(5), lastCollectedAt: null, latest: 'unavailable' as const };
  const pc = device({}, { timeoutHistory: [check] });
  expect(versionState(pc, now)).toBe('verified');
  expect(agentIssues(pc, now)).toEqual(['collectors']);
  expect(agentIssues({ ...pc, health: null }, now)).toEqual(['collectors']);
  expect(careItems([], [{ organizationId: 'A', device: pc }], now)).toMatchObject([{ categories: ['agent'] }]);
  const healthy = device({}, { timeoutHistory: [{ ...check, collected: 1, lastCollectedAt: hoursAgo(1), latest: 'collected' }] });
  expect(careItems([], [{ organizationId: 'A', device: healthy }], now)).toEqual([]);
});
