import { expect, it } from 'vitest';
import type { Device } from '../api/types';
import { timeoutRows, type TimeoutCheck, type TimeoutFilter } from './check-timeouts';

const lost: TimeoutCheck = { checkId: 'WIN-024', attempts: 4, timeouts: 3, collected: 0, consecutiveTimeouts: 3,
  lastTimeoutVersion: '0.3.13', lastCollectedVersion: null,
  lastAttemptAt: '2026-12-13T09:00:00Z', lastCollectedAt: null, lastTimeoutAt: '2026-12-13T09:00:00Z', latest: 'timeout' };
const back: TimeoutCheck = { ...lost, checkId: 'WIN-003', collected: 1, consecutiveTimeouts: 0, lastCollectedVersion: '0.3.15',
  lastCollectedAt: lost.lastAttemptAt, lastTimeoutAt: '2026-12-12T09:00:00Z', latest: 'collected' };
const pc = (displayName: string, timeoutHistory?: TimeoutCheck[]) => ({
  organizationId: 'A', device: { displayName, platform: 'windows', timeoutHistory } as Device,
});
const fleet = [pc('01', [back]), pc('02', [back, lost]), pc('03'), pc('04', [
  { ...lost, collected: 1, lastCollectedAt: back.lastTimeoutAt, consecutiveTimeouts: 1 },
])];
const select = (filter: TimeoutFilter, search = '') => timeoutRows(fleet, filter,
  (id, fields) => id === 'A' && fields.some(f => f.includes(search)), id => id === 'WIN-003' ? 'Antivirus' : 'Firewall')
  .map(r => [r.device.displayName, ...r.checks.map(c => c.checkId)]);

it('shows each device once, prioritising checks without a result over intermittent and recovered checks', () => {
  expect(select('all')).toEqual([['02', 'WIN-024', 'WIN-003'], ['04', 'WIN-024'], ['01', 'WIN-003']]);
  expect(select('none')).toEqual([['02', 'WIN-024']]);
  expect(select('streak')).toEqual([['02', 'WIN-024']]);
  expect(select('pending')).toEqual([['02', 'WIN-024'], ['04', 'WIN-024']]);
});

it('applies search and outcome to the same check, including on devices with mixed results', () => {
  expect(select('pending', 'Antivirus')).toEqual([]);
  expect(select('recovered', 'WIN-024')).toEqual([]);
  expect(select('recovered', '02')).toEqual([['02', 'WIN-003']]);
  expect(select('pending', '0.3.15')).toEqual([]);
  expect(select('recovered', '0.3.13')).toEqual([['01', 'WIN-003'], ['02', 'WIN-003']]);
  expect(select('all', 'Firewall')).toEqual([['02', 'WIN-024'], ['04', 'WIN-024']]);
});
