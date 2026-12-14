import type { Device } from '../api/types';
import type { FleetDevice } from './device-care';

export type TimeoutCheck = NonNullable<Device['timeoutHistory']>[number];
export const timeoutFilters = ['all', 'pending', 'none', 'streak', 'recovered'] as const;
export type TimeoutFilter = typeof timeoutFilters[number];

function includesCheck(check: TimeoutCheck, filter: TimeoutFilter) {
  switch (filter) {
    case 'all': return true;
    case 'pending': return check.latest !== 'collected';
    case 'none': return check.collected === 0;
    case 'streak': return check.consecutiveTimeouts >= 3;
    case 'recovered': return check.latest === 'collected';
  }
}

export function compareChecks(a: TimeoutCheck, b: TimeoutCheck) {
  return Number(b.collected === 0) - Number(a.collected === 0)
    || Number(a.latest === 'collected') - Number(b.latest === 'collected')
    || b.consecutiveTimeouts - a.consecutiveTimeouts || b.timeouts - a.timeouts
    || a.checkId.localeCompare(b.checkId);
}

export function timeoutRows(fleet: FleetDevice[], filter: TimeoutFilter,
  match: (organizationId: string, fields: string[]) => boolean, title: (id: string) => string) {
  return fleet.flatMap(row => {
    const { device, organizationId } = row;
    const fields = [device.displayName, device.platform, device.health?.version ?? device.agentVersion ?? ''];
    const checks = device.timeoutHistory?.filter(c => includesCheck(c, filter)
      && match(organizationId, [...fields, c.checkId, title(c.checkId), c.lastTimeoutVersion ?? '',
        c.lastCollectedVersion ?? ''])).sort(compareChecks);
    return checks?.length ? [{ ...row, checks }] : [];
  }).sort((a, b) => compareChecks(a.checks[0]!, b.checks[0]!) || a.device.displayName.localeCompare(b.device.displayName));
}
