import { describe, expect, it } from 'vitest';
import { agentWindowHours, isDeviceFresh, silentDevices } from './device-freshness';

const now = Date.parse('2026-11-02T08:00:00Z');
const hoursAgo = (h: number) => new Date(now - h * 3_600_000).toISOString();
const policy = {
  activeCheckIds: ['WIN-001', 'WIN-002', 'MAC-001', 'M365-001'],
  checks: { 'WIN-001': { freshnessWindowHours: 72 }, 'WIN-002': { freshnessWindowHours: 48 }, 'MAC-001': { freshnessWindowHours: 96 } },
};

describe('device freshness', () => {
  it('takes the smallest window of the active agent checks of the platform, 72 h otherwise', () => {
    expect(agentWindowHours(policy, 'windows')).toBe(48);
    expect(agentWindowHours(policy, 'macos')).toBe(96);
    expect(agentWindowHours(policy, 'linux')).toBe(72);
    expect(agentWindowHours(undefined, 'windows')).toBe(72);
  });

  it('calls a PC fresh only inside its window and never without a full scan', () => {
    expect(isDeviceFresh({ platform: 'windows', lastFullScanAt: hoursAgo(47) }, policy, now)).toBe(true);
    expect(isDeviceFresh({ platform: 'windows', lastFullScanAt: hoursAgo(49) }, policy, now)).toBe(false);
    expect(isDeviceFresh({ platform: 'macos', lastFullScanAt: hoursAgo(90) }, policy, now)).toBe(true);
    expect(isDeviceFresh({ platform: 'windows', lastFullScanAt: null }, policy, now)).toBe(false);
  });

  it('lists active silent PCs, the longest silent first, and leaves revoked ones out', () => {
    const devices = [
      { id: 'a', status: 'active', platform: 'windows', lastFullScanAt: hoursAgo(60) },
      { id: 'b', status: 'active', platform: 'windows', lastFullScanAt: hoursAgo(2) },
      { id: 'c', status: 'active', platform: 'windows', lastFullScanAt: null },
      { id: 'd', status: 'revoked', platform: 'windows', lastFullScanAt: hoursAgo(500) },
      { id: 'e', status: 'active', platform: 'windows', lastFullScanAt: hoursAgo(200) },
    ] as const;
    expect(silentDevices([...devices], policy, now).map((device) => device.id)).toEqual(['c', 'e', 'a']);
  });
});
