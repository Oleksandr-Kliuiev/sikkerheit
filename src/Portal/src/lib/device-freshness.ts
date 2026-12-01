import type { Device } from '../api/types';

/** The window of the default policy for agent checks (WIN, MAC, LIN: 72 h). */
export const DEFAULT_AGENT_WINDOW_HOURS = 72;

const prefixes: Record<string, string> = { windows: 'WIN-', macos: 'MAC-', linux: 'LIN-' };

interface PolicyShape {
  activeCheckIds?: unknown;
  checks?: Record<string, { freshnessWindowHours?: unknown } | undefined>;
}

/**
 * The same rule as the service (Agents/DeviceFreshness.cs, listOrganizations.freshDevices): the smallest freshness window
 * of the active agent checks of the platform in the current policy; 72 h when the policy has none or is not loaded.
 */
export function agentWindowHours(configuration: unknown, platform: string): number {
  const policy = (configuration ?? {}) as PolicyShape;
  const prefix = prefixes[platform];
  const active = Array.isArray(policy.activeCheckIds) ? policy.activeCheckIds.filter((id): id is string => typeof id === 'string') : [];
  const windows = active.filter((id) => prefix !== undefined && id.startsWith(prefix)).map((id) => {
    const hours = policy.checks?.[id]?.freshnessWindowHours;
    return typeof hours === 'number' ? hours : DEFAULT_AGENT_WINDOW_HOURS;
  });
  return windows.length > 0 ? Math.min(...windows) : DEFAULT_AGENT_WINDOW_HOURS;
}

/** An active PC whose last full scan is inside the window of its platform. A revoked PC is neither fresh nor silent. */
export function isDeviceFresh(device: Pick<Device, 'platform' | 'lastFullScanAt'>, configuration: unknown, now: number): boolean {
  return device.lastFullScanAt !== null
    && now - Date.parse(device.lastFullScanAt) <= agentWindowHours(configuration, device.platform) * 3_600_000;
}

/** Active PCs without fresh data, the longest silent first. */
export function silentDevices<T extends Pick<Device, 'status' | 'platform' | 'lastFullScanAt'>>(devices: T[], configuration: unknown, now: number): T[] {
  return devices.filter((device) => device.status === 'active' && !isDeviceFresh(device, configuration, now))
    .sort((a, b) => Date.parse(a.lastFullScanAt ?? '1970-01-01T00:00:00Z') - Date.parse(b.lastFullScanAt ?? '1970-01-01T00:00:00Z'));
}

export const platformName = (platform: string) => (platform === 'macos' ? 'macOS' : platform === 'linux' ? 'Linux' : 'Windows');
