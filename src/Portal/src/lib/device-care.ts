import type { Device, Finding } from '../api/types';
import { groupFindings, type FindingGroup } from './finding-groups';
import { isDecided } from './atera-ticket';
import { unsupported } from './collection-status';
import { DEFAULT_AGENT_WINDOW_HOURS } from './device-freshness';

export type Health = NonNullable<Device['health']>;
export type Signal = Health['signals'][number];
export type FleetDevice = { organizationId: string; device: Device };
export const careViews = ['all', 'critical', 'silent', 'backup', 'repeat', 'cluster', 'prevention', 'agent', 'versions', 'timeouts'] as const;
export type CareView = typeof careViews[number];
type Category = Exclude<CareView, 'all' | 'versions' | 'timeouts'>;
type AgentIssue = 'silent' | 'clock' | 'identity' | 'waiting' | 'rejected' | 'dropped' | 'collectors' | 'resource' | 'restart' | 'queue' | 'compatibility' | 'pending' | 'late' | 'incomplete';
interface Card { organizationId: string; key: string; categories: Category[]; rank: number }
export type CareItem = Card & ({ group: FindingGroup; returned: number; affected: number } |
  { device: Device; issues: AgentIssue[]; signals: Signal[] });
const backups = new Set(['SYS-005', 'SYS-006', 'WIN-033', 'MAC-013']);
const hour = 3600000;

const protectionSettings = new Set(['protectionStatus', 'realTimeProtectionEnabled', 'domainEnabled', 'privateEnabled',
  'publicEnabled', 'tamperProtected', 'cloudProtection', 'blockAtFirstSeen', 'puaProtection', 'MAC-002', 'MAC-003',
  'automaticCheckEnabled', 'automaticDownloadEnabled', 'criticalUpdateInstallEnabled']);

export function needsReview({ kind, before, after }: { kind: string; before: string | null; after: string | null }) {
  if (kind === 'adminsAdded' || (kind === 'count' && before !== null && Number(after) > Number(before))) return true;
  return protectionSettings.has(kind) && (before === 'True' || before === 'on') && (after === 'False' || after === 'off');
}

export function versionState(d: Device, now: number) {
  const h = d.health;
  if (!h?.version || !h.checkedInAt) {
    const at = d.latestCollection?.capabilitiesAt;
    return at && isRecent(at, now) && d.identityState === 'ok' && d.clockStatus === 'ok'
      && unsupported(d).length ? 'limited' : 'unknown';
  }
  if (!isRecent(h.checkedInAt, now) || d.identityState !== 'ok' || d.clockStatus !== 'ok') return 'unconfirmed';
  if (h.configRejected) return 'rejected';
  if (unsupported(d).length) return 'limited';
  if (d.latestCollection?.missingChecks.length || (d.latestCollection &&
    d.latestCollection.policyVersion !== d.latestCollection.currentPolicyVersion)) return 'pending';
  if (!h.verifiedAt || !isRecent(h.verifiedAt, now)) return 'pending';
  return 'verified';
}

function isRecent(stamp: string | null, now: number, hours = DEFAULT_AGENT_WINDOW_HOURS) {
  if (!stamp) return false;
  const time = Date.parse(stamp);
  return time <= now + 300000 && now - time <= hours * hour;
}

export function agentIssues(d: Device, now: number): AgentIssue[] {
  const issues: AgentIssue[] = [];
  const h = d.health;
  if (d.identityState !== 'ok') issues.push('identity');
  if (d.clockStatus !== 'ok') issues.push('clock');
  if (!isRecent(d.lastSeenAt, now) && !isRecent(d.enrolledAt, now)) issues.push('silent');
  else if (!isRecent(d.lastFullScanAt, now) && !isRecent(h?.supportedScanAt ?? null, now)) {
    if (d.lastFullScanAt || !isRecent(d.enrolledAt, now, 6)) issues.push(d.lastFullScanAt ? 'late' : 'waiting');
  }
  const scan = d.latestCollection;
  if (scan?.missingChecks.length && !scan.matchesRequest) issues.push('incomplete');
  if (h?.abandoned || h?.timeouts.length || scan?.errors.length ||
    d.timeoutHistory?.some(check => check.latest !== 'collected')) issues.push('collectors');
  if (unsupported(d).length) issues.push('compatibility');
  if (!h) return issues;
  if (h.configRejected) issues.push('rejected');
  if (h.dropped || h.rejected) issues.push('dropped');
  if (h.starts >= 3 || isRecent(h.lastCrashAt, now, 24)) issues.push('restart');
  if (isRecent(h.checkedInAt, now, 24)) {
    if (h.resourceAlert) issues.push('resource');
    if ((h.queueDepth ?? 0) >= 3) issues.push('queue');
  }
  if (h.previousVersion && versionState(d, now) === 'pending' && !isRecent(h.versionSince, now, 6)) issues.push('pending');
  return issues;
}

export function careItems(open: Finding[], fleet: FleetDevice[], now: number): CareItem[] {
  const items: CareItem[] = [];
  const active = open.filter(f => f.technicalState === 'open' && !isDecided(f));
  for (const group of groupFindings(active, row => row.subject.displayName ?? '')) {
    const categories: Category[] = [];
    const affected = new Set(group.findings.map(f => f.subject.deviceId).filter(Boolean)).size;
    const returned = group.findings.filter(f => !!f.reopenedAt).length;
    if (group.severity === 'critical') categories.push('critical');
    if (backups.has(group.checkId)) categories.push('backup');
    if (returned) categories.push('repeat');
    if (affected >= 2) categories.push('cluster');
    if (!categories.length) continue;
    items.push({ key: group.key, organizationId: group.organizationId, categories, group, returned, affected,
      rank: categories.includes('critical') ? 0 : categories.includes('backup') ? 1 : returned ? 4 : 5 });
  }
  for (const { device, organizationId } of fleet) {
    if (device.status !== 'active') continue;
    const issues = agentIssues(device, now);
    const categories: Category[] = [];
    if (issues.some(reason => ['late', 'silent', 'waiting'].includes(reason))) categories.push('silent');
    if (issues.some(reason => !['late', 'silent', 'waiting'].includes(reason))) categories.push('agent');
    const signals = isRecent(device.health?.measuredAt ?? null, now, 24) ? device.health?.signals ?? [] : [];
    if (signals.length) categories.push('prevention');
    if (categories.length) items.push({ key: organizationId + '/' + device.id, organizationId, categories, device, issues, signals,
      rank: categories.includes('silent') ? 2 : issues.length ? 3 : 6 });
  }
  return items.sort((a, b) => a.rank - b.rank || (('group' in a && 'group' in b) ?
    Date.parse(a.group.openedAt) - Date.parse(b.group.openedAt) : 0) || a.key.localeCompare(b.key));
}
