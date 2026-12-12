import type { Finding, OrganizationOverview } from '../api/types';

/** M365 freshness window of the default policy (05 «Состояния проблем»: 48 h for M365). PCs are counted by the service:
 * `freshDevices` uses the agent window of the customer's current policy (72 h by default). */
export const FRESH_HOURS = 48;
/** «New» on the overview: opened within the last day, i.e. by the last nightly collection. */
export const NEW_HOURS = 24;

/** `setup`: an active customer with no source yet — no Microsoft 365 tenant and no enrolled PC, so nothing is watched. */
export type CustomerState = 'critical' | 'warning' | 'gap' | 'setup' | 'ok';
export type CollectionIssueKind = 'failed' | 'partial' | 'disconnected' | 'consent_pending' | 'stale' | 'devices_stale' | 'no_sources';

export interface CollectionIssue {
  organizationId: string;
  name: string;
  kind: CollectionIssueKind;
  /** The last Microsoft 365 collection, or for `devices_stale` the newest full scan of a PC. */
  lastCollectedAt: string | null;
  lastCollectionAttemptAt?: string | null;
  lastFullCollectionAt?: string | null;
  unchecked?: number;
  /** `devices_stale`: PCs without fresh data, of all active PCs. */
  staleDevices?: number;
  devices?: number;
}

export interface OverviewSummary {
  customers: number;
  critical: number;
  warning: number;
  /** Customers with at least one source (a Microsoft 365 tenant that is connected or on its way, or an active PC) and
   * those of them whose every source delivered data within its window. */
  monitored: number;
  fresh: number;
  /** Monitored customers with a source whose data is missing or old: never green while one of them exists. */
  missingData: number;
  /** Active customers without any source. */
  unmonitored: number;
  withFindings: number;
  byState: Record<CustomerState, number>;
  issues: CollectionIssue[];
}

/** Where the data of a customer comes from. Microsoft 365 counts from the consent on: a pending or broken tenant is a
 * source that delivers nothing, not an absent one. */
export function sourcesOf(item: Pick<OrganizationOverview, 'm365Status' | 'activeDevices'>): { m365: boolean; devices: boolean } {
  return { m365: item.m365Status !== 'not_connected', devices: item.activeDevices > 0 };
}

export function isM365Fresh(item: OrganizationOverview, now: number): boolean {
  return item.lastCollectionState !== 'failed' && item.lastCollectionState !== 'partial' && item.m365Status === 'active' && item.lastCollectedAt !== null
    && now - Date.parse(item.lastCollectedAt) <= FRESH_HOURS * 3_600_000;
}

/** Active PCs whose last full scan is older than the agent window, or which never sent one. */
export function staleDevices(item: Pick<OrganizationOverview, 'activeDevices' | 'freshDevices'>): number {
  return Math.max(0, item.activeDevices - item.freshDevices);
}

/** Every source of the customer delivered fresh data; a customer without any source is never fresh. */
export function isFresh(item: OrganizationOverview, now: number): boolean {
  const sources = sourcesOf(item);
  return (sources.m365 || sources.devices) && (!sources.m365 || isM365Fresh(item, now)) && staleDevices(item) === 0;
}

/** `ok` keeps existing filter URLs; it means no open findings with fresh data, not successful security assessment. */
export function customerState(item: OrganizationOverview, now: number): CustomerState {
  if (item.openCritical > 0) return 'critical';
  if (item.openWarning > 0) return 'warning';
  const sources = sourcesOf(item);
  if (!sources.m365 && !sources.devices) return 'setup';
  return isFresh(item, now) ? 'ok' : 'gap';
}

function issuesOf(item: OrganizationOverview, now: number): CollectionIssue[] {
  const base = { organizationId: item.organization.id, name: item.organization.name };
  const issues: CollectionIssue[] = [];
  if (item.m365Status === 'disconnected') issues.push({ ...base, kind: 'disconnected', lastCollectedAt: item.lastCollectedAt });
  else if (item.m365Status === 'consent_pending') issues.push({ ...base, kind: 'consent_pending', lastCollectedAt: item.lastCollectedAt });
  else if (item.m365Status === 'active' && (item.lastCollectionState === 'failed' || item.lastCollectionState === 'partial'))
    issues.push({ ...base, kind: item.lastCollectionState, lastCollectedAt: item.lastCollectedAt,
      lastCollectionAttemptAt: item.lastCollectionAttemptAt, lastFullCollectionAt: item.lastFullCollectionAt,
      unchecked: Math.max(0, item.requiredPairs - item.freshPairs) });
  else if (item.m365Status === 'active' && !isM365Fresh(item, now)) issues.push({ ...base, kind: 'stale', lastCollectedAt: item.lastCollectedAt });
  const stale = staleDevices(item);
  if (stale > 0) {
    issues.push({ ...base, kind: 'devices_stale', lastCollectedAt: item.lastDeviceDataAt, staleDevices: stale, devices: item.activeDevices });
  }
  const sources = sourcesOf(item);
  if (!sources.m365 && !sources.devices) issues.push({ ...base, kind: 'no_sources', lastCollectedAt: null });
  return issues;
}

const issueOrder: Record<CollectionIssueKind, number> = { failed: 0, partial: 1, disconnected: 0, consent_pending: 1, stale: 2, devices_stale: 3, no_sources: 4 };

/** Active customers only; disabled ones and those scheduled for deletion are not watched. */
export function summarize(items: OrganizationOverview[], now: number): OverviewSummary {
  const active = items.filter((item) => item.organization.status === 'active');
  const byState: Record<CustomerState, number> = { critical: 0, warning: 0, gap: 0, setup: 0, ok: 0 };
  const issues: CollectionIssue[] = [];
  let monitored = 0;
  let fresh = 0;
  for (const item of active) {
    byState[customerState(item, now)] += 1;
    const sources = sourcesOf(item);
    if (sources.m365 || sources.devices) {
      monitored += 1;
      if (isFresh(item, now)) fresh += 1;
    }
    issues.push(...issuesOf(item, now));
  }
  issues.sort((a, b) => issueOrder[a.kind] - issueOrder[b.kind] || a.name.localeCompare(b.name));
  return {
    customers: active.length,
    critical: active.reduce((sum, item) => sum + item.openCritical, 0),
    warning: active.reduce((sum, item) => sum + item.openWarning, 0),
    monitored,
    fresh,
    missingData: monitored - fresh,
    unmonitored: active.length - monitored,
    withFindings: active.filter((item) => item.openCritical + item.openWarning > 0).length,
    byState,
    issues,
  };
}

export function isNew(finding: Pick<Finding, 'openedAt'>, now: number): boolean {
  return now - Date.parse(finding.openedAt) <= NEW_HOURS * 3_600_000;
}

/** Newest first; the overview shows a few and links to the full queue. */
export function newestFirst<T extends Pick<Finding, 'openedAt'>>(items: T[]): T[] {
  return [...items].sort((a, b) => Date.parse(b.openedAt) - Date.parse(a.openedAt));
}
