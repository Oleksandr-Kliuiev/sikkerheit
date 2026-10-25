import type { Finding, OrganizationOverview } from '../api/types';

/** M365 freshness window of the default policy (05 «Состояния проблем»: 48 h for M365). */
export const FRESH_HOURS = 48;
/** «New» on the overview: opened within the last day, i.e. by the last nightly collection. */
export const NEW_HOURS = 24;

export type CustomerState = 'critical' | 'warning' | 'gap' | 'ok';
export type CollectionIssueKind = 'disconnected' | 'consent_pending' | 'stale';

export interface CollectionIssue {
  organizationId: string;
  name: string;
  kind: CollectionIssueKind;
  lastCollectedAt: string | null;
}

export interface OverviewSummary {
  customers: number;
  critical: number;
  warning: number;
  /** Customers with an active Microsoft 365 connection and those of them collected within the window. */
  connected: number;
  fresh: number;
  /** Customers whose Microsoft 365 data is missing or old: never green while one of them exists. */
  missingData: number;
  withFindings: number;
  byState: Record<CustomerState, number>;
  issues: CollectionIssue[];
}

export function isFresh(item: OrganizationOverview, now: number): boolean {
  return item.m365Status === 'active' && item.lastCollectedAt !== null
    && now - Date.parse(item.lastCollectedAt) <= FRESH_HOURS * 3_600_000;
}

/** `ok` keeps existing filter URLs; it means no open findings with fresh data, not successful security assessment. */
export function customerState(item: OrganizationOverview, now: number): CustomerState {
  if (item.openCritical > 0) return 'critical';
  if (item.openWarning > 0) return 'warning';
  return isFresh(item, now) ? 'ok' : 'gap';
}

function issueOf(item: OrganizationOverview, now: number): CollectionIssueKind | null {
  if (item.m365Status === 'disconnected') return 'disconnected';
  if (item.m365Status === 'consent_pending') return 'consent_pending';
  if (item.m365Status === 'active' && !isFresh(item, now)) return 'stale';
  return null;
}

const issueOrder: Record<CollectionIssueKind, number> = { disconnected: 0, consent_pending: 1, stale: 2 };

/** Active customers only; disabled ones and those scheduled for deletion are not watched. */
export function summarize(items: OrganizationOverview[], now: number): OverviewSummary {
  const active = items.filter((item) => item.organization.status === 'active');
  const byState: Record<CustomerState, number> = { critical: 0, warning: 0, gap: 0, ok: 0 };
  const issues: CollectionIssue[] = [];
  let connected = 0;
  let fresh = 0;
  for (const item of active) {
    byState[customerState(item, now)] += 1;
    if (item.m365Status === 'active') {
      connected += 1;
      if (isFresh(item, now)) fresh += 1;
    }
    const kind = issueOf(item, now);
    if (kind) issues.push({ organizationId: item.organization.id, name: item.organization.name, kind, lastCollectedAt: item.lastCollectedAt });
  }
  issues.sort((a, b) => issueOrder[a.kind] - issueOrder[b.kind] || a.name.localeCompare(b.name));
  return {
    customers: active.length,
    critical: active.reduce((sum, item) => sum + item.openCritical, 0),
    warning: active.reduce((sum, item) => sum + item.openWarning, 0),
    connected,
    fresh,
    missingData: active.filter((item) => item.m365Status !== 'active' || !isFresh(item, now)).length,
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

/** Most overdue first. */
export function dueFirst<T extends Pick<Finding, 'dueAt'>>(items: T[]): T[] {
  return [...items].sort((a, b) => Date.parse(a.dueAt ?? '9999-12-31') - Date.parse(b.dueAt ?? '9999-12-31'));
}
