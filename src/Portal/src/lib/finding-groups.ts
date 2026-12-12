import type { Finding } from '../api/types';
import { priorityRank } from './check-priority';

const decided = (finding: Pick<Finding, 'workflowState'>) => finding.workflowState === 'risk_accepted' || finding.workflowState === 'suppressed';

/** Where a deviation lives: on PCs, in Microsoft 365, or in what the service can see at all (coverage and sources). */
export type FindingArea = 'pc' | 'm365' | 'cov';

export const findingAreas: readonly FindingArea[] = ['pc', 'm365', 'cov'];

/** All open findings of one check at one customer: one row in the list, one dialog. */
export interface FindingGroup {
  key: string;
  organizationId: string;
  checkId: Finding['checkId'];
  title: string;
  severity: Finding['severity'];
  /** The earliest opening of the group: how long the deviation has existed at this customer. */
  openedAt: string;
  area: FindingArea;
  findings: Finding[];
}

export function areaOf(finding: Pick<Finding, 'checkId' | 'subject'>): FindingArea {
  if (finding.checkId.startsWith('M365-') || finding.subject.type === 'tenant' || finding.subject.type === 'user') return 'm365';
  if (finding.subject.type === 'device' || finding.subject.deviceId) return 'pc';
  if (/^(WIN|MAC|LIN)-/.test(finding.checkId)) return 'pc';
  return 'cov';
}

const severityRank: Record<string, number> = { critical: 0, warning: 1 };

export const groupKey = (finding: Pick<Finding, 'organizationId' | 'checkId'>) => `${finding.organizationId}:${finding.checkId}`;

/**
 * Groups findings by customer and check. Order: deviations someone has to fix before those where the risk is accepted for
 * every PC or account, then the worst severity first, then the priority of the check as in the reports, then the oldest
 * deviation, then the most subjects; inside a group the subjects are sorted by name so the facts table reads like an
 * inventory.
 */
export function groupFindings(findings: readonly Finding[], name: (finding: Finding) => string): FindingGroup[] {
  const groups = new Map<string, FindingGroup>();
  for (const finding of findings) {
    const key = groupKey(finding);
    const group = groups.get(key);
    if (!group) {
      groups.set(key, {
        key, organizationId: finding.organizationId, checkId: finding.checkId, title: finding.title, severity: finding.severity,
        openedAt: finding.openedAt, area: areaOf(finding), findings: [finding],
      });
      continue;
    }
    group.findings.push(finding);
    if ((severityRank[finding.severity] ?? 9) < (severityRank[group.severity] ?? 9)) group.severity = finding.severity;
    if (Date.parse(finding.openedAt) < Date.parse(group.openedAt)) group.openedAt = finding.openedAt;
  }
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  const result = [...groups.values()];
  for (const group of result) group.findings.sort((a, b) => collator.compare(name(a), name(b)));
  const settled = new Map(result.map((group) => [group, group.findings.every(decided) ? 1 : 0]));
  return result.sort((a, b) =>
    settled.get(a)! - settled.get(b)!
    || (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9)
    || priorityRank(a.checkId) - priorityRank(b.checkId)
    || Date.parse(a.openedAt) - Date.parse(b.openedAt)
    || b.findings.length - a.findings.length
    || a.checkId.localeCompare(b.checkId));
}

/** The findings that belong to one PC: its own and those of its volumes (subject.deviceId). */
export function findingsOfDevice<T extends Pick<Finding, 'subject'>>(findings: readonly T[], deviceId: string): T[] {
  return findings.filter((finding) => finding.subject.deviceId === deviceId);
}

/** Whole days between an opening and now, never negative. */
export function ageInDays(openedAt: string, now = Date.now()): number {
  return Math.max(0, Math.floor((now - Date.parse(openedAt)) / 86_400_000));
}

export function countsByCustomer(groups: readonly FindingGroup[] | undefined) {
  if (!groups) return undefined;
  const counts = new Map<string, { critical: number; warning: number; rows: number }>();
  for (const group of groups) {
    const count = counts.get(group.organizationId) ?? { critical: 0, warning: 0, rows: 0 };
    if (group.severity === 'critical') count.critical++;
    else count.warning++;
    count.rows += group.findings.length;
    counts.set(group.organizationId, count);
  }
  return counts;
}

export function rowCountText(t: (key: string, values?: Record<string, number>) => string, n: number) {
  return n === 1 ? t('ux.rowOne') : t('ux.rows', { n });
}
