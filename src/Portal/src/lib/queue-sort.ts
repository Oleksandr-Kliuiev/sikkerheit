import type { Finding } from '../api/types';

export const queueSorts = ['severity', 'newest', 'due'] as const;
export type QueueSort = (typeof queueSorts)[number];

type Sortable = Pick<Finding, 'id' | 'severity' | 'openedAt' | 'dueAt'>;

const severityRank = (finding: Sortable) => (finding.severity === 'critical' ? 0 : 1);
const dueTime = (finding: Sortable) => (finding.dueAt ? Date.parse(finding.dueAt) : Number.POSITIVE_INFINITY);

/**
 * The order of the queue. «Alvorlighet» is the service's own order (critical first, then the newest), so the loaded
 * pages stay as they came; «Nyeste» and «Frist» reorder what is loaded. A finding without a due date goes last.
 */
export function sortFindings<T extends Sortable>(items: T[], sort: QueueSort): T[] {
  if (sort === 'severity') return items;
  const sorted = [...items];
  if (sort === 'newest') {
    return sorted.sort((a, b) => Date.parse(b.openedAt) - Date.parse(a.openedAt) || b.id.localeCompare(a.id));
  }
  // Two findings without a due date compare as NaN, which is falsy: they fall through to severity and age.
  return sorted.sort((a, b) => dueTime(a) - dueTime(b) || severityRank(a) - severityRank(b)
    || Date.parse(b.openedAt) - Date.parse(a.openedAt) || b.id.localeCompare(a.id));
}
