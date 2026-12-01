import type { Finding } from '../api/types';

export const queueSorts = ['severity', 'newest'] as const;
export type QueueSort = (typeof queueSorts)[number];

type Sortable = Pick<Finding, 'id' | 'openedAt'>;

/** The order of the queue. «Alvorlighet» is the service's own order (critical first, then the newest), so the loaded
 * pages stay as they came; «Nyeste» reorders what is loaded. */
export function sortFindings<T extends Sortable>(items: T[], sort: QueueSort): T[] {
  if (sort === 'severity') return items;
  return [...items].sort((a, b) => Date.parse(b.openedAt) - Date.parse(a.openedAt) || b.id.localeCompare(a.id));
}
