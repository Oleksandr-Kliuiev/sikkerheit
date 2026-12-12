import type { Finding } from '../api/types';
import { isDecided, needsTicket } from './atera-ticket';
import type { FindingGroup } from './finding-groups';

/** What the queue shows. `new` and `stale` are entry points from the overview figures, not choices on the page. */
export const queueScopes = ['all', 'critical', 'warning', 'untracked'] as const;
export type QueueScope = (typeof queueScopes)[number] | 'new' | 'stale';

export function queueScope(view: string | null): QueueScope {
  return view === 'new' || view === 'stale' || (queueScopes as readonly string[]).includes(view ?? '') ? (view as QueueScope) : 'all';
}

/** No ticket follows at least one PC or account of the deviation, and no decision ends the work on it. */
export const isUntracked = (group: Pick<FindingGroup, 'findings'>) => group.findings.some(needsTicket);

/**
 * A deviation stays whole: it is in a scope or not, with every PC or account it holds. A scope never cuts a deviation
 * down to the rows that match, so the dialog and the ticket text see the same subjects everywhere.
 */
export function inScope(group: FindingGroup, scope: QueueScope): boolean {
  switch (scope) {
    case 'critical': return group.severity === 'critical';
    case 'warning': return group.severity === 'warning';
    case 'untracked': return isUntracked(group);
    case 'new': return group.severity === 'critical' && isUntracked(group);
    case 'stale': return group.findings.some((finding) => finding.freshness === 'stale');
    default: return true;
  }
}

export const queueOrders = ['priority', 'customer'] as const;
export type QueueOrder = (typeof queueOrders)[number];

/** The groups under their customers, the customers by name (in the alphabet of the language: Å last in Norwegian);
 * inside a customer the order of the groups is kept. */
export function byCustomer(groups: readonly FindingGroup[], name: (organizationId: string) => string, locale?: string): { organizationId: string; name: string; groups: FindingGroup[] }[] {
  const sections = new Map<string, { organizationId: string; name: string; groups: FindingGroup[] }>();
  for (const group of groups) {
    const section = sections.get(group.organizationId);
    if (section) section.groups.push(group);
    else sections.set(group.organizationId, { organizationId: group.organizationId, name: name(group.organizationId), groups: [group] });
  }
  const collator = new Intl.Collator(locale, { numeric: true, sensitivity: 'base' });
  return [...sections.values()].sort((a, b) => collator.compare(a.name, b.name) || a.organizationId.localeCompare(b.organizationId));
}

/** Where the work on a deviation is followed, for its row: the tickets of the PCs or accounts someone has to fix. */
export function ticketCoverage(findings: readonly Pick<Finding, 'technicalState' | 'workflowState' | 'ateraTicket'>[]): { linked: number; total: number; url: string | null } {
  const toFix = findings.filter((finding) => !isDecided(finding));
  const linked = toFix.filter((finding) => !needsTicket(finding));
  const urls = new Set(linked.map((finding) => finding.ateraTicket!.url));
  return { linked: linked.length, total: toFix.length, url: urls.size === 1 ? [...urls][0]! : null };
}
