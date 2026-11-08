import type { FindingFilters } from '../api/hooks';

export interface SavedFindingView { name: string; filters: FindingFilters }
const values: Record<string, readonly string[]> = {
  technicalState: ['open', 'resolved'], severity: ['critical', 'warning'], freshness: ['fresh', 'stale'],
  workflowState: ['new', 'risk_accepted', 'suppressed'],
};

/** Filters of the time the portal held the work itself. A view saved then still opens, without them. */
const retiredFilters = new Set(['assignedTo', 'overdue']);
const retiredValues: Record<string, readonly string[]> = { workflowState: ['in_progress'] };

function withoutRetired(filters: object): [string, unknown][] {
  return Object.entries(filters).filter(([key]) => !retiredFilters.has(key)).flatMap(([key, selected]): [string, unknown][] => {
    const retired = retiredValues[key];
    if (!retired || !Array.isArray(selected)) return [[key, selected]];
    const kept = selected.filter((value) => !retired.includes(value));
    return kept.length > 0 ? [[key, kept]] : [];
  });
}

/** Browser storage is untrusted. Persist only bounded filter preferences, never finding data or query cursors. */
export function readFindingViews(raw: string | null): SavedFindingView[] {
  if (!raw || raw.length > 10000) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.slice(0, 8).flatMap((view): SavedFindingView[] => {
      if (!view || typeof view !== 'object' || typeof view.name !== 'string' || !view.name.trim() || view.name.length > 40
        || !view.filters || typeof view.filters !== 'object' || Array.isArray(view.filters)) return [];
      const filters = withoutRetired(view.filters);
      const known = filters.every(([key, selected]) => Array.isArray(selected) && selected.length <= 25
        && selected.every((value) => typeof value === 'string' && (key === 'checkId'
          ? /^(M365-00[1-7]|WIN-(00[1-9]|01[01])|SYS-00[1-3])$/.test(value)
          : Object.hasOwn(values, key) && values[key]?.includes(value))));
      return known ? [{ name: view.name, filters: Object.fromEntries(filters) }] : [];
    });
  } catch { return []; }
}
