export interface PolicyChange { path: string[]; before: unknown; after: unknown }

function comparable(value: unknown): string {
  // Policy arrays are sets of identifiers, providers or profiles. Reordering does not change a rule.
  if (Array.isArray(value)) return JSON.stringify(value.map(comparable).sort());
  if (value !== null && typeof value === 'object') {
    return JSON.stringify(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => [key, comparable(item)]));
  }
  return JSON.stringify(value);
}

/** Keep the exact proposed snapshot separate from the editable form until it is confirmed. */
export function policyChanges(before: unknown, after: unknown, path: string[] = []): PolicyChange[] {
  if (comparable(before) === comparable(after)) return [];
  // Review an imported catalog as a single immutable snapshot, rather than thousands of CVE rows.
  if (path.join('.') === 'checks.WIN-016.parameters.catalog') return [{ path, before, after }];
  // A server check is on while it has an entry: turning one on or off is one change, not a row per setting.
  if (path.length === 2 && path[0] === 'checks' && path[1]!.startsWith('SYS-') && (before === undefined || after === undefined)) {
    return [{ path, before, after }];
  }
  const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
  if ((object(before) || before === undefined) && (object(after) || after === undefined)) {
    const left = (before ?? {}) as Record<string, unknown>;
    const right = (after ?? {}) as Record<string, unknown>;
    return [...new Set([...Object.keys(left), ...Object.keys(right)])].sort()
      .flatMap((key) => policyChanges(left[key], right[key], [...path, key]));
  }
  return [{ path, before, after }];
}
