import { describe, expect, it } from 'vitest';
import { sortFindings } from './queue-sort';

const finding = (id: string, severity: 'critical' | 'warning', openedAt: string, dueAt: string | null = null) => ({ id, severity, openedAt, dueAt });
// The service order: critical first, then the newest.
const loaded = [
  finding('a', 'critical', '2026-10-20T08:00:00Z'),
  finding('b', 'critical', '2026-10-10T08:00:00Z', '2026-10-30T08:00:00Z'),
  finding('c', 'warning', '2026-10-23T08:00:00Z', '2026-10-25T08:00:00Z'),
  finding('d', 'warning', '2026-10-01T08:00:00Z'),
];

describe('sortFindings', () => {
  it('keeps the service order for severity', () => {
    expect(sortFindings(loaded, 'severity')).toBe(loaded);
  });

  it('puts the newest first', () => {
    expect(sortFindings(loaded, 'newest').map((item) => item.id)).toEqual(['c', 'a', 'b', 'd']);
  });

  it('puts the nearest due date first and findings without one last, critical before warning', () => {
    expect(sortFindings(loaded, 'due').map((item) => item.id)).toEqual(['c', 'b', 'a', 'd']);
  });

  it('does not reorder the list it was given', () => {
    sortFindings(loaded, 'newest');
    expect(loaded.map((item) => item.id)).toEqual(['a', 'b', 'c', 'd']);
  });
});
