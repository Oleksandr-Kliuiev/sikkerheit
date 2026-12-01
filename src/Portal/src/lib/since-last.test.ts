import { describe, expect, it } from 'vitest';
import type { Finding } from '../api/types';
import { splitByWeek, weekEnd, weekId, weekStart } from './since-last';

const finding = (id: string, openedAt: string, reopenedAt: string | null = null) => ({ id, openedAt, reopenedAt } as Finding);

describe('weeks for «Siden sist»', () => {
  it('names a week the way the API does and finds its Monday', () => {
    expect(weekId(new Date(2026, 10, 8, 12))).toBe('2026-W45');
    expect(weekId(new Date(2027, 0, 1, 12))).toBe('2026-W53');
    expect(weekStart('2026-W45')).toEqual(new Date(2026, 10, 2));
    expect(weekStart('2026-W01')).toEqual(new Date(2025, 11, 29));
    expect(weekEnd('2026-W45')).toEqual(new Date(2026, 10, 9));
    expect(() => weekStart('W45')).toThrow();
  });

  it('keeps the Monday at midnight across the October clock change', () => {
    expect(weekEnd('2026-W43')).toEqual(new Date(2026, 9, 26));
    expect(weekEnd('2026-W43').getHours()).toBe(0);
  });

  it('splits open findings into the week (newest first) and before it (oldest first)', () => {
    const { inWeek, before } = splitByWeek([
      finding('a', new Date(2026, 10, 3, 9).toISOString()),
      finding('b', new Date(2026, 10, 7, 9).toISOString()),
      finding('c', new Date(2026, 9, 20, 9).toISOString()),
      finding('d', new Date(2026, 8, 1, 9).toISOString()),
      finding('e', new Date(2026, 10, 9, 0, 30).toISOString()),
    ], '2026-W45');
    expect(inWeek.map((item) => item.id)).toEqual(['b', 'a']);
    expect(before.map((item) => item.id)).toEqual(['d', 'c']);
  });

  it('counts a finding that came back in the week as the week\'s, not as open since before', () => {
    const back = finding('r', new Date(2026, 8, 1, 9).toISOString(), new Date(2026, 10, 4, 9).toISOString());
    const longOpen = finding('o', new Date(2026, 8, 2, 9).toISOString());
    const { inWeek, before } = splitByWeek([back, longOpen], '2026-W45');
    expect(inWeek.map((item) => item.id)).toEqual(['r']);
    expect(before.map((item) => item.id)).toEqual(['o']);
  });
});
