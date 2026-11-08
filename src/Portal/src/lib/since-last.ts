import type { Finding } from '../api/types';
import { isoWeek } from './format';

/** The ISO week id the API uses for a date, in this browser's time zone: «2026-W45». */
export function weekId(date: Date): string {
  const { year, week } = isoWeek(date);
  return `${year}-W${String(week).padStart(2, '0')}`;
}

/** Monday 00:00 local time of an ISO week id such as «2026-W45». */
export function weekStart(id: string): Date {
  const match = /^(\d{4})-W(\d{2})$/.exec(id);
  if (!match) throw new Error(`Not an ISO week: ${id}`);
  // 4 January is always in week 1.
  const monday = new Date(Number(match[1]), 0, 4);
  monday.setDate(monday.getDate() - ((monday.getDay() + 6) % 7) + (Number(match[2]) - 1) * 7);
  return monday;
}

/** The Monday after the week, counted in calendar days so a daylight saving change does not move it. */
export function weekEnd(id: string): Date {
  const end = weekStart(id);
  end.setDate(end.getDate() + 7);
  return end;
}

/** When the finding was last opened: its first opening, or the latest time it came back (reopenedAt). */
export function lastOpened(finding: Pick<Finding, 'openedAt' | 'reopenedAt'>): number {
  return Math.max(Date.parse(finding.openedAt), finding.reopenedAt ? Date.parse(finding.reopenedAt) : 0);
}

/**
 * Open findings found or back during the week (newest first), and those open since before it (oldest first). A finding
 * first found long ago that came back this week belongs to the week, not to «still open».
 */
export function splitByWeek(findings: readonly Finding[], id: string): { inWeek: Finding[]; before: Finding[] } {
  const start = weekStart(id).getTime();
  const end = weekEnd(id).getTime();
  const within = (value: string | null | undefined) => value != null && Date.parse(value) >= start && Date.parse(value) < end;
  return {
    inWeek: findings.filter((finding) => within(finding.openedAt) || within(finding.reopenedAt)).sort((a, b) => lastOpened(b) - lastOpened(a)),
    before: findings.filter((finding) => lastOpened(finding) < start).sort((a, b) => lastOpened(a) - lastOpened(b)),
  };
}
