import type { FindingWeek, OrganizationWeekReports, Report, ReportSummary } from '../api/types';

/** ISO week keys «YYYY-Www», as the service names weeks (05 «Сводка недель по всем клиентам»). */
export function weekKey(year: number, week: number): string {
  return `${year}-W${String(week).padStart(2, '0')}`;
}

/** The ISO week of a calendar day given as a UTC date. */
export function isoWeekOfDay(day: Date): { year: number; week: number } {
  const thursday = new Date(day);
  thursday.setUTCDate(day.getUTCDate() + 4 - (day.getUTCDay() || 7));
  const yearStart = Date.UTC(thursday.getUTCFullYear(), 0, 1);
  return { year: thursday.getUTCFullYear(), week: Math.ceil(((thursday.getTime() - yearStart) / 86_400_000 + 1) / 7) };
}

/** Monday of an ISO week as a UTC date: its calendar day, not an instant of a time zone. */
export function mondayOf(year: number, week: number): Date {
  const january4 = new Date(Date.UTC(year, 0, 4));
  const monday = new Date(january4);
  monday.setUTCDate(january4.getUTCDate() - (january4.getUTCDay() || 7) + 1 + (week - 1) * 7);
  return monday;
}

export function parseWeekKey(key: string | null | undefined): { year: number; week: number } | null {
  const match = /^(\d{4})-W(\d{2})$/.exec(key ?? '');
  if (!match) return null;
  const year = Number(match[1]);
  const week = Number(match[2]);
  // 28 December always lies in the last ISO week of its year.
  return week >= 1 && week <= isoWeekOfDay(new Date(Date.UTC(year, 11, 28))).week ? { year, week } : null;
}

/** The week `delta` weeks after `key`. */
export function shiftWeek(key: string, delta: number): string {
  const { year, week } = parseWeekKey(key) ?? { year: 1970, week: 1 };
  const monday = mondayOf(year, week);
  monday.setUTCDate(monday.getUTCDate() + delta * 7);
  const shifted = isoWeekOfDay(monday);
  return weekKey(shifted.year, shifted.week);
}

/** The week of the moment on the calendar of the browser. */
export function weekOf(now: Date): string {
  const { year, week } = isoWeekOfDay(new Date(Date.UTC(now.getFullYear(), now.getMonth(), now.getDate())));
  return weekKey(year, week);
}

/** Monday to Sunday of a week, for its label («12.–18. oktober 2026»). */
export function weekRange(key: string, locale: string): string {
  const { year, week } = parseWeekKey(key) ?? { year: 1970, week: 1 };
  const monday = mondayOf(year, week);
  const sunday = new Date(monday);
  sunday.setUTCDate(monday.getUTCDate() + 6);
  return new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).formatRange(monday, sunday);
}

export type WeekReportStatus = 'ready' | 'reserved' | 'queued' | 'failed' | 'missing' | 'ongoing' | 'notYet';

/** The report of the week in the customer's report language, otherwise the newest one (one report per language). */
export function primaryReport(row: OrganizationWeekReports): Report | null {
  return row.reports.find((report) => report.language === row.organization.reportLanguage) ?? row.reports[0] ?? null;
}

interface ReportGap {
  key: string;
  count?: number;
  total?: number;
  date?: string;
}

export function lacksResults({ period, requiredPairs, freshPairs, coverageAt }: ReportSummary): boolean {
  if (period?.noAnswers || requiredPairs === 0) return true;
  return requiredPairs != null && freshPairs != null ? freshPairs === 0 : coverageAt === 0;
}

/** One reason for every warning the list can show. Older reports may have only a share, or only unavailable pairs. */
export function reportGaps(summary: ReportSummary): ReportGap[] {
  const { period, requiredPairs, freshPairs, coverageAt, unavailable, lastRunState } = summary;
  const gaps: ReportGap[] = [];
  const counted = requiredPairs != null && freshPairs != null;
  if (lacksResults(summary)) {
    gaps.push({ key: 'weekly.noAnswers' });
  } else if (counted && requiredPairs > freshPairs) {
    const count = requiredPairs - freshPairs;
    gaps.push({ key: count === 1 ? 'weekly.unavailableOne' : 'weekly.unavailable', count });
  } else if (unavailable > 0) {
    gaps.push({ key: 'weekly.missingData', count: unavailable });
  } else if (!counted && coverageAt != null && coverageAt < 1) {
    gaps.push({ key: 'weekly.incomplete' });
  }
  if (period) {
    const silent = period.devices - period.freshDevices;
    if (silent > 0) gaps.push({ key: silent === 1 ? 'weekly.silentPc' : 'weekly.silentPcs', count: silent });
    if (period.missingAgents && period.ateraPcs) {
      gaps.push({ key: 'weekly.missingAgents', count: period.missingAgents, total: period.ateraPcs });
    }
    if (period.partialFrom) gaps.push({ key: 'weekly.partialFrom', date: period.partialFrom });
    if (period.unknownBackups) gaps.push({ key: 'weekly.unknownBackups', count: period.unknownBackups });
    if (period.m365AssessmentDisabled) gaps.push({ key: 'weekly.cloudOff' });
    else if (period.cloudMissing) gaps.push({ key: 'weekly.cloudMissing' });
  }
  if (lastRunState === 'partial' || lastRunState === 'failed') gaps.push({ key: 'weekly.lastRun' });
  return gaps;
}

export function hasReservation(summary: ReportSummary | null | undefined): boolean {
  return !!summary && ((summary.period?.unconfirmedOpen ?? 0) > 0 || reportGaps(summary).length > 0);
}

export function reportStatus(report: Report): WeekReportStatus {
  if (report.state !== 'ready') return report.state;
  return hasReservation(report.summary) ? 'reserved' : 'ready';
}

export function weekReportStatus(row: OrganizationWeekReports, now?: number): WeekReportStatus {
  const report = primaryReport(row);
  if (report) return reportStatus(report);
  const end = Date.parse(row.periodEnd);
  if (Date.parse(row.organization.createdAt) >= end) return 'notYet';
  return now !== undefined && end > now ? 'ongoing' : 'missing';
}

export interface ChartPoint {
  key: string;
  week: number;
  complete: boolean;
  opened: number;
  verified: number;
  x: number;
  yOpened: number;
  yVerified: number;
}

export interface ChartModel {
  points: ChartPoint[];
  ticks: number[];
  opened: string;
  verified: string;
}

/** A clean step for four gridline intervals: 1, 2, 5, 10, 20, 25, 50 … */
function niceStep(top: number): number {
  const raw = Math.max(1, top / 4);
  const magnitude = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * magnitude).find((value) => value >= raw && Number.isInteger(value)) ?? 10 * magnitude;
  return step;
}

/** Points, clean ticks from 0 and the two line paths of the weekly summary in a plot of the given size. */
export function chartModel(weeks: FindingWeek[], width: number, height: number): ChartModel {
  const top = Math.max(0, ...weeks.map((week) => Math.max(week.opened, week.verified)));
  const step = niceStep(top);
  const max = step * 4;
  const x = (index: number) => (weeks.length < 2 ? width / 2 : (index * width) / (weeks.length - 1));
  const y = (value: number) => height - (value / max) * height;
  const points = weeks.map((week, index) => ({
    key: week.week, week: parseWeekKey(week.week)?.week ?? 0, complete: week.complete, opened: week.opened, verified: week.verified,
    x: x(index), yOpened: y(week.opened), yVerified: y(week.verified),
  }));
  // Horizontal control handles keep each segment between its two observations, including a week with zero.
  const path = (pick: (point: ChartPoint) => number) => points.map((point, index) => {
    const end = `${point.x.toFixed(1)},${pick(point).toFixed(1)}`;
    const previous = points[index - 1];
    if (!previous) return `M${end}`;
    const dx = (point.x - previous.x) * .43;
    return `C${(previous.x + dx).toFixed(1)},${pick(previous).toFixed(1)} ${(point.x - dx).toFixed(1)},${pick(point).toFixed(1)} ${end}`;
  }).join(' ');
  return {
    points,
    ticks: [0, 1, 2, 3, 4].map((index) => index * step),
    opened: path((point) => point.yOpened),
    verified: path((point) => point.yVerified),
  };
}

/** The index of the point nearest to a horizontal position: the crosshair snaps to a week. */
export function nearestPoint(points: ChartPoint[], x: number): number {
  let best = 0;
  points.forEach((point, index) => {
    if (Math.abs(point.x - x) < Math.abs((points[best]?.x ?? 0) - x)) best = index;
  });
  return best;
}
