import type { Report, ReportKindBlocks } from '../api/types';
import { unbroken } from './format';
import { completedMonths, monthLabel } from './months';
import { mondayOf, parseWeekKey, weekKey } from './weekly';
import { completedWeeks, zonedInstant } from './weeks';

export type ReportKind = ReportKindBlocks['kind'];

export interface BuilderPeriod {
  key: string;
  periodStart: string;
  periodEnd: string;
}

/** Finished periods a report can be made for, newest first. */
export function periodsFor(kind: ReportKind, timeZone: string, now: Date): BuilderPeriod[] {
  return kind === 'monthly' ? completedMonths(timeZone, now, 12)
    : completedWeeks(timeZone, now, 8).map((week) => ({ key: weekKey(week.year, week.week), periodStart: week.periodStart, periodEnd: week.periodEnd }));
}

/** A finished period named by its key («2026-10», «2026-W44»), also one older than the lists offer; null when it is not one. */
export function periodFromKey(kind: ReportKind, key: string, timeZone: string, now: Date): BuilderPeriod | null {
  let start: Date;
  let end: Date;
  if (kind === 'monthly') {
    const match = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(key);
    if (!match) return null;
    const year = Number(match[1]);
    const month = Number(match[2]);
    start = zonedInstant(timeZone, year, month, 1);
    end = zonedInstant(timeZone, month === 12 ? year + 1 : year, month === 12 ? 1 : month + 1, 1);
  } else {
    const week = parseWeekKey(key);
    if (!week) return null;
    const monday = mondayOf(week.year, week.week);
    const next = new Date(monday.getTime() + 7 * 86_400_000);
    start = zonedInstant(timeZone, monday.getUTCFullYear(), monday.getUTCMonth() + 1, monday.getUTCDate());
    end = zonedInstant(timeZone, next.getUTCFullYear(), next.getUTCMonth() + 1, next.getUTCDate());
  }
  return end.getTime() <= now.getTime() ? { key, periodStart: start.toISOString(), periodEnd: end.toISOString() } : null;
}

const versionGroup = (report: Report) => `${report.kind}|${Date.parse(report.periodStart)}|${report.language}`;

/** The list order of the reports: periods as the service sorts them, and in each period the newest version first. */
export function inVersionOrder(reports: readonly Report[]): Report[] {
  const groups = new Map<string, Report[]>();
  for (const report of reports) {
    const key = versionGroup(report);
    groups.set(key, [...(groups.get(key) ?? []), report]);
  }
  return [...groups.values()].flatMap((versions) => versions.sort((a, b) => b.version - a.version));
}

/** The newest version of each period, kind and language: the only one a new version can start from. */
export function newestVersions(reports: readonly Report[]): Set<string> {
  const seen = new Set<string>();
  return new Set(inVersionOrder(reports).filter((report) => {
    const key = versionGroup(report);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).map((report) => report.id));
}

/** The versions of one period in one language, newest first. */
export function versionsOf(reports: readonly Report[], kind: ReportKind, periodStart: string, language: Report['language']): Report[] {
  return inVersionOrder(reports).filter((report) => report.kind === kind && report.language === language
    && Date.parse(report.periodStart) === Date.parse(periodStart));
}

/** The period of a report in words: the month by name, a week by its first and last day. */
export function reportPeriodText(report: Report, locale: string): string {
  if (report.kind === 'monthly') return monthLabel(report.periodStart, report.timezone, locale);
  const date = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeZone: report.timezone });
  return `${unbroken(date.format(Date.parse(report.periodStart)))}\u00a0– ${unbroken(date.format(Date.parse(report.periodEnd) - 1))}`;
}

/** Characters the service refuses in a report comment: control and direction characters and angle brackets (line breaks are fine). */
export function unsafeComment(text: string): boolean {
  return [...text].some((char) => {
    const code = char.codePointAt(0) ?? 0;
    return (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || (code >= 0x7f && code <= 0x9f) || (code >= 0x200b && code <= 0x200f)
      || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069) || char === '<' || char === '>';
  });
}
