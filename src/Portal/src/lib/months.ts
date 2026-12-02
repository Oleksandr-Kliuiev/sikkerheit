import { zonedInstant } from './weeks';

export interface ReportMonth {
  key: string;
  periodStart: string;
  periodEnd: string;
}

/** Completed calendar months in the customer's zone; each midnight is converted separately across DST. */
export function completedMonths(timeZone: string, now: Date, count: number): ReportMonth[] {
  const parts = new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric', month: 'numeric' }).formatToParts(now);
  const year = Number(parts.find(p => p.type === 'year')!.value);
  const month = Number(parts.find(p => p.type === 'month')!.value);
  return Array.from({ length: count }, (_, index) => {
    const first = new Date(Date.UTC(year, month - 2 - index, 1));
    const next = new Date(Date.UTC(first.getUTCFullYear(), first.getUTCMonth() + 1, 1));
    return {
      key: `${first.getUTCFullYear()}-${String(first.getUTCMonth() + 1).padStart(2, '0')}`,
      periodStart: zonedInstant(timeZone, first.getUTCFullYear(), first.getUTCMonth() + 1, 1).toISOString(),
      periodEnd: zonedInstant(timeZone, next.getUTCFullYear(), next.getUTCMonth() + 1, 1).toISOString(),
    };
  });
}

export function monthLabel(periodStart: string, timeZone: string, locale: string): string {
  return new Intl.DateTimeFormat(locale, { timeZone, year: 'numeric', month: 'long' }).format(new Date(periodStart));
}

/** A month key YYYY-MM, or null when it is not one. */
export function parseMonthKey(key: string | null | undefined): { year: number; month: number } | null {
  const match = /^(\d{4})-(\d{2})$/.exec(key ?? '');
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  return month >= 1 && month <= 12 ? { year, month } : null;
}

const monthKey = (year: number, month: number) => `${year}-${String(month).padStart(2, '0')}`;

/** The month of a moment on this device, as the week of «Rapporter» is. */
export function monthOf(now: Date): string {
  return monthKey(now.getFullYear(), now.getMonth() + 1);
}

export function shiftMonth(key: string, delta: number): string {
  const { year, month } = parseMonthKey(key) ?? { year: 1970, month: 1 };
  const shifted = new Date(Date.UTC(year, month - 1 + delta, 1));
  return monthKey(shifted.getUTCFullYear(), shifted.getUTCMonth() + 1);
}

/** «november 2026» (long) or «nov. 2026» (short) for a month key, without a time zone. */
export function monthName(key: string, locale: string, width: 'long' | 'short' = 'long'): string {
  const { year, month } = parseMonthKey(key) ?? { year: 1970, month: 1 };
  return new Intl.DateTimeFormat(locale, { year: 'numeric', month: width, timeZone: 'UTC' }).format(new Date(Date.UTC(year, month - 1, 1)));
}
