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
