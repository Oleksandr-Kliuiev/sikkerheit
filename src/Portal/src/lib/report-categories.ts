import type { Report } from '../api/types';
import type { ReportKind } from './report-builder';
import { isoWeekOfDay, parseWeekKey, weekKey, type WeekReportStatus } from './weekly';
import { parseMonthKey } from './months';

export type ReportCategory = 'all' | ReportKind | 'revision';
export const reportStates: WeekReportStatus[] = ['ready', 'reserved', 'queued', 'failed', 'missing', 'ongoing', 'notYet'];
export type ReportFilter = WeekReportStatus | 'attention' | '';

export function statusFrom(params: URLSearchParams): ReportFilter {
  const value = params.get('status');
  return value === 'attention' ? value : reportStates.find(status => status === value) ?? '';
}

export const matchesReportStatus = (status: WeekReportStatus, filter: ReportFilter) =>
  !filter || (filter === 'attention' ? ['reserved', 'failed', 'missing'].includes(status) : status === filter);

export function archiveSelection(params: URLSearchParams) {
  const month = params.get('month');
  const week = params.get('week');
  const kind = params.get('kind');
  const period = month && parseMonthKey(month) ? month : week && parseWeekKey(week) ? week : '';
  const category = period ? (period.includes('W') ? 'weekly' : 'monthly')
    : kind === 'weekly' || kind === 'monthly' ? kind : 'all';
  const status = statusFrom(params);
  return { category, period, filter: status === 'notYet' || status === 'ongoing' || status === 'missing' ? '' : status,
    archived: params.get('versions') === 'all' } as const;
}

export const periodField = (kind: ReportKind) => kind === 'monthly' ? 'month' : 'week';

/** A December Monday may belong to week 1 of the following year. Read the date in the report's own zone. */
export function reportPeriodKey(report: Pick<Report, 'periodStart' | 'kind' | 'timezone'>): string {
  const parts = new Intl.DateTimeFormat('en-GB', { year: 'numeric', month: '2-digit', day: '2-digit', timeZone: report.timezone })
    .formatToParts(new Date(report.periodStart));
  const field = (type: string) => parts.find(part => part.type === type)!.value;
  if (report.kind === 'monthly') return field('year') + '-' + field('month');
  const iso = isoWeekOfDay(new Date(Date.UTC(Number(field('year')), Number(field('month')) - 1, Number(field('day')))));
  return weekKey(iso.year, iso.week);
}

export function portfolioURL(id: string, kind: ReportKind, key: string) {
  return '/reports?' + new URLSearchParams({ [periodField(kind)]: key, customer: id });
}

// Only the two local lists can be return destinations. Keep customer names typed in the search field out of URLs.
export interface PortfolioState {
  previous?: Partial<Record<'week' | 'month', string>>;
  reportSearch?: string;
}

export function reportOrigin(organizationId: string, search: string, portfolio?: PortfolioState) {
  return { reportOrigin: { organizationId, search, portfolio } };
}

export function reportReturn(id: string, state: unknown) {
  const from = (state as ReturnType<typeof reportOrigin> | null)?.reportOrigin;
  const valid = from?.organizationId === id && typeof from.search === 'string' && from.search.startsWith('?');
  const portfolio = valid ? from.portfolio : undefined;
  const path = portfolio ? '/reports' : '/organizations/' + encodeURIComponent(id) + '/reports';
  return { to: path + (valid ? from.search : ''), state: portfolio };
}
