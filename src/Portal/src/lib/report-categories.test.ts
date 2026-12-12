import { expect, it } from 'vitest';
import { archiveSelection, matchesReportStatus, portfolioURL, reportOrigin, reportPeriodKey, reportReturn } from './report-categories';
import { weekReportStatus } from './weekly';
import type { OrganizationWeekReports } from '../api/types';

it('links the same calendar month and ISO week from Oslo or another browser zone across New Year', () => {
  const report = { timezone: 'Europe/Oslo', periodStart: '2024-12-29T23:00:00Z', kind: 'weekly' } as const;
  expect(reportPeriodKey(report)).toBe('2025-W01');
  expect(reportPeriodKey({ ...report, kind: 'monthly', periodStart: '2026-10-31T23:00:00Z' })).toBe('2026-11');
  expect(portfolioURL('customer', report.kind, reportPeriodKey(report))).toBe('/reports?week=2025-W01&customer=customer');
  expect(archiveSelection(new URLSearchParams('week=2025-W01&status=reserved&versions=all')))
    .toEqual({ period: '2025-W01', category: 'weekly', filter: 'reserved', archived: true });
  expect(archiveSelection(new URLSearchParams('week=2025-W54&month=2026-99&kind=invalid&status=unknown')))
    .toEqual({ period: '', category: 'all', filter: '', archived: false });
});

it('excludes an unfinished period from attention and only counts it as missing at the customer boundary', () => {
  const row = { organization: { createdAt: '2026-09-01T00:00:00Z' }, reports: [], periodEnd: '2026-10-31T23:00:00Z' } as unknown as OrganizationWeekReports;
  const end = Date.parse(row.periodEnd);
  expect(weekReportStatus(row, end - 1)).toBe('ongoing');
  expect(matchesReportStatus(weekReportStatus(row, end - 1), 'attention')).toBe(false);
  expect(weekReportStatus(row, end)).toBe('missing');
  expect(matchesReportStatus(weekReportStatus(row, end), 'attention')).toBe(true);
});

it('restores only a local report list and keeps search names out of the URL', () => {
  const state = reportOrigin('a', '?month=2026-11&customer=a', { reportSearch: 'example' });
  expect(reportReturn('a', state)).toEqual({ to: '/reports?month=2026-11&customer=a', state: { reportSearch: 'example' } });
  expect(reportReturn('b', state).to).toBe('/organizations/b/reports');
  expect(reportReturn('a', reportOrigin('a', '?kind=weekly&pages=2')).to).toBe('/organizations/a/reports?kind=weekly&pages=2');
  expect(reportReturn('a', reportOrigin('a', '//remote.example')).to).toBe('/organizations/a/reports');
});
