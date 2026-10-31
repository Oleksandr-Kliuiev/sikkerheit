import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, OrganizationWeekReports, Report } from '../api/types';
import { ToastProvider } from '../components/Toasts';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { WeeklyReportsPage } from './WeeklyReports';

const summary = { openCritical: 1, openWarning: 4, opened: 3, verified: 2, coverageAt: 0.95, compliance: 0.8, unavailable: 0,
  lastRunState: 'completed' as const };
const report = (id: string, over: Partial<Report> = {}): Report => ({
  id, periodStart: '2026-10-11T22:00:00Z', periodEnd: '2026-10-18T22:00:00Z', timezone: 'Europe/Oslo', language: 'nb', state: 'ready',
  format: 'html', kind: 'weekly', failureCode: null, summary, ...over,
});
const row = (id: string, name: string, reports: Report[]): OrganizationWeekReports => ({
  organization: { id, name, timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', deletionDueAt: null,
    createdAt: '2026-01-01T00:00:00Z' },
  periodStart: '2026-10-11T22:00:00Z', periodEnd: '2026-10-18T22:00:00Z', reports,
});
const rows = [
  row('org-f', 'Fjord Regnskap AS', [report('r-f')]),
  row('org-n', 'Nordlys Tannklinikk AS', [report('r-n', { summary: { ...summary, unavailable: 3, lastRunState: 'partial' } })]),
  row('org-b', 'Breheim Bygg AS', [report('r-b', { state: 'failed', failureCode: 'generation_error', summary: null })]),
  row('org-v', 'Vestland Bygg AS', []),
];

const posts: { url: string; body: unknown }[] = [];
beforeEach(() => {
  document.documentElement.dataset.motion = 'reduced';
  posts.length = 0;
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') {
      posts.push({ url, body: JSON.parse(String(init.body)) });
      return Response.json(report('r-new', { state: 'queued', summary: null }), { status: 202 });
    }
    if (url.startsWith('/api/v1/reports?week=2026-W42')) return Response.json({ items: rows, nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

function view(role: 'Technician' | 'Reader' = 'Technician') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const staff = { entraUserId: 'worker', displayName: 'Kari Nordmann', roles: [role], csrfToken: 'synthetic',
    reportAutomation: { scheduledReportsEnabled: true, processingEnabled: true } } as unknown as CurrentStaff;
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><ToastProvider>
    <MemoryRouter initialEntries={['/reports?week=2026-W42']}>
      <AuthProvider staff={staff}><Routes><Route path="reports" element={<WeeklyReportsPage />} /></Routes></AuthProvider>
    </MemoryRouter>
  </ToastProvider></QueryClientProvider></I18nProvider>);
}

it('lists every customer of the week with its state in words', async () => {
  view();
  expect(await screen.findByRole('button', { name: /Fjord Regnskap AS/ })).toBeTruthy();
  expect(screen.getByRole('heading', { level: 1, name: 'Weekly reports' })).toBeTruthy();
  expect(screen.getByText(/^Week 42 · /)).toBeTruthy();
  const list = screen.getByRole('region', { name: 'Customers' });
  expect(within(list).getAllByRole('button').map((button) => button.textContent)).toEqual([
    'Fjord Regnskap ASReady', 'Nordlys Tannklinikk ASWith reservations', 'Breheim Bygg ASFailed', 'Vestland Bygg ASMissing',
  ]);
  expect(within(list).getByText('Ready: 1 · With reservations: 1 · Failed: 1 · Missing: 1')).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Previous week' }).getAttribute('href')).toBe('/reports?week=2026-W41');
});

it('shows the summary of the chosen report and says why a report has reservations', async () => {
  const user = userEvent.setup();
  view();
  const preview = await screen.findByRole('region', { name: 'Fjord Regnskap AS' });
  expect(['critical open', 'verified fixed', 'coverage'].map((label) => within(preview).getByText(label).parentElement?.textContent))
    .toEqual(['critical open1', 'verified fixed2', 'coverage95.0%']);
  expect(within(preview).getByText('Download')).toBeTruthy();
  expect(within(preview).getByRole('link', { name: /HTML report/, hidden: true }).getAttribute('href'))
    .toBe('/api/v1/organizations/org-f/reports/r-f/download?format=html');
  expect(within(preview).getByRole('link', { name: /CSV table/, hidden: true }).getAttribute('href'))
    .toBe('/api/v1/organizations/org-f/reports/r-f/download?format=csv');
  expect(within(preview).getByRole('button', { name: /PDF/, hidden: true })).toBeTruthy();
  await user.click(screen.getByRole('button', { name: /Nordlys Tannklinikk AS/ }));
  const reserved = screen.getByRole('region', { name: 'Nordlys Tannklinikk AS' });
  expect(within(reserved).getByText(/Unavailable data: 3 · Last collection: partial/)).toBeTruthy();
});

it('makes a missing report for the boundaries of the customer’s week', async () => {
  const user = userEvent.setup();
  view();
  await user.click(await screen.findByRole('button', { name: /Vestland Bygg AS/ }));
  const preview = screen.getByRole('region', { name: 'Vestland Bygg AS' });
  expect(within(preview).getByText('No report for this week yet.')).toBeTruthy();
  await user.click(within(preview).getByRole('button', { name: 'Create report' }));
  expect(posts).toEqual([{ url: '/api/v1/organizations/org-v/reports',
    body: { periodStart: '2026-10-11T22:00:00Z', periodEnd: '2026-10-18T22:00:00Z', format: 'html', kind: 'weekly' } }]);
  expect(await screen.findByText('The report for Vestland Bygg AS is queued.')).toBeTruthy();
});

it('gives readers the reports but no button that makes one', async () => {
  const user = userEvent.setup();
  view('Reader');
  await user.click(await screen.findByRole('button', { name: /Breheim Bygg AS/ }));
  const preview = screen.getByRole('region', { name: 'Breheim Bygg AS' });
  expect(within(preview).getByText('The report failed: Generation error.')).toBeTruthy();
  expect(within(preview).queryByRole('button')).toBeNull();
});
