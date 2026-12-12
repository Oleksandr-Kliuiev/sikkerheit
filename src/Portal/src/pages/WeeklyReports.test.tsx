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
import { unreadable } from '../lib/readable-text';

const summary = { openCritical: 1, openWarning: 4, opened: 3, verified: 2, coverageAt: 0.95, compliance: 0.8, freshPairs: 19, requiredPairs: 20, unavailable: 0,
  lastRunState: 'completed' as const };
const report = (id: string, over: Partial<Report> = {}): Report => ({
  id, periodStart: '2026-10-11T22:00:00Z', periodEnd: '2026-10-18T22:00:00Z', timezone: 'Europe/Oslo', language: 'nb', state: 'ready',
  format: 'html', kind: 'weekly', failureCode: null, summary, version: 1, replacesReportId: null, replacedByReportId: null, composition: null, createdAt: '2026-10-19T06:00:00Z', createdBy: null, ...over,
});
const row = (id: string, name: string, reports: Report[]): OrganizationWeekReports => ({
  organization: { id, name, timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', deletionDueAt: null,
    createdAt: '2026-01-01T00:00:00Z' },
  periodStart: '2026-10-11T22:00:00Z', periodEnd: '2026-10-18T22:00:00Z', reports,
});
const rows = [
  row('org-f', 'Fjord Regnskap AS', [report('r-f')]),
  row('org-n', 'Nordlys Tannklinikk AS', [report('r-n', { summary: { ...summary, freshPairs: null, requiredPairs: null, unavailable: 3, lastRunState: 'partial' } })]),
  row('org-b', 'Breheim Bygg AS', [report('r-b', { state: 'failed', failureCode: 'generation_error', summary: null })]),
  row('org-v', 'Vestland Bygg AS', []),
];

const monthRows: OrganizationWeekReports[] = [
  { ...row('org-f', 'Fjord Regnskap AS', [report('m-f', { kind: 'monthly', periodStart: '2026-09-30T22:00:00Z', periodEnd: '2026-10-31T23:00:00Z' })]),
    periodStart: '2026-09-30T22:00:00Z', periodEnd: '2026-10-31T23:00:00Z' },
  { ...row('org-v', 'Vestland Bygg AS', []), periodStart: '2026-09-30T22:00:00Z', periodEnd: '2026-10-31T23:00:00Z' },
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
    if (url.startsWith('/api/v1/reports?month=2026-10')) return Response.json({ items: monthRows, nextCursor: null });
    if (url.startsWith('/api/v1/reports?month=')) return Response.json({ items: [], nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

function view(role: 'Technician' | 'Reader' = 'Technician', entry = '/reports?week=2026-W42') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const staff = { entraUserId: 'worker', displayName: 'Kari Nordmann', roles: [role], csrfToken: 'synthetic',
    reportAutomation: { scheduledReportsEnabled: true, processingEnabled: true } } as unknown as CurrentStaff;
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><ToastProvider>
    <MemoryRouter initialEntries={[entry]}>
      <AuthProvider staff={staff}><Routes><Route path="reports" element={<WeeklyReportsPage />} /></Routes></AuthProvider>
    </MemoryRouter>
  </ToastProvider></QueryClientProvider></I18nProvider>);
}

it('lists every customer of the week with its state in words', async () => {
  view();
  expect(await screen.findByRole('button', { name: /Fjord Regnskap AS/ })).toBeTruthy();
  expect(screen.getByRole('heading', { level: 1, name: 'Reports' })).toBeTruthy();
  expect(screen.getByText(/^Week 42 · /)).toBeTruthy();
  const list = screen.getByRole('region', { name: 'Customers' });
  expect(within(list).getAllByRole('button').filter(button => button.classList.contains('rep-row')).map((button) => button.textContent)).toEqual([
    'Fjord Regnskap ASReady', 'Nordlys Tannklinikk ASWith reservations', 'Breheim Bygg ASFailed', 'Vestland Bygg ASMissing',
  ]);
  for (const label of ['Ready', 'With reservations', 'Failed', 'Missing']) {
    expect(within(list).getByRole('button', { name: `${label} · 1` })).toBeTruthy();
  }
  expect(screen.getByRole('link', { name: 'Previous week' }).getAttribute('href')).toBe('/reports?week=2026-W41');
  // No dictionary keys, ids, contract codes or empty values in what the reader sees.
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('shows the summary of the chosen report and says why a report has reservations', async () => {
  const user = userEvent.setup();
  view();
  const preview = await screen.findByRole('region', { name: 'Fjord Regnskap AS' });
  // A label may be a dotted word with its explanation; the figure is the label and its value.
  const figure = (label: string) => `${label}${within(preview).getByText(label).closest('div')?.querySelector('dd')?.textContent}`;
  expect(['critical open', 'verified fixed', 'coverage'].map(figure)).toEqual(['critical open1', 'verified fixed2', 'coverage19 of 20']);
  expect(within(preview).getByText('Download')).toBeTruthy();
  expect(within(preview).getByRole('link', { name: /HTML report/, hidden: true }).getAttribute('href'))
    .toBe('/api/v1/organizations/org-f/reports/r-f/download?format=html');
  expect(within(preview).getByRole('link', { name: /CSV table/, hidden: true }).getAttribute('href'))
    .toBe('/api/v1/organizations/org-f/reports/r-f/download?format=csv');
  expect(within(preview).getByRole('button', { name: /PDF/, hidden: true })).toBeTruthy();
  await user.click(screen.getByRole('button', { name: /Nordlys Tannklinikk AS/ }));
  const reserved = screen.getByRole('region', { name: 'Nordlys Tannklinikk AS' });
  // A report made before the counts existed keeps the share it was delivered with.
  expect(within(reserved).getByText('95.0%')).toBeTruthy();
  expect(within(reserved).getByText(/Unknown: 3 check points · Last collection: partial/)).toBeTruthy();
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

it('leads to the builder: a new version of a ready report, or the draft of a missing one', async () => {
  const user = userEvent.setup();
  view();
  const ready = await screen.findByRole('region', { name: 'Fjord Regnskap AS' });
  expect(within(ready).getByRole('link', { name: 'Create new version' }).getAttribute('href')).toBe('/organizations/org-f/reports/new?kind=weekly&period=2026-W42&replaces=r-f');
  expect(within(ready).queryByRole('link', { name: 'View draft' })).toBeNull();
  await user.click(screen.getByRole('button', { name: /Vestland Bygg AS/ }));
  const missing = screen.getByRole('region', { name: 'Vestland Bygg AS' });
  expect(within(missing).getByRole('link', { name: 'View draft' }).getAttribute('href')).toBe('/organizations/org-v/reports/new?kind=weekly&period=2026-W42');
  expect(within(missing).queryByRole('link', { name: 'Create new version' })).toBeNull();
});

it('says a customer added after the week was not a customer yet, with nothing to create', async () => {
  const late = row('org-l', 'Lysvik Regnskap AS', []);
  late.organization = { ...late.organization, createdAt: '2026-10-20T09:00:00Z' };
  vi.stubGlobal('fetch', vi.fn(async (url: string) => (url.startsWith('/api/v1/reports?week=2026-W42')
    ? Response.json({ items: [late], nextCursor: null }) : Response.json({ items: [], nextCursor: null }))));
  view();
  const preview = await screen.findByRole('region', { name: 'Lysvik Regnskap AS' });
  expect(within(preview).getByText('The customer was added after this week, so there is no report.')).toBeTruthy();
  expect(within(preview).queryByRole('link', { name: 'View draft' })).toBeNull();
  expect(within(preview).queryByRole('button')).toBeNull();
  expect(screen.getByText('Not a customer yet · 1')).toBeTruthy();
  expect(screen.queryByText(/Missing/)).toBeNull();
});

it('gives readers no way into the builder', async () => {
  view('Reader');
  const ready = await screen.findByRole('region', { name: 'Fjord Regnskap AS' });
  expect(within(ready).queryByRole('link', { name: 'Create new version' })).toBeNull();
});

it('opens a ready report in the portal first; download stays beside it', async () => {
  view();
  const open = await screen.findByRole('link', { name: 'View Weekly report, Fjord Regnskap AS' });
  expect(open.getAttribute('href')).toBe('/organizations/org-f/reports/r-f');
  expect(open.className).toContain('button-primary');
  expect(screen.getByRole('button', { name: /Download/ }).className).toContain('button-secondary');
});

it('shows the monthly reports of every customer when «Month» is chosen, and creates a missing one as monthly', async () => {
  view('Technician', '/reports?month=2026-10');
  expect(await screen.findByText('Monthly report · October 2026')).toBeTruthy();
  expect(screen.getByText('October 2026', { selector: '.page-sub' })).toBeTruthy();
  // The notice speaks of the monthly report here, not of Monday's weekly one.
  expect(screen.getByText(/^The monthly report is created automatically on the 1st/)).toBeTruthy();
  expect(screen.queryByText(/^The weekly report is created automatically/)).toBeNull();
  expect(screen.getByRole('button', { name: 'Month' }).getAttribute('aria-pressed')).toBe('true');
  expect(screen.getByRole('button', { name: 'Week' }).getAttribute('aria-pressed')).toBe('false');
  expect(screen.getByRole('link', { name: 'View Monthly report, Fjord Regnskap AS' }).getAttribute('href')).toBe('/organizations/org-f/reports/m-f');
  expect(screen.getByRole('link', { name: 'Previous month' }).getAttribute('href')).toBe('/reports?month=2026-09');
  expect(screen.getByRole('link', { name: 'Next month' }).getAttribute('href')).toBe('/reports?month=2026-11');
  await userEvent.click(screen.getByRole('button', { name: /Vestland Bygg AS/ }));
  expect(screen.getByText('No report for this month yet.')).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Create report' }));
  expect(posts).toEqual([{ url: '/api/v1/organizations/org-v/reports', body: { kind: 'monthly', periodStart: '2026-09-30T22:00:00Z', periodEnd: '2026-10-31T23:00:00Z', format: 'html' } }]);
});

it('keeps the selected customer and week when filtering reports and returning from a month', async () => {
  const user = userEvent.setup();
  view();
  const search = screen.getByRole('searchbox', { name: 'Search for a customer' });
  await screen.findByRole('button', { name: /Fjord Regnskap AS/ });
  await user.type(search, 'vEst');
  expect(screen.queryByRole('button', { name: /Fjord Regnskap AS/ })).toBeNull();
  await user.click(screen.getByRole('button', { name: /Vestland Bygg AS/ }));
  await user.clear(search);
  expect(screen.getByRole('region', { name: 'Vestland Bygg AS' })).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'Month' }));
  expect(screen.getByRole('link', { name: 'Previous month' }).getAttribute('href')).toContain('&customer=org-v');
  await user.click(screen.getByRole('button', { name: 'Week' }));
  expect(await screen.findByText(/^Week 42 · /)).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Previous week' }).getAttribute('href')).toBe('/reports?week=2026-W41&customer=org-v');
  expect(await screen.findByRole('region', { name: 'Vestland Bygg AS' })).toBeTruthy();
});

it('switches between a week and a month in the address', async () => {
  view();
  await screen.findByRole('button', { name: /Fjord Regnskap AS/ });
  expect(screen.getByRole('button', { name: 'Week' }).getAttribute('aria-pressed')).toBe('true');
  await userEvent.click(screen.getByRole('button', { name: 'Month' }));
  // The last finished month of today, named as a month: «November 2026».
  expect(await screen.findByText(/^[A-Z][a-z]+ \d{4}$/, { selector: '.page-sub' })).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Month' }).getAttribute('aria-pressed')).toBe('true');
  expect(screen.getByRole('link', { name: 'Previous month' })).toBeTruthy();
});
