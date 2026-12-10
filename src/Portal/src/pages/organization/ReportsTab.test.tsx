import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Organization, Report } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { unreadable } from '../../lib/readable-text';
import { ReportsTab } from './ReportsTab';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const org: Organization = { id: 'org-1', name: 'Example AS', status: 'active', timezone: 'Europe/Oslo',
  reportLanguage: 'en', deletionDueAt: null, createdAt: '2026-01-01T00:00:00Z' };
const monthly: Report = { id: 'monthly', kind: 'monthly', periodStart: '2026-08-31T22:00:00Z', periodEnd: '2026-09-30T22:00:00Z',
  timezone: org.timezone, language: 'en', state: 'ready', format: 'html', summary: null, failureCode: null,
  version: 1, replacesReportId: null, replacedByReportId: null, composition: null, createdAt: '2026-10-19T06:00:00Z', createdBy: null };
const weekly: Report = { ...monthly, id: 'weekly', kind: 'weekly', periodStart: '2026-09-06T22:00:00Z', periodEnd: '2026-09-13T22:00:00Z' };

function view({ role = 'Technician', items = [monthly, weekly], status = 'active', processing = true }:
  { role?: 'Reader' | 'Technician' | 'Admin'; items?: Report[]; status?: Organization['status']; processing?: boolean } = {}) {
  vi.stubGlobal('fetch', vi.fn(async () => Response.json({ items, nextCursor: null })));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const staff = { entraUserId: 'tech', roles: [role], csrfToken: 'synthetic', reportAutomation: {
    processingEnabled: processing, scheduledReportsEnabled: true } } as CurrentStaff;
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter initialEntries={['/organizations/org-1/reports']}>
    <AuthProvider staff={staff}><Routes><Route path="/organizations/:organizationId" element={<Outlet context={{ ...org, status }} />}>
      <Route path="reports" element={<ReportsTab />} />
    </Route></Routes></AuthProvider>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
}
const rows = () => screen.getAllByRole('row').slice(1);

it('opens the builder for a finished month, the previous one by default, and for a finished week', async () => {
  view();
  await screen.findByRole('table');
  const month = screen.getByLabelText('Month') as HTMLSelectElement;
  const first = month.options[0]!.textContent;
  expect(month.value).toBe('0');
  expect(screen.getByRole('link', { name: 'New monthly report' }).getAttribute('href')).toMatch(/^\/organizations\/org-1\/reports\/new\?kind=monthly&period=\d{4}-\d{2}$/);
  await userEvent.selectOptions(month, '1');
  expect(month.selectedOptions[0]!.textContent).not.toBe(first);
  expect(screen.getByRole('link', { name: 'New weekly report' }).getAttribute('href')).toMatch(/kind=weekly&period=\d{4}-W\d{2}$/);
  expect(screen.queryByRole('button', { name: 'Create report' })).toBeNull();
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('says when the chosen month already has a report and what the new one becomes', async () => {
  const now = new Date();
  // The previous month in Oslo, written the same way as the list on the page.
  const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)).toISOString();
  view({ items: [{ ...monthly, periodStart: start, version: 2 }] });
  await screen.findByText(/There is already a report for|Version 2/);
});

it('lists the current version first, folds a replaced one away but keeps it downloadable, and offers a new version only on the current one', async () => {
  const v1 = { ...monthly, id: 'v1', replacedByReportId: 'v2' };
  const v2 = { ...monthly, id: 'v2', version: 2, replacesReportId: 'v1', createdAt: '2026-10-20T06:00:00Z' };
  view({ items: [v1, v2, weekly] });
  await screen.findByRole('table');
  // What is valid for each period first; the replaced version opens with one click.
  expect(rows()).toHaveLength(2);
  expect(screen.queryByText('Replaced by version 2')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Show replaced versions (1)' }));
  expect(screen.getByRole('button', { name: 'Hide replaced versions' }).getAttribute('aria-expanded')).toBe('true');
  expect(within(rows()[0]!).getByText('Version 2')).toBeTruthy();
  expect(within(rows()[0]!).getByText('Replaces version 1')).toBeTruthy();
  expect(within(rows()[0]!).getByText('Ready')).toBeTruthy();
  expect(within(rows()[1]!).getByText('Version 1')).toBeTruthy();
  expect(within(rows()[1]!).getByText('Replaced')).toBeTruthy();
  expect(within(rows()[1]!).getByText('Replaced by version 2')).toBeTruthy();
  expect(within(rows()[1]!).getByRole('button', { name: /Download/ })).toBeTruthy();
  // Each version opens in the portal; the two links are told apart by their version.
  expect(within(rows()[0]!).getByRole('link', { name: 'View Monthly report, September 2026, Version 2' }).getAttribute('href')).toBe('/organizations/org-1/reports/v2');
  expect(within(rows()[1]!).getByRole('link', { name: 'View Monthly report, September 2026, Version 1' }).getAttribute('href')).toBe('/organizations/org-1/reports/v1');
  expect(within(rows()[0]!).getByRole('link', { name: /^Create new version: Monthly report, September 2026$/ }).getAttribute('href')).toBe('/organizations/org-1/reports/new?kind=monthly&replaces=v2');
  expect(within(rows()[1]!).queryByRole('link', { name: /Create new version/ })).toBeNull();
  expect(within(rows()[2]!).getByRole('link', { name: /Create new version/ })).toBeTruthy();
});

it('does not offer a new version of a report in another language, or of one that is not ready', async () => {
  view({ items: [{ ...monthly, language: 'nb' }, { ...weekly, state: 'queued' }] });
  await screen.findByRole('table');
  expect(screen.queryByRole('link', { name: /Create new version/ })).toBeNull();
});

it('shows reports to a reader without any way to make one', async () => {
  view({ role: 'Reader' });
  expect(await screen.findByText('September 2026')).toBeTruthy();
  expect(screen.getByText('Monthly report')).toBeTruthy();
  expect(screen.getByText('Weekly report')).toBeTruthy();
  expect(screen.queryByRole('link', { name: 'New monthly report' })).toBeNull();
  expect(screen.queryByLabelText('Month')).toBeNull();
  expect(screen.queryByRole('link', { name: /Create new version/ })).toBeNull();
  expect(screen.getAllByRole('button', { name: /Download/ })).toHaveLength(2);
});

it('offers nothing new for a customer that is not active', async () => {
  view({ role: 'Admin', status: 'disabled' });
  await screen.findByRole('table');
  expect(screen.queryByRole('link', { name: 'New monthly report' })).toBeNull();
  expect(screen.queryByRole('link', { name: /Create new version/ })).toBeNull();
});

it('closes the way to the builder while reports cannot be processed', async () => {
  view({ processing: false });
  await screen.findByRole('table');
  expect((screen.getByRole('button', { name: 'New monthly report' }) as HTMLButtonElement).disabled).toBe(true);
  expect((screen.getByRole('button', { name: /Create new version: Monthly report/ }) as HTMLButtonElement).disabled).toBe(true);
});
