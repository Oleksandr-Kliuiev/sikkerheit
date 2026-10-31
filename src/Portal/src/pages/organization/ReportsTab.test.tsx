import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Organization, Report } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { ReportsTab } from './ReportsTab';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function view(role: 'Reader' | 'Technician' = 'Technician') {
  const org: Organization = { id: 'org-1', name: 'Example AS', status: 'active', timezone: 'Europe/Oslo',
    reportLanguage: 'en', deletionDueAt: null, createdAt: '2026-01-01T00:00:00Z' };
  const monthly: Report = { id: 'monthly', kind: 'monthly', periodStart: '2026-08-31T22:00:00Z', periodEnd: '2026-09-30T22:00:00Z',
    timezone: org.timezone, language: 'en', state: 'ready', format: 'html', summary: null, failureCode: null };
  const weekly: Report = { ...monthly, id: 'weekly', kind: 'weekly', periodStart: '2026-09-06T22:00:00Z', periodEnd: '2026-09-13T22:00:00Z' };
  const posts: Record<string, unknown>[] = [];
  vi.stubGlobal('fetch', vi.fn(async (_url: string, init?: RequestInit) => {
    if (init?.method === 'POST') {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      posts.push(body);
      return Response.json({ ...monthly, state: 'queued', ...body }, { status: 202 });
    }
    return Response.json({ items: [monthly, weekly], nextCursor: null });
  }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const staff = { entraUserId: 'tech', roles: [role], csrfToken: 'synthetic', reportAutomation: {
    processingEnabled: true, scheduledReportsEnabled: true } } as CurrentStaff;
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter initialEntries={['/organizations/org-1/reports']}>
    <AuthProvider staff={staff}><Routes><Route path="/organizations/:organizationId" element={<Outlet context={org} />}>
      <Route path="reports" element={<ReportsTab />} />
    </Route></Routes></AuthProvider>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
  return posts;
}

it('creates a completed month explicitly and keeps monthly automation manual', async () => {
  const posts = view();
  await userEvent.selectOptions(screen.getByLabelText('Report type'), 'monthly');
  expect(screen.getByText('Monthly reports are requested manually by a technician.')).toBeTruthy();
  expect(screen.getByLabelText('Month')).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Create report' }));
  expect(posts).toHaveLength(1);
  expect(posts[0]!.kind).toBe('monthly');
  expect(String(posts[0]!.periodStart)).not.toBe(String(posts[0]!.periodEnd));
  expect(await screen.findByText(/The report for .* is queued/)).toBeTruthy();
});

it('shows both report kinds to a reader without generation controls', async () => {
  view('Reader');
  expect(await screen.findByText('September 2026')).toBeTruthy();
  expect(screen.getByText('Monthly report')).toBeTruthy();
  expect(screen.getByText('Weekly report')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Create report' })).toBeNull();
  expect(screen.queryByLabelText('Report type')).toBeNull();
});
