import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import { usePolicyRevisions, useReports } from '../../api/hooks';
import type { CurrentStaff, PolicyConfiguration } from '../../api/types';
import { M365AssessmentNotice } from '../../components/M365AssessmentNotice';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { ReportsTab } from './ReportsTab';

vi.mock('../../api/hooks', () => ({ useReports: vi.fn(), usePolicyRevisions: vi.fn(), org: () => '/api/v1/organizations/test' }));
vi.mock('./OrganizationLayout', () => ({ useOrganizationId: () => 'test' }));
afterEach(() => { cleanup(); vi.resetAllMocks(); });

function reportView(processing: boolean, scheduled: boolean, role: 'Admin' | 'Technician' | 'Reader' = 'Admin', unknown = false) {
  vi.mocked(useReports).mockReturnValue({ data: { items: [], nextCursor: null }, isPending: false } as unknown as ReturnType<typeof useReports>);
  const staff = { roles: [role], csrfToken: 'test', reportAutomation: unknown ? undefined
    : { processingEnabled: processing, scheduledReportsEnabled: scheduled } } as CurrentStaff;
  const client = new QueryClient();
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><AuthProvider staff={staff}>
    <MemoryRouter><Routes><Route element={<Outlet context={{ timezone: 'Europe/Oslo', status: 'active' }} />}>
      <Route index element={<ReportsTab />} />
    </Route></Routes></MemoryRouter>
  </AuthProvider></QueryClientProvider></I18nProvider>);
}

it('shows both disabled automation and paused processing, without allowing requests into a stopped worker', () => {
  reportView(false, false);
  expect(screen.getByText(/Automatic reporting is off/)).toBeTruthy();
  expect(screen.getByText(/Report processing is also paused/)).toBeTruthy();
  expect((screen.getByRole('button', { name: 'New monthly report' }) as HTMLButtonElement).disabled).toBe(true);
  expect((screen.getByRole('button', { name: 'New weekly report' }) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.queryByText(/The weekly report is created automatically/)).toBeNull();
});

it('allows a technician to request a manual report when processing is enabled and schedule is disabled', () => {
  reportView(true, false, 'Technician');
  expect(screen.getByText(/Automatic reporting is off/)).toBeTruthy();
  expect(screen.getByRole('link', { name: 'New monthly report' }).getAttribute('href')).toContain('kind=monthly');
  expect(screen.getByRole('link', { name: 'New weekly report' }).getAttribute('href')).toContain('kind=weekly');
});

it('shows the actual scheduled mode only when the server reports it', () => {
  reportView(true, true);
  expect(screen.getByText(/The weekly report is created automatically/)).toBeTruthy();
  expect(screen.queryByText(/Report processing is also paused/)).toBeNull();
});

it('keeps report creation hidden from a reader', () => {
  reportView(true, true, 'Reader');
  expect(screen.queryByRole('link', { name: 'New monthly report' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'New monthly report' })).toBeNull();
});

it('does not promise automation or allow creation if an older service returns no status', () => {
  reportView(false, false, 'Admin', true);
  expect(screen.getByText(/Automatic reporting status is unavailable/)).toBeTruthy();
  expect((screen.getByRole('button', { name: 'New monthly report' }) as HTMLButtonElement).disabled).toBe(true);
});

function modeView(modes: string[], active: string[] = ['M365-001', 'M365-002']) {
  const configuration = { activeCheckIds: active, checks: Object.fromEntries(modes.map((mode, i) =>
    [`M365-00${i + 1}`, { assessmentMode: mode }])) } as PolicyConfiguration;
  vi.mocked(usePolicyRevisions).mockReturnValue({ data: { items: [{ version: 2, configuration }], nextCursor: null } as
    ReturnType<typeof usePolicyRevisions>['data'] } as ReturnType<typeof usePolicyRevisions>);
  render(<I18nProvider initial="en"><M365AssessmentNotice organizationId="test" /></I18nProvider>);
}

it('explains zero findings when every active M365 check is informational', () => {
  modeView(['informational', 'informational']);
  expect(screen.getByText('Microsoft 365 assessment is disabled')).toBeTruthy();
  expect(screen.getByText(/Zero issues does not mean security has passed/)).toBeTruthy();
});

it('does not call a mixed policy disabled', () => {
  modeView(['assessed', 'informational']);
  expect(screen.queryByText('Microsoft 365 assessment is disabled')).toBeNull();
});

it('ignores inactive assessed checks and handles a policy with no active M365 checks', () => {
  modeView(['informational', 'assessed'], ['M365-001']);
  expect(screen.getByText('Microsoft 365 assessment is disabled')).toBeTruthy();
  cleanup();
  modeView(['informational'], []);
  expect(screen.queryByText('Microsoft 365 assessment is disabled')).toBeNull();
});
