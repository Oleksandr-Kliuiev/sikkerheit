import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { DashboardPage } from './Dashboard';

const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
const organization = (id: string, name: string, patch: object) => ({
  organization: { id, name, timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', deletionDueAt: null, createdAt: hoursAgo(900) },
  m365Status: 'active', lastCollectedAt: hoursAgo(5), openCritical: 0, openWarning: 0, activeDevices: 12, coverageAt: 1, ...patch,
});
const critical = {
  id: 'f-1', organizationId: 'org-a', checkId: 'M365-002', title: 'Two admins without MFA', severity: 'critical',
  technicalState: 'open', workflowState: 'new', freshness: 'fresh', openedAt: hoursAgo(6), dueAt: null, assigneeId: null,
  subject: { type: 'user', key: 'u', displayName: 'Anders', deviceId: null },
};

beforeEach(() => {
  document.documentElement.dataset.motion = 'reduced';
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.startsWith('/api/v1/organizations?')) {
      return Response.json({ items: [
        organization('org-a', 'Fjord AS', { openCritical: 1, openWarning: 2 }),
        organization('org-b', 'Breheim Bygg', { m365Status: 'disconnected', lastCollectedAt: hoursAgo(80) }),
        organization('org-c', 'Lysvik Regnskap', {}),
      ], nextCursor: null });
    }
    if (url.includes('severity=critical')) return Response.json({ items: [critical], nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

function view(role: 'Technician' | 'Reader') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter>
    <AuthProvider staff={{ entraUserId: 'worker', displayName: 'Kari Nordmann', roles: [role], csrfToken: 'synthetic' } as CurrentStaff}>
      <DashboardPage />
    </AuthProvider>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
}

it('puts the work that needs a person first and never calls missing data «in order»', async () => {
  view('Technician');
  expect(await screen.findByRole('link', { name: /^Critical findings: 1\. New in the last day: 1/ })).toBeTruthy();
  expect(screen.getByRole('link', { name: /^Warnings: 2/ })).toBeTruthy();
  expect(screen.getByRole('link', { name: /^My findings: 0/ })).toBeTruthy();
  const attention = screen.getByRole('region', { name: 'Needs attention' });
  expect(within(attention).getByText('Two admins without MFA')).toBeTruthy();
  expect(within(attention).getByText('Microsoft 365 access is broken')).toBeTruthy();
  expect(screen.getByText(/customers without fresh Microsoft 365 data: 1 of 3/)).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Fjord AS: Critical' })).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Breheim Bygg: No fresh data' })).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Lysvik Regnskap: In order' })).toBeTruthy();
});

it('shows readers the customer count instead of a personal queue', async () => {
  view('Reader');
  expect(await screen.findByRole('link', { name: /^Customers: 3/ })).toBeTruthy();
  expect(screen.queryByRole('link', { name: /^My findings/ })).toBeNull();
});
