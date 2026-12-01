import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Finding, OrganizationOverview, TenantConnection } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { OverviewTab } from './Overview';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const at = '2026-11-02T03:05:00Z';
const tenantId = '7d1e2c4a-0b6f-4c1d-9a3e-5f2b8c9d0e1f';
const connection: TenantConnection = { status: 'active', entraTenantId: tenantId, tenantDisplayName: 'Example AS',
  primaryDomain: 'example.test', connectedAt: at, lastCollectedAt: at, lastCollectionState: 'completed',
  entraP1: true, capabilities: [], pendingTenantId: null, pendingExpiresAt: null };
const overview: OrganizationOverview = {
  organization: { id: 'org-1', name: 'Example AS', timezone: 'Europe/Oslo', reportLanguage: 'en', status: 'active', deletionDueAt: null, createdAt: at },
  m365Status: 'active', lastCollectedAt: at, openCritical: 1, openWarning: 0, activeDevices: 0, coverageAt: 1, freshPairs: 12, requiredPairs: 12, freshDevices: 0,
  lastDeviceDataAt: null, devicePlatforms: [],
};
// A tenant-wide Microsoft 365 finding: its subject has no stored name, only the tenant id as key.
const finding = {
  id: 'f-1', organizationId: 'org-1', checkId: 'M365-003', title: 'MFA is not required for everyone', severity: 'critical',
  technicalState: 'open', workflowState: 'new', freshness: 'fresh', subject: { type: 'tenant', key: tenantId, displayName: null },
  openedAt: at, dueAt: null,
} as unknown as Finding;

it('names a tenant-wide finding «Whole tenant» and never shows the tenant id', async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(['organizations'], [overview]);
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.includes('/collection-runs')) return Response.json({ items: [], nextCursor: null });
    if (url.includes('/m365-connection')) return Response.json(connection);
    if (url.includes('/findings')) return Response.json({ items: [finding], nextCursor: null });
    if (['/devices', '/policy-revisions', '/reports'].some((part) => url.includes(part))) return Response.json({ items: [], nextCursor: null });
    if (url.startsWith('/api/v1/organizations?')) return Response.json({ items: [overview], nextCursor: null });
    throw new Error(`Unexpected test request ${url}`);
  }));
  const staff = { entraUserId: 'tech', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff;
  render(<QueryClientProvider client={client}><I18nProvider initial="en"><MemoryRouter initialEntries={['/organizations/org-1']}>
    <AuthProvider staff={staff}><Routes><Route path="/organizations/:organizationId" element={<OverviewTab />} /></Routes></AuthProvider>
  </MemoryRouter></I18nProvider></QueryClientProvider>);
  const title = await screen.findByRole('button', { name: /MFA is not required for everyone/ });
  const item = title.closest('li')!;
  expect(within(item).getByText(/^Whole tenant/)).toBeTruthy();
  // The connection card may name the tenant id under its own label; the list of what matters most never does.
  expect(item.textContent).not.toContain(tenantId);
  // The figures of the summary explain their words.
  expect(screen.getByRole('button', { name: 'Coverage' }).getAttribute('popovertarget')).toBeTruthy();
});
