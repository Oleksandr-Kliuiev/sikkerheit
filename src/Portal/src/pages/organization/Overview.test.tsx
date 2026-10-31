import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import type { CollectionRun, CurrentStaff, TenantConnection } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { OverviewTab } from './Overview';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const oldAt = '2026-10-25T01:18:00Z';
const newAt = '2026-10-25T10:56:46Z';
const connection: TenantConnection = { status: 'active', entraTenantId: 'tenant', tenantDisplayName: 'Example AS',
  primaryDomain: 'example.test', connectedAt: oldAt, lastCollectedAt: oldAt, lastCollectionState: 'completed',
  entraP1: true, capabilities: [], pendingTenantId: null, pendingExpiresAt: null };
const queued: CollectionRun = { id: 'run-1', trigger: 'manual', state: 'queued', queuedAt: newAt,
  startedAt: null, completedAt: null, failureCode: null, capabilities: [], progress: null };

function setup(initial: CollectionRun[] = [], finishOnFirstRead = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  client.setQueryData(['organizations'], ['cached overview']);
  client.setQueryData(['connection', 'other'], connection);
  let currentConnection = connection;
  let runs = initial;
  let reads = 0;
  function finish(state: 'completed' | 'partial' | 'failed') {
    runs = [{ ...queued, state, startedAt: newAt, completedAt: newAt }];
    currentConnection = { ...connection, lastCollectedAt: newAt, lastCollectionState: state };
  }
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') { runs = [queued]; return Response.json(queued, { status: 202 }); }
    if (url.includes('/collection-runs')) {
      if (finishOnFirstRead && runs[0]?.state === 'queued') finish('completed');
      return Response.json({ items: runs, nextCursor: null });
    }
    if (url.includes('/m365-connection')) { reads++; return Response.json(currentConnection); }
    throw new Error('Unexpected test request');
  }));
  const staff = { entraUserId: 'tech', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff;
  render(<QueryClientProvider client={client}><I18nProvider initial="en"><MemoryRouter initialEntries={['/organizations/org-1']}>
    <AuthProvider staff={staff}><Routes><Route path="/organizations/:organizationId" element={<OverviewTab />} /></Routes></AuthProvider>
  </MemoryRouter></I18nProvider></QueryClientProvider>);
  return { client, reads: () => reads, finish };
}

it.each(['completed', 'partial', 'failed'] as const)('refreshes connection and overview and clears the queued notice on %s', async (state) => {
  const test = setup();
  await userEvent.click(await screen.findByRole('button', { name: 'Collect now' }));
  expect(await screen.findByText('Collection is queued.')).toBeTruthy();
  test.finish(state);
  await test.client.refetchQueries({ queryKey: ['runs', 'org-1'] });
  await waitFor(() => expect(screen.queryByText('Collection is queued.')).toBeNull());
  const lastCollection = screen.getByText('Last collection').nextElementSibling?.textContent;
  expect(lastCollection).toContain('11:56');
  expect(lastCollection).toContain(state.charAt(0).toUpperCase() + state.slice(1));
  expect(test.client.getQueryState(['organizations'])?.isInvalidated).toBe(true);
  expect(test.client.getQueryState(['connection', 'other'])?.isInvalidated).toBe(false);
  const reads = test.reads();
  await test.client.refetchQueries({ queryKey: ['runs', 'org-1'] });
  expect(test.reads()).toBe(reads);
});

it('refreshes an automatically polled running collection without a manual request', async () => {
  const test = setup([{ ...queued, state: 'running', startedAt: newAt }]);
  await screen.findByText('Running');
  test.finish('completed');
  await waitFor(() => expect(test.client.getQueryData<TenantConnection>(['connection', 'org-1'])?.lastCollectedAt).toBe(newAt),
    { timeout: 3500 });
  expect(screen.queryByText('Collection is queued.')).toBeNull();
});

it('refreshes a collection that finishes before the first list response after enqueue', async () => {
  const test = setup([], true);
  await userEvent.click(await screen.findByRole('button', { name: 'Collect now' }));
  await waitFor(() => expect(test.client.getQueryData<TenantConnection>(['connection', 'org-1'])?.lastCollectedAt).toBe(newAt));
  expect(screen.queryByText('Collection is queued.')).toBeNull();
});

it('refreshes a newly observed terminal collection even if its running state was not observed', async () => {
  const test = setup();
  await screen.findByText('No collections yet.');
  test.finish('completed');
  await test.client.refetchQueries({ queryKey: ['runs', 'org-1'] });
  await waitFor(() => expect(test.client.getQueryData<TenantConnection>(['connection', 'org-1'])?.lastCollectedAt).toBe(newAt));
});
