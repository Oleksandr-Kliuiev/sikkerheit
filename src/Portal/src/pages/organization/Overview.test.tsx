import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import type { CollectionRun, CurrentStaff, OrganizationOverview, TenantConnection } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { OverviewTab } from './Overview';
import { unreadable } from '../../lib/readable-text';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const oldAt = '2026-10-25T01:18:00Z';
const newAt = '2026-10-25T10:56:46Z';
const connection: TenantConnection = { status: 'active', entraTenantId: 'tenant', tenantDisplayName: 'Example AS',
  primaryDomain: 'example.test', connectedAt: oldAt, lastCollectedAt: oldAt, lastCollectionState: 'completed',
  entraP1: true, capabilities: [], pendingTenantId: null, pendingExpiresAt: null };
const queued: CollectionRun = { id: 'run-1', trigger: 'manual', state: 'queued', queuedAt: newAt,
  startedAt: null, completedAt: null, failureCode: null, capabilities: [], progress: null };

const overview: OrganizationOverview = {
  organization: { id: 'org-1', name: 'Example AS', timezone: 'Europe/Oslo', reportLanguage: 'en', status: 'active', deletionDueAt: null, createdAt: oldAt },
  m365Status: 'active', lastCollectedAt: oldAt, openCritical: 0, openWarning: 0, activeDevices: 0, coverageAt: 1, freshPairs: 12, requiredPairs: 12, freshDevices: 0,
  lastDeviceDataAt: null, devicePlatforms: [],
};

function setup(initial: CollectionRun[] = [], finishOnFirstRead = false, answers: Record<string, unknown> = {}, start: TenantConnection = connection) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  client.setQueryData(['organizations'], [overview]);
  client.setQueryData(['connection', 'other'], connection);
  const invalidate = vi.spyOn(client, 'invalidateQueries');
  let currentConnection = start;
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
    const answer = Object.entries(answers).find(([part]) => url.includes(part));
    if (answer) return Response.json(answer[1]);
    // The other cards of the overview: no PCs, no open findings, no reports yet.
    if (['/devices', '/policy-revisions', '/findings', '/reports', '/assessments'].some((part) => url.includes(part))) return Response.json({ items: [], nextCursor: null });
    if (url.startsWith('/api/v1/organizations?')) return Response.json({ items: [overview], nextCursor: null });
    throw new Error('Unexpected test request');
  }));
  const staff = { entraUserId: 'tech', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff;
  render(<QueryClientProvider client={client}><I18nProvider initial="en"><MemoryRouter initialEntries={['/organizations/org-1']}>
    <AuthProvider staff={staff}><Routes><Route path="/organizations/:organizationId" element={<OverviewTab />} /></Routes></AuthProvider>
  </MemoryRouter></I18nProvider></QueryClientProvider>);
  // The overview is read by the customer header (an active query): it is refetched at once, so the request is what counts.
  const invalidated = (key: unknown[]) => invalidate.mock.calls.some(([filters]) => JSON.stringify(filters?.queryKey) === JSON.stringify(key));
  return { client, reads: () => reads, finish, invalidated };
}

it.each(['completed', 'partial', 'failed'] as const)('refreshes connection and overview and clears the queued notice on %s', async (state) => {
  const test = setup();
  await userEvent.click(await screen.findByRole('button', { name: 'Request a new collection' }));
  expect(await screen.findByText('Collection is queued.')).toBeTruthy();
  test.finish(state);
  await test.client.refetchQueries({ queryKey: ['runs', 'org-1'] });
  await waitFor(() => expect(screen.queryByText('Collection is queued.')).toBeNull());
  const lastCollection = screen.getByText('Last collection').nextElementSibling?.textContent;
  expect(lastCollection).toContain('11:56');
  expect(lastCollection).toContain(state.charAt(0).toUpperCase() + state.slice(1));
  expect(test.invalidated(['organizations'])).toBe(true);
  expect(test.client.getQueryState(['connection', 'other'])?.isInvalidated).toBe(false);
  const reads = test.reads();
  await test.client.refetchQueries({ queryKey: ['runs', 'org-1'] });
  expect(test.reads()).toBe(reads);
});

it('says which areas a partial collection did not read, and nothing about the areas a licence leaves out', async () => {
  const partial = { ...connection, lastCollectionState: 'partial', capabilities: [
    { module: 'users', status: 'available' }, { module: 'sign_in_activity', status: 'permission_missing' },
    { module: 'intune_devices', status: 'license_missing' }, { module: 'roles', status: 'temporary_error' },
  ] } as TenantConnection;
  setup([], false, {}, partial);
  expect(await screen.findByText(/^Partial means these areas were not read in full: Sign-in activity \(permission missing\), Administrator roles \(temporary error\)\./)).toBeTruthy();
});

it('refreshes an automatically polled running collection without a manual request', async () => {
  const test = setup([{ ...queued, state: 'running', startedAt: newAt }]);
  await screen.findByText('Running');
  test.finish('completed');
  await waitFor(() => expect(test.client.getQueryData<TenantConnection>(['connection', 'org-1'])?.lastCollectedAt).toBe(newAt),
    { timeout: 3500 });
  expect(screen.queryByText('Collection is queued.')).toBeNull();
  // Coverage is the count behind the share, the same as the report line.
  expect(screen.getByText('12 of 12 check points have a fresh answer')).toBeTruthy();
  // No dictionary keys, ids, contract codes or empty values in what the reader sees.
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('refreshes a collection that finishes before the first list response after enqueue', async () => {
  const test = setup([], true);
  await userEvent.click(await screen.findByRole('button', { name: 'Request a new collection' }));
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

it('says in words where the answers of the customer come from', async () => {
  const assessment = (checkId: string, evidence: unknown) => ({ items: [{ checkId, evidence }], nextCursor: null });
  setup([], false, {
    'checkId=SYS-004': assessment('SYS-004', { unmatchedAgentCount: 1, devices: [{ agent: 'present' }, { agent: 'stale' }, { agent: 'unmapped' }] }),
    'checkId=SYS-009': assessment('SYS-009', { domains: [{ name: 'example.test', spf: 'pass', dkim: 'pass', dmarc: 'fail' }] }),
    'checkId=SYS-005': { items: [], nextCursor: null },
    '/policy-revisions': { items: [{ configuration: { checks: { 'SYS-004': { parameters: { ateraCustomerId: '50' } } } } }], nextCursor: null },
  });
  const card = (await screen.findByRole('heading', { name: 'What we keep an eye on' })).closest('section')!;
  await waitFor(() => expect(card.textContent).toContain('2 of 3'));
  expect(card.textContent).toContain('1 missing');
  expect(card.textContent).toContain('example.test');
  expect(card.textContent).toContain('Should be fixed');
  expect(card.textContent).toContain('50');
  expect(unreadable(card.textContent ?? '')).toEqual([]);
});

it('links to the current weekly and monthly reports and separates them from a pending replacement', async () => {
  const week = { id: 'old', kind: 'weekly', version: 1, state: 'ready', language: 'en', timezone: 'Europe/Oslo',
    periodStart: '2026-10-18T22:00:00Z', periodEnd: '2026-10-25T23:00:00Z', createdAt: '2026-10-26T08:00:00Z',
    replacedByReportId: 'current', summary: null };
  const current = { ...week, id: 'current', version: 2, replacedByReportId: null,
    summary: { openCritical: 1, openWarning: 4, unavailable: 0, requiredPairs: 20, freshPairs: 0 } };
  const queued = { ...current, id: 'pending', version: 3, state: 'queued', summary: null, createdAt: '2026-10-26T10:00:00Z' };
  const month = { ...current, kind: 'monthly', id: 'month', periodStart: '2026-08-31T22:00:00Z', periodEnd: '2026-09-30T22:00:00Z' };
  setup([], false, { '/reports': { items: [week, current, month, queued], nextCursor: null } });
  const link = await screen.findByRole('link', { name: /^View Weekly report, 19\sOct\s2026\s– 25\sOct\s2026$/ });
  expect(link.getAttribute('href')).toBe('/organizations/org-1/reports/current');
  expect(screen.getByRole('link', { name: 'View Monthly report, September 2026' }).getAttribute('href')).toBe('/organizations/org-1/reports/month');
  expect(screen.getByText('Queued')).toBeTruthy();
  expect(screen.getAllByText(/No recent results/).every(line => line.closest('details')?.open)).toBe(true);
});
