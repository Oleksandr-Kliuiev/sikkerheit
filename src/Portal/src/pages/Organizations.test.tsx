import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, OrganizationOverview } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { OrganizationsPage } from './Organizations';
import { unreadable } from '../lib/readable-text';

function customer(id: string, name: string, status: 'active' | 'disabled' | 'deletion_scheduled'): OrganizationOverview {
  return {
    organization: { id, name, status, timezone: 'Europe/Oslo', reportLanguage: 'nb', deletionDueAt: null,
      createdAt: '2026-01-01T00:00:00Z' },
    m365Status: status === 'active' ? 'active' : 'not_connected',
    lastCollectedAt: status === 'active' ? new Date().toISOString() : null,
    openCritical: status === 'active' ? 0 : 9, openWarning: 0, activeDevices: 0, coverageAt: null, freshPairs: 0, requiredPairs: 0,
    freshDevices: 0, lastDeviceDataAt: null, devicePlatforms: [],
  } as OrganizationOverview;
}

let items: OrganizationOverview[];
beforeEach(() => {
  items = [customer('lab', 'Archived lab', 'disabled'), customer('active', 'ZZ Active customer', 'active'),
    customer('retired', 'Retired customer', 'deletion_scheduled')];
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.startsWith('/api/v1/organizations?')) return Response.json({ items, nextCursor: null });
    throw new Error('Unexpected request: ' + url);
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function CurrentUrl() {
  const location = useLocation();
  return <output aria-label="Current URL">{location.pathname}{location.search}</output>;
}

function view(url = '/organizations') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const staff = { entraUserId: 'worker', displayName: 'Technician', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff;
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter initialEntries={[url]}>
    <AuthProvider staff={staff}><OrganizationsPage /><CurrentUrl /></AuthProvider>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
}

it('keeps inactive customers out of monitoring counters and the default list', async () => {
  view();
  expect(await screen.findByRole('link', { name: /^ZZ Active customer/ })).toBeTruthy();
  expect(screen.queryByRole('link', { name: /^Archived lab/ })).toBeNull();
  expect(screen.queryByRole('link', { name: /^Retired customer/ })).toBeNull();
  expect(screen.getByRole('button', { name: /^No fresh data\s*0$/ })).toBeTruthy();
  expect(screen.getByRole('button', { name: /^Critical\s*0$/ })).toBeTruthy();
  expect(screen.getByText(/^Customers · 1 · Critical checks · (0|—)$/)).toBeTruthy();
  expect((screen.getByRole('checkbox', { name: 'Show inactive customers (2)' }) as HTMLInputElement).checked).toBe(false);
  // A customer without required check points says so instead of «0 %».
  expect(screen.getByText('No check points with data yet')).toBeTruthy();
  // No dictionary keys, ids, contract codes or empty values in what the reader sees.
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('shows inactive customers after active ones with lifecycle status rather than a monitoring alarm', async () => {
  const user = userEvent.setup();
  view('/organizations?state=gap');
  const toggle = await screen.findByRole('checkbox', { name: 'Show inactive customers (2)' });
  await user.click(toggle);
  // The page intro is a list too; the customers are the grid.
  const grid = screen.getAllByRole('list').find((list) => list.classList.contains('customer-grid'))!;
  const links = within(grid).getAllByRole('link');
  expect(links).toHaveLength(3);
  expect(links[0]!.textContent).toContain('ZZ Active customer');
  const archived = screen.getByRole('link', { name: /^Archived lab/ });
  expect(within(archived).getByText('Disabled')).toBeTruthy();
  expect(within(archived).getByText('Monitoring is stopped for this customer.')).toBeTruthy();
  expect(within(archived).queryByText('No fresh data')).toBeNull();
  expect(within(archived).queryByRole('meter')).toBeNull();
  expect(screen.getByRole('status', { name: 'Current URL' }).textContent).toBe('/organizations?includeInactive=1');
  expect(screen.getByRole('button', { name: /^No fresh data\s*0$/ })).toBeTruthy();
  expect(screen.getByRole('button', { name: /^Critical\s*0$/ })).toBeTruthy();
});

it('does not put archived findings into severity filters when inactive customers are visible', async () => {
  const user = userEvent.setup();
  view('/organizations?includeInactive=1');
  await screen.findByRole('link', { name: /^Archived lab/ });
  await user.click(screen.getByRole('button', { name: /^Critical\s*0$/ }));
  expect(screen.queryByRole('link', { name: /^Archived lab/ })).toBeNull();
  expect(screen.getByText('No customers match the filter.')).toBeTruthy();
  expect(screen.getByRole('checkbox', { name: 'Show inactive customers (2)' })).toBeTruthy();
});

it('can reveal archived customers even when there are no active customers', async () => {
  const user = userEvent.setup();
  items = items.filter(item => item.organization.status !== 'active');
  view('/organizations?state=gap');
  expect(await screen.findByText('There are no active customers. Inactive customers are excluded from monitoring.')).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'Show all customers' }));
  expect(await screen.findByRole('link', { name: /^Archived lab/ })).toBeTruthy();
  expect(screen.getByRole('status', { name: 'Current URL' }).textContent).toBe('/organizations?includeInactive=1');
});

it('describes zero findings neutrally without a green compliance badge', async () => {
  view();
  const card = await screen.findByRole('link', { name: /^ZZ Active customer/ });
  const badge = within(card).getByText('No open issues');
  expect(badge.classList.contains('badge-neutral')).toBe(true);
  expect(card.querySelector('.badge-good')).toBeNull();
  expect(within(card).queryByText('In order')).toBeNull();
});
