import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '../i18n/i18n';
import { CommandPalette, type PalettePage } from './CommandPalette';

const pages: PalettePage[] = [
  { to: '/overview', label: 'Overview', icon: 'overview' },
  { to: '/findings', label: 'Finding queue', icon: 'queue' },
  { to: '/organizations', label: 'Customers', icon: 'customers' },
  { to: '/staff', label: 'Staff', icon: 'staff' },
];

const customer = (id: string, name: string, openCritical: number, openWarning = 0) => ({
  organization: { id, name, timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', createdAt: '2026-01-01T00:00:00Z' },
  m365Status: 'active', lastCollectedAt: new Date().toISOString(), openCritical, openWarning, activeDevices: 4, coverageAt: 1,
  freshDevices: 4, lastDeviceDataAt: new Date().toISOString(), devicePlatforms: ['windows'],
});

function Where() {
  const location = useLocation();
  return <p data-testid="where">{location.pathname + location.search}</p>;
}

function palette(onClose = vi.fn()) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter initialEntries={['/overview']}>
    <Routes><Route path="*" element={<><CommandPalette open pages={pages} onClose={onClose} /><Where /></>} /></Routes>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
  return onClose;
}

let requests: string[] = [];
beforeEach(() => {
  requests = [];
  vi.stubGlobal('fetch', vi.fn(async (path: string) => {
    requests.push(path);
    if (path.startsWith('/api/v1/findings')) {
      return Response.json({ items: [
        { organizationId: 'org-a', checkId: 'M365-001', severity: 'critical', openedAt: '2026-12-01T10:00:00Z',
          subject: { type: 'user', key: 'glenn@fjord.example', displayName: 'glenn@fjord.example', deviceId: null } },
        { organizationId: 'org-b', checkId: 'WIN-007', severity: 'warning', openedAt: '2026-12-01T10:00:00Z',
          subject: { type: 'device', key: 'd1', displayName: 'GLENN', deviceId: 'd1' } },
      ], nextCursor: null });
    }
    if (path.includes('/devices')) {
      return Response.json({ items: path.includes('/org-b/') ? [{ id: 'd1', displayName: 'GLENN' }] : [], nextCursor: null });
    }
    return Response.json({
      items: [customer('org-a', 'Fjord Regnskap AS', 0, 2), customer('org-b', 'Nordlys Tannklinikk AS', 1), customer('org-c', 'Vestland Bygg AS', 0)],
      nextCursor: null,
    });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('starts with the main pages and the customers that need a person, critical first', async () => {
  palette();
  await screen.findByRole('option', { name: /Nordlys Tannklinikk AS/ });
  const options = screen.getAllByRole('option').map((option) => option.textContent);
  expect(options).toEqual(['OverviewPage', 'Finding queuePage', 'CustomersPage', 'Nordlys Tannklinikk ASCustomer', 'Fjord Regnskap ASCustomer']);
});

it('finds a check by its id and opens it in the queue with the keyboard', async () => {
  const user = userEvent.setup();
  palette();
  const input = await screen.findByRole('combobox', { name: 'Search and go to' });
  await user.type(input, 'm365-002');
  const option = screen.getByRole('option', { name: /^M365-002 · / });
  expect(option.getAttribute('aria-selected')).toBe('true');
  expect(input.getAttribute('aria-activedescendant')).toBe(option.id);
  await user.keyboard('{Enter}');
  expect(screen.getByTestId('where').textContent).toBe('/findings?check=M365-002');
});

it('moves the choice with the arrow keys and opens a customer', async () => {
  const user = userEvent.setup();
  palette();
  const input = await screen.findByRole('combobox');
  await user.type(input, 'as');
  await screen.findByRole('option', { name: /Vestland Bygg AS/ });
  await user.keyboard('{ArrowDown}{ArrowDown}{ArrowUp}');
  const options = screen.getAllByRole('option');
  expect(options[1]?.textContent).toBe('Nordlys Tannklinikk ASCustomer');
  expect(options[1]?.getAttribute('aria-selected')).toBe('true');
  await user.keyboard('{Enter}');
  expect(screen.getByTestId('where').textContent).toBe('/organizations/org-b');
});

it('says when nothing matches', async () => {
  const user = userEvent.setup();
  palette();
  await user.type(await screen.findByRole('combobox'), 'zzz');
  expect(screen.getByText('No results for “zzz”.')).toBeTruthy();
  expect(screen.getByRole('status').textContent).toBe('Results:\u00a00');
});

it('finds a PC and an account of any customer, says whose they are, and opens the PC', async () => {
  const user = userEvent.setup();
  palette();
  const input = await screen.findByRole('combobox');
  // Nothing about PCs is fetched for a palette that is only opened.
  expect(requests.some((path) => path.includes('/devices') || path.startsWith('/api/v1/findings'))).toBe(false);
  await user.type(input, 'glenn');
  const pc = await screen.findByRole('option', { name: /^GLENN/ });
  expect(pc.textContent).toBe('GLENNNordlys Tannklinikk AS\u00a0· 1 open deviationDevice');
  expect(screen.getByRole('option', { name: /^glenn@fjord/ }).textContent).toBe('glenn@fjord.exampleFjord Regnskap AS\u00a0· 1 open deviationAccount');
  expect(requests.filter((path) => path.includes('/devices'))).toHaveLength(3);
  await user.click(pc);
  expect(screen.getByTestId('where').textContent).toBe('/organizations/org-b/devices?device=d1');
});

it('opens the account’s complete list of deviations', async () => {
  const user = userEvent.setup();
  palette();
  await user.type(await screen.findByRole('combobox'), 'glenn@');
  await user.click(await screen.findByRole('option', { name: /^glenn@fjord/ }));
  expect(screen.getByTestId('where').textContent).toBe('/organizations/org-a/findings?account=glenn%40fjord.example');
});
