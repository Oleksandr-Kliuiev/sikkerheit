import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { FindingsQueuePage } from './FindingsQueue';

const organizationId = '11111111-2222-4333-8444-555555555555';
const findingId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const linkId = `${organizationId.replaceAll('-', '')}.${findingId.replaceAll('-', '')}`;
const finding = { id: findingId, organizationId, checkId: 'M365-007', title: 'Inactive user account', severity: 'warning', technicalState: 'open',
  workflowState: 'new', freshness: 'fresh', recommendation: 'Disable the account.', openedAt: '2026-10-17T10:00:00Z', latestObservedAt: '2026-10-17T10:00:00Z',
  reopenedAt: null, ateraTicket: null, subject: { type: 'user', key: 'u1', displayName: 'temp1', deviceId: null } };

function Address() {
  const { search } = useLocation();
  return <output aria-label="address">{search}</output>;
}

function view(entry: string) {
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <AuthProvider staff={{ entraUserId: 'worker', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff}>
      <MemoryRouter initialEntries={[entry]}><FindingsQueuePage /><Address /></MemoryRouter>
    </AuthProvider>
  </QueryClientProvider></I18nProvider>);
}

beforeEach(() => {
  document.documentElement.dataset.motion = 'reduced';
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.startsWith('/api/v1/organizations?')) return Response.json({ items: [], nextCursor: null });
    if (url.endsWith(`/findings/${findingId}`)) return Response.json(finding, { headers: { ETag: '"4"' } });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

it('opens the deviation of an open finding from the link in an Atera ticket and cleans the address when it closes', async () => {
  view(`/findings?finding=${linkId}`);
  expect(await screen.findByRole('heading', { name: 'Inactive user account' })).toBeTruthy();
  // An open finding shows the dialog of its check, never the side panel.
  expect(screen.getByRole('dialog').classList.contains('group-dialog')).toBe(true);
  expect(document.querySelector('dialog.dialog-drawer')).toBeNull();
  await userEvent.click(screen.getAllByRole('button', { name: 'Close' })[0]!);
  await waitFor(() => expect(screen.getByRole('status', { name: 'address' }).textContent).toBe(''));
  expect(screen.queryByRole('heading', { name: 'Inactive user account' })).toBeNull();
});

it('opens the panel of a closed finding from its link', async () => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.endsWith(`/findings/${findingId}`)) return Response.json({ ...finding, technicalState: 'resolved' }, { headers: { ETag: '"5"' } });
    return Response.json({ items: [], nextCursor: null });
  }));
  view(`/findings?finding=${linkId}`);
  expect(await screen.findByRole('heading', { name: 'Inactive user account' })).toBeTruthy();
  expect(screen.getByRole('dialog').classList.contains('dialog-drawer')).toBe(true);
});

it('ignores an address that is not a finding link', async () => {
  view('/findings?finding=junk');
  await screen.findByText('No open deviations.');
  expect(screen.queryByRole('heading', { name: 'Inactive user account' })).toBeNull();
});

const queued = (id: string, organization: string, checkId: string, title: string, patch: object = {}) => ({
  ...finding, id, organizationId: organization, checkId, title, subject: { type: 'device', key: id, displayName: id, deviceId: id }, ...patch,
});
const other = '99999999-2222-4333-8444-555555555555';
const ticket = { url: 'https://app.atera.com/new/ticket/48213', linkedAt: '2026-12-08T09:00:00Z', linkedBy: 'worker' };

function queue(items: object[]) {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.startsWith('/api/v1/organizations?')) {
      return Response.json({ items: [{ organization: { id: organizationId, name: 'Berg Regnskap', status: 'active' } },
        { organization: { id: other, name: 'Aasen Bygg', status: 'active' } }], nextCursor: null });
    }
    if (url.startsWith('/api/v1/findings?')) return Response.json({ items, nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
}

it('shows one row per check at a customer, in the order of the reports, and opens the deviation with every PC', async () => {
  queue([
    queued('PC-1', organizationId, 'WIN-018', 'Login policy does not meet the standard'), queued('PC-2', organizationId, 'WIN-018', 'Login policy does not meet the standard'),
    queued('PC-3', organizationId, 'WIN-018', 'Login policy does not meet the standard', { ateraTicket: ticket }),
    queued('PC-9', other, 'WIN-018', 'Login policy does not meet the standard', { ateraTicket: ticket }),
    queued('u1', other, 'M365-002', 'Account without MFA', { severity: 'critical', subject: { type: 'user', key: 'u1', displayName: 'kari', deviceId: null } }),
    queued('PC-4', organizationId, 'WIN-007', 'Pending restart', { openedAt: '2026-12-01T10:00:00Z' }),
  ]);
  view('/findings');
  const list = await screen.findByRole('list', { name: 'Open deviations at all customers' });
  const rows = within(list).getAllByRole('button');
  // Six findings are four deviations: critical first, then the priority of the reports.
  expect(rows.map((row) => row.querySelector('.finding-row-title')?.textContent)).toEqual([
    'Account without MFA', 'Pending restart', 'Login policy does not meet the standard', 'Login policy does not meet the standard',
  ]);
  expect(screen.getByText(/Deviations: 4 · control points: 6 · customers: 2\./)).toBeTruthy();
  expect(rows[2]!.textContent).toContain('Berg Regnskap');
  expect(rows[2]!.textContent).toContain('3 PCs: PC-1, PC-2, PC-3');
  // Where the work is followed: one of three PCs has a ticket; at the other customer the ticket covers the deviation.
  expect(within(rows[2]!).getByText('Atera ticket for 1 of 3')).toBeTruthy();
  expect(within(rows[3]!).getByText('Atera ticket #48213')).toBeTruthy();

  // Nobody follows three of the four yet.
  await userEvent.click(screen.getByRole('button', { name: /No current ticket/ }));
  expect(screen.getByRole('status', { name: 'address' }).textContent).toBe('?view=untracked');
  expect(within(screen.getByRole('list', { name: 'Open deviations at all customers' })).getAllByRole('button')).toHaveLength(3);

  await userEvent.click(within(screen.getByRole('list', { name: 'Open deviations at all customers' })).getByRole('button', { name: /Login policy/ }));
  const dialog = await screen.findByRole('dialog', { name: 'Login policy does not meet the standard' });
  // The dialog counts the rows of the list as shown, not single findings.
  expect(within(dialog).getByText('3 of 3')).toBeTruthy();
  expect(within(dialog).getByText('Berg Regnskap')).toBeTruthy();
  expect(dialog.querySelector('.group-dialog-scope')?.textContent).toBe('3 PCs: PC-1, PC-2, PC-3');
  // jsdom's showModal stub only sets the open attribute.
  within(dialog).getAllByRole('button', { name: 'Close' })[0]!.focus();
  await userEvent.keyboard('{ArrowLeft}');
  const previous = await screen.findByRole('dialog', { name: 'Pending restart' });
  within(previous).getAllByRole('button', { name: 'Close' })[0]!.focus();
  await userEvent.keyboard('{ArrowRight}');
  expect(await screen.findByRole('dialog', { name: 'Login policy does not meet the standard' })).toBeTruthy();
});

it('puts the deviations under their customers on request', async () => {
  queue([
    queued('PC-1', organizationId, 'WIN-018', 'Login policy does not meet the standard'),
    queued('PC-9', other, 'WIN-018', 'Login policy does not meet the standard'), queued('PC-8', other, 'WIN-007', 'Pending restart'),
  ]);
  view('/findings');
  await screen.findByRole('list', { name: 'Open deviations at all customers' });
  await userEvent.click(within(screen.getByRole('group', { name: 'Sort' })).getByRole('button', { name: 'Customer' }));
  const sections = [...document.querySelectorAll<HTMLElement>('section.queue-customer')];
  expect(sections.map((section) => within(section).getByRole('heading').textContent)).toEqual(['Aasen Bygg2', 'Berg Regnskap1']);
  expect(within(sections[0]!).getAllByRole('button').map((row) => row.querySelector('.finding-row-title')?.textContent))
    .toEqual(['Pending restart', 'Login policy does not meet the standard']);
});

it('keeps the list of single rows with its filters one step away', async () => {
  queue([queued('PC-1', organizationId, 'WIN-018', 'Login policy does not meet the standard')]);
  view('/findings');
  await screen.findByRole('list', { name: 'Open deviations at all customers' });
  await userEvent.click(screen.getByRole('button', { name: 'All rows' }));
  expect(screen.getByRole('status', { name: 'address' }).textContent).toBe('?list=rows');
  expect(await screen.findByRole('columnheader', { name: 'Work' })).toBeTruthy();
  expect(screen.getByText('More filters')).toBeTruthy();
});

it.each(['mine', 'overdue'])('opens the default queue for the removed view %s', async (name) => {
  view(`/findings?view=${name}`);
  await screen.findByText('No open deviations.');
  const asked = vi.mocked(fetch).mock.calls.map(([url]) => String(url));
  expect(asked.some((url) => url.includes('assignedTo') || url.includes('overdue'))).toBe(false);
  expect(asked.some((url) => url.startsWith('/api/v1/findings?') && url.includes('technicalState=open'))).toBe(true);
});
