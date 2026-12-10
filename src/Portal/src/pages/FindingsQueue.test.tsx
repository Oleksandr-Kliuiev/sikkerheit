import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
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
  await screen.findByText('No issues with these filters.');
  expect(screen.queryByRole('heading', { name: 'Inactive user account' })).toBeNull();
});

it.each(['mine', 'overdue'])('opens the default queue for the removed view %s', async (name) => {
  view(`/findings?view=${name}`);
  await screen.findByText('No issues with these filters.');
  const asked = vi.mocked(fetch).mock.calls.map(([url]) => String(url));
  expect(asked.some((url) => url.includes('assignedTo') || url.includes('overdue'))).toBe(false);
  expect(asked.some((url) => url.startsWith('/api/v1/findings?') && url.includes('technicalState=open'))).toBe(true);
});
