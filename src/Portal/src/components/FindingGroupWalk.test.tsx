import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { FindingsList } from './Findings';

const pc = (name: string) => ({ type: 'device', key: `dev-${name}`, displayName: name, deviceId: `dev-${name}` });
const finding = (id: string, organizationId: string, checkId: string, name: string, patch: object = {}) => ({
  id, organizationId, checkId, title: checkId === 'WIN-013' ? 'RDP does not require network authentication' : 'BitLocker does not protect the system disk',
  severity: 'critical', technicalState: 'open', workflowState: 'new', freshness: 'fresh', recommendation: 'Fix it.',
  openedAt: '2026-11-30T10:00:00Z', latestObservedAt: '2026-12-08T10:00:00Z', reopenedAt: null, ateraTicket: null, subject: pc(name), ...patch,
});
// The queue holds two of the three PCs of WIN-013 at «tore» (a filter or a page); the dialog shows all three.
const queue = [
  finding('q1', 'tore', 'WIN-013', 'THOV-HP'), finding('q2', 'tore', 'WIN-013', 'VEGARD'), finding('q3', 'dale', 'WIN-002', 'OPTIPLEX'),
  finding('q4', 'dale', 'WIN-013', 'OPTIPLEX', { technicalState: 'resolved' }),
];
const toreOpen = [queue[0], queue[1], finding('t3', 'tore', 'WIN-013', 'SKVA-DE')];
const names = new Map([['tore', 'Byggmeister Tore Hovland'], ['dale', 'A Dale']]);

beforeEach(() => {
  document.documentElement.dataset.motion = 'reduced';
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.startsWith('/api/v1/findings?')) return Response.json({ items: queue, nextCursor: null });
    if (url.includes('/organizations/tore/findings?')) return Response.json({ items: toreOpen, nextCursor: null });
    if (url.includes('/organizations/dale/findings?')) return Response.json({ items: [queue[2]], nextCursor: null });
    if (url.includes('/findings/q4')) return Response.json(queue[3], { headers: { ETag: '"1"' } });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

function view() {
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <AuthProvider staff={{ entraUserId: 'worker', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff}>
      <MemoryRouter><FindingsList organizationId={null} organizationNames={names} /></MemoryRouter>
    </AuthProvider>
  </QueryClientProvider></I18nProvider>);
}

it('opens the deviation dialog of the check at the customer, not the side panel, and walks one step per check and customer', async () => {
  view();
  const rows = await screen.findAllByRole('button', { name: 'RDP does not require network authentication' });
  await userEvent.click(rows[1]!);
  const dialog = await screen.findByRole('dialog', { name: 'RDP does not require network authentication' });
  expect(dialog.classList.contains('group-dialog')).toBe(true);
  expect(document.querySelector('dialog.dialog-drawer')).toBeNull();
  // All open PCs of the check at that customer, also the one the queue did not hold.
  expect(within(dialog).getByText(names.get('tore')!)).toBeTruthy();
  const pcNames = toreOpen.map((item) => item!.subject.displayName).sort().join(', ');
  await waitFor(() => expect(dialog.querySelector('.group-dialog-scope')?.textContent).toBe('3 PCs: ' + pcNames));
  expect(within(dialog).getByRole('rowheader', { name: 'SKVA-DE' })).toBeTruthy();
  // Two open checks at two customers in the list; the resolved row takes no part.
  expect(within(dialog).getByText('1 of 2')).toBeTruthy();
  await userEvent.click(within(dialog).getByRole('button', { name: /Next/ }));
  expect(await screen.findByRole('dialog', { name: 'BitLocker does not protect the system disk' })).toBeTruthy();  // Closing gives focus back to the row that opened the dialog: a modal dialog cannot do that while it is still open.
  await userEvent.click(within(screen.getByRole('dialog')).getAllByRole('button', { name: 'Close' })[0]!);
  await waitFor(() => expect(document.activeElement).toBe(rows[1]));
});

it('opens a resolved finding in its own panel', async () => {
  view();
  await screen.findAllByRole('button', { name: 'RDP does not require network authentication' });
  const resolved = screen.getAllByRole('row').find((row) => row.textContent?.includes('A Dale') && row.textContent.includes('WIN-013'))!;
  await userEvent.click(within(resolved).getByRole('button'));
  await waitFor(() => expect(document.querySelector('dialog.group-dialog')).toBeNull());
  expect(await screen.findByRole('heading', { name: 'RDP does not require network authentication' })).toBeTruthy();
});
