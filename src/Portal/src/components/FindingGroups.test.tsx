import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { FindingGroups } from './FindingGroups';

const org = 'org';
const pc = (name: string) => ({ type: 'device', key: `dev-${name}`, displayName: name, deviceId: `dev-${name}` });
const finding = (id: string, checkId: string, name: string, patch: object = {}) => ({
  id, organizationId: org, checkId, title: checkId === 'WIN-018' ? 'Login policy does not meet the standard' : 'Pending restart',
  severity: 'warning', technicalState: 'open', workflowState: 'new', freshness: 'fresh', recommendation: 'Fix it.',
  openedAt: '2026-11-30T10:00:00Z', latestObservedAt: '2026-12-07T10:00:00Z', reopenedAt: null, ateraTicket: null, subject: pc(name), ...patch,
});
const findings = [
  finding('f1', 'WIN-018', 'NILS2022'), finding('f2', 'WIN-018', 'GLENN'), finding('f3', 'WIN-007', 'GLENN', { openedAt: '2026-12-01T10:00:00Z' }),
];
const login = { inactivitySeconds: 0, minimumPasswordLength: 7, lockoutThreshold: 0, uacEnabled: true, scope: 'machine_and_local_accounts' };

function Address() {
  const { search } = useLocation();
  return <output aria-label="address">{search}</output>;
}

let fetch: ReturnType<typeof vi.fn>;
beforeEach(() => {
  document.documentElement.dataset.motion = 'reduced';
  fetch = vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') return Response.json({ id: 'scan', expiresAt: '2026-12-09T10:00:00Z' }, { status: 201 });
    if (url.includes('/assessments?')) {
      const check = new URL(url, 'http://x').searchParams.get('checkId');
      return Response.json({ items: findings.filter((item) => item.checkId === check).map((item) => ({
        id: `a-${item.id}`, subject: item.subject, checkId: check, evidence: check === 'WIN-018' ? login : { rebootRequired: true, lastBootAt: '2026-11-11T10:40:00Z' },
        explanation: 'Explained.' })), nextCursor: null });
    }
    if (url.includes('/policy-revisions')) return Response.json({ items: [], nextCursor: null });
    if (url.includes('/findings?')) return Response.json({ items: findings, nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  });
  vi.stubGlobal('fetch', fetch);
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

function view(entry = '/') {
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <AuthProvider staff={{ entraUserId: 'worker', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff}>
      <MemoryRouter initialEntries={[entry]}><FindingGroups organizationId={org} organizationName="IRAS" /><Address /></MemoryRouter>
    </AuthProvider>
  </QueryClientProvider></I18nProvider>);
}

it('shows one row per check with its scope and the action hidden from assistive technology', async () => {
  view();
  const row = await screen.findByRole('button', { name: /Login policy does not meet the standard/ });
  expect(row.textContent).toContain('2 PCs: GLENN, NILS2022');
  expect(screen.getAllByRole('listitem')).toHaveLength(2);
  // The overlay text is decoration: the row's name is its content, not «Show actions».
  expect(row.querySelector('.finding-row-overlay')?.getAttribute('aria-hidden')).toBe('true');
  expect(row.getAttribute('aria-label')).toBeNull();
});

it('opens the dialog with the facts per PC, walks to the next deviation and returns focus to its row', async () => {
  view();
  await userEvent.click(await screen.findByRole('button', { name: /Login policy/ }));
  const dialog = await screen.findByRole('dialog', { name: 'Login policy does not meet the standard' });
  expect(screen.getByLabelText('address').textContent).toBe('?check=WIN-018');
  const table = await within(dialog).findByRole('table');
  await within(table).findByRole('rowheader', { name: 'GLENN' });
  expect(within(table).getAllByText('Not set')).toHaveLength(4);
  expect(within(table).getAllByText('7 characters')[0]!.className).toContain('fact-bad');
  expect(within(dialog).getByText('Risk')).toBeTruthy();
  expect(within(dialog).getByText('net accounts').tagName).toBe('CODE');
  expect(within(dialog).getByText('1 of 2')).toBeTruthy();

  await userEvent.click(within(dialog).getByRole('button', { name: 'Next' }));
  await screen.findByRole('dialog', { name: 'Pending restart' });
  expect(screen.getByLabelText('address').textContent).toBe('?check=WIN-007');

  // jsdom has no Escape on <dialog>; the browser check covers it. The close button takes the same path.
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Close' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(screen.getByLabelText('address').textContent).toBe('');
  await waitFor(() => expect(document.activeElement?.id).toBe('finding-group-WIN-007'));
});

it('asks every PC of the deviation for a new check', async () => {
  view('/?check=WIN-018');
  const dialog = await screen.findByRole('dialog', { name: /Login policy/ });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Check again' }));
  await within(dialog).findByText(/A new check has been requested for 2 PCs/);
  const scans = fetch.mock.calls.filter(([url, init]) => init?.method === 'POST' && String(url).includes('/scan-requests')).map(([url]) => String(url));
  expect(scans.sort()).toEqual([`/api/v1/organizations/${org}/devices/dev-GLENN/scan-requests`, `/api/v1/organizations/${org}/devices/dev-NILS2022/scan-requests`]);
});

it('filters by area and counts each area', async () => {
  view();
  await screen.findByRole('button', { name: /Login policy/ });
  const filter = screen.getByRole('group', { name: 'Area' });
  expect(within(filter).getByRole('button', { name: /PCs\s*2/ })).toBeTruthy();
  await userEvent.click(within(filter).getByRole('button', { name: /Microsoft 365\s*0/ }));
  expect(screen.getByText('No open deviations in this area.')).toBeTruthy();
});
