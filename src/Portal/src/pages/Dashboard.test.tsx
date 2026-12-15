import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { PreferencesProvider } from '../lib/preferences';
import { DashboardPage } from './Dashboard';
import { unreadable } from '../lib/readable-text';

const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
const organization = (id: string, name: string, patch: object) => ({
  organization: { id, name, timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', deletionDueAt: null, createdAt: hoursAgo(900) },
  m365Status: 'active', lastCollectedAt: hoursAgo(5), openCritical: 0, openWarning: 0, activeDevices: 12, coverageAt: 1,
  freshDevices: 12, lastDeviceDataAt: hoursAgo(4), devicePlatforms: ['windows'], ...patch,
});
const week = (n: number, opened: number, verified: number, closedOther = 0, complete = true) =>
  ({ week: `2026-W${String(n).padStart(2, '0')}`, complete, opened, verified, openedOther: 0, closedOther });
const weeks = [week(36, 4, 2), week(37, 6, 3), week(38, 2, 5), week(39, 7, 1), week(40, 3, 3), week(41, 5, 6), week(42, 1, 4),
  week(43, 2, 3, 2, false)];
const critical = {
  id: 'f-1', organizationId: 'org-a', checkId: 'M365-002', title: 'Two admins without MFA', severity: 'critical',
  technicalState: 'open', workflowState: 'new', freshness: 'fresh', openedAt: hoursAgo(6), dueAt: null, assigneeId: null,
  subject: { type: 'user', key: 'u', displayName: 'Anders', deviceId: null },
};

beforeEach(() => {
  localStorage.setItem('sikkerheit.motion', 'reduced');
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.startsWith('/api/v1/organizations?')) {
      return Response.json({ items: [
        organization('org-a', 'Fjord AS', { openCritical: 1, openWarning: 2 }),
        organization('org-b', 'Breheim Bygg', { m365Status: 'disconnected', lastCollectedAt: hoursAgo(80) }),
        organization('org-c', 'Lysvik Regnskap', {}),
        // PCs only: Microsoft 365 is not part of the agreement, one of three PCs is silent.
        organization('org-d', 'Fjell Legekontor', { m365Status: 'not_connected', lastCollectedAt: null, activeDevices: 3, freshDevices: 2 }),
      ], nextCursor: null });
    }
    if (url.startsWith('/api/v1/findings?')) return Response.json({ items: [
      critical, ...['M365-003', 'M365-004'].map(checkId => ({ ...critical, id: checkId, checkId, severity: 'warning' })),
    ], nextCursor: null });
    if (url.startsWith('/api/v1/findings/weekly-summary')) return Response.json({ generatedAt: hoursAgo(0), weeks });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; localStorage.removeItem('sikkerheit.motion'); });

function view(role: 'Technician' | 'Reader' | 'Admin') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter>
    <AuthProvider staff={{ entraUserId: 'worker', displayName: 'Kari Nordmann', roles: [role], csrfToken: 'synthetic' } as CurrentStaff}>
      <PreferencesProvider><DashboardPage /></PreferencesProvider>
    </AuthProvider>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
}

it('puts the work that needs a person first and never calls missing data «in order»', async () => {
  view('Technician');
  expect(await screen.findByRole('link', { name: /^Critical issues:\s1\. New in the last day:\s1/ })).toBeTruthy();
  expect(screen.getByRole('link', { name: /^Warnings:\s2/ })).toBeTruthy();
  expect(await screen.findByRole('link', { name: /^Verified fixed:\s3\. This week, confirmed by a new collection\s· other closures:\s2/ })).toBeTruthy();
  // A count of what is counted, not a share: two of the four monitored customers have fresh data.
  expect(screen.getByRole('link', { name: 'Customers with fresh data: 2 of 4. All their data sources have fresh data' })).toBeTruthy();
  const intro = screen.getByRole('region', { name: 'About this page' });
  expect(within(intro).getByText('The overview shows today’s work across all customers.')).toBeTruthy();
  expect(within(intro).getByRole('button', { name: 'verified fixed' }).getAttribute('popovertarget')).toBeTruthy();
  const attention = screen.getByRole('region', { name: 'Needs attention' });
  expect(within(attention).getByText('Two admins without MFA')).toBeTruthy();
  expect(within(attention).getByText('Microsoft 365 access is broken')).toBeTruthy();
  expect(within(attention).getByText('1 of 3 PCs without fresh data')).toBeTruthy();
  expect(screen.getByText(/2 of 4 monitored customers lack fresh data/)).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Fjell Legekontor: No fresh data' })).toBeTruthy();
  expect(screen.getByRole('link', { name: /^Fjord AS: Critical, (Critical:\s*1|\d+ rows)/ })).toBeTruthy();
  // Every tile names its customer; the most urgent come first.
  const tiles = [...document.querySelectorAll('.tile .tile-name')].map((name) => name.textContent);
  expect(tiles[0]).toBe('Fjord AS');
  expect(tiles).toEqual(['Fjord AS', 'Breheim Bygg', 'Fjell Legekontor']);
  expect(screen.getByRole('link', { name: 'Breheim Bygg: No fresh data' })).toBeTruthy();
  // A customer without open issues and with fresh data is counted in one line, not drawn as a tile.
  expect(screen.queryByRole('link', { name: /^Lysvik Regnskap/ })).toBeNull();
  expect(screen.getByRole('link', { name: '1 customer without open issues' }).getAttribute('href')).toBe('/organizations');
  // The legend names the colours of the marks; a state no tile has would only contradict the line about fresh data.
  expect(document.querySelector('.legend')?.textContent).toBe('Critical 1No fresh data 2No open issues 1');
  // No dictionary keys, ids, contract codes or empty values in what the reader sees.
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('shows an admin the PCs that wait for approval, and asks nothing of a technician', async () => {
  const fallback = vi.mocked(fetch).getMockImplementation() as unknown as (url: string) => Promise<Response>;
  vi.mocked(fetch).mockImplementation(async (input) => (String(input) === '/api/v1/pending-registrations'
    ? Response.json({ items: [{ requestId: 'r-1', displayName: 'KONTOR-07', keyProtection: 'tpm', createdAt: hoursAgo(20), expiresAt: hoursAgo(-4) }] })
    : fallback(String(input))));
  view('Admin');
  const attention = screen.getByRole('region', { name: 'Needs attention' });
  expect(await within(attention).findByRole('heading', { name: 'New PCs waiting for approval' })).toBeTruthy();
  expect(within(attention).getByRole('link', { name: /KONTOR-07 is waiting for approval.*Expires/ })).toBeTruthy();
  cleanup();
  view('Technician');
  await screen.findByRole('link', { name: /^Fjord AS: Critical/ });
  expect(vi.mocked(fetch).mock.calls.filter(([url]) => String(url) === '/api/v1/pending-registrations')).toHaveLength(1);
});

it('lists a check at a customer once, with its accounts, and leaves out what an Atera ticket already follows', async () => {
  const account = (id: string, name: string, patch: object = {}) => ({
    ...critical, id, title: 'Account without MFA', subject: { type: 'user', key: id, displayName: name, deviceId: null }, ...patch,
  });
  const ticket = { url: 'https://app.atera.com/new/ticket/48213', linkedAt: hoursAgo(2), linkedBy: 'worker' };
  const fallback = vi.mocked(fetch).getMockImplementation() as unknown as (url: string) => Promise<Response>;
  vi.mocked(fetch).mockImplementation(async (input) => (String(input).startsWith('/api/v1/findings?')
    ? Response.json({ items: [
      account('a', 'anders', { openedAt: hoursAgo(200) }), account('b', 'berit', { openedAt: hoursAgo(190) }), account('c', 'carl', { openedAt: hoursAgo(180) }),
      account('d', 'dina', { checkId: 'M365-003', title: 'Legacy sign-in is allowed', organizationId: 'org-c', ateraTicket: ticket }),
    ], nextCursor: null })
    : fallback(String(input))));
  view('Technician');
  const attention = screen.getByRole('region', { name: 'Needs attention' });
  const item = await within(attention).findByRole('button', { name: /Account without MFA/ });
  expect(within(attention).getAllByRole('button', { name: /Account without MFA/ })).toHaveLength(1);
  expect(item.textContent).toContain('3 accounts: anders, berit, carl');
  expect(item.textContent).toContain('Fjord AS');
  expect(within(attention).getByRole('heading', { name: 'Critical without an Atera ticket' })).toBeTruthy();
  expect(within(attention).queryByText('Legacy sign-in is allowed')).toBeNull();
});

it('shows the verified fixes of the week and no personal queue or deadlines: the work is followed in Atera', async () => {
  view('Technician');
  expect(await screen.findByRole('link', { name: /^Verified fixed: 3/ })).toBeTruthy();
  await within(screen.getByRole('region', { name: 'Needs attention' })).findByText('Two admins without MFA');
  expect(screen.queryByRole('link', { name: /^My / })).toBeNull();
  expect(within(screen.getByRole('region', { name: 'Needs attention' })).queryByText(/overdue|past due|deadline/i)).toBeNull();
  const asked = vi.mocked(fetch).mock.calls.map(([url]) => String(url));
  expect(asked.some((url) => url.includes('assignedTo') || url.includes('overdue'))).toBe(false);
});

it('draws opened and verified fixed per week and shows the same numbers as a table', async () => {
  const user = userEvent.setup();
  view('Technician');
  const chart = await screen.findByRole('group', { name: /^Opened and verified fixed per week, last 8 weeks\. Week 43:\s2 opened, 3 verified fixed/ });
  expect(within(screen.getByRole('region', { name: 'Opened and verified fixed' })).getByText('Opened')).toBeTruthy();
  expect(screen.getByText(/week 43 so far/)).toBeTruthy();
  chart.focus();
  await user.keyboard('{ArrowLeft}');
  expect(screen.getByText('Week 42: 1 opened, 4 verified fixed')).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'Show table' }));
  const table = screen.getByRole('table', { name: 'Opened and verified fixed' });
  const rows = within(table).getAllByRole('row').map((row) => row.textContent);
  expect(rows[1]).toBe('Week 36420');
  expect(rows.at(-1)).toBe('Week 43\u00a0· in progress232');
  expect(screen.getByRole('button', { name: 'Show chart' }).getAttribute('aria-pressed')).toBe('true');
});

it('links only monitored customers with a gap and counts two stale sources once', async () => {
  const fallback = vi.mocked(fetch).getMockImplementation() as unknown as (url: string) => Promise<Response>;
  vi.mocked(fetch).mockImplementation(async input => String(input).startsWith('/api/v1/organizations?')
    ? Response.json({ items: [
      organization('dual', 'North', { m365Status: 'disconnected', freshDevices: 0 }),
      organization('none', 'No source', { m365Status: 'not_connected', activeDevices: 0, freshDevices: 0 }),
      organization('fresh', 'South', {}),
    ], nextCursor: null })
    : fallback(String(input)));
  view('Technician');
  const hero = within(await screen.findByRole('region', { name: 'Customers with fresh data' }));
  expect(hero.getByRole('link', { name: /1 of 2/ }).getAttribute('href')).toBe('/organizations');
  expect(hero.getByRole('link', { name: 'Show 1 customer without fresh data' }).getAttribute('href')).toBe('/organizations?state=gap');
  expect(hero.getByRole('link', { name: /No fresh data.*North/ }).getAttribute('href')).toBe('/organizations/dual');
  expect(hero.queryByText('No source')).toBeNull();
  expect(screen.getByRole('link', { name: /not set up:\s1/ }).getAttribute('href')).toBe('/organizations?state=setup');
});

it('changes the chart and accessible table together without changing the weekly total', async () => {
  const user = userEvent.setup();
  view('Technician');
  await user.selectOptions(await screen.findByLabelText('Chart and table period'), '4');
  expect(screen.getByRole('group', { name: /last 4 weeks/ })).toBeTruthy();
  await user.click(screen.getByRole('button', { name: 'Show table' }));
  const rows = within(screen.getByRole('table')).getAllByRole('row');
  expect(rows).toHaveLength(5);
  expect(rows[1]?.textContent).toContain('Week 40');
  expect(screen.getByRole('link', { name: /^Verified fixed: 3/ }).getAttribute('href')).toBe('/findings?verifiedWeek=2026-W43');
});

it('keeps grouping and ticket coverage across the old twenty-page cutoff', async () => {
  const fallback = vi.mocked(fetch).getMockImplementation() as unknown as (url: string) => Promise<Response>;
  const ticket = { url: 'https://app.atera.com/new/ticket/123', linkedAt: hoursAgo(2), linkedBy: 'worker' };
  vi.mocked(fetch).mockImplementation(async input => {
    const path = String(input);
    if (!path.startsWith('/api/v1/findings?')) return fallback(path);
    const cursor = Number(new URL(path, 'https://portal.test').searchParams.get('cursor'));
    return Response.json({ items: [{ ...critical, id: String(cursor), ateraTicket: cursor < 20 ? ticket : null,
      subject: { ...critical.subject, key: String(cursor), displayName: 'User ' + cursor } }],
    nextCursor: cursor < 20 ? String(cursor + 1) : null });
  });
  view('Technician');
  expect(await screen.findByRole('button', { name: /Two admins without MFA.*21 accounts/ })).toBeTruthy();
  expect(screen.getByRole('link', { name: /^Critical issues: 1\./ })).toBeTruthy();
});

it('reports a failed queue or pending registrations without an empty success state', async () => {
  const fallback = vi.mocked(fetch).getMockImplementation() as unknown as (url: string) => Promise<Response>;
  vi.mocked(fetch).mockImplementation(async input => {
    const url = String(input);
    if (url.startsWith('/api/v1/organizations?')) return Response.json({ items: [organization('a', 'A', {})], nextCursor: null });
    if (url.startsWith('/api/v1/findings?') || url.endsWith('pending-registrations')) return Response.json({}, { status: 503 });
    return fallback(url);
  });
  view('Admin');
  const panel = within(screen.getByRole('region', { name: 'Needs attention' }));
  await panel.findByRole('heading', { name: 'New PCs waiting for approval' });
  expect(panel.getAllByRole('button', { name: 'Try again' })).toHaveLength(2);
  expect(panel.queryByText('Nothing needs attention right now.')).toBeNull();
  expect(screen.queryByRole('link', { name: /^Critical issues: 0/ })).toBeNull();
});
