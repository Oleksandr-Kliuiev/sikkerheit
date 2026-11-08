import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { unreadable } from '../lib/readable-text';
import { weekId } from '../lib/since-last';
import { SinceLastPage } from './SinceLast';

const daysAgo = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();
const organization = (id: string, name: string, patch: object) => ({
  organization: { id, name, timezone: 'Europe/Oslo', reportLanguage: 'en', status: 'active', deletionDueAt: null, createdAt: daysAgo(90) },
  m365Status: 'active', lastCollectedAt: daysAgo(0.2), openCritical: 0, openWarning: 0, activeDevices: 12, coverageAt: 1,
  freshDevices: 12, lastDeviceDataAt: daysAgo(0.1), devicePlatforms: ['windows'], ...patch,
});
const finding = (id: string, title: string, severity: 'critical' | 'warning', openedAt: string, freshness = 'fresh') => ({
  id, organizationId: 'org-a', checkId: 'WIN-002', title, severity, technicalState: 'open', workflowState: 'new', freshness,
  openedAt, dueAt: null, assigneeId: null, subject: { type: 'device', key: 'pc-1', displayName: 'KONTOR-01', deviceId: 'pc-1' },
});
// Opened «now» is in this week whatever the weekday; the others are well before last week.
const fresh = finding('f-new', 'BitLocker does not protect the system disk', 'critical', new Date().toISOString());
const old = finding('f-old', 'Two admins without MFA', 'critical', daysAgo(40));
const oldWarning = finding('f-warn', 'Low free space on the system volume', 'warning', daysAgo(30));
// First found long ago, came back now: it belongs to this week's list.
const back = { ...finding('f-back', 'Firewall profile is off again', 'warning', daysAgo(60)), reopenedAt: new Date().toISOString() };
const stale = finding('f-stale', 'Firewall is not active', 'warning', daysAgo(50), 'stale');
const current = weekId(new Date());
const previous = weekId(new Date(Date.now() - 7 * 86_400_000));

beforeEach(() => {
  document.documentElement.dataset.motion = 'reduced';
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.startsWith('/api/v1/organizations?')) {
      return Response.json({ items: [
        organization('org-a', 'Fjord AS', { openCritical: 2, openWarning: 2, freshDevices: 9, lastDeviceDataAt: daysAgo(0.1) }),
        organization('org-b', 'Breheim Bygg', { m365Status: 'disconnected', lastCollectedAt: daysAgo(4) }),
        organization('org-c', 'Lysvik Regnskap', {}),
      ], nextCursor: null });
    }
    if (url.startsWith('/api/v1/findings/weekly-summary')) return Response.json({ generatedAt: daysAgo(0), weeks: [
      { week: previous, complete: true, opened: 4, verified: 2, openedOther: 0, closedOther: 1 },
      { week: current, complete: false, opened: 2, verified: 3, openedOther: 1, closedOther: 2 },
    ] });
    if (url.includes('freshness=stale')) return Response.json({ items: [stale], nextCursor: null });
    if (url.includes('severity=critical')) return Response.json({ items: [fresh, old], nextCursor: null });
    if (url.startsWith('/api/v1/findings?')) return Response.json({ items: [fresh, back, oldWarning, old, stale], nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; window.localStorage.clear(); });

function view() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter>
    <AuthProvider staff={{ entraUserId: 'worker', displayName: 'Kari Nordmann', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff}>
      <SinceLastPage />
    </AuthProvider>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
}

const block = (name: RegExp) => screen.getAllByRole('heading', { level: 2 }).find((heading) => name.test(heading.textContent ?? ''))!.closest('section')!;

it('shows this week with the report definitions and what is still open', async () => {
  view();
  expect(screen.getByRole('heading', { level: 1, name: 'Since last time' })).toBeTruthy();
  await screen.findByText('BitLocker does not protect the system disk');
  const added = block(/^New issues$/);
  expect(within(added).getByText('2')).toBeTruthy();
  expect(within(added).getByText('Plus 1 opened because rules or policy changed (not in the number).')).toBeTruthy();
  const stillNew = block(/^Open issues found or back in the period/);
  expect(within(stillNew).getByText('BitLocker does not protect the system disk')).toBeTruthy();
  expect(within(stillNew).queryByText('Low free space on the system volume')).toBeNull();
  expect(within(stillNew).getByText('Firewall profile is off again')).toBeTruthy();
  expect(within(stillNew).getByText(/back \d/)).toBeTruthy();
  expect(within(block(/Verified fixed/)).getByText('3')).toBeTruthy();
  expect(within(block(/Other closures/)).getByText('2')).toBeTruthy();
  expect(within(block(/^Open issues with old data/)).getByText('1')).toBeTruthy();
  const silent = block(/^Customers without fresh data/);
  expect(within(silent).getByRole('link', { name: 'Breheim Bygg' })).toBeTruthy();
  expect(within(silent).getByText(/3 of 12 PCs without fresh data/)).toBeTruthy();
  const still = block(/^Critical issues still open/);
  expect(within(still).getByText('Two admins without MFA')).toBeTruthy();
  expect(within(still).queryByText('BitLocker does not protect the system disk')).toBeNull();
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('switches to last week, where none of the new problems is open any more', async () => {
  view();
  await screen.findByText('BitLocker does not protect the system disk');
  await userEvent.click(screen.getByRole('button', { name: /^Last week/ }));
  expect(screen.getByRole('button', { name: /^Last week/ }).getAttribute('aria-pressed')).toBe('true');
  expect(within(block(/^New issues$/)).getByText('4')).toBeTruthy();
  expect(within(block(/^Open issues found or back in the period/)).getByText('None of the issues found or back in the period is open now.')).toBeTruthy();
  // Last week's fixes and other closures are listed in that week's report.
  expect(within(block(/Verified fixed/)).getByRole('link', { name: 'See the weekly reports' })).toBeTruthy();
});
