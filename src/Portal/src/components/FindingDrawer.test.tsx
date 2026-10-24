import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Finding } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { FindingDrawer } from './FindingDrawer';

const finding = (patch: Partial<Finding> = {}) => ({
  id: 'f-1', organizationId: 'org-a', checkId: 'M365-002', title: 'Two admins without MFA',
  subject: { type: 'user', key: 'u-1', displayName: 'Anders Berg', deviceId: null }, technicalState: 'open', workflowState: 'new',
  assessmentResult: 'fail', freshness: 'fresh', severity: 'critical', revision: 3, recommendation: 'Register an MFA method.',
  openedAt: '2026-10-23T02:10:00Z', latestObservedAt: '2026-10-23T02:10:00Z', assigneeId: null, dueAt: null,
  workflowReason: null, reviewAt: null, workflowDecidedBy: null, ...patch,
} as Finding);

/** A synthetic service: the run completes on its first read and decides whether the fresh result passes. */
function service({ passes, device = false }: { passes: boolean; device?: boolean }) {
  const state = { resolved: false, posts: [] as { url: string; body: unknown }[] };
  const base = device ? finding({ checkId: 'WIN-002', subject: { type: 'volume', key: 'C:', displayName: 'C:', deviceId: 'dev-9' } }) : finding();
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') {
      state.posts.push({ url, body: JSON.parse(String(init.body)) });
      if (url.endsWith('/scan-requests')) return Response.json({ id: 'scan-1', state: 'requested', expiresAt: '2026-10-24T08:30:00Z' }, { status: 202 });
      return Response.json({ id: 'run-1', trigger: 'manual', state: 'queued', queuedAt: '2026-10-23T08:31:00Z', startedAt: null,
        completedAt: null, failureCode: null, capabilities: [] }, { status: 202 });
    }
    if (url.includes('/collection-runs')) {
      if (passes) state.resolved = true;
      return Response.json({ items: [{ id: 'run-1', trigger: 'manual', state: 'completed', queuedAt: '2026-10-23T08:31:00Z',
        startedAt: '2026-10-23T08:31:05Z', completedAt: '2026-10-23T08:32:00Z', failureCode: null, capabilities: [] }], nextCursor: null });
    }
    if (url.includes('/events')) {
      const events = [{ id: 'e-1', occurredAt: '2026-10-23T02:10:00Z', eventType: 'opened', cause: 'source_change' }];
      if (state.resolved) events.push({ id: 'e-2', occurredAt: '2026-10-23T08:32:00Z', eventType: 'resolved', cause: 'source_change' });
      return Response.json({ items: events, nextCursor: null });
    }
    if (url.includes('/staff')) return Response.json({ items: [], nextCursor: null });
    return Response.json(state.resolved ? { ...base, technicalState: 'resolved' } : base, { headers: { ETag: '"3"' } });
  });
  vi.stubGlobal('fetch', fetch);
  return state;
}

function open(role: 'Technician' | 'Reader' = 'Technician') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const onClose = vi.fn();
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter>
    <AuthProvider staff={{ entraUserId: 'worker', displayName: 'Kari Nordmann', roles: [role], csrfToken: 'synthetic' } as CurrentStaff}>
      <FindingDrawer organizationId="org-a" findingId="f-1" organizationName="Fjord AS" onClose={onClose} />
    </AuthProvider>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
  return onClose;
}

beforeEach(() => { document.documentElement.dataset.motion = 'reduced'; });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

it('closes a finding only after a new collection shows that the check passes', async () => {
  const state = service({ passes: true });
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await userEvent.click(screen.getByRole('button', { name: /Request a new collection/ }));
  expect(await screen.findByText(/^Verified resolved/)).toBeTruthy();
  expect(state.posts[0]?.url).toBe('/api/v1/organizations/org-a/collection-runs');
  expect(typeof (state.posts[0]?.body as { idempotencyKey: string }).idempotencyKey).toBe('string');
  expect(screen.queryByRole('button', { name: /Request a new collection/ })).toBeNull();
});

it('says plainly when the fresh result still fails', async () => {
  service({ passes: false });
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await userEvent.click(screen.getByRole('button', { name: /Request a new collection/ }));
  expect(await screen.findByText('Still not passed.')).toBeTruthy();
  expect(screen.queryByText(/^Verified resolved/)).toBeNull();
});

it('asks the device for a scan when an agent check is to be confirmed', async () => {
  const state = service({ passes: false, device: true });
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await userEvent.click(screen.getByRole('button', { name: /Request a new collection/ }));
  expect(await screen.findByText(/delivered at the next check-in/)).toBeTruthy();
  expect(state.posts[0]).toEqual({ url: '/api/v1/organizations/org-a/devices/dev-9/scan-requests',
    body: expect.objectContaining({ reason: 'verify_remediation' }) });
});

it('offers readers no work controls', async () => {
  service({ passes: true });
  open('Reader');
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  expect(screen.queryByRole('button', { name: /Request a new collection/ })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Take it' })).toBeNull();
});

/** A run that is still running, as listCollectionRuns shows it while the modules are read. */
function running(progress: { phase: 'collecting' | 'assessing'; module: string | null }, capabilities: { module: string; status: string }[]) {
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') {
      return Response.json({ id: 'run-1', trigger: 'manual', state: 'queued', queuedAt: '2026-10-23T08:31:00Z', startedAt: null,
        completedAt: null, failureCode: null, capabilities: [], progress: null }, { status: 202 });
    }
    if (url.includes('/collection-runs')) {
      return Response.json({ items: [{ id: 'run-1', trigger: 'manual', state: 'running', queuedAt: '2026-10-23T08:31:00Z',
        startedAt: '2026-10-23T08:31:05Z', completedAt: null, failureCode: null, capabilities, progress: { ...progress, modulesTotal: 14 } }],
      nextCursor: null });
    }
    if (url.includes('/events')) return Response.json({ items: [], nextCursor: null });
    if (url.includes('/staff')) return Response.json({ items: [], nextCursor: null });
    return Response.json(finding(), { headers: { ETag: '"3"' } });
  }));
}

it('shows the module that is read now and announces only the phase', async () => {
  running({ phase: 'collecting', module: 'users' }, [{ module: 'tenant', status: 'available' }]);
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await userEvent.click(screen.getByRole('button', { name: /Request a new collection/ }));
  expect(await screen.findByText('Reading Users · 1 of 14 modules')).toBeTruthy();
  expect(screen.getByText('Collection: Collecting.').getAttribute('role')).toBe('status');
  // The module line is not in a live region: it changes every few seconds.
  expect(screen.getByText('Reading Users · 1 of 14 modules').closest('[role="status"]')).toBeNull();
  const bar = screen.getByRole('progressbar', { name: 'Collection progress' });
  expect([bar.getAttribute('value'), bar.getAttribute('max')]).toEqual(['1', '14']);
});

it('moves to the assessment once every module is read', async () => {
  running({ phase: 'assessing', module: null }, [{ module: 'tenant', status: 'available' }, { module: 'users', status: 'available' }]);
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await userEvent.click(screen.getByRole('button', { name: /Request a new collection/ }));
  expect(await screen.findByText('All modules read · assessing findings')).toBeTruthy();
  expect(screen.getByText('Collection: Assessing findings.').getAttribute('role')).toBe('status');
  expect(screen.getByRole('progressbar').getAttribute('value')).toBe('14');
});
