import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Finding } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { FindingDrawer, subjectText } from './FindingDrawer';
import { ToastProvider } from './Toasts';
import { unreadable } from '../lib/readable-text';

const finding = (patch: Partial<Finding> = {}) => ({
  id: 'f-1', organizationId: 'org-a', checkId: 'M365-002', title: 'Two admins without MFA',
  subject: { type: 'user', key: 'u-1', displayName: 'Anders Berg', deviceId: null }, technicalState: 'open', workflowState: 'new',
  assessmentResult: 'fail', freshness: 'fresh', severity: 'critical', revision: 3, recommendation: 'Register an MFA method.',
  openedAt: '2026-10-23T02:10:00Z', latestObservedAt: '2026-10-23T02:10:00Z', assigneeId: null, dueAt: null,
  workflowReason: null, reviewAt: null, workflowDecidedBy: null, ...patch,
} as Finding);

/** A synthetic service: the run completes on its first read and decides whether the fresh result passes. */
function service({ passes, device = false, patch = {} }: { passes: boolean; device?: boolean; patch?: Partial<Finding> }) {
  const state = { resolved: false, posts: [] as { url: string; body: unknown }[], ticket: patch.ateraTicket ?? null };
  const base = device ? finding({ checkId: 'WIN-002', subject: { type: 'volume', key: 'C:', displayName: 'C:', deviceId: 'dev-9' } }) : finding(patch);
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') {
      state.posts.push({ url, body: JSON.parse(String(init.body)) });
      if (url.endsWith('/atera-link')) {
        const { url: link } = JSON.parse(String(init.body)) as { url: string | null };
        state.ticket = link ? { url: link, linkedAt: '2026-10-23T09:00:00Z', linkedBy: 'worker' } : null;
        return new Response(null, { status: 204 });
      }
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
    if (url.includes('/assessments?')) return Response.json({ items: [{ explanation: 'No MFA method is registered.' }], nextCursor: null });
    return Response.json({ ...base, ateraTicket: state.ticket, ...(state.resolved ? { technicalState: 'resolved' } : {}) }, { headers: { ETag: '"3"' } });
  });
  vi.stubGlobal('fetch', fetch);
  return state;
}

function open(role: 'Admin' | 'Technician' | 'Reader' = 'Technician') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const onClose = vi.fn();
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><MemoryRouter><ToastProvider>
    <AuthProvider staff={{ entraUserId: 'worker', displayName: 'Kari Nordmann', roles: [role], csrfToken: 'synthetic' } as CurrentStaff}>
      <FindingDrawer organizationId="org-a" findingId="f-1" organizationName="Fjord AS" onClose={onClose} />
    </AuthProvider>
  </ToastProvider></MemoryRouter></QueryClientProvider></I18nProvider>);
  return onClose;
}

beforeEach(() => { document.documentElement.dataset.motion = 'reduced'; });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

it('closes a finding only after a new collection shows that the check passes', async () => {
  const state = service({ passes: true });
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await userEvent.click(screen.getByRole('button', { name: /Request a new collection/ }));
  // The card says when; the history line says the same words.
  expect(await screen.findByText(/^Verified fixed \d/)).toBeTruthy();
  expect(screen.getByText(/^Verified fixed: a new collection/)).toBeTruthy();
  expect(state.posts[0]?.url).toBe('/api/v1/organizations/org-a/collection-runs');
  expect(typeof (state.posts[0]?.body as { idempotencyKey: string }).idempotencyKey).toBe('string');
  expect(screen.queryByRole('button', { name: /Request a new collection/ })).toBeNull();
  // No dictionary keys, ids, contract codes or empty values in what the reader sees.
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('says plainly when the fresh result still fails', async () => {
  service({ passes: false });
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await userEvent.click(screen.getByRole('button', { name: /Request a new collection/ }));
  expect(await screen.findByText('Still not passed.')).toBeTruthy();
  expect(screen.queryByText(/^Verified fixed \d/)).toBeNull();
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
  await screen.findByText('No Atera ticket yet.');
  expect(screen.queryByRole('button', { name: /Request a new collection/ })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Create ticket in Atera' })).toBeNull();
  expect(screen.queryByRole('button', { name: /Change or remove/ })).toBeNull();
});

it('shows readers the ticket and no way to change it', async () => {
  service({ passes: true, patch: { ateraTicket: { url: 'https://app.atera.com/new/ticket/123', linkedAt: '2026-10-23T09:00:00Z', linkedBy: 'worker' } } });
  open('Reader');
  expect(await screen.findByRole('link', { name: 'Open Atera ticket #123 in Atera (new tab)' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: /Change or remove/ })).toBeNull();
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('has no assignee, deadline, start or take controls: the work is done in Atera', async () => {
  service({ passes: false, patch: { assigneeId: 'worker', dueAt: '2026-10-30T09:00:00Z', workflowState: 'in_progress' } });
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await screen.findByRole('button', { name: 'Create ticket in Atera' });
  for (const name of [/^Take/, /Start work/, /Back to new/, /Save follow-up/]) expect(screen.queryByRole('button', { name })).toBeNull();
  for (const label of [/Assignee/, /Responsible/, /^Deadline/, /^Due/]) expect(screen.queryByLabelText(label)).toBeNull();
  expect(document.querySelector('input[type="datetime-local"]')).toBeNull();
  expect(document.querySelector('select')).toBeNull();
});

it('offers one risk decision, with a review date half a year ahead', async () => {
  service({ passes: false });
  open('Admin');
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  expect(await screen.findByRole('button', { name: 'Accept risk' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Suppress issue' })).toBeNull();
  const review = screen.getByLabelText('Review by') as HTMLInputElement;
  const days = (Date.parse(review.value) - Date.now()) / 86_400_000;
  expect(days).toBeGreaterThan(170);
  expect(days).toBeLessThan(190);
});

it('makes creating the ticket the main step, and asking for a new collection the main step after that', async () => {
  const state = service({ passes: false });
  const user = userEvent.setup();
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  const create = await screen.findByRole('button', { name: 'Create ticket in Atera' });
  expect(create.className).toContain('button-primary');
  expect(screen.getByRole('button', { name: /Request a new collection/ }).className).toContain('button-secondary');
  await user.click(create);
  expect(screen.getByRole('heading', { name: 'Create ticket in Atera' })).toBeTruthy();
  await waitFor(() => expect(screen.getByRole<HTMLTextAreaElement>('textbox', { name: 'Ticket text' }).value).toContain('No MFA method is registered.'));
  const text = screen.getByRole<HTMLTextAreaElement>('textbox', { name: 'Ticket text' }).value;
  expect(text.split('\n')[0]).toBe('Fjord AS: Two admins without MFA (Anders Berg)');
  expect(text).toContain('What to do: Register an MFA method.');
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
  await user.type(screen.getByRole('textbox', { name: 'Link or ticket number from Atera' }), '48213');
  await user.click(screen.getByRole('button', { name: 'Link the ticket' }));
  expect(await screen.findByRole('link', { name: 'Open Atera ticket #48213 in Atera (new tab)' })).toBeTruthy();
  expect(state.posts[0]).toEqual({ url: '/api/v1/organizations/org-a/findings/f-1/atera-link',
    body: { url: 'https://app.atera.com/new/ticket/48213', customerAndFindingConfirmed: true } });
  expect(await screen.findByText('Atera ticket #48213 is linked.')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Create ticket in Atera' })).toBeNull();
  expect(screen.getByRole('button', { name: /Request a new collection/ }).className).toContain('button-primary');
  // The dialog closed without taking the panel with it.
  expect(screen.getByRole('heading', { name: 'Two admins without MFA' })).toBeTruthy();
  expect(screen.queryByRole('heading', { name: 'Create ticket in Atera' })).toBeNull();
});

it('does not offer a ticket for an accepted risk or a closed finding', async () => {
  service({ passes: false, patch: { workflowState: 'risk_accepted' } });
  open();
  await screen.findByRole('button', { name: /Request a new collection/ });
  expect(screen.queryByRole('button', { name: 'Create ticket in Atera' })).toBeNull();
  expect(screen.getByRole('button', { name: /Request a new collection/ }).className).toContain('button-primary');
  cleanup();
  service({ passes: false, patch: { technicalState: 'resolved' } });
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  expect(screen.queryByRole('button', { name: 'Create ticket in Atera' })).toBeNull();
});

it('reads an internal id as «no name», never as the id', () => {
  const t = (key: string) => key;
  const subject = (displayName: string | null, key: string) => subjectText({ subject: { type: 'device', key, displayName, deviceId: null } }, t);
  expect(subject('KONTOR-01', '11111111-2222-4333-8444-555555555555')).toBe('KONTOR-01');
  expect(subject(null, '11111111-2222-4333-8444-555555555555')).toBe('subject.unnamed');
  expect(subject(null, 'booking@')).toBe('booking@');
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
    return Response.json(finding({ ateraTicket: null }), { headers: { ETag: '"3"' } });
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
  expect(await screen.findByText('All modules read · assessing results')).toBeTruthy();
  expect(screen.getByText('Collection: Assessing results.').getAttribute('role')).toBe('status');
  expect(screen.getByRole('progressbar').getAttribute('value')).toBe('14');
});
