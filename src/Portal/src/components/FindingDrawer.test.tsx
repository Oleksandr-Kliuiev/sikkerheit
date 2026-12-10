import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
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

/** A synthetic service for one finding: closed by a fresh collection, or for another reason. */
function service(patch: Partial<Finding> = {}, closedBy: 'source_change' | 'subject_removed' | null = 'source_change') {
  const state = { posts: [] as { url: string; body: unknown }[], finding: finding({ technicalState: 'resolved', ...patch }) };
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') {
      const body = JSON.parse(String(init.body)) as { url?: string | null; decision?: string };
      state.posts.push({ url, body });
      if (url.endsWith('/atera-link')) {
        state.finding = { ...state.finding, ateraTicket: body.url ? { url: body.url, linkedAt: '2026-10-23T09:00:00Z', linkedBy: 'worker' } : null } as Finding;
        return new Response(null, { status: 204 });
      }
      state.finding = { ...state.finding, workflowState: 'new', workflowReason: null, reviewAt: null } as Finding;
      return Response.json(state.finding, { headers: { ETag: '"4"' } });
    }
    if (url.includes('/events')) {
      const events = [{ id: 'e-1', occurredAt: '2026-10-23T02:10:00Z', eventType: 'opened', cause: 'source_change' }];
      if (closedBy) events.push({ id: 'e-2', occurredAt: '2026-10-23T08:32:00Z', eventType: 'resolved', cause: closedBy });
      return Response.json({ items: events, nextCursor: null });
    }
    if (url.includes('/staff')) return Response.json({ items: [], nextCursor: null });
    if (url.includes('/assessments?')) return Response.json({ items: [{ explanation: 'No MFA method is registered.' }], nextCursor: null });
    return Response.json(state.finding, { headers: { ETag: '"3"' } });
  }));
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

const ticket = { url: 'https://app.atera.com/new/ticket/123', linkedAt: '2026-10-23T09:00:00Z', linkedBy: 'worker' };

beforeEach(() => { document.documentElement.dataset.motion = 'reduced'; });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

it('says that a new collection confirmed the fix, in the card and in the history', async () => {
  service();
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  // The card says when; the history line says the same words.
  expect(await screen.findByText(/^Verified fixed \d/)).toBeTruthy();
  expect(screen.getByText(/^Verified fixed: a new collection/)).toBeTruthy();
  // No dictionary keys, ids, contract codes or empty values in what the reader sees.
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('names another reason for the closure and does not call it verified', async () => {
  service({}, 'subject_removed');
  open();
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  expect(await screen.findByText(/^Not counted as fixed\./)).toBeTruthy();
  expect(screen.queryByText(/^Verified fixed \d/)).toBeNull();
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('has no work on a closed finding: no collection, no new ticket, no new risk decision', async () => {
  service();
  open('Admin');
  await screen.findByRole('heading', { name: 'Two admins without MFA' });
  await screen.findByText(/^Verified fixed \d/);
  for (const name of [/Request a new collection/, 'Create ticket in Atera', 'Accept risk', /^Take/, /Start work/]) {
    expect(screen.queryByRole('button', { name })).toBeNull();
  }
  expect(document.querySelector('.dialog-footer')).toBeNull();
  expect(document.querySelector('input, textarea, select')).toBeNull();
});

it('shows readers the ticket and no way to change it', async () => {
  service({ ateraTicket: ticket });
  open('Reader');
  expect(await screen.findByRole('link', { name: 'Open Atera ticket #123 in Atera (new tab)' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: /Change or remove/ })).toBeNull();
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('lets a technician change the ticket link without closing the panel', async () => {
  service({ ateraTicket: ticket });
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: /Change or remove/ }));
  expect(screen.getAllByRole('dialog').length).toBe(2);
  await user.keyboard('{Escape}');
  expect(screen.getByRole('heading', { name: 'Two admins without MFA' })).toBeTruthy();
});

it('shows the decision the finding carried and lets only an administrator withdraw it', async () => {
  const patch = { workflowState: 'risk_accepted', workflowReason: 'The customer accepts the risk until March.', reviewAt: '2027-03-01T09:00:00Z' } as Partial<Finding>;
  service(patch);
  open();
  expect(await screen.findByText(/The customer accepts the risk until March\./)).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Withdraw the decision' })).toBeNull();
  cleanup();
  const state = service(patch);
  open('Admin');
  await userEvent.click(await screen.findByRole('button', { name: 'Withdraw the decision' }));
  expect(state.posts[0]).toEqual({ url: '/api/v1/organizations/org-a/findings/f-1/risk-decisions', body: { decision: 'withdrawn' } });
});

it('reads an internal id as «no name», never as the id', () => {
  const t = (key: string) => key;
  const subject = (displayName: string | null, key: string) => subjectText({ subject: { type: 'device', key, displayName, deviceId: null } }, t);
  expect(subject('KONTOR-01', '11111111-2222-4333-8444-555555555555')).toBe('KONTOR-01');
  expect(subject(null, '11111111-2222-4333-8444-555555555555')).toBe('subject.unnamed');
  expect(subject(null, 'booking@')).toBe('booking@');
});
