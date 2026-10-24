import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Finding } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { BulkFindingWork } from './BulkFindingWork';
import { ToastProvider } from './Toasts';

const worker = { entraUserId: 'worker', displayName: 'Technician', roles: ['Technician'], csrfToken: 'synthetic' } as CurrentStaff;

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('previews current assignments and sends no changes until the reviewed batch is confirmed', async () => {
  const finding = { id: 'finding-1', organizationId: 'org-a', title: 'Missing MFA', technicalState: 'open', workflowState: 'new',
    assigneeId: null, dueAt: null } as Finding;
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    if (url.includes('/staff')) return Response.json({ items: [{ entraUserId: 'worker', displayName: 'Technician', active: true, roles: ['Technician'] }], nextCursor: null });
    if (init?.method === 'PATCH') return Response.json({ ...finding, assigneeId: 'worker' });
    return Response.json(finding, { headers: { ETag: '"7"' } });
  });
  vi.stubGlobal('fetch', fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const clear = vi.fn();
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><AuthProvider staff={worker}>
    <BulkFindingWork selected={[finding]} organizationNames={new Map([['org-a', 'Fjord AS']])} onClear={clear} />
  </AuthProvider></QueryClientProvider></I18nProvider>);
  await screen.findByRole('option', { name: 'Technician' });
  await userEvent.selectOptions(screen.getByLabelText('Assignee'), 'worker');
  await userEvent.click(screen.getByRole('button', { name: 'Review selected changes' }));
  expect(await screen.findByRole('heading', { name: 'Review bulk changes' })).toBeTruthy();
  expect(screen.getByText('Fjord AS')).toBeTruthy();
  expect(fetch.mock.calls.filter(([, init]) => init?.method === 'PATCH')).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Apply to 1 findings' }));
  await waitFor(() => expect(screen.getByText('Applied')).toBeTruthy());
  const writes = fetch.mock.calls.filter(([, init]) => init?.method === 'PATCH');
  expect(writes).toHaveLength(1);
  expect(new Headers(writes[0]![1]!.headers).get('If-Match')).toBe('"7"');
  expect(clear).not.toHaveBeenCalled();
});

it('takes the selected findings at once and gives them back with «Undo»', async () => {
  const state = { id: 'finding-1', organizationId: 'org-a', title: 'Missing MFA', technicalState: 'open', workflowState: 'new',
    assigneeId: null as string | null, dueAt: null, revision: 7 };
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    if (url.includes('/staff')) return Response.json({ items: [], nextCursor: null });
    if (init?.method === 'PATCH') {
      if (new Headers(init.headers).get('If-Match') !== `"${state.revision}"`) return Response.json({ code: 'revision_mismatch' }, { status: 412 });
      Object.assign(state, JSON.parse(String(init.body)), { revision: state.revision + 1 });
    }
    return Response.json(state, { headers: { ETag: `"${state.revision}"` } });
  });
  vi.stubGlobal('fetch', fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const clear = vi.fn();
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><ToastProvider><AuthProvider staff={worker}>
    <BulkFindingWork selected={[state as unknown as Finding]} onClear={clear} />
  </AuthProvider></ToastProvider></QueryClientProvider></I18nProvider>);
  await userEvent.click(screen.getByRole('button', { name: 'Take them' }));
  expect(await screen.findByText('Assigned to you and set to In progress: 1.')).toBeTruthy();
  expect(state).toMatchObject({ assigneeId: 'worker', workflowState: 'in_progress' });
  expect(clear).toHaveBeenCalled();
  // jsdom does not show popovers, so the notice region counts as hidden there; in a browser it is on top.
  await userEvent.click(screen.getByRole('button', { name: 'Undo', hidden: true }));
  await waitFor(() => expect(state).toMatchObject({ assigneeId: null, workflowState: 'new' }));
});
