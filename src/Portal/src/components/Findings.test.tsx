import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Finding } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { FindingsList } from './Findings';

const base = { organizationId: 'org-a', technicalState: 'open', workflowState: 'new', severity: 'critical', freshness: 'fresh', checkId: 'M365-001',
  subject: { type: 'user', displayName: 'Synthetic user', key: 'user' }, openedAt: '2026-10-17T10:00:00Z', dueAt: '2020-01-01T10:00:00Z', assigneeId: 'worker' };
const row = (id: number, patch: object = {}) => ({ ...base, id: `finding-${id}`, title: `Missing MFA ${id}`, ...patch } as unknown as Finding);

function view(role: 'Technician' | 'Reader', items = [row(1), row(2)]) {
  const fetch = vi.fn(async (url: string) => {
    if (url.includes('/staff')) return Response.json({ items: [{ entraUserId: 'worker', displayName: 'Technician', active: true, roles: ['Technician'] }], nextCursor: null });
    if (url.includes('/assessments?')) return Response.json({ items: [], nextCursor: null });
    if (url.includes('/organizations/')) return Response.json(items.find((finding) => url.endsWith(finding.id)), { headers: { ETag: '"7"' } });
    return Response.json({ items, nextCursor: 'unloaded-page' });
  });
  vi.stubGlobal('fetch', fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="en"><QueryClientProvider client={client}>
    <AuthProvider staff={{ entraUserId: 'worker', roles: [role], csrfToken: 'synthetic' } as CurrentStaff}>
      <FindingsList organizationId={null} />
    </AuthProvider>
  </QueryClientProvider></I18nProvider>);
  return fetch;
}

afterEach(() => { cleanup(); localStorage.clear(); vi.unstubAllGlobals(); });

it('has no bulk assignment, deadlines or personal views: the work is followed in Atera', async () => {
  const fetch = view('Technician');
  await screen.findByText('Missing MFA 1');
  // A row with a date in the past and an assignee still has neither deadline nor owner on screen.
  expect(screen.queryByRole('columnheader', { name: /Due|Deadline/ })).toBeNull();
  expect(screen.queryByRole('checkbox', { name: /Select/ })).toBeNull();
  expect(document.querySelector('tbody input')).toBeNull();
  for (const name of ['My tasks', 'Overdue', 'Work in progress', 'Due', 'Deadline']) expect(screen.queryByRole('button', { name })).toBeNull();
  expect(screen.queryByText('Overdue')).toBeNull();
  expect(screen.getByRole('group', { name: 'Preset views' })).toBeTruthy();
  expect(within(screen.getByRole('group', { name: 'Preset views' })).getAllByRole('button').map((button) => button.textContent))
    .toEqual(['All open issues', 'Critical to be fixed']);
  expect(fetch.mock.calls.some(([url]) => url.includes('assignedTo') || url.includes('overdue'))).toBe(false);
  await userEvent.click(screen.getByText('More filters'));
  expect(screen.queryByRole('checkbox', { name: 'In progress' })).toBeNull();
  expect(screen.getByRole('checkbox', { name: 'Risk accepted' })).toBeTruthy();
});

it('sorts by severity or by newest only', async () => {
  view('Reader');
  await screen.findByText('Missing MFA 1');
  expect(within(screen.getByRole('group', { name: 'Sort' })).getAllByRole('button').map((button) => button.textContent)).toEqual(['Severity', 'Newest']);
});

it('shows in «Work» the ticket, the decision or the existing word, and a click on the ticket stays in Atera', async () => {
  view('Reader', [
    row(1, { ateraTicket: { url: 'https://app.atera.com/new/ticket/48213', linkedAt: '2026-10-20T10:00:00Z', linkedBy: 'worker' } }),
    row(2, { workflowState: 'risk_accepted' }),
    row(3, { workflowState: 'suppressed' }),
    row(4),
  ]);
  await screen.findByText('Missing MFA 1');
  const work = (title: string) => screen.getByText(title).closest('tr')!.textContent;
  expect(work('Missing MFA 1')).toContain('Atera ticket #48213');
  expect(work('Missing MFA 2')).toContain('Risk accepted');
  expect(work('Missing MFA 3')).toContain('Suppressed');
  expect(work('Missing MFA 4')).toMatch(/No ticket/);
  const link = screen.getByRole('link', { name: 'Open Atera ticket #48213 in Atera (new tab)' });
  await userEvent.click(link);
  expect(document.querySelector('dialog[open]')).toBeNull();
  expect(screen.queryByRole('heading', { name: 'Missing MFA 1' })).toBeNull();
});

it('opens a view saved with «My tasks» and «Overdue» without those filters', async () => {
  localStorage.setItem('sikkerheit.finding-views.v1.worker', JSON.stringify([{ name: 'Old view', filters: { technicalState: ['open'], assignedTo: 'me', overdue: 'true', severity: ['warning'] } }]));
  const fetch = view('Technician');
  await screen.findByText('Missing MFA 1');
  await userEvent.click(screen.getByText('Saved views'));
  await userEvent.click(screen.getByRole('button', { name: 'Old view' }));
  await screen.findByText('Missing MFA 1');
  const asked = fetch.mock.calls.map(([url]) => url);
  expect(asked.some((url) => url.includes('severity=warning'))).toBe(true);
  expect(asked.some((url) => url.includes('assignedTo') || url.includes('overdue'))).toBe(false);
});

it('resets cursor pagination when changing views', async () => {
  const fetch = view('Technician');
  await screen.findByText('Missing MFA 1');
  await userEvent.click(screen.getByRole('button', { name: 'Critical to be fixed' }));
  await screen.findByText('Missing MFA 1');
  expect(fetch.mock.calls.some(([url]) => url.includes('severity=critical') && url.includes('workflowState=new') && !url.includes('cursor='))).toBe(true);
  expect(screen.getByRole('button', { name: 'Critical to be fixed' }).getAttribute('aria-pressed')).toBe('true');
});
