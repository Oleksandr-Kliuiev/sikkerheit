import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { CurrentStaff, Organization, Revision, RevisionSummary } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { RevisionEditor } from './RevisionEditor';
import { RevisionsTab } from './RevisionsTab';

const organization = { id: '11111111-1111-4111-8111-111111111111', name: 'Fjord AS', status: 'active', timezone: 'Europe/Oslo',
  reportLanguage: 'nn', deletionDueAt: null } as unknown as Organization;
const me = '55555555-5555-4555-8555-555555555555';
const revisionId = '22222222-2222-4222-8222-222222222222';
const carriedId = '33333333-3333-4333-8333-333333333333';

function draft(overrides: Partial<Revision> = {}): Revision {
  return {
    id: revisionId, number: '1-2026', state: 'draft', periodStart: '2026-04-16T00:00:00Z', periodEnd: '2026-11-01T10:00:00Z',
    performerIds: [me], work: ['Oppgradert Aruba 6000.'], checklist: [{ key: 'ups', status: 'attention', note: 'Batteri gammalt.' }],
    devices: [], performers: [{ id: me, name: 'Kari Nordmann' }],
    recommendations: [{ id: carriedId, text: 'Lage ein responsplan.', status: 'open', createdInRevisionId: revisionId, updatedAt: '2026-11-01T10:00:00Z' }],
    metrics: [{ checkId: 'SYS-003', pass: 47, fail: 10, unknown: 7, manual: false, informational: false },
      { checkId: 'SYS-010', pass: 0, fail: 0, unknown: 9, manual: false, informational: true }],
    previousMetrics: [{ checkId: 'SYS-003', pass: 40, fail: 18, unknown: 0, manual: true, informational: false }],
    previousNumber: null, createdAt: '2026-11-01T10:00:00Z', createdBy: me, finalizedAt: null, finalizedBy: null, revision: 3,
    backups: { total: 7, ok: 6, failed: 1, unknown: 0, lastRestoreTestAt: '2026-09-22T10:00:00Z' }, directory: null,
    ...overrides,
  };
}

const calls: { method: string; path: string; body: unknown; ifMatch: string | null }[] = [];
let current: Revision;
let summaries: RevisionSummary[];

function respond() {
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const path = url.split('?')[0]!;
    const method = init?.method ?? 'GET';
    const headers = new Headers(init?.headers);
    const body = init?.body ? JSON.parse(init.body as string) : undefined;
    calls.push({ method, path, body, ifMatch: headers.get('If-Match') });
    const json = (value: unknown, status = 200, etag?: string) => new Response(JSON.stringify(value),
      { status, headers: { 'Content-Type': 'application/json', ...(etag ? { ETag: etag } : {}) } });
    if (path === '/api/v1/staff') {
      return json({ items: [
        { entraUserId: me, displayName: 'Kari Nordmann', roles: ['Technician'], lastSignInAt: null, active: true },
        { entraUserId: '66666666-6666-4666-8666-666666666666', displayName: 'Anders Nordmann', roles: ['Admin'], lastSignInAt: null, active: true },
      ], nextCursor: null });
    }
    if (path.endsWith('/revisions') && method === 'GET') return json({ items: summaries, nextCursor: null });
    if (path.endsWith('/revisions') && method === 'POST') return json(draft(), 201, '"1"');
    if (path.endsWith('/finalize')) {
      current = { ...current, state: 'final', finalizedAt: '2026-11-03T10:00:00Z', finalizedBy: me, revision: current.revision + 1 };
      return json(current, 200, `"${current.revision}"`);
    }
    if (path.endsWith(`/revisions/${revisionId}`) && method === 'PUT') {
      current = { ...current, ...body, revision: current.revision + 1,
        recommendations: body.recommendations.map((item: { id: string | null; text: string; status: string }, index: number) =>
          ({ ...item, id: item.id ?? `44444444-4444-4444-8444-44444444444${index}`, createdInRevisionId: revisionId, updatedAt: '2026-11-03T10:00:00Z' })),
        previousMetrics: body.previousMetrics.map((metric: object) => ({ ...metric, manual: true })) };
      return json(current, 200, `"${current.revision}"`);
    }
    if (path.endsWith(`/revisions/${revisionId}`)) return json(current, 200, `"${current.revision}"`);
    return json({});
  }));
}

function view(path: string, roles: CurrentStaff['roles'] = ['Technician']) {
  const staff = { entraUserId: me, displayName: 'Kari', roles, csrfToken: 'x' } as CurrentStaff;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <I18nProvider initial="en">
      <QueryClientProvider client={client}>
        <AuthProvider staff={staff}>
          <MemoryRouter initialEntries={[`/organizations/${organization.id}/${path}`]}>
            <Routes>
              <Route path="organizations/:organizationId" element={<Outlet context={organization} />}>
                <Route path="revisions" element={<RevisionsTab />} />
                <Route path="revisions/:revisionId" element={<RevisionEditor />} />
              </Route>
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
}

describe('Revisions', () => {
  beforeEach(() => {
    calls.length = 0;
    current = draft();
    summaries = [];
    respond();
  });
  afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

  it('creates the first revision with its start, end and the chosen performers and opens it', async () => {
    view('revisions');
    expect(await screen.findByText('No revisions yet.')).toBeDefined();
    await userEvent.click(screen.getByRole('button', { name: 'New revision' }));
    const dialog = screen.getByRole('dialog');
    const create = within(dialog).getByRole('button', { name: 'Create draft' }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    await userEvent.type(within(dialog).getByLabelText('Start of the period'), '2026-04-16');
    await userEvent.click(await within(dialog).findByLabelText('Anders Nordmann'));
    expect(create.disabled).toBe(false);
    await userEvent.click(create);
    await waitFor(() => expect(calls.some((call) => call.method === 'POST')).toBe(true));
    const sent = calls.find((call) => call.method === 'POST')!.body as { periodStart: string; performerIds: string[] };
    expect(new Date(sent.periodStart).getDate()).toBe(16);
    expect(sent.performerIds).toEqual([me, '66666666-6666-4666-8666-666666666666']);
    expect(await screen.findByRole('heading', { name: 'Revision 1\u20112026' })).toBeDefined();
  });

  it('starts a later revision where the last final one ended and allows one draft at a time', async () => {
    summaries = [{ id: revisionId, number: '1-2026', state: 'draft', periodStart: '2026-04-16T00:00:00Z', periodEnd: '2026-11-01T10:00:00Z', finalizedAt: null }];
    view('revisions');
    expect(await screen.findByRole('link', { name: 'Revision 1\u20112026' })).toBeDefined();
    expect(screen.queryByRole('button', { name: 'New revision' })).toBeNull();
    expect(screen.getByText(/already has a draft/)).toBeDefined();
  });

  it('shows not measured apart from in order and saves the draft in full with If-Match', async () => {
    view(`revisions/${revisionId}`);
    expect(await screen.findByText('47 of 64 check points in order')).toBeDefined();
    expect(screen.getByText('Not measured: 7')).toBeDefined();
    // An informational check is said to be shown only, not counted as not measured.
    expect(screen.getByText('For information, not assessed in the customer’s policy (9 check points)')).toBeDefined();
    expect(screen.queryByText('Not measured: 9')).toBeNull();
    expect(screen.getByText('Last revision (spreadsheet): 40 of 58 in order')).toBeDefined();
    expect(screen.getByText(/6 of 7 jobs in order, 1 with issues, 0 not measured/)).toBeDefined();
    await userEvent.selectOptions(within(screen.getByText('Restore test').closest('li')!).getByLabelText('Status'), 'ok');
    await userEvent.click(screen.getByRole('button', { name: 'Add equipment' }));
    const save = screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(screen.getByText('Give all equipment a name. (1)')).toBeDefined();
    await userEvent.type(screen.getByLabelText('Name'), 'HPE Aruba 2530');
    await userEvent.click(screen.getByRole('button', { name: 'Add suggestion' }));
    await userEvent.type(screen.getByLabelText('Suggestion 2'), 'Backup av M365.');
    // A suggestion of an earlier revision can only be closed, never removed.
    expect(screen.queryByRole('button', { name: 'Remove suggestion 1' })).toBeNull();
    await userEvent.click(save);
    await waitFor(() => expect(calls.some((call) => call.method === 'PUT')).toBe(true));
    const put = calls.find((call) => call.method === 'PUT')!;
    expect(put.ifMatch).toBe('"3"');
    const body = put.body as Record<string, unknown>;
    expect(body.periodEnd).toBe('2026-11-01T10:00:00Z');
    expect(body.checklist).toHaveLength(13);
    expect(body.checklist).toContainEqual({ key: 'restore_test', status: 'ok', note: null });
    expect(body.checklist).toContainEqual({ key: 'ups', status: 'attention', note: 'Batteri gammalt.' });
    expect(body.devices).toEqual([{ kind: 'switch', name: 'HPE Aruba 2530', model: null, version: null, action: 'checked', note: null }]);
    expect(body.recommendations).toEqual([{ id: carriedId, text: 'Lage ein responsplan.', status: 'open' },
      { id: null, text: 'Backup av M365.', status: 'open' }]);
    expect(body.previousMetrics).toEqual([{ checkId: 'SYS-003', pass: 40, fail: 18, unknown: 0 }]);
    expect(await screen.findByText('Everything is saved')).toBeDefined();
  });

  it('refuses angle brackets before the service does', async () => {
    view(`revisions/${revisionId}`);
    await userEvent.type(await screen.findByLabelText('Item 1'), ' <b>');
    expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/cannot be used in the text/)).toBeDefined();
    // The count stays in the words' own text: as a second child of the flex button it lost the space before it («text.(1)»).
    const problem = document.querySelector('.revision-bar-problem');
    expect(problem?.children).toHaveLength(1);
    expect(problem?.textContent).toMatch(/\S \(\d+\)$/);
  });

  it('completes the revision after saving unsaved changes and then shows it read-only', async () => {
    view(`revisions/${revisionId}`);
    await userEvent.type(await screen.findByLabelText('Item 1'), ' OK');
    await userEvent.click(screen.getByRole('button', { name: 'Complete the revision' }));
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByText('Unsaved changes are saved first.')).toBeDefined();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Complete' }));
    await waitFor(() => expect(calls.some((call) => call.path.endsWith('/finalize'))).toBe(true));
    const methods = calls.filter((call) => call.method !== 'GET').map((call) => [call.method, call.ifMatch]);
    expect(methods).toEqual([['PUT', '"3"'], ['POST', '"4"']]);
    expect(await screen.findByText(/cannot be changed\. The report/)).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
    // The points are text now, not fields: a long one is read whole on a phone.
    expect(screen.queryByLabelText('Item 1')).toBeNull();
    expect(document.querySelector('.revision-work-done')?.textContent).toContain('Oppgradert Aruba 6000.');
  });

  it('shows a final revision read-only to a reader', async () => {
    current = draft({ state: 'final', finalizedAt: '2026-11-02T10:00:00Z', finalizedBy: me, previousNumber: '2-2025' });
    view(`revisions/${revisionId}`, ['Reader']);
    expect(await screen.findByRole('button', { name: 'Download PDF' })).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Add equipment' })).toBeNull();
    expect(screen.queryByText('Figures of the last revision')).toBeNull();
    expect(screen.getByText(/Kari Nordmann/)).toBeDefined();
  });

  it('links only to the sections that the page shows', async () => {
    const jumps = async () => within(await screen.findByRole('navigation', { name: 'Jump to section' })).getAllByRole('link')
      .map((link) => link.getAttribute('href')!.slice(1));
    view(`revisions/${revisionId}`);
    expect(await jumps()).toContain('revision-previous-title');
    for (const id of await jumps()) expect(document.getElementById(id), id).not.toBeNull();
    cleanup();

    // Completed, and nobody typed the figures of the revision before it: the section is not there, and no link leads to it.
    current = draft({ state: 'final', finalizedAt: '2026-11-02T10:00:00Z', finalizedBy: me, previousMetrics: [] });
    view(`revisions/${revisionId}`);
    expect(await jumps()).not.toContain('revision-previous-title');
    for (const id of await jumps()) expect(document.getElementById(id), id).not.toBeNull();
  });
});
