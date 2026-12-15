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
        result: 'fail', evaluatedPolicyVersion: 2, reasons: check === 'WIN-018' ? [
          { code: 'inactivitySeconds', subject: 'inactivitySeconds', actual: '0', required: '900' },
          { code: 'minimumPasswordLength', subject: 'minimumPasswordLength', actual: '7', required: '14' },
          { code: 'lockoutThreshold', subject: 'lockoutThreshold', actual: '0', required: '10' },
        ] : [], explanation: 'Explained.' })), nextCursor: null });
    }
    if (url.includes('/policy-revisions')) return Response.json({ items: [], nextCursor: null });
    if (url.includes('/findings?')) return Response.json({ items: findings, nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  });
  vi.stubGlobal('fetch', fetch);
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); delete document.documentElement.dataset.motion; });

function view(entry = '/', roles: string[] = ['Technician']) {
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <AuthProvider staff={{ entraUserId: 'worker', roles, csrfToken: 'synthetic' } as CurrentStaff}>
      <MemoryRouter initialEntries={[entry]}><FindingGroups organizationId={org} organizationName="IRAS" /><Address /></MemoryRouter>
    </AuthProvider>
  </QueryClientProvider></I18nProvider>);
}

it('shows one row per check with its scope and the action hidden from assistive technology', async () => {
  view();
  const row = await screen.findByRole('button', { name: /Login policy does not meet the standard/ });
  expect(row.textContent).toContain('2 PCs: GLENN, NILS2022');
  expect(screen.getAllByRole('listitem')).toHaveLength(2);
  // The chevron is decorative. The button name comes from its content.
  expect(row.querySelector('.finding-row-chevron')?.getAttribute('aria-hidden')).toBe('true');
  expect(row.getAttribute('aria-label')).toBeNull();
});

it('opens the dialog with the facts per PC, walks to the other deviation and returns focus to its row', async () => {
  view();
  await userEvent.click(await screen.findByRole('button', { name: /Login policy/ }));
  const dialog = await screen.findByRole('dialog', { name: 'Login policy does not meet the standard' });
  expect(screen.getByLabelText('address').textContent).toBe('?check=WIN-018');
  const table = await within(dialog).findByRole('table');
  await within(table).findByRole('rowheader', { name: 'GLENN' });
  expect(await within(table).findAllByText(/0 s · Required ≤ 900 s/)).toHaveLength(2);
  expect(within(table).getAllByText(/7 · Required ≥ 14/)[0]!.closest('td')!.className).toContain('fact-bad');
  expect(within(table).getAllByText(/Policy v2/)).toHaveLength(2);
  expect(within(dialog).getByText('Risk')).toBeTruthy();
  expect(within(dialog).getByText('net accounts').tagName).toBe('CODE');
  // A pending restart comes before the sign-in settings, as in the reports, although it is younger.
  expect(within(dialog).getByText('2 of 2')).toBeTruthy();

  await userEvent.click(within(dialog).getByRole('button', { name: 'Previous' }));
  await screen.findByRole('dialog', { name: 'Pending restart' });
  expect(screen.getByLabelText('address').textContent).toBe('?check=WIN-007');

  // jsdom has no Escape on <dialog>; the browser check covers it. The close button takes the same path.
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Close' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(screen.getByLabelText('address').textContent).toBe('');
  await waitFor(() => expect(document.activeElement?.id).toBe('finding-group-WIN-007'));
});

it('asks every PC of the deviation for a new check', async () => {
  const devices = ['GLENN', 'NILS2022'].map(name => ({ id: 'dev-' + name, displayName: name, latestScanRequest: null as object | null }));
  const fallback = fetch.getMockImplementation() as (url: string, init?: RequestInit) => Promise<Response>;
  fetch.mockImplementation(async (url: string, init?: RequestInit) => {
    if (url.includes('/devices?')) return Response.json({items: devices, nextCursor: null});
    if (url.endsWith('/scan-requests')) {
      const device = devices.find(d => url.includes(d.id))!;
      device.latestScanRequest = { id: device.id, state: 'requested', createdAt: '2026-12-09T10:00:00Z', expiresAt: '2026-12-10T10:00:00Z' };
      return Response.json(device.latestScanRequest, { status: 202 });
    }
    return fallback(url, init);
  });
  view('/?check=WIN-018');
  const dialog = await screen.findByRole('dialog', { name: /Login policy/ });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Request a new collection' }));
  await within(dialog).findByRole('button', { name: 'Waiting for the agent' });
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

/** A service with a memory: decisions and ticket links change the findings, each finding has a revision. */
function service(start: ReturnType<typeof finding>[], extra: (url: string, init?: RequestInit) => Response | undefined = () => undefined) {
  let state: Record<string, unknown>[] = start.map((item) => ({ ...item }));
  const calls: { url: string; ifMatch: string | null; body: Record<string, unknown> }[] = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const special = extra(url, init);
    if (special) return special;
    const one = /\/findings\/([^/?]+)(\/[a-z-]+)?$/.exec(url);
    const item = one ? state.find((candidate) => candidate.id === one[1]) : undefined;
    if (item && init?.method === 'POST') {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      calls.push({ url, ifMatch: new Headers(init.headers).get('If-Match'), body });
      const patch = one![2] === '/atera-link'
        ? { ateraTicket: body.url ? { url: body.url, linkedAt: '2026-12-09T13:00:00Z', linkedBy: 'worker' } : null }
        : body.decision === 'withdrawn' ? { workflowState: 'new', workflowReason: null, reviewAt: null }
          : { workflowState: 'risk_accepted', workflowReason: body.reason, reviewAt: body.reviewAt };
      state = state.map((candidate) => (candidate === item ? { ...candidate, ...patch } : candidate));
      return Response.json({ ...item, ...patch });
    }
    if (item && one![2] === '/events') return Response.json({ items: [], nextCursor: null });
    if (item) return Response.json(item, { headers: { ETag: `"rev-${item.id}"` } });
    if (url.includes('/findings?')) return Response.json({ items: state, nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
  return calls;
}

it('shows per PC where the work is followed and has no link to a side panel', async () => {
  service([finding('f1', 'WIN-018', 'NILS2022', { ateraTicket: { url: 'https://app.atera.com/new/ticket/48213', linkedAt: '2026-12-08T09:00:00Z', linkedBy: 'worker' } }),
    finding('f2', 'WIN-018', 'GLENN')]);
  view('/?check=WIN-018');
  const dialog = await screen.findByRole('dialog', { name: /Login policy/ });
  const table = await within(dialog).findByRole('table');
  expect(within(table).getByRole('columnheader', { name: 'Work' })).toBeTruthy();
  expect(within(within(table).getByRole('row', { name: /GLENN/ })).getByText('No ticket')).toBeTruthy();
  expect(within(within(table).getByRole('row', { name: /NILS2022/ })).getByRole('link', { name: /Atera ticket #48213/ })).toBeTruthy();
  expect(within(dialog).queryByRole('button', { name: /Details/ })).toBeNull();
  // «Work» of the whole deviation: the ticket with its PC, and the PC that has none.
  const work = within(dialog).getByRole('region', { name: 'Work' });
  expect(work.textContent).toContain('1 PC: NILS2022');
  expect(work.textContent).toContain('No Atera ticket: 1 PC: GLENN');
  // A technician cannot accept a risk and is told why.
  expect(within(work).getByText('Accepting a risk needs an administrator.')).toBeTruthy();
  expect(within(work).queryByRole('button', { name: 'Record risk acceptance' })).toBeNull();
});

it('accepts the risk for every PC of the deviation with one reason, and withdraws it again', async () => {
  const calls = service([finding('f1', 'WIN-018', 'NILS2022'), finding('f2', 'WIN-018', 'GLENN'), finding('f3', 'WIN-018', 'TOVE')]);
  view('/?check=WIN-018', ['Admin']);
  const dialog = await screen.findByRole('dialog', { name: /Login policy/ });
  const work = within(dialog).getByRole('region', { name: 'Work' });
  await userEvent.click(within(work).getByRole('button', { name: 'Record risk acceptance' }));
  // Every PC is chosen from the start; one is left out here.
  expect(within(work).getByRole<HTMLInputElement>('checkbox', { name: 'All (3)' }).checked).toBe(true);
  await userEvent.click(within(work).getByRole('checkbox', { name: 'TOVE' }));
  const submit = within(work).getByRole<HTMLButtonElement>('button', { name: 'Accept risk for 2 deviations' });
  expect(submit.disabled).toBe(true);
  await userEvent.type(within(work).getByRole('textbox', { name: 'Reason' }), 'The customer keeps the old policy until the move in March.');
  await userEvent.click(submit);

  await within(work).findByText(/2 PCs: GLENN, NILS2022/);
  const saved = calls.filter((call) => call.url.endsWith('/risk-decisions'));
  expect(saved.map((call) => [call.url, call.ifMatch])).toEqual([
    [`/api/v1/organizations/${org}/findings/f2/risk-decisions`, '"rev-f2"'], [`/api/v1/organizations/${org}/findings/f1/risk-decisions`, '"rev-f1"'],
  ]);
  expect(saved[0]!.body).toMatchObject({ decision: 'risk_accepted', reason: 'The customer keeps the old policy until the move in March.' });
  expect(Date.parse(String(saved[0]!.body.reviewAt))).toBeGreaterThan(Date.now() + 170 * 86_400_000);
  expect(within(work).getByText(/Reason: The customer keeps the old policy/)).toBeTruthy();
  // The table says it per PC; the PC left out still needs a ticket.
  const table = within(dialog).getByRole('table');
  expect(within(within(table).getByRole('row', { name: /GLENN/ })).getByText('Risk accepted')).toBeTruthy();
  expect(within(within(table).getByRole('row', { name: /TOVE/ })).getByText('No ticket')).toBeTruthy();

  // The form is gone; focus is on the button that opens it again, not lost.
  await waitFor(() => expect(document.activeElement?.textContent).toBe('Record risk acceptance'));

  await userEvent.click(within(work).getByRole('button', { name: 'Withdraw the decision' }));
  await waitFor(() => expect(calls.filter((call) => call.body.decision === 'withdrawn')).toHaveLength(2));
  await within(work).findByText('No risk acceptance is recorded.');
});

it('marks a deviation whose risk is accepted on every PC in the list', async () => {
  const accepted = { workflowState: 'risk_accepted', workflowReason: 'Agreed', reviewAt: '2027-06-01T00:00:00Z' };
  service([finding('f1', 'WIN-018', 'NILS2022', accepted), finding('f2', 'WIN-018', 'GLENN', accepted), finding('f3', 'WIN-007', 'GLENN', { openedAt: '2026-12-01T10:00:00Z' })]);
  view();
  const rows = await screen.findAllByRole('button', { name: /Pending restart|Login policy/ });
  // The one someone has to fix comes first, although it is younger.
  expect(rows.map((row) => row.id)).toEqual(['finding-group-WIN-007', 'finding-group-WIN-018']);
  expect(within(rows[1]!).getByText('Risk accepted')).toBeTruthy();
  expect(within(rows[0]!).queryByText('Risk accepted')).toBeNull();
});

it('gives a PC that came after the decision the same risk acceptance with one action', async () => {
  const accepted = { workflowState: 'risk_accepted', workflowReason: 'Agreed with the customer', reviewAt: '2027-06-01T21:59:00Z' };
  const calls = service([finding('f1', 'WIN-018', 'NILS2022', accepted), finding('f2', 'WIN-018', 'GLENN', accepted), finding('f3', 'WIN-018', 'NYPC')]);
  view('/', ['Admin']);
  // The list says the acceptance does not cover every PC.
  const row = await screen.findByRole('button', { name: /Login policy/ });
  expect(within(row).getByText('Risk accepted for 2 of 3')).toBeTruthy();
  await userEvent.click(row);
  const work = within(await screen.findByRole('dialog', { name: /Login policy/ })).getByRole('region', { name: 'Work' });
  expect(within(work).getByText('No decision: 1 PC: NYPC')).toBeTruthy();
  await userEvent.click(within(work).getByRole('button', { name: 'Apply the same decision to NYPC' }));
  await within(work).findByText(/3 PCs: GLENN, NILS2022, NYPC/);
  const saved = calls.filter((call) => call.url.endsWith('/risk-decisions'));
  expect(saved.map((call) => [call.url, call.ifMatch, call.body])).toEqual([[
    `/api/v1/organizations/${org}/findings/f3/risk-decisions`, '"rev-f3"',
    { decision: 'risk_accepted', reason: 'Agreed with the customer', reviewAt: '2027-06-01T21:59:00Z' },
  ]]);
  expect(within(work).queryByRole('button', { name: /Apply the same decision/ })).toBeNull();
});

it('does not offer to extend a risk acceptance whose review date has passed, nor to a technician', async () => {
  const past = { workflowState: 'risk_accepted', workflowReason: 'Agreed', reviewAt: '2026-01-01T00:00:00Z' };
  service([finding('f1', 'WIN-018', 'NILS2022', past), finding('f2', 'WIN-018', 'NYPC')]);
  view('/?check=WIN-018', ['Admin']);
  const work = within(await screen.findByRole('dialog', { name: /Login policy/ })).getByRole('region', { name: 'Work' });
  expect(within(work).getByText('No decision: 1 PC: NYPC')).toBeTruthy();
  expect(within(work).queryByRole('button', { name: /Apply the same decision/ })).toBeNull();
  expect(within(work).getByRole('button', { name: 'Record risk acceptance' })).toBeTruthy();
});

it('changes the link of a ticket on every PC it follows', async () => {
  const linked = { ateraTicket: { url: 'https://app.atera.com/new/ticket/48213', linkedAt: '2026-12-08T09:00:00Z', linkedBy: 'worker' } };
  const calls = service([finding('f1', 'WIN-018', 'NILS2022', linked), finding('f2', 'WIN-018', 'GLENN', linked)]);
  view('/?check=WIN-018');
  const dialog = await screen.findByRole('dialog', { name: /Login policy/ });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Change or remove the link' }));
  const change = await screen.findByRole('dialog', { name: /Change or remove the link/ });
  const field = within(change).getByRole<HTMLInputElement>('textbox', { name: 'Link or ticket number from Atera' });
  expect(field.value).toBe('https://app.atera.com/new/ticket/48213');
  await userEvent.clear(field);
  await userEvent.type(field, '48999');
  await userEvent.click(within(change).getByRole('button', { name: 'Save the link' }));
  await waitFor(() => expect(calls).toHaveLength(2));
  expect(calls.map((call) => [call.ifMatch, call.body.url])).toEqual([
    ['"rev-f2"', 'https://app.atera.com/new/ticket/48999'], ['"rev-f1"', 'https://app.atera.com/new/ticket/48999'],
  ]);
  // Both rows of the table and the line under «Work» show the new ticket.
  expect(await within(dialog).findAllByRole('link', { name: /Atera ticket #48999/ })).toHaveLength(3);
});

it('reads the history when it is opened and shows one line for an event on both PCs', async () => {
  const opened = (id: string, second: number) => ({ id: `e-${id}`, occurredAt: `2026-11-30T10:00:${second}Z`, eventType: 'opened', cause: 'source_change',
    assessmentId: null, actorId: null, fromWorkflowState: null, toWorkflowState: 'new' });
  service(findings.slice(0, 2), (url) => (url.includes('/findings/f1/events') ? Response.json({ items: [opened('f1', 10)], nextCursor: null })
    : url.includes('/findings/f2/events') ? Response.json({ items: [opened('f2', 40)], nextCursor: null }) : undefined));
  view('/?check=WIN-018');
  const dialog = await screen.findByRole('dialog', { name: /Login policy/ });
  expect(vi.mocked(globalThis.fetch).mock.calls.some(([url]) => String(url).includes('/events'))).toBe(false);
  const history = within(dialog).getByText('History');
  await userEvent.click(history);
  const lines = await within(history.closest('details')!).findAllByRole('listitem');
  expect(lines).toHaveLength(1);
  expect(lines[0]!.textContent).toContain('Opened: the collection found the issue');
  expect(lines[0]!.textContent).toContain('all 2 PCs');
});

it('follows a Microsoft 365 collection it asked for and says when the result is the same', async () => {
  const account = { type: 'user', key: 'u1', displayName: 'ola@iras.no', deviceId: null };
  const mfa = finding('m1', 'M365-001', 'ola', { title: 'Administrator without MFA', subject: account, assessmentResult: 'fail' });
  let runState = 'queued';
  service([mfa], (url, init) => {
    if (url.includes('/assessments?')) return Response.json({ items: [{ subject: account, result: 'fail', freshness: 'fresh',
      assessmentMode: 'assessed', observedAt: '2026-12-09T13:04:59Z' }], nextCursor: null });
    if (url.endsWith('/collection-runs') && init?.method === 'POST') return Response.json({ id: 'run-1', state: 'queued', capabilities: [] }, { status: 202 });
    if (url.includes('/collection-runs?')) {
      return Response.json({ items: [{ id: 'run-1', state: runState, startedAt: '2026-12-09T13:00:00Z', capabilities: [], progress: null, failureCode: null, completedAt: '2026-12-09T13:05:00Z' }], nextCursor: null });
    }
    return undefined;
  });
  view('/?check=M365-001');
  const dialog = await screen.findByRole('dialog', { name: 'Administrator without MFA' });
  await userEvent.click(within(dialog).getByRole('button', { name: 'Request a new collection' }));
  await within(dialog).findByText('A new collection for IRAS is running.');
  expect(within(dialog).getByRole<HTMLButtonElement>('button', { name: /Collecting/ }).disabled).toBe(true);
  runState = 'completed';
  await within(dialog).findByText('Still not passed (1)', undefined, { timeout: 8000 });
  expect(within(dialog).getByRole<HTMLButtonElement>('button', { name: 'Request a new collection' }).disabled).toBe(false);
}, 12_000);
