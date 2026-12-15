import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { CurrentStaff, Device, EnrollmentKeySummary, Organization } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { DevicesTab } from './DevicesTab';

const organization = { id: '11111111-1111-4111-8111-111111111111', name: 'Fjord AS', status: 'active', timezone: 'Europe/Oslo', reportLanguage: 'nb', deletionDueAt: null } as unknown as Organization;

const device = (change: Partial<Device>): Device => ({
  id: '22222222-2222-4222-8222-222222222222', displayName: 'PC-ANNE', platform: 'windows', status: 'active', dormant: false, identityState: 'ok', identityConflict: null,
  clockStatus: 'ok', keyProtection: 'tpm', agentVersion: '0.1.0', enrolledAt: '2026-10-01T08:00:00Z', lastSeenAt: '2026-10-14T08:00:00Z',
  lastFullScanAt: '2026-10-14T07:00:00Z', enrollmentKeyId: null, ...change,
});

const key: EnrollmentKeySummary = {
  id: '33333333-3333-4333-8333-333333333333', label: 'RMM', keyPrefix: 'sikk_AbCd', createdAt: '2026-10-01T08:00:00Z',
  createdBy: '44444444-4444-4444-8444-444444444444', revokedAt: null, lastUsedAt: null, enrolledDevices: 1,
};

const calls: { method: string; path: string; body: unknown }[] = [];

function respond(devices: Device[], keys: EnrollmentKeySummary[], nextCursor: string | null = null,
  pending: unknown[] = [], findings: unknown[] = [], nextDevices: Device[] = []) {
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    calls.push({ method, path, body: init?.body ? JSON.parse(init.body as string) : undefined });
    const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
    if (path === '/api/v1/pending-registrations') return json({ items: pending });
    if (path.includes('/pending-registrations/') && method === 'POST') return new Response(null, { status: 204 });
    if (path.endsWith('/esu-evidence')) return json({ items: [], nextAfter: null });
    if (path.includes('/enrollment-keys') && method === 'POST' && !path.endsWith('/revoke')) {
      return json({ id: key.id, enrollmentKey: 'sikk_' + 'x'.repeat(43), label: 'Ny', createdAt: '2026-10-14T09:00:00Z' }, 201);
    }
    if (path.includes('/enrollment-keys')) {
      return method === 'GET' ? json({ items: keys, nextCursor: null }) : new Response(null, { status: 204 });
    }
    if (path.includes('/identity-resolutions')) {
      return json(device({ identityState: 'ok' }));
    }
    if (path.endsWith('/check-review')) return json({ deviceId: devices[0]?.id, informationalOnly: true, software: null,
      updates: { status: 'unknown', sourceAt: null, rawCount: null, groups: [], rebootRequired: null, rebootObservedAt: null }, xProtect: null });
    if (path.includes('/policy-revisions')) return json({ items: [], nextCursor: null });
    if (path.includes('/assessments?')) return json({ items: [], nextCursor: null });
    if (path.includes('/findings')) return json({ items: findings, nextCursor: null });
    if (path.includes('/devices')) {
      if (path.includes('cursor=')) return json({ items: nextDevices, nextCursor: null });
      return json({ items: devices, nextCursor });
    }
    return json({});
  }));
}

function view(roles: CurrentStaff['roles'], search = '') {
  const staff = { entraUserId: '55555555-5555-4555-8555-555555555555', displayName: 'Kari', roles, csrfToken: 'x' } as CurrentStaff;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <I18nProvider initial="en">
      <QueryClientProvider client={client}>
        <AuthProvider staff={staff}>
          <MemoryRouter initialEntries={[`/organizations/${organization.id}/devices${search}`]}>
            <Routes>
              <Route path="organizations/:organizationId" element={<Outlet context={organization} />}>
                <Route path="devices" element={<DevicesTab />} />
              </Route>
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
}

beforeEach(() => {
  calls.length = 0;
  HTMLDialogElement.prototype.showModal ??= function showModal(this: HTMLDialogElement) { this.setAttribute('open', ''); };
  HTMLDialogElement.prototype.close ??= function close(this: HTMLDialogElement) { this.removeAttribute('open'); };
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('DevicesTab', () => {
  it('keeps an empty registration queue compact with instructions available to an admin', async () => {
    respond([], []);
    view(['Admin']);
    const summary = await screen.findByText('No new agents are waiting for approval.');
    const panel = summary.closest('details');
    expect(panel?.open).toBe(false);
    await userEvent.click(summary);
    expect(panel?.open).toBe(true);
    expect(panel?.querySelector('p')?.textContent).toContain('Atera');
    expect(screen.queryByRole('button', { name: 'Approve registration' })).toBeNull();
  });

  it('requires the Atera verification code before an Admin can approve a new computer', async () => {
    const requestId = '12345678-1234-1234-1234-123456789abc';
    respond([], [], null, [{ requestId, displayName: 'PC-NEW',
      keyProtection: 'tpm', createdAt: '2026-10-14T08:00:00Z', expiresAt: '2026-10-15T08:00:00Z' }]);
    view(['Admin']);
    await userEvent.click(await screen.findByRole('button', { name: 'Review' }));
    expect(screen.queryByText('12345678-abcdefghijklmnop')).toBeNull();
    const confirm = screen.getByRole('button', { name: 'Approve registration' }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    await userEvent.type(screen.getByLabelText('Code from Atera'), 'wrong');
    expect(confirm.disabled).toBe(true);
    await userEvent.clear(screen.getByLabelText('Code from Atera'));
    await userEvent.type(screen.getByLabelText('Code from Atera'), '12345678-abcdefghijklmnop');
    expect(confirm.disabled).toBe(false);
    await userEvent.click(confirm);
    await waitFor(() => expect(calls.some(call => call.method === 'POST' &&
      call.path === `/api/v1/organizations/${organization.id}/pending-registrations/${requestId}/approve` &&
      (call.body as { verificationCode?: string }).verificationCode === '12345678-abcdefghijklmnop')).toBe(true));
  });

  it('filters by enrollment key and requires confirmation for a complete revocation snapshot', async () => {
    respond([device({ enrollmentKeyId: key.id }), device({ id: '77777777-7777-4777-8777-777777777777', enrollmentKeyId: null })], [key]);
    view(['Admin']);
    await screen.findByRole('option', { name: 'RMM (sikk_AbCd)' });
    await userEvent.selectOptions(await screen.findByLabelText('Enrollment key'), key.id);
    await waitFor(() => expect(calls.some((call) => call.path.includes(`enrollmentKeyId=${key.id}`))).toBe(true));
    await userEvent.click(screen.getByRole('button', { name: 'Revoke devices for this key' }));
    expect(calls.some((call) => call.path.endsWith('/revoke'))).toBe(false);
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    await screen.findByText('Revoked: 1. Failed: 0.');
    expect(calls.filter((call) => call.path.endsWith('/revoke')).map((call) => call.path))
      .toEqual([`/api/v1/organizations/${organization.id}/devices/22222222-2222-4222-8222-222222222222/revoke`]);
  });

  it('cannot bulk revoke an incomplete cursor list', async () => {
    respond([device({ enrollmentKeyId: key.id })], [key], 'more-devices');
    view(['Admin']);
    await screen.findByRole('option', { name: 'RMM (sikk_AbCd)' });
    await userEvent.selectOptions(await screen.findByLabelText('Enrollment key'), key.id);
    await waitFor(() => expect((screen.getByRole('button', { name: 'Revoke devices for this key' }) as HTMLButtonElement).disabled).toBe(true));
    expect(calls.some((call) => call.path.endsWith('/revoke'))).toBe(false);
  });

  it('lists devices with their state and hides the keys from a technician', async () => {
    respond([device({}), device({ id: '66666666-6666-4666-8666-666666666666', displayName: 'PC-OLA', status: 'revoked' })], [key]);
    view(['Technician']);
    expect(await screen.findByRole('button', { name: 'PC-ANNE' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'PC-OLA' })).toBeTruthy();
    expect(screen.queryByText('Enrollment keys')).toBeNull();
    expect(calls.some((call) => call.path.includes('/enrollment-keys'))).toBe(false);
  });

  it('marks a silent PC and counts the open problems of each PC, a volume included', async () => {
    const fresh = device({ id: '88888888-8888-4888-8888-888888888888', displayName: 'PC-FERSK', lastFullScanAt: new Date().toISOString() });
    const silent = device({ displayName: 'PC-STILLE', lastFullScanAt: '2026-01-01T07:00:00Z' });
    const finding = (severity: string, deviceId: string, type: string) => ({ severity, subject: { type, key: 'k', displayName: null, deviceId } });
    respond([fresh, silent], [key], null, [], [finding('critical', silent.id, 'volume'), finding('warning', silent.id, 'device')]);
    view(['Technician']);
    const silentRow = (await screen.findByRole('button', { name: 'PC-STILLE' })).closest('tr')!;
    const freshRow = screen.getByRole('button', { name: 'PC-FERSK' }).closest('tr')!;
    expect(within(silentRow).getByText('Stale')).toBeTruthy();
    expect(within(freshRow).getByText('Fresh')).toBeTruthy();
    await waitFor(() => expect(silentRow.querySelector('.device-counts')?.textContent?.replace(/\s+/g, ' ')).toBe('Critical: 1 · warnings: 1'));
    expect(within(freshRow).getByText('none')).toBeTruthy();
  });

  it('lists the open deviations of a PC in its dialog and opens one with that PC only', async () => {
    const anne = device({});
    const other = device({ id: '88888888-8888-4888-8888-888888888888', displayName: 'PC-BJORN' });
    const open = (id: string, checkId: string, title: string, subject: object, change: object = {}) => ({
      id, organizationId: organization.id, checkId, title, severity: 'warning', technicalState: 'open', workflowState: 'new', freshness: 'fresh',
      recommendation: 'Restart the PC.', openedAt: '2026-11-30T10:00:00Z', latestObservedAt: '2026-12-07T10:00:00Z', reopenedAt: null, ateraTicket: null,
      subject, ...change,
    });
    const pc = (item: Device) => ({ type: 'device', key: item.id, displayName: item.displayName, deviceId: item.id });
    respond([anne, other], [key], null, [], [
      open('f1', 'WIN-007', 'Pending restart', pc(anne)),
      open('f2', 'WIN-001', 'Disk is not encrypted', { type: 'volume', key: 'v1', displayName: 'C:', deviceId: anne.id },
        { severity: 'critical', recommendation: 'Turn on BitLocker.' }),
      open('f3', 'WIN-007', 'Pending restart', pc(other)),
    ]);
    view(['Technician']);
    await userEvent.click(await screen.findByRole('button', { name: 'PC-ANNE' }));
    const dialog = await screen.findByRole('dialog');
    const list = await within(dialog).findByRole('list', { name: 'Open deviations on this device' });
    const rows = within(list).getAllByRole('button');
    // Critical first; a volume is named, and the second line says what to do.
    expect(rows.map((row) => row.querySelector('.finding-row-title')?.textContent)).toEqual(['Disk is not encrypted', 'Pending restart']);
    expect(rows[0]!.textContent).toContain('C:\u00a0· Turn on BitLocker.');
    expect(rows[1]!.textContent).toContain('Restart the PC.');
    await userEvent.click(rows[1]!);
    const deviation = await screen.findByRole('dialog', { name: 'Pending restart' });
    expect(deviation.querySelector('.group-dialog-scope')?.textContent).toContain('1 PC: PC-ANNE');
    expect(within(deviation).queryByText(/PC-BJORN/)).toBeNull();
    // The PC stays open underneath; closing the deviation returns to it.
    expect(screen.getAllByRole('dialog')).toHaveLength(2);
    await userEvent.click(within(deviation).getAllByRole('button', { name: 'Close' })[0]!);
    await waitFor(() => expect(screen.getAllByRole('dialog')).toHaveLength(1));
    await waitFor(() => expect(document.activeElement?.id).toBe('device-deviation-WIN-007'));
    expect(within(screen.getByRole('dialog')).getByRole('list', { name: 'Open deviations on this device' })).toBeTruthy();
  });

  it('opens the PC named in the address and says when it has no open deviations', async () => {
    const other = device({ id: '88888888-8888-4888-8888-888888888888', displayName: 'PC-BJORN' });
    respond([device({}), other], [key]);
    view(['Technician'], `?device=${other.id}`);
    const dialog = await screen.findByRole('dialog', { name: /PC-BJORN/ });
    expect(await within(dialog).findByText('No open deviations on this device.')).toBeTruthy();
  });

  it('opens a link to a later page with its timeout history, even when the device has no health summary', async () => {
    const other = device({ id: '88888888-8888-4888-8888-888888888888', displayName: 'SECOND-PAGE', timeoutHistory: [{
      checkId: 'WIN-024', attempts: 5, timeouts: 5, collected: 0, consecutiveTimeouts: 5, latest: 'timeout',
      lastAttemptAt: '2026-12-13T09:00:00Z', lastCollectedAt: null, lastTimeoutAt: '2026-12-13T09:00:00Z',
      lastTimeoutVersion: null, lastCollectedVersion: null,
    }] });
    respond([device({})], [], 'after-A', [], [], [other]);
    view(['Technician'], `?device=${other.id}`);
    const dialog = await screen.findByRole('dialog', { name: /SECOND-PAGE/ });
    expect(within(dialog).getByText('Consecutive timeouts: 5')).toBeTruthy();
    expect(within(dialog).getByText(/unknown version/)).toBeTruthy();
    const recheck = within(dialog).getByRole('button', { name: 'Request a new collection' }) as HTMLButtonElement;
    await waitFor(() => expect(recheck.disabled).toBe(false));
    // The recheck action independently reads fresh request status without loading history.
    const pages = calls.filter(c => c.path.includes('/devices?') && c.path.includes('includeTimeoutHistory=true'));
    expect(pages).toHaveLength(2);
    expect(pages[1]!.path).toContain('cursor=after-A');
    expect(calls.some(c => c.method === 'POST')).toBe(false);
  });

  it('explains a stale device link after reaching the last page', async () => {
    respond([device({})], [], 'after-A');
    view(['Technician'], '?device=88888888-8888-4888-8888-888888888888');
    expect(await screen.findByText(/The linked device/)).toBeTruthy();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(calls.filter(c => c.path.includes('cursor='))).toHaveLength(1);
  });

  it('lets an Admin resolve an identity conflict with the decision that fits its kind', async () => {
    respond([device({ identityState: 'identity_conflict', identityConflict: { at: '2026-10-14T09:00:00Z', kind: 'fingerprint', reportedDisplayName: 'PC-KLON' } })], [key]);
    view(['Admin']);
    await userEvent.click(await screen.findByRole('button', { name: 'PC-ANNE' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/PC-KLON/)).toBeTruthy();
    expect(within(dialog).queryByRole('button', { name: 'Accept the new device key' })).toBeNull();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Accept the new machine identity' }));
    await waitFor(() => expect(calls.some((call) => call.path.endsWith('/identity-resolutions'))).toBe(true));
    expect(calls.find((call) => call.path.endsWith('/identity-resolutions'))?.body).toEqual({ decision: 'accept_new_fingerprint' });
  });

  it('asks for a confirmation before a device is revoked', async () => {
    respond([device({})], [key]);
    view(['Admin']);
    await userEvent.click(await screen.findByRole('button', { name: 'PC-ANNE' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Revoke the device' }));
    expect(calls.some((call) => call.path.endsWith('/revoke'))).toBe(false);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    await waitFor(() => expect(calls.some((call) => call.path.endsWith('/devices/22222222-2222-4222-8222-222222222222/revoke'))).toBe(true));
  });

  it('shows a new enrollment key once', async () => {
    respond([], [key]);
    view(['Admin']);
    await userEvent.type(await screen.findByLabelText('Name'), 'Ny');
    await userEvent.click(screen.getByRole('button', { name: 'New key' }));
    expect((await screen.findByTestId('enrollment-secret')).textContent).toBe('sikk_' + 'x'.repeat(43));
    expect(calls.find((call) => call.method === 'POST')?.body).toEqual({ label: 'Ny' });
  });
});
