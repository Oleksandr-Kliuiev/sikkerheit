import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BackupWorkload, CurrentStaff, Organization } from '../../api/types';
import defaults from '../../lib/policy-defaults.g.json';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { BackupsTab } from './BackupsTab';

const organization = { id: '11111111-1111-4111-8111-111111111111', name: 'Fjord AS', status: 'active', timezone: 'Europe/Oslo',
  reportLanguage: 'nb', deletionDueAt: null } as unknown as Organization;
const workload: BackupWorkload = {
  id: 'veeam-vbr:k3-hv01:daily-vms', keyId: '33333333-3333-4333-8333-333333333333', keyLabel: 'K3-HV01',
  observedAt: '2026-11-03T05:00:00Z', complete: true, lastAttemptAt: '2026-11-03T01:30:00Z', lastAttemptStatus: 'failed',
  lastSuccessAt: '2026-11-02T01:30:00Z', lastRestoreTestAt: null, lastRestoreTestResult: 'unknown',
};
const calls: { method: string; path: string; body: unknown; ifMatch: string | null }[] = [];

function respond() {
  vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    const headers = new Headers(init?.headers);
    calls.push({ method, path, body: init?.body ? JSON.parse(init.body as string) : undefined, ifMatch: headers.get('If-Match') });
    const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
    if (path.includes('/backup-upload-keys')) return json({ items: [], nextCursor: null });
    if (path.endsWith('/backup-workloads')) return json({ items: [workload] });
    if (path.endsWith('/backup-restore-tests')) return json({}, 201);
    if (path.includes('/policy-revisions') && method === 'GET') {
      return json({ items: [{ version: 3, configuration: structuredClone(defaults), createdAt: '2026-11-01T00:00:00Z' }], nextCursor: null });
    }
    if (path.includes('/policy-revisions')) return json({ version: 4, configuration: {} }, 201);
    return json({});
  }));
}

function view(roles: CurrentStaff['roles']) {
  const staff = { entraUserId: '55555555-5555-4555-8555-555555555555', displayName: 'Kari', roles, csrfToken: 'x' } as CurrentStaff;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <I18nProvider initial="en">
      <QueryClientProvider client={client}>
        <AuthProvider staff={staff}>
          <MemoryRouter initialEntries={[`/organizations/${organization.id}/backups`]}>
            <Routes>
              <Route path="organizations/:organizationId" element={<Outlet context={organization} />}>
                <Route path="backups" element={<BackupsTab />} />
              </Route>
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
}

describe('Backups tab', () => {
  beforeEach(() => { calls.length = 0; respond(); });
  afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

  it('shows a failed job without calling it fine and saves required jobs with their retention', async () => {
    view(['Admin']);
    expect(await screen.findByText('daily-vms')).toBeDefined();
    expect(screen.getByText('Failed')).toBeDefined();
    expect(screen.getByText('Not recorded')).toBeDefined();
    await userEvent.click(screen.getByRole('button', { name: 'Edit job requirements' }));
    await userEvent.click(screen.getByLabelText('daily-vms is required'));
    const save = screen.getByRole('button', { name: 'Save to policy' });
    expect((save as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText('Enter the retention in days for every required job.')).toBeDefined();
    await userEvent.type(screen.getByLabelText('Retention in days for daily-vms'), '30');
    await userEvent.selectOptions(screen.getByLabelText('Immutable copy for daily-vms'), 'true');
    await userEvent.click(save);
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/policy-revisions'))).toBe(true));
    const sent = calls.find((c) => c.method === 'POST' && c.path.endsWith('/policy-revisions'))!;
    const checks = (sent.body as { configuration: typeof defaults }).configuration.checks;
    expect(sent.ifMatch).toBe('"3"');
    expect(checks['SYS-005'].parameters.expectedWorkloadIds).toEqual([workload.id]);
    expect(checks['SYS-006'].parameters.expectedWorkloadIds).toEqual([workload.id]);
    expect(checks['SYS-005'].parameters.declaredWorkloads).toEqual([{ id: workload.id, retentionDays: 30, immutable: true }]);
  });

  it('lets a technician record a restore test but not change the policy or keys', async () => {
    view(['Technician']);
    expect(await screen.findByText('daily-vms')).toBeDefined();
    expect(screen.queryByText('Upload keys')).toBeNull();
    expect((screen.getByLabelText('daily-vms is required') as HTMLInputElement).disabled).toBe(true);
    await userEvent.click(screen.getByLabelText('Select daily-vms for a restore test'));
    await userEvent.click(screen.getByRole('button', { name: 'Record restore test' }));
    await userEvent.click(screen.getByRole('radio', { name: /Failed/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Record' }));
    await waitFor(() => expect(calls.some((c) => c.path.endsWith('/backup-restore-tests'))).toBe(true));
    const sent = calls.find((c) => c.path.endsWith('/backup-restore-tests'))!.body as { workloadIds: string[]; result: string; testedAt: string };
    expect(sent.workloadIds).toEqual([workload.id]);
    expect(sent.result).toBe('failed');
    expect(Date.parse(sent.testedAt)).toBeLessThanOrEqual(Date.now());
    expect(sent.testedAt).toMatch(/Z$/);
  });
});
