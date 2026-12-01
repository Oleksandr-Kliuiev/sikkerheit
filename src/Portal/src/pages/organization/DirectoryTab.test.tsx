import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DirectoryAccountList } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { DirectoryTab } from './DirectoryTab';

const org = '11111111-1111-4111-8111-111111111111';
const account = (name: string, patch: Partial<DirectoryAccountList['items'][number]>): DirectoryAccountList['items'][number] => ({
  id: crypto.randomUUID(), kind: 'user', domain: 'kontor.local', name, enabled: true, lastLogonAt: '2026-11-02T08:00:00Z',
  createdAt: '2023-01-01T08:00:00Z', privileged: false, stale: false, operatingSystem: null, ...patch,
});

function view(list: DirectoryAccountList) {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(list), { status: 200, headers: { 'Content-Type': 'application/json' } })));
  render(
    <I18nProvider initial="en">
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter initialEntries={[`/organizations/${org}/directory`]}>
          <Routes><Route path="organizations/:organizationId/directory" element={<DirectoryTab />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </I18nProvider>,
  );
}

describe('Active Directory tab', () => {
  afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

  it('shows by default only accounts that need follow-up and all of them on request', async () => {
    view({ inactiveDays: 90, sources: [{ keyId: crypto.randomUUID(), keyLabel: 'K3-DC01', domain: 'kontor.local',
      observedAt: '2026-11-04T06:00:00Z', complete: false, users: 3, computers: 1 }], items: [
      account('adm.kari', { privileged: true }),
      account('ola.gammel', { stale: true, lastLogonAt: null }),
      account('ny.tilsett', {}),
      account('K3-PC17', { kind: 'computer', stale: true, operatingSystem: 'Windows 7 Professional' }),
    ] });
    expect(await screen.findByText('Incomplete')).toBeDefined();
    const users = screen.getByRole('region', { name: 'Users' });
    expect(within(users).getByText('adm.kari')).toBeDefined();
    expect(within(users).getByText('ola.gammel')).toBeDefined();
    expect(within(users).getByText(/never/)).toBeDefined();
    expect(within(users).queryByText('ny.tilsett')).toBeNull();
    expect(within(screen.getByRole('region', { name: 'Computers' })).getByText('K3-PC17')).toBeDefined();
    await userEvent.click(screen.getByLabelText('Administrators'));
    expect(within(users).queryByText('ola.gammel')).toBeNull();
    await userEvent.click(screen.getByLabelText('All'));
    expect(within(users).getByText('ny.tilsett')).toBeDefined();
  });

  it('explains how to connect the domain controller when there is no data', async () => {
    view({ inactiveDays: 90, sources: [], items: [] });
    expect(await screen.findByText('No Active Directory data yet.')).toBeDefined();
    expect(screen.getByText(`Collect-DirectoryEvidence.ps1 -OrganizationId ${org} -Upload`)).toBeDefined();
  });
});
