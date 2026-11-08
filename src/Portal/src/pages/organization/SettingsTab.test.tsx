import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Organization, ReportTemplate } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { unreadable } from '../../lib/readable-text';
import { SettingsTab } from './SettingsTab';

const organization = { id: '11111111-1111-4111-8111-111111111111', name: 'Fjord AS', status: 'active', timezone: 'Europe/Oslo',
  reportLanguage: 'nb', deletionDueAt: null } as unknown as Organization;
const known = '55555555-5555-4555-8555-555555555555';
const gone = '66666666-6666-4666-8666-666666666666';
const event = (id: string, patch: object) => ({ id, occurredAt: '2026-11-04T10:00:00Z', actorType: 'staff', actorId: known,
  targetType: 'organization', targetId: organization.id, outcome: 'success', ...patch });

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (path: string) => {
    if (path.includes('/audit-events')) return Response.json({ items: [
      event('a1', { actorType: 'system', actorId: null, action: 'restore.policy_epoch' }),
      event('a2', { action: 'report.download', targetType: 'report', targetId: '77777777-7777-4777-8777-777777777777' }),
      event('a3', { actorType: 'device', actorId: '88888888-8888-4888-8888-888888888888', action: 'device.enroll', targetType: 'device',
        targetId: '88888888-8888-4888-8888-888888888888' }),
      event('a4', { actorId: gone, action: 'organization.update', outcome: 'denied' }),
      event('a5', { action: 'brand.new_action', targetType: 'brand_new', targetId: 'x-1' }),
    ], nextCursor: null });
    if (path.startsWith('/api/v1/staff')) return Response.json({ items: [{ entraUserId: known, displayName: 'Kari Nordmann' }], nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('writes the activity log in words: who, what, on what and how it went', async () => {
  const staff = { entraUserId: known, displayName: 'Kari Nordmann', roles: ['Admin'], csrfToken: 'x' } as CurrentStaff;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="nb"><QueryClientProvider client={client}><AuthProvider staff={staff}>
    <MemoryRouter initialEntries={[`/organizations/${organization.id}/settings`]}>
      <Routes>
        <Route path="organizations/:organizationId" element={<Outlet context={organization} />}>
          <Route path="settings" element={<SettingsTab />} />
        </Route>
      </Routes>
    </MemoryRouter>
  </AuthProvider></QueryClientProvider></I18nProvider>);
  const section = screen.getByRole('heading', { name: 'Aktivitetslogg' }).closest('section')!;
  await userEvent.click(within(section).getByText('Detaljer'));
  const table = await within(section).findByRole('table');
  const rows = within(table).getAllByRole('row').slice(1).map((row) => row.textContent ?? '');
  expect(rows[0]).toContain('System');
  expect(rows[0]).toContain('Policyversjon fornyet etter gjenoppretting');
  expect(rows[0]).toContain('Kunden');
  expect(rows[1]).toContain('Kari Nordmann');
  expect(rows[1]).toContain('Rapport lastet ned');
  expect(rows[1]).toContain('Rapport 77777777');
  expect(rows[2]).toContain('Agent på PC');
  expect(rows[3]).toContain('Ansatt 66666666');
  expect(rows[3]).toContain('Avvist');
  // A code the portal does not know yet is shown as the code, never as a dictionary key.
  expect(rows[4]).toContain('brand.new_action');
  expect(unreadable(rows.slice(0, 4).join(' '))).toEqual([]);
  expect(within(table).getAllByTitle(/^Full ID: /).length).toBeGreaterThan(0);
});

const weeklyBuiltIn = { id: 'ffffffff-0000-4000-8000-000000000201', kind: 'weekly', name: 'Ukerapport', description: '', composition: { blocks: [] }, builtIn: true, archived: false, revision: 1 } as unknown as ReportTemplate;
const weeklyMine = { ...weeklyBuiltIn, id: '99999999-9999-4999-8999-999999999999', name: 'Kort uke', builtIn: false };
const weeklyOld = { ...weeklyBuiltIn, id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', name: 'Gammel uke', builtIn: false, archived: true };

function settingsView(role: 'Admin' | 'Technician', weeklyTemplateId: string | null) {
  const puts: { url: string; body: unknown }[] = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'PUT') {
      const body = JSON.parse(String(init.body)) as { weeklyTemplateId: string | null };
      puts.push({ url, body });
      weeklyTemplateId = body.weeklyTemplateId;
      return Response.json(body);
    }
    if (url.endsWith('/report-settings')) return Response.json({ weeklyTemplateId });
    if (url.startsWith('/api/v1/report-templates')) return Response.json({ items: [weeklyBuiltIn, weeklyMine, weeklyOld], nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
  const staff = { entraUserId: known, displayName: 'Kari', roles: [role], csrfToken: 'x' } as CurrentStaff;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="nb"><QueryClientProvider client={client}><AuthProvider staff={staff}>
    <MemoryRouter initialEntries={[`/organizations/${organization.id}/settings`]}>
      <Routes>
        <Route path="organizations/:organizationId" element={<Outlet context={organization} />}>
          <Route path="settings" element={<SettingsTab />} />
        </Route>
      </Routes>
    </MemoryRouter>
  </AuthProvider></QueryClientProvider></I18nProvider>);
  return puts;
}

it('lets an administrator choose the template of the automatic weekly report', async () => {
  const puts = settingsView('Admin', null);
  const field = await screen.findByLabelText('Mal for ukerapporten') as HTMLSelectElement;
  expect(field.selectedOptions[0]!.textContent).toBe('Ukerapport');
  expect([...field.options].map((option) => option.textContent)).toEqual(['Ukerapport', 'Kort uke']);
  const section = field.closest('section')!;
  const save = within(section).getByRole('button', { name: 'Lagre' }) as HTMLButtonElement;
  expect(save.disabled).toBe(true);
  await userEvent.selectOptions(field, 'Kort uke');
  await userEvent.click(save);
  await within(section).findByText('Endringene er lagret.');
  expect(puts).toEqual([{ url: `/api/v1/organizations/${organization.id}/report-settings`, body: { weeklyTemplateId: weeklyMine.id } }]);
  await userEvent.selectOptions(field, 'Ukerapport');
  await userEvent.click(save);
  // The built-in template is sent as null: the customer has no template of its own.
  await waitFor(() => expect(puts[1]?.body).toEqual({ weeklyTemplateId: null }));
});

it('says when the chosen weekly template has been archived', async () => {
  settingsView('Admin', weeklyOld.id);
  const field = await screen.findByLabelText('Mal for ukerapporten') as HTMLSelectElement;
  expect(field.selectedOptions[0]!.textContent).toBe('Gammel uke (arkivert)');
  expect(within(field.closest('section')!).getByText('Malen er arkivert. Ukerapporten bruker standardmalen til du velger en annen.')).toBeTruthy();
});

it('does not show the setting to anyone but an administrator', () => {
  settingsView('Technician', null);
  expect(screen.queryByLabelText('Mal for ukerapporten')).toBeNull();
  expect(screen.getByText('Du har ikke tilgang til denne handlingen.')).toBeTruthy();
});
