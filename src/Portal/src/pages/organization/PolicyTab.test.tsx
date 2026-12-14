import { readFileSync } from 'node:fs';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { PolicyTab } from './PolicyTab';

type Schema = { default?: unknown; properties?: Record<string, Schema>; required?: string[] };
const contract = JSON.parse(readFileSync('../../development-package/specs/openapi.json', 'utf8'));
function defaults(schema: Schema): unknown {
  return 'default' in schema ? structuredClone(schema.default)
    : Object.fromEntries(Object.entries(schema.properties ?? {})
      .filter(([key, value]) => (schema.required ?? []).includes(key) || 'default' in value)
      .map(([key, value]) => [key, defaults(value)]));
}

function view(role: 'Admin' | 'Reader', edit?: (configuration: PolicyConfiguration) => void) {
  const configuration = defaults(contract.components.schemas.PolicyConfiguration) as PolicyConfiguration;
  // A new customer has no entry for the server checks outside the core.
  for (const id of ['SYS-007', 'SYS-008', 'SYS-009', 'SYS-010', 'SYS-011', 'SYS-012'] as const) delete configuration.checks[id];
  // The service saves the standard: a full collection at least every 4 hours.
  configuration.agent.scanIntervalHours = 4;
  edit?.(configuration);
  const saved: { configuration: PolicyConfiguration; etag: string | null }[] = [];
  const revision = { version: 1, effectiveFrom: '2026-10-17T09:00:00Z', configuration };
  vi.stubGlobal('fetch', vi.fn(async (_path: string, init?: RequestInit) => {
    if (_path.endsWith('/policy-impact')) {
      const counts = { critical: 0, warning: 0, unknown: 2, pass: 3, informational: 1, notApplicable: 0, inactive: 0 };
      return Response.json({ policyVersion: 1, evaluatedAt: '2026-10-23T09:00:00Z', subjects: 2, pairs: 6,
        stalePairs: 2, before: counts, after: counts, transitions: [] });
    }
    if (init?.method === 'POST') {
      const body = JSON.parse(init.body as string);
      saved.push({ configuration: body.configuration, etag: new Headers(init.headers).get('If-Match') });
      return Response.json({ ...revision, version: 2, configuration: body.configuration }, { status: 201 });
    }
    return Response.json({ items: [revision], nextCursor: null });
  }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  render(<I18nProvider initial="en"><QueryClientProvider client={client}>
    <AuthProvider staff={{ roles: [role], csrfToken: 'test' } as CurrentStaff}>
      <MemoryRouter initialEntries={['/organizations/11111111-1111-4111-8111-111111111111/policy']}>
        <Routes><Route path="organizations/:organizationId" element={<Outlet />}>
          <Route path="policy" element={<PolicyTab />} />
        </Route></Routes>
      </MemoryRouter>
    </AuthProvider>
  </QueryClientProvider></I18nProvider>);
  return { saved, configuration };
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const named = (label: string, id: string) => new RegExp(`^${label}: .*\\(${id}\\)$`);

it('saves a client\'s exceptions as a new revision while preserving the rest', async () => {
  const { saved, configuration } = view('Admin');
  await userEvent.type(await screen.findByLabelText('Approved antivirus providers'), 'Example AV');
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  expect(saved).toHaveLength(0);
  expect(await screen.findByRole('heading', { name: 'Review policy changes' })).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Apply policy changes' }));
  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]!.etag).toBe('"1"');
  expect(saved[0]!.configuration.checks['WIN-003'].parameters.approvedProviders).toEqual(['Example AV']);
  expect(saved[0]!.configuration.agent).toEqual(configuration.agent);
  expect(saved[0]!.configuration.m365).toEqual(configuration.m365);
  expect(saved[0]!.configuration.activeCheckIds).toContain('WIN-011');
});

it('keeps a reader from editing policies', async () => {
  const { saved } = view('Reader');
  const providers = await screen.findByLabelText('Approved antivirus providers');
  expect(providers.matches(':disabled')).toBe(true);
  expect(screen.queryByRole('button', { name: 'Save a new policy version' })).toBeNull();
  expect(saved).toHaveLength(0);
});

it('does not submit a malformed domain RID list', async () => {
  const { saved } = view('Admin');
  const rids = await screen.findByLabelText('Allowed domain group RIDs');
  await userEvent.clear(rids);
  await userEvent.type(rids, 'not-a-rid');
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  expect(saved).toHaveLength(0);
  expect((rids as HTMLTextAreaElement).checkValidity()).toBe(false);
});

it('allows cancelling a preview and prevents saving an unchanged revision', async () => {
  const { saved } = view('Admin');
  await screen.findByLabelText('Approved antivirus providers');
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  expect(await screen.findByText('There are no policy changes to save.')).toBeTruthy();
  expect((screen.getByRole('button', { name: 'Apply policy changes' }) as HTMLButtonElement).disabled).toBe(true);
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(saved).toHaveLength(0);
});

it('shows exceptions only: no switches, modes, reasons, thresholds, freshness or agent schedule', async () => {
  view('Admin');
  await screen.findByLabelText('Approved antivirus providers');
  expect(screen.getByText(/Every check is on and assessed the same way for every customer/)).toBeTruthy();
  for (const id of ['WIN-002', 'WIN-009', 'SYS-002', 'M365-001']) {
    expect(screen.queryByLabelText(named('Active', id))).toBeNull();
    expect(screen.queryByLabelText(named('Mode', id))).toBeNull();
    expect(screen.queryByLabelText(named('Freshness window \\(hours\\)', id))).toBeNull();
  }
  for (const label of ['Scan interval (hours)', 'Require Secure Boot', 'Collection time (local hour)']) expect(screen.queryByLabelText(label)).toBeNull();
  expect(screen.queryByText('Off by default')).toBeNull();
  expect(screen.queryByText(/Apply template|Policy templates/)).toBeNull();
});

it('says that a change is not saved until a new policy version is saved, and takes it back when the change is undone', async () => {
  const { saved } = view('Admin');
  const providers = await screen.findByLabelText('Approved antivirus providers');
  const bar = screen.getByRole('button', { name: 'Save a new policy version' }).closest('.policy-savebar')!;
  expect(bar.className).not.toContain('policy-savebar-unsaved');
  await userEvent.type(providers, 'Example AV');
  expect(bar.className).toContain('policy-savebar-unsaved');
  expect(bar.textContent).toContain('Not saved. The changes apply only when you save a new policy version.');
  expect(saved).toHaveLength(0);
  await userEvent.clear(providers);
  expect(bar.className).not.toContain('policy-savebar-unsaved');
});

it('ties the help of a field to the field', async () => {
  view('Admin');
  const field = await screen.findByLabelText('Excluded users (object ID, one per line)');
  const help = document.getElementById(field.getAttribute('aria-describedby')!);
  expect(help?.textContent).toMatch(/Emergency access and service accounts/);
});

it('validates Mac application requirements and saves structured versions in the standard policy', async () => {
  const { saved } = view('Admin');
  const input = await screen.findByLabelText('Minimum application versions') as HTMLTextAreaElement;
  const save = screen.getByRole('button', { name: 'Save a new policy version' });
  fireEvent.change(input, { target: { value: 'test.Example 1.0\ntest.example 1.2' } });
  expect(input.checkValidity()).toBe(false);
  expect(save.matches(':disabled')).toBe(true);
  fireEvent.change(input, { target: { value: 'test.example 1.2-beta' } });
  expect(input.checkValidity()).toBe(false);
  fireEvent.change(input, { target: { value: 'test.example 1.10' } });
  expect(input.checkValidity()).toBe(true);
  await userEvent.click(save);
  expect(await screen.findByRole('heading', { name: 'Review policy changes' })).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Apply policy changes' }));
  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]!.configuration.checks['MAC-014']?.parameters.minimumVersions)
    .toEqual([{ bundleId: 'test.example', minimumVersion: '1.10' }]);
});
