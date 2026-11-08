import { readFileSync } from 'node:fs';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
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
const active = (id: string) => screen.getByLabelText(named('Active', id)) as HTMLInputElement;

it('saves Windows thresholds, agent settings and provider lists as a new revision while preserving the rest', async () => {
  const { saved, configuration } = view('Admin');
  const interval = await screen.findByLabelText('Scan interval (hours)');
  await userEvent.clear(interval);
  await userEvent.type(interval, '48');
  await userEvent.type(screen.getByLabelText('Approved antivirus providers'), 'Example AV');
  await userEvent.click(screen.getByLabelText('Require Secure Boot'));
  expect(screen.queryByLabelText(named('Active', 'WIN-011'))).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  expect(saved).toHaveLength(0);
  expect(await screen.findByRole('heading', { name: 'Review policy changes' })).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Apply policy changes' }));
  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]!.etag).toBe('"1"');
  expect(saved[0]!.configuration.agent.scanIntervalHours).toBe(48);
  expect(saved[0]!.configuration.checks['WIN-003'].parameters.approvedProviders).toEqual(['Example AV']);
  expect(saved[0]!.configuration.checks['WIN-009'].parameters.secureBootRequired).toBe(false);
  expect(saved[0]!.configuration.m365).toEqual(configuration.m365);
  expect(saved[0]!.configuration.checks['M365-003']).toEqual(configuration.checks['M365-003']);
  expect(saved[0]!.configuration.activeCheckIds).toContain('WIN-011');
});

it('keeps a reader from editing Windows policies', async () => {
  const { saved } = view('Reader');
  const interval = await screen.findByLabelText('Scan interval (hours)');
  expect(interval.matches(':disabled')).toBe(true);
  expect(screen.queryByRole('button', { name: 'Save a new policy version' })).toBeNull();
  expect(saved).toHaveLength(0);
});

it('never offers assessed mode for the informational-only health checks', async () => {
  view('Admin');
  await screen.findByLabelText('Scan interval (hours)');
  for (const id of ['M365-007', 'SYS-001']) {
    const control = screen.getByLabelText(named('Mode', id)) as HTMLSelectElement;
    expect(control.disabled).toBe(true);
    expect([...control.options].map((option) => option.value)).toEqual(['informational']);
  }
  expect((screen.getByLabelText(named('Mode', 'SYS-002')) as HTMLSelectElement).disabled).toBe(false);
  expect(screen.getByText('Not collected yet, even when enabled.')).toBeTruthy();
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
  await screen.findByLabelText('Scan interval (hours)');
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  expect(await screen.findByText('There are no policy changes to save.')).toBeTruthy();
  expect((screen.getByRole('button', { name: 'Apply policy changes' }) as HTMLButtonElement).disabled).toBe(true);
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(saved).toHaveLength(0);
});

it('previews a template, applies only to the draft, then saves with the original ETag after a separate review', async () => {
  const { saved } = view('Admin');
  await screen.findByLabelText('Template');
  await userEvent.selectOptions(screen.getByLabelText('Template'), 'm365-stronger-mfa');
  await userEvent.click(screen.getByRole('button', { name: 'Preview template changes' }));
  await screen.findByRole('heading', { name: 'Review template: Microsoft 365 — MFA without phone methods' });
  expect(saved).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Apply to draft' }));
  expect(saved).toHaveLength(0);
  expect((screen.getByLabelText('Phone (SMS/voice) counts as an MFA method') as HTMLInputElement).checked).toBe(false);
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Apply policy changes' }));
  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]!.etag).toBe('"1"');
  expect(saved[0]!.configuration.checks['M365-001'].parameters.phoneMethodsAccepted).toBe(false);
});

it('shows the core by area, the rest collapsed and marked, and no decision about the data checks', async () => {
  view('Admin');
  await screen.findByLabelText('Scan interval (hours)');
  expect(screen.getByRole('group', { name: 'The core: 18 checks' })).toBeTruthy();
  for (const area of ['Accounts and sign-in', 'PCs', 'Backups', 'Visibility']) expect(screen.getByRole('heading', { name: area })).toBeTruthy();
  for (const id of ['WIN-011', 'WIN-015', 'MAC-008']) expect(screen.queryByLabelText(named('Active', id))).toBeNull();
  expect(screen.getByText(/Always collected, because the checks need the data/).textContent).toContain('WIN-015');
  const more = screen.getByText('Additional checks').closest('details')!;
  expect(more.open).toBe(false);
  expect(more.textContent).toContain('Off by default');
  expect(active('WIN-002').checked).toBe(true);
  expect(active('WIN-009').checked).toBe(false);
});

it('asks for a reason before a check outside the core is turned on and saves it with the policy', async () => {
  const { saved } = view('Admin');
  await screen.findByLabelText('Scan interval (hours)');
  await userEvent.click(active('WIN-009'));
  expect(await screen.findByRole('heading', { name: 'Turn on Secure Boot' })).toBeTruthy();
  expect(active('WIN-009').checked).toBe(false);
  expect((screen.getByRole('button', { name: 'Turn on in draft' }) as HTMLButtonElement).disabled).toBe(true);
  expect(document.activeElement).toBe(screen.getByLabelText('Why should it be on?'));
  await userEvent.type(screen.getByLabelText('Why should it be on?'), 'Revisjon hos kunden');
  await userEvent.click(screen.getByRole('button', { name: 'Turn on in draft' }));
  expect(active('WIN-009').checked).toBe(true);
  expect(screen.getByText('Reason: Revisjon hos kunden')).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Apply policy changes' }));
  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]!.configuration.checks['WIN-009'].enabledReason).toBe('Revisjon hos kunden');
  expect(saved[0]!.configuration.activeCheckIds).toContain('WIN-009');
});

it('turns a server check outside the core on by giving it an entry, and off by removing it', async () => {
  const { saved } = view('Admin');
  await screen.findByLabelText('Scan interval (hours)');
  await userEvent.click(active('SYS-011'));
  await userEvent.type(await screen.findByLabelText('Why should it be on?'), 'Egen domenekontroller');
  await userEvent.click(screen.getByRole('button', { name: 'Turn on in draft' }));
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Apply policy changes' }));
  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]!.configuration.checks['SYS-011']!.enabledReason).toBe('Egen domenekontroller');
  expect(saved[0]!.configuration.checks['SYS-011']!.assessmentMode).toBe('informational');
  expect(saved[0]!.configuration.activeCheckIds).not.toContain('SYS-011');
});

it('does not ask again for a check that was already on, and a template fills the reason with its name', async () => {
  const { saved } = view('Admin', (configuration) => { configuration.activeCheckIds.push('WIN-009'); });
  await screen.findByLabelText('Scan interval (hours)');
  await userEvent.click(active('WIN-009'));
  await userEvent.click(active('WIN-009'));
  expect(screen.queryByRole('heading', { name: 'Turn on Secure Boot' })).toBeNull();

  await userEvent.selectOptions(screen.getByLabelText('Template'), 'windows-baseline');
  await userEvent.click(screen.getByRole('button', { name: 'Preview template changes' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Apply to draft' }));
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Apply policy changes' }));
  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]!.configuration.checks['WIN-001'].enabledReason).toBe('Windows — baseline');
  expect(saved[0]!.configuration.checks['WIN-009'].enabledReason).toBeUndefined();
  expect(saved[0]!.configuration.checks['WIN-002'].enabledReason).toBeUndefined();
});

it('moves a customer to the core with the built-in template, keeping its settings', async () => {
  const { saved } = view('Admin', (configuration) => {
    configuration.activeCheckIds.push('WIN-009', 'M365-007');
    configuration.checks['WIN-004'].parameters.warnDays = 5;
  });
  await screen.findByLabelText('Template');
  expect((screen.getByLabelText('Template') as HTMLSelectElement).value).toBe('core');
  await userEvent.click(screen.getByRole('button', { name: 'Preview template changes' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Apply to draft' }));
  await userEvent.click(screen.getByRole('button', { name: 'Save a new policy version' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Apply policy changes' }));
  await waitFor(() => expect(saved).toHaveLength(1));
  expect(saved[0]!.configuration.activeCheckIds).not.toContain('WIN-009');
  expect(saved[0]!.configuration.activeCheckIds).toContain('WIN-015');
  expect(saved[0]!.configuration.checks['WIN-004'].parameters.warnDays).toBe(5);
});

it('says that a change is not saved until a new policy version is saved, and takes it back when the change is undone', async () => {
  const { saved } = view('Admin');
  await screen.findByLabelText('Scan interval (hours)');
  const bar = screen.getByRole('button', { name: 'Save a new policy version' }).closest('.policy-savebar')!;
  expect(bar.className).not.toContain('policy-savebar-unsaved');
  await userEvent.click(active('WIN-009'));
  expect(screen.getByRole('heading', { name: 'Turn on Secure Boot' }).closest('dialog')!.textContent).toContain('It is not on until you have saved a new policy version');
  await userEvent.type(screen.getByLabelText('Why should it be on?'), 'Revisjon');
  await userEvent.click(screen.getByRole('button', { name: 'Turn on in draft' }));
  expect(bar.className).toContain('policy-savebar-unsaved');
  expect(bar.textContent).toContain('Not saved. The changes apply only when you save a new policy version.');
  expect(saved).toHaveLength(0);
  await userEvent.click(active('WIN-009'));
  expect(bar.className).not.toContain('policy-savebar-unsaved');
});

it('says in the reason dialog when a check will only inform, and that the mail checks have no data yet', async () => {
  view('Admin');
  await screen.findByLabelText('Scan interval (hours)');
  await userEvent.click(active('WIN-012'));
  let dialog = screen.getByLabelText('Why should it be on?').closest('dialog')!;
  expect(dialog.textContent).toContain('This check starts as “Informational”');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await userEvent.click(active('M365-007'));
  dialog = screen.getByLabelText('Why should it be on?').closest('dialog')!;
  expect(dialog.textContent).toContain('This check can only be “Informational”');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await userEvent.click(active('WIN-009'));
  dialog = screen.getByLabelText('Why should it be on?').closest('dialog')!;
  expect(dialog.textContent).not.toContain('Informational');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  expect(screen.getAllByText('The data source does not exist yet. The check stays unknown even when it is on.')).toHaveLength(3);
});

it('ties a reason it refuses to the field', async () => {
  view('Admin');
  await screen.findByLabelText('Scan interval (hours)');
  await userEvent.click(active('WIN-009'));
  const field = screen.getByLabelText('Why should it be on?');
  await userEvent.type(field, 'a < b');
  const error = screen.getByRole('alert');
  expect(error.textContent).toBe('Write a short reason without the characters < and >.');
  expect(field.getAttribute('aria-invalid')).toBe('true');
  expect(field.getAttribute('aria-describedby')).toBe(error.id);
});

it('ties the help of a field to the field', async () => {
  view('Admin');
  const field = await screen.findByLabelText('Excluded users (object ID, one per line)');
  const help = document.getElementById(field.getAttribute('aria-describedby')!);
  expect(help?.textContent).toMatch(/Emergency access and service accounts/);
});
