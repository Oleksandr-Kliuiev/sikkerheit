import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import { setCsrfToken } from '../../../api/client';
import type { CurrentStaff, Organization } from '../../../api/types';
import { I18nProvider } from '../../../i18n/i18n';
import { AuthProvider } from '../../../lib/auth';
import { ExternalChecksTab } from '../ExternalChecksTab';
import { fixture, orgId } from './test-fixture';
import { profileKey, scopeKey } from './audit-model';
import type { Profile, Run, Scope } from './model';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

function setup(options: { role?: 'Admin' | 'Technician' | 'Reader'; enabled?: boolean; active?: boolean; noScopes?: boolean; scopeChange?: Partial<Scope> } = {}) {
  const f = fixture();
  f.asset.target = { kind: 'service', host: 'example.test', service: 'https', port: 443 };
  const tls: Profile = { ...f.profile, adapter: 'testssl', checks: ['certificate_chain', 'tls_protocols'] };
  const web: Profile = { ...f.profile, id: '20000000-0000-4000-8000-000000000002', adapter: 'nuclei', checks: ['sikkerheit-git-head'] };
  const profiles = [tls, web];
  const scopes: Scope[] = options.noScopes ? [] : profiles.map((profile, index) => ({ ...f.scope, ...options.scopeChange,
    id: `30000000-0000-4000-8000-00000000000${index + 1}`, profileId: profile.id }));
  const capabilities = { enabled: options.enabled !== false, profiles: profiles.map(profile => ({ ...f.capabilities.profiles[0]!, ...profile })) };
  const posts: { path: string; body: Record<string, unknown> }[] = [], savedRuns = new Map<string, Run>();
  let failRun = false;
  vi.stubGlobal('fetch', vi.fn(async (input: string | URL, init?: RequestInit) => {
    const path = new URL(String(input), 'http://synthetic.test').pathname.split('/external-checks/')[1]!;
    if (init?.method === 'POST') {
      const body = JSON.parse(init.body as string) as Record<string, unknown>; posts.push({ path, body });
      if (path === 'scopes') { const value = { ...f.scope, ...body, id: crypto.randomUUID(), revision: 1 } as Scope;
        scopes.unshift(value); return Response.json(value, { status: 201 }); }
      if (path === 'managed-runs') {
        const id = body.id as string;
        const run = savedRuns.get(id) ?? { ...f.run, id, scopeId: body.scopeId as string,
          scopeRevision: body.scopeRevision as number, executionMode: 'managed', state: 'queued' };
        savedRuns.set(id, run);
        if (failRun) { failRun = false; throw new Error('Synthetic response lost after commit'); }
        return Response.json(run, { status: 201 });
      }
      throw new Error('Unexpected mutation');
    }
    const item = path === 'managed-profiles' ? capabilities : path === 'assets' ? { items: [f.asset], nextCursor: null }
      : path === 'profiles' ? { items: profiles, nextCursor: null } : path === 'scopes' ? { items: scopes, nextCursor: null }
        : path.startsWith('assets/') ? f.asset : path.startsWith('profiles/') ? profiles.find(p => path.includes(p.id))
          : { items: [], nextCursor: null };
    return Response.json(item);
  }));
  setCsrfToken('synthetic-csrf');
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const staff = { roles: [options.role ?? 'Admin'], entraUserId: 'synthetic', csrfToken: 'synthetic-csrf' } as CurrentStaff;
  const organization = { id: orgId, status: options.active === false ? 'disabled' : 'active' } as Organization;
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><AuthProvider staff={staff}>
    <MemoryRouter initialEntries={[`/organizations/${orgId}/external-checks?view=audit`]}><Routes>
      <Route path="/organizations/:organizationId" element={<Outlet context={organization} />}>
        <Route path="external-checks" element={<ExternalChecksTab />} />
      </Route></Routes></MemoryRouter>
  </AuthProvider></QueryClientProvider></I18nProvider>);
  return { ...f, tls, web, scopes, posts, savedRuns, capabilities, client, failNextRun: () => { failRun = true; } };
}

async function chooseAsset(id: string) {
  await screen.findByRole('option', { name: 'https://example.test:443' });
  await userEvent.selectOptions(screen.getByLabelText('Asset'), id);
}
const card = (name: string) => within(screen.getByRole('heading', { name }).closest('section')!);
const confirm = async () => { await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm' })); };

it('previews two independent HTTPS checks and queues each only after its own confirmation', async () => {
  const f = setup({ role: 'Technician' }); await chooseAsset(f.asset.id);
  await userEvent.click(await screen.findByRole('checkbox', { name: /^TLS/ }));
  await userEvent.click(screen.getByRole('checkbox', { name: /^Agreed service checks/ }));
  expect(f.posts).toHaveLength(0);
  await userEvent.selectOptions(card('TLS').getByLabelText('Authorization'), scopeKey(f.scopes[0]!));
  await userEvent.click(card('TLS').getByRole('button', { name: 'Start managed check' }));
  expect(f.posts).toHaveLength(0); expect(within(screen.getByRole('dialog')).getByText(/Each selected profile/)).toBeTruthy();
  await confirm(); await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(f.posts).toHaveLength(1); expect(f.posts[0]?.body.scopeId).toBe(f.scopes[0]!.id);
  expect(card('Agreed service checks').getByRole('button', { name: 'Start managed check' }).hasAttribute('disabled')).toBe(true);
  await userEvent.selectOptions(card('Agreed service checks').getByLabelText('Authorization'), scopeKey(f.scopes[1]!));
  await userEvent.click(card('Agreed service checks').getByRole('button', { name: 'Start managed check' }));
  expect(f.posts).toHaveLength(1); await confirm(); await waitFor(() => expect(f.posts).toHaveLength(2));
  expect(f.posts.every(value => value.path === 'managed-runs')).toBe(true); expect(f.savedRuns.size).toBe(2);
  expect(screen.queryByRole('button', { name: 'Review new authorization' })).toBeNull();
});

it('records exact authorization inputs without starting a check and retains successful steps when reselected', async () => {
  const f = setup({ noScopes: true }); await chooseAsset(f.asset.id);
  await userEvent.click(await screen.findByRole('checkbox', { name: /^TLS/ }));
  const start = new Date(Date.now() - 3600_000).toISOString().slice(0, 16), end = new Date(Date.now() + 3600_000).toISOString().slice(0, 16);
  fireEvent.change(screen.getByLabelText('Authorized from (UTC)'), { target: { value: start } });
  fireEvent.change(screen.getByLabelText('Expires at (UTC)'), { target: { value: end } });
  await userEvent.type(screen.getByLabelText('Authorization reference'), 'CHG-AUDIT');
  await userEvent.click(card('TLS').getByRole('button', { name: 'Review new authorization' }));
  expect(f.posts).toHaveLength(0); await confirm(); await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(f.posts[0]?.body).toMatchObject({ assetId: f.asset.id, assetRevision: f.asset.revision,
    profileId: f.tls.id, profileRevision: f.tls.revision, authorizedFrom: `${start}:00.000Z`, expiresAt: `${end}:00.000Z`, authorityReference: 'CHG-AUDIT' });
  expect(f.posts.map(value => value.path)).toEqual(['scopes']);
  await userEvent.click(card('TLS').getByRole('button', { name: 'Start managed check' })); await confirm();
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  await userEvent.click(screen.getByRole('checkbox', { name: /^TLS/ })); await userEvent.click(screen.getByRole('checkbox', { name: /^TLS/ }));
  expect(card('TLS').getByText(/This confirms submission/)).toBeTruthy();
  expect(card('TLS').queryByRole('button', { name: 'Start managed check' })).toBeNull(); expect(f.posts).toHaveLength(2);
});

it('reuses the immutable run identity after a lost response, cancel and reopening the preview', async () => {
  const f = setup({ role: 'Technician' }); await chooseAsset(f.asset.id);
  await userEvent.click(await screen.findByRole('checkbox', { name: /^TLS/ }));
  await userEvent.selectOptions(card('TLS').getByLabelText('Authorization'), scopeKey(f.scopes[0]!));
  f.failNextRun(); await userEvent.click(card('TLS').getByRole('button', { name: 'Start managed check' })); await confirm();
  await screen.findByRole('alert'); await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
  await userEvent.click(card('TLS').getByRole('button', { name: 'Start managed check' })); await confirm();
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(f.posts).toHaveLength(2); expect(f.posts[0]?.body).toEqual(f.posts[1]?.body); expect(f.savedRuns.size).toBe(1);
});

it('shows the actual terminal failed state when an idempotent retry returns a completed attempt', async () => {
  const f = setup({ role: 'Technician' }); await chooseAsset(f.asset.id);
  await userEvent.click(await screen.findByRole('checkbox', { name: /^TLS/ }));
  await userEvent.selectOptions(card('TLS').getByLabelText('Authorization'), scopeKey(f.scopes[0]!));
  f.failNextRun(); await userEvent.click(card('TLS').getByRole('button', { name: 'Start managed check' })); await confirm();
  await screen.findByRole('alert');
  const existing = [...f.savedRuns.values()][0]!; existing.state = 'failed';
  await confirm(); await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(card('TLS').getByText('Failed', { exact: true })).toBeTruthy();
  expect(card('TLS').queryByText('Run queued.', { exact: true })).toBeNull();
  expect(f.posts[0]?.body).toEqual(f.posts[1]?.body); expect(f.savedRuns.size).toBe(1);
});

it.each([{ revokedAt: new Date().toISOString() }, { assetRevision: 99 }, { expiresAt: new Date(Date.now() - 1000).toISOString() }])(
  'blocks an authorization that is revoked, expired or bound to an old resource revision: %j', async scopeChange => {
    const f = setup({ role: 'Technician', scopeChange }); await chooseAsset(f.asset.id);
    await userEvent.click(await screen.findByRole('checkbox', { name: /^TLS/ }));
    expect(card('TLS').getByRole('button', { name: 'Start managed check' }).hasAttribute('disabled')).toBe(true);
    expect(card('TLS').getByLabelText('Authorization').children).toHaveLength(1); expect(f.posts).toHaveLength(0);
  });

it.each(['Reader', 'disabled-server', 'disabled-organization'] as const)('does not expose a runnable action to %s', async condition => {
  const f = setup({ role: condition === 'Reader' ? 'Reader' : 'Admin', enabled: condition !== 'disabled-server', active: condition !== 'disabled-organization' });
  if (condition !== 'disabled-server') await chooseAsset(f.asset.id);
  if (condition === 'Reader') await userEvent.click(await screen.findByRole('checkbox', { name: /^TLS/ }));
  else if (condition === 'disabled-server') await screen.findByText(/Managed runs and schedules are disabled/);
  else expect((await screen.findByRole('checkbox', { name: /^TLS/ })).hasAttribute('disabled')).toBe(true);
  expect(screen.queryByRole('button', { name: 'Start managed check' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Review new authorization' })).toBeNull(); expect(f.posts).toHaveLength(0);
  expect(document.body.textContent).not.toContain(profileKey(f.tls));
});
