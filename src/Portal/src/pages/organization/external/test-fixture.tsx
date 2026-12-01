import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render } from '@testing-library/react';
import { Link, MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { vi } from 'vitest';
import { setCsrfToken } from '../../../api/client';
import type { CurrentStaff, Organization } from '../../../api/types';
import { I18nProvider } from '../../../i18n/i18n';
import { AuthProvider } from '../../../lib/auth';
import { ExternalChecksTab } from '../ExternalChecksTab';
import type { Asset, Capabilities, Execution, Profile, Run, Schedule, Scope } from './model';

export const orgId = '00000000-0000-4000-8000-000000000001', otherId = '00000000-0000-4000-8000-000000000002';
export function fixture() {
  const now = Date.now(), iso = (offset: number) => new Date(now + offset).toISOString();
  const asset: Asset = { id: '10000000-0000-4000-8000-000000000001', target: { kind: 'domain', host: 'example.test', service: null, port: null },
    revision: 3, status: 'active', createdAt: iso(-3600_000), updatedAt: iso(-3600_000) };
  const profile: Profile = { id: '20000000-0000-4000-8000-000000000001', revision: 4, adapter: 'checkdmarc', toolVersion: '6.0.4',
    toolSha256: 'a'.repeat(64), rulesRevision: 'sha256:' + 'b'.repeat(64), checks: ['spf', 'dmarc'] };
  const scope: Scope = { id: '30000000-0000-4000-8000-000000000001', revision: 2, assetId: asset.id, assetRevision: asset.revision,
    profileId: profile.id, profileRevision: profile.revision, authorizedFrom: iso(-3600_000), expiresAt: iso(86400_000),
    authorityReference: 'CHG-1234', revokedAt: null, quarantinedAt: null };
  const run: Run = { id: '40000000-0000-4000-8000-000000000001', scopeId: scope.id, scopeRevision: scope.revision,
    createdAt: iso(-1800_000), executionMode: 'operator', state: 'awaiting_report', completedAt: null, receivedAt: null, sourceKind: null, reportSha256: null };
  const capabilities: Capabilities = { enabled: true, profiles: [{ adapter: 'checkdmarc', runnerId: 'qualified-runner', imageId: 'sha256:' + 'c'.repeat(64),
    approvalSha256: 'd'.repeat(64), toolVersion: profile.toolVersion, toolSha256: profile.toolSha256, rulesRevision: profile.rulesRevision, checks: profile.checks }] };
  const execution: Execution = { runId: run.id, runnerId: 'qualified-runner', imageId: 'sha256:' + 'c'.repeat(64), approvalSha256: 'd'.repeat(64),
    state: 'queued', jobId: '50000000-0000-4000-8000-000000000001', leaseToken: 987654321, startedAt: null, deadlineAt: null, finishedAt: null,
    reasonCode: null, dnsRequests: 0, policyRequests: 0, normalizations: 0, cancelRequestedAt: null, cancelRequestedBy: null };
  const schedules: Schedule[] = [];
  return { asset, profile, scope, run, capabilities, execution, schedules, now };
}

export function setup(options: { role?: 'Admin' | 'Technician' | 'Reader'; view?: string; active?: boolean; configure?: (data: ReturnType<typeof fixture>) => void } = {}) {
  const data = fixture(); options.configure?.(data);
  const posts: { path: string; raw: string | undefined; body: Record<string, unknown> | undefined; headers: Record<string, string> }[] = [];
  let fault: ((path: string, raw: string | undefined) => Response | Promise<Response> | undefined) | undefined;
  const fetch = vi.fn(async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://synthetic.test'), path = url.pathname.split('/external-checks/')[1]!;
    if (init?.method === 'POST') {
      const raw = init.body as string | undefined, body = raw ? JSON.parse(raw) as Record<string, unknown> : undefined;
      posts.push({ path, raw, body, headers: init.headers as Record<string, string> });
      const failed = await fault?.(path, raw); if (failed) return failed;
      if (path === 'assets') return Response.json({ ...data.asset, id: crypto.randomUUID(), target: body?.target }, { status: 201 });
      if (path === 'profiles') return Response.json({ ...data.profile, ...body, id: crypto.randomUUID(), revision: 1 }, { status: 201 });
      if (path === 'scopes') return Response.json({ ...data.scope, ...body, id: crypto.randomUUID(), revision: 1 }, { status: 201 });
      if (path === 'schedules') {
        const row: Schedule = { id: crypto.randomUUID(), scopeId: body!.scopeId as string, scopeRevision: body!.scopeRevision as number,
          cadence: body!.cadence as Schedule['cadence'], firstDueAt: body!.firstDueAt as string, nextDueAt: body!.firstDueAt as string,
          createdAt: new Date().toISOString(), createdBy: orgId, disabledAt: null, quarantinedAt: null, lastDueAt: null, lastRunId: null, lastOutcome: null };
        data.schedules.unshift(row); return Response.json(row, { status: 201 });
      }
      if (path.startsWith('schedules/') && path.endsWith('/disable')) {
        const row = data.schedules.find(s => s.id === path.split('/')[1])!;
        row.disabledAt = new Date().toISOString(); return Response.json(row);
      }
      if (path.startsWith('scopes/') && path.endsWith('/revoke')) {
        data.scope.revokedAt = new Date().toISOString(); return Response.json(data.scope);
      }
      if (path.startsWith('assets/') && path.endsWith('/retire')) {
        data.asset.status = 'retired'; data.asset.revision++; return Response.json(data.asset);
      }
      if (path.endsWith('/operator-report')) { data.run.state = 'partial'; data.run.sourceKind = 'operator_provided';
        return Response.json({ runId: data.run.id, digest: 'e'.repeat(64), sourceKind: 'operator_provided', state: 'partial',
          replayed: false, coverage: { expected: 2, executed: 1, skipped: 0, unsupported: 0, errored: 1, complete: false } }); }
      if (path.endsWith('/cancel')) { data.execution.cancelRequestedAt = new Date().toISOString(); return Response.json(data.execution); }
      return Response.json(data.run, { status: 201 });
    }
    if (url.pathname.includes(otherId)) return Response.json(path === 'managed-profiles' ? { enabled: false, profiles: [] } : { items: [], nextCursor: null });
    const item = path === 'managed-profiles' ? data.capabilities
      : path === 'assets' ? { items: [data.asset], nextCursor: null }
        : path === 'profiles' ? { items: [data.profile], nextCursor: null }
          : path === 'scopes' ? { items: [data.scope], nextCursor: null }
            : path === 'runs' ? { items: [data.run], nextCursor: null }
              : path === 'schedules' ? { items: data.schedules, nextCursor: null }
              : path.startsWith('assets/') ? data.asset : path.startsWith('profiles/') ? data.profile
                : path.startsWith('scopes/') ? data.scope : path.endsWith('/execution') ? data.execution : data.run;
    return Response.json(item);
  });
  vi.stubGlobal('fetch', fetch); setCsrfToken('synthetic-csrf');
  const organization = { id: orgId, status: options.active === false ? 'disabled' : 'active' } as Organization;
  const staff = { entraUserId: 'synthetic-staff', roles: [options.role ?? 'Admin'], csrfToken: 'synthetic-csrf' } as CurrentStaff;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  render(<I18nProvider initial="en"><QueryClientProvider client={client}><AuthProvider staff={staff}>
    <MemoryRouter initialEntries={[`/organizations/${orgId}/external-checks?view=${options.view ?? 'assets'}`]}>
      <Link to={`/organizations/${otherId}/external-checks?view=runs`}>Other customer</Link>
      <Routes><Route path="/organizations/:organizationId" element={<Outlet context={organization} />}>
        <Route path="external-checks" element={<ExternalChecksTab />} />
      </Route></Routes>
    </MemoryRouter>
  </AuthProvider></QueryClientProvider></I18nProvider>);
  return { data, posts, fetch, client, fault: (handler: typeof fault) => { fault = handler; } };
}
