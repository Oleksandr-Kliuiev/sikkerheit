/** Scoped synthetic HTTP model for browser QA only. No scanner, credentials or external network. */
import { randomUUID, createHash } from 'node:crypto';

export function externalFixture(organizationId, role = 'Admin') {
  const at = Date.now(), time = offset => new Date(at + offset).toISOString();
  const asset = { id: randomUUID(), target: { kind: 'domain', host: 'synthetic.example.test', service: null, port: null },
    revision: 1, status: 'active', createdAt: time(-86400000), updatedAt: time(-86400000) };
  const profile = { id: randomUUID(), revision: 1, adapter: 'checkdmarc', toolVersion: '6.0.4', toolSha256: 'a'.repeat(64),
    rulesRevision: 'sha256:' + 'b'.repeat(64), checks: ['spf', 'dmarc', 'mta_sts', 'tls_reporting', 'dnssec'] };
  const scope = { id: randomUUID(), revision: 1, assetId: asset.id, assetRevision: 1, profileId: profile.id, profileRevision: 1,
    authorizedFrom: time(-86400000), expiresAt: time(7 * 86400000), authorityReference: 'CHG-SYNTHETIC-01', revokedAt: null, quarantinedAt: null };
  const run = { id: randomUUID(), scopeId: scope.id, scopeRevision: 1, createdAt: time(-3600000), state: 'awaiting_report',
    executionMode: 'operator', completedAt: null, receivedAt: null, sourceKind: null, reportSha256: null };
  const capabilities = { enabled: true, profiles: [{ adapter: 'checkdmarc', runnerId: 'synthetic-dns', imageId: 'sha256:' + 'c'.repeat(64),
    approvalSha256: 'd'.repeat(64), toolVersion: profile.toolVersion, toolSha256: profile.toolSha256,
    rulesRevision: profile.rulesRevision, checks: profile.checks }] };
  const schedule = { id: randomUUID(), scopeId: scope.id, scopeRevision: 1, cadence: 'weekly', firstDueAt: time(-86400000),
    nextDueAt: time(6 * 86400000), createdAt: time(-2 * 86400000), createdBy: organizationId, disabledAt: null,
    quarantinedAt: null, lastDueAt: time(-86400000), lastRunId: null, lastOutcome: 'missed_window' };
  const values = { assets: [asset], profiles: [profile], scopes: [scope], runs: [run], schedules: [schedule] };
  const executions = new Map(), exchanges = [];
  const base = `/api/v1/organizations/${organizationId}/external-checks/`;
  async function handle(route) {
    const request = route.request(), url = new URL(request.url());
    if (!url.pathname.startsWith(base)) return false;
    const path = url.pathname.slice(base.length), parts = path.split('/'), method = request.method();
    let component, result, status = 200;
    if (method === 'GET') {
      if (path === 'managed-profiles') { component = 'ExternalManagedCapabilities'; result = capabilities; }
      else if (parts.length === 1 && values[path]) {
        const singular = { assets: 'Asset', profiles: 'Profile', scopes: 'Scope', runs: 'Run', schedules: 'Schedule' }[path];
        component = 'External' + singular + 'Page'; result = { items: values[path], nextCursor: null };
      } else if (parts[0] === 'runs' && parts[2] === 'execution') { component = 'ExternalExecution'; result = executions.get(parts[1]); }
      else if (values[parts[0]]) { result = values[parts[0]].find(row => row.id === parts[1]);
        component = 'External' + { assets: 'Asset', profiles: 'Profile', scopes: 'Scope', runs: 'Run', schedules: 'Schedule' }[parts[0]]; }
    } else if (method === 'POST') {
      if (role === 'Reader' || role !== 'Admin' && ['assets', 'profiles', 'scopes', 'schedules'].includes(parts[0])) {
        await route.fulfill({ status: 403, json: { code: 'forbidden' } }); return true;
      }
      if (request.headers()['x-csrf-token'] !== 'synthetic') throw new Error('Missing UI CSRF token');
      const body = request.postDataJSON();
      if (path === 'assets') { component = 'ExternalAsset'; status = 201;
        result = { id: randomUUID(), target: body.target, revision: 1, status: 'active', createdAt: time(0), updatedAt: time(0) }; values.assets.unshift(result); }
      else if (path === 'profiles') { component = 'ExternalProfile'; status = 201;
        const { adapter, toolVersion, toolSha256, rulesRevision, checks } = body;
        result = { id: randomUUID(), revision: 1, adapter, toolVersion, toolSha256, rulesRevision, checks }; values.profiles.unshift(result); }
      else if (path === 'scopes') { component = 'ExternalScope'; status = 201; const { idempotencyKey: _, ...definition } = body;
        result = { id: randomUUID(), revision: 1, ...definition, revokedAt: null, quarantinedAt: null }; values.scopes.unshift(result); }
      else if (path === 'schedules') {
        if (values.schedules.some(s => s.scopeId === body.scopeId && s.scopeRevision === body.scopeRevision && !s.disabledAt && !s.quarantinedAt)) throw new Error('Duplicate live schedule');
        const { scopeId, scopeRevision, cadence, firstDueAt } = body; component = 'ExternalSchedule'; status = 201;
        result = { id: randomUUID(), scopeId, scopeRevision, cadence, firstDueAt, nextDueAt: firstDueAt, createdAt: time(0),
          createdBy: organizationId, disabledAt: null, quarantinedAt: null, lastDueAt: null, lastRunId: null, lastOutcome: null };
        values.schedules.unshift(result);
      } else if (parts[0] === 'schedules' && parts[2] === 'disable') {
        component = 'ExternalSchedule'; result = values.schedules.find(s => s.id === parts[1]); result.disabledAt ??= time(0);
      }
      else if (path === 'managed-runs' || path === 'runs') {
        component = 'ExternalRun'; status = 201;
        result = { ...body, createdAt: time(0), executionMode: path === 'managed-runs' ? 'managed' : 'operator',
          state: path === 'managed-runs' ? 'queued' : 'awaiting_report', completedAt: null, receivedAt: null, sourceKind: null, reportSha256: null };
        values.runs.unshift(result);
        if (path === 'managed-runs') executions.set(body.id, { runId: body.id, runnerId: 'synthetic-dns', imageId: capabilities.profiles[0].imageId,
          approvalSha256: capabilities.profiles[0].approvalSha256, state: 'queued', jobId: randomUUID(), leaseToken: 987654321,
          startedAt: null, deadlineAt: null, finishedAt: null, reasonCode: null, dnsRequests: 0, policyRequests: 0,
          normalizations: 0, cancelRequestedAt: null, cancelRequestedBy: null });
      } else if (parts[2] === 'cancel') {
        component = 'ExternalExecution'; result = executions.get(parts[1]); result.cancelRequestedAt = time(0); result.cancelRequestedBy = organizationId;
      } else if (parts[2] === 'operator-report') {
        component = 'ExternalImportReceipt'; const saved = values.runs.find(row => row.id === parts[1]);
        if (body.organizationId !== organizationId || body.runId !== saved.id || saved.executionMode !== 'operator') throw new Error('Unbound synthetic import');
        saved.state = body.state; saved.completedAt = body.completedAt; saved.receivedAt = time(0); saved.sourceKind = 'operator_provided';
        saved.reportSha256 = createHash('sha256').update(request.postData()).digest('hex');
        const count = state => body.checks.filter(row => row.status === state).length;
        result = { runId: saved.id, digest: saved.reportSha256, sourceKind: 'operator_provided', state: body.state, replayed: false,
          coverage: { expected: body.checks.length, executed: count('observed'), skipped: count('skipped'), unsupported: count('unsupported'), errored: count('error'), complete: body.state === 'completed' } };
      } else if (parts[0] === 'scopes' && parts.at(-1) === 'revoke') { component = 'ExternalScope'; result = values.scopes.find(row => row.id === parts[1]); result.revokedAt = time(0); }
      else if (parts[0] === 'assets' && parts[2] === 'retire') { component = 'ExternalAsset'; result = values.assets.find(row => row.id === parts[1]); result.status = 'retired'; result.revision++; }
    }
    if (!component || !result) throw new Error(`Unmodelled external operation: ${method} ${path}`);
    exchanges.push({ method, path, component, status, request: method === 'POST' ? request.postDataJSON() : null, response: structuredClone(result) });
    await route.fulfill({ status, json: result }); return true;
  }
  return { asset, profile, scope, run, schedule, capabilities, values, executions, exchanges, handle };
}
