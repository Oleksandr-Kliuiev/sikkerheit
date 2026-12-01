import { expect, it } from 'vitest';
import { request } from '../../../api/client';
import { approved, bindingTemplate, compatible, fromUtcInput, readImport, scopeState } from './model';
import { fixture, orgId } from './test-fixture';

it('requires an exact approved profile and enabled execution, including the complete check set', () => {
  const f = fixture(); expect(approved(f.profile, f.capabilities)).toBe(true);
  for (const changed of [{ toolSha256: 'f'.repeat(64) }, { rulesRevision: 'sha256:' + 'f'.repeat(64) },
    { toolVersion: 'other' }, { checks: ['spf'] }, { checks: [...f.profile.checks, 'dnssec'] }])
    expect(approved({ ...f.profile, ...changed }, f.capabilities)).toBe(false);
  expect(approved(f.profile, { ...f.capabilities, enabled: false })).toBe(false);
});
it('does not authorize an expired, future, revoked or restored scope', () => {
  const f = fixture(); expect(scopeState(f.scope, f.now)).toBe('active');
  expect(scopeState(f.scope, Date.parse(f.scope.expiresAt))).toBe('expired');
  expect(scopeState(f.scope, Date.parse(f.scope.authorizedFrom) - 1)).toBe('future');
  expect(scopeState({ ...f.scope, revokedAt: f.scope.authorizedFrom }, f.now)).toBe('revoked');
  expect(scopeState({ ...f.scope, quarantinedAt: f.scope.authorizedFrom }, f.now)).toBe('quarantined');
});
it('keeps domain and service adapters distinct and uses explicit UTC without DST reinterpretation', () => {
  const f = fixture(); expect(compatible(f.profile, f.asset.target)).toBe(true);
  expect(compatible({ adapter: 'testssl' }, f.asset.target)).toBe(false);
  expect(compatible({ adapter: 'nuclei' }, { kind: 'service', host: 'example.test', service: 'ssh', port: 22 })).toBe(false);
  expect(fromUtcInput('2026-10-25T02:30')).toBe('2026-10-25T02:30:00.000Z');
});
it('produces skipped template data rather than invented observations', () => {
  const f = fixture(), template = bindingTemplate(orgId, f.run, f.scope, f.profile, f.now);
  expect(template.state).toBe('partial'); expect(template.runId).toBe(f.run.id);
  expect(template.checks.every(row => row.status === 'skipped' && row.facts === null && row.reasonCode === 'not_executed')).toBe(true);
});
it('refuses ambiguous body encoding before making an API request', async () => {
  await expect(request('/unused', { method: 'POST', body: {}, rawJson: '{}' })).rejects.toThrow('Ambiguous JSON body');
});
it('rejects invalid UTF-8 and cross-run files without reflecting their content', async () => {
  const f = fixture();
  const file = { size: 2, arrayBuffer: async () => new Uint8Array([0xc3, 0x28]).buffer } as File;
  await expect(readImport(file, orgId, f.run.id)).rejects.toThrow('json');
  const raw = JSON.stringify({ organizationId: orgId, runId: 'another', private: 'CANARY' });
  await expect(readImport({ size: raw.length, arrayBuffer: async () => new TextEncoder().encode(raw).buffer } as File,
    orgId, f.run.id)).rejects.toThrow('binding');
});
