import { expect, it } from 'vitest';
import { auditProfiles, auditWindow, currentAuditScope } from './audit-model';
import { fixture } from './test-fixture';
import type { Capabilities, Profile } from './model';

it('offers both TLS and reviewed web profiles for HTTPS and excludes manual or mismatched profiles', () => {
  const f = fixture(); f.asset.target = { kind: 'service', host: 'example.test', service: 'https', port: 443 };
  const tls: Profile = { ...f.profile, adapter: 'testssl', checks: ['certificate_chain', 'tls_protocols'] };
  const web: Profile = { ...f.profile, id: 'web-profile', adapter: 'nuclei', checks: ['sikkerheit-git-head'] };
  const capabilities: Capabilities = { enabled: true, profiles: [tls, web].map(profile => ({ ...f.capabilities.profiles[0]!, ...profile })) };
  expect(auditProfiles(f.asset, [tls, web, f.profile, { ...tls, toolSha256: 'f'.repeat(64) }], capabilities)).toEqual([tls, web]);
  expect(auditProfiles(f.asset, [tls, web], { ...capabilities, enabled: false })).toEqual([]);
  expect(auditProfiles({ ...f.asset, status: 'retired' }, [tls, web], capabilities)).toEqual([]);
  expect(auditProfiles({ ...f.asset, target: { ...f.asset.target, service: 'ssh', port: 22 } }, [tls, web], capabilities)).toEqual([]);
});

it('requires a current authorization bound to the exact asset and profile revisions', () => {
  const f = fixture(); expect(currentAuditScope(f.scope, f.asset, f.profile, f.now)).toBe(true);
  for (const changed of [
    { assetRevision: 99 }, { profileRevision: 99 }, { assetId: 'foreign' }, { profileId: 'foreign' },
    { revokedAt: new Date(f.now).toISOString() }, { quarantinedAt: new Date(f.now).toISOString() },
    { expiresAt: new Date(f.now).toISOString() }, { authorizedFrom: new Date(f.now + 1).toISOString() },
    { authorizedFrom: 'invalid' },
  ]) expect(currentAuditScope({ ...f.scope, ...changed }, f.asset, f.profile, f.now)).toBe(false);
});

it('validates explicit UTC windows and references without normalizing invalid dates into a new day', () => {
  const now = Date.parse('2026-10-31T12:00:00Z');
  expect(auditWindow('2026-10-31T11:00', '2026-11-01T11:00', 'CHG:123', now)).toEqual({
    authorizedFrom: '2026-10-31T11:00:00.000Z', expiresAt: '2026-11-01T11:00:00.000Z', authorityReference: 'CHG:123',
  });
  for (const [start, end, reference] of [
    ['', '', 'CHG'], ['2026-02-30T11:00', '2026-11-01T11:00', 'CHG'],
    ['2026-10-31T11:00', '2026-10-31T12:00', 'CHG'], ['2026-11-02T11:00', '2026-11-01T11:00', 'CHG'],
    ['2026-10-31T11:00', '2028-11-01T11:00', 'CHG'], ['2026-10-31T11:00', '2026-11-01T11:00', 'bad reference'],
  ]) expect(auditWindow(start!, end!, reference!, now)).toBeNull();
});
