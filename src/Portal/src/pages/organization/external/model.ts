import type { components } from '../../../api/schema';

type Schemas = components['schemas'];
export type Asset = Schemas['ExternalAsset'];
export type Profile = Schemas['ExternalProfile'];
export type Scope = Schemas['ExternalScope'];
export type Schedule = Schemas['ExternalSchedule'];
export type Run = Schemas['ExternalRun'];
export type Execution = Schemas['ExternalExecution'];
export type Capabilities = Schemas['ExternalManagedCapabilities'];
export type ImportReceipt = Schemas['ExternalImportReceipt'];
export type Target = Schemas['ExternalTarget'];
export type Adapter = Profile['adapter'];

export const adapters: Adapter[] = ['checkdmarc', 'testssl', 'ssh-audit', 'nuclei'];
export const checkChoices = {
  checkdmarc: ['spf', 'dmarc', 'mta_sts', 'tls_reporting', 'dnssec'],
  testssl: ['certificate_chain', 'certificate_hostname', 'certificate_expiry', 'tls_protocols', 'tls_ciphers'],
  'ssh-audit': ['ssh_algorithms'], nuclei: [],
} satisfies Record<Adapter, string[]>;

export function targetName(target: Target): string {
  return target.kind === 'domain' ? target.host : `${target.service}://${target.host}:${target.port}`;
}

export function compatible(profile: Pick<Profile, 'adapter'>, target: Target): boolean {
  return profile.adapter === 'checkdmarc' ? target.kind === 'domain'
    : profile.adapter === 'ssh-audit' ? target.kind === 'service' && target.service === 'ssh'
      : profile.adapter === 'testssl' ? target.kind === 'service' && ['https', 'tls', 'smtp_starttls', 'imap_starttls'].includes(target.service ?? '')
        : target.kind === 'service' && ['http', 'https'].includes(target.service ?? '');
}

export function scopeState(scope: Scope, now: number): 'active' | 'future' | 'expired' | 'revoked' | 'quarantined' {
  return scope.revokedAt ? 'revoked' : scope.quarantinedAt ? 'quarantined'
    : Date.parse(scope.expiresAt) <= now ? 'expired' : Date.parse(scope.authorizedFrom) > now ? 'future' : 'active';
}

export function approved(profile: Profile, capabilities: Capabilities | undefined): boolean {
  return capabilities?.enabled === true && capabilities.profiles.some(p => p.adapter === profile.adapter
    && p.toolVersion === profile.toolVersion && p.toolSha256 === profile.toolSha256 && p.rulesRevision === profile.rulesRevision
    && p.checks.length === profile.checks.length && p.checks.every(check => profile.checks.includes(check)));
}

/** Explicit UTC fields, independent of the browser's timezone or a DST ambiguity. */
export function utcInput(time: number): string { return new Date(time).toISOString().slice(0, 16); }
export function fromUtcInput(value: string): string { return new Date(`${value}:00Z`).toISOString(); }

export function bindingTemplate(organizationId: string, run: Run, scope: Scope, profile: Profile, now: number) {
  return { schemaVersion: 'sikkerheit-external-result-v1', organizationId, runId: run.id, assetId: scope.assetId,
    scopeRevision: scope.revision, profileRevision: profile.revision, adapter: profile.adapter, toolVersion: profile.toolVersion,
    toolSha256: profile.toolSha256, rulesRevision: profile.rulesRevision,
    startedAt: new Date(now).toISOString(), completedAt: new Date(now).toISOString(), state: 'partial',
    checks: profile.checks.map(checkId => ({ checkId, status: 'skipped', reasonCode: 'not_executed', facts: null })) };
}

export class ImportFileError extends Error {}
export async function readImport(file: File, organizationId: string, runId: string): Promise<string> {
  if (file.size === 0 || file.size > 1024 * 1024) throw new ImportFileError('size');
  let value: unknown; let raw: string;
  try { raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer()); value = JSON.parse(raw); }
  catch { throw new ImportFileError('json'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new ImportFileError('json');
  const record = value as Record<string, unknown>;
  if (record.organizationId !== organizationId || record.runId !== runId) throw new ImportFileError('binding');
  if (Object.hasOwn(record, 'sourceKind') || Object.hasOwn(record, 'provenance')) throw new ImportFileError('provenance');
  return raw; // Preserve exact bytes: server validates duplicate keys, closed schema, profile, timestamps and receipt.
}
