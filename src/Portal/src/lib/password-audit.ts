/** Local, untrusted result files. This contract is deliberately separate from authenticated observations. */
import catalog from '../../../../tools/password_audit/catalog.json';

export { catalog as passwordSources };
export type Application = keyof typeof catalog;
export type AuditStatus = 'screened' | 'partial' | 'no_scoped_entries';
type SourceStatus = AuditStatus | 'not_provided' | 'unsupported';
export type PolicyFlag = 'below_policy_minimum_length' | 'in_supplied_blocklist';
export type BreachStatus = 'not_checked' | 'found_in_supplied_corpus' | 'not_found_in_supplied_corpus';
export interface AuditCoverage {
  sourceRows: number; excludedRows: number; unmappedRows: number;
  selectedEntries: number; checkedEntries: number; passwordUnavailableEntries: number;
}
export interface PasswordAuditEntry {
  sourceId: string; entry: number; accountRef: string; service: string; passwordAvailable: boolean;
  policyFlags: PolicyFlag[]; otherAccountsSharingPassword: number; breachStatus: BreachStatus; mfaStatus: 'not_checked';
}
export interface PasswordAuditResult {
  schemaVersion: 'password-audit-local-v2'; organizationId: string; scopeId: string;
  mode: 'offline_local_export' | 'synthetic_demo'; observedAt: string; sourceFreshness: 'not_verified';
  assessmentStatus: AuditStatus; scope: AuditCoverage;
  sources: { sourceId: string; application: Application; format: string | null; status: SourceStatus; coverage: AuditCoverage }[];
  policy: { minimumLength: number; blocklistProvided: boolean; breachCorpusProvided: boolean; strengthModel: 'length_and_optional_exact_blocklist' };
  summary: { policyFlaggedEntries: number; reusedEntries: number; exposedEntries: number | null };
  entries: PasswordAuditEntry[]; limitations: string[];
}
export const passwordAuditMaxBytes = 4 * 1024 * 1024;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const sourceId = /^source-([1-9]|[12][0-9]|3[0-2])$/;
const accountRef = /^scope-account-([1-9][0-9]{0,2}|1000)$/;
const flags: PolicyFlag[] = ['below_policy_minimum_length', 'in_supplied_blocklist'];
const breaches: BreachStatus[] = ['not_checked', 'found_in_supplied_corpus', 'not_found_in_supplied_corpus'];
const limitations = ['only_selected_accounts_and_services_in_supplied_export', 'no_live_vault_or_browser_access',
  'no_password_strength_or_account_safety_guarantee', 'reuse_only_within_selected_entries',
  'no_match_does_not_prove_password_is_not_leaked', 'export_may_not_reflect_current_account_state', 'mfa_not_assessed',
  'declared_sources_only_not_a_complete_browser_inventory'];
const coverageKeys = ['sourceRows', 'excludedRows', 'unmappedRows', 'selectedEntries', 'checkedEntries', 'passwordUnavailableEntries'] as const;
export class PasswordAuditError extends Error {
  constructor(readonly code: 'invalid' | 'wrongOrganization' | 'tooLarge' | 'unreadable') { super(code); }
}
function fail(): never { throw new PasswordAuditError('invalid'); }
function record(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail();
  const object = value as Record<string, unknown>;
  if (Object.keys(object).length !== keys.length || keys.some(key => !Object.hasOwn(object, key))) fail();
  return object;
}
function integer(value: unknown, minimum = 0, maximum = 5000): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minimum || value > maximum) fail();
  return value;
}
function isString(value: unknown, pattern: RegExp): value is string { return typeof value === 'string' && pattern.test(value); }
function coverage(value: unknown): AuditCoverage {
  const row = record(value, coverageKeys);
  for (const key of coverageKeys) integer(row[key]);
  const counts = row as unknown as AuditCoverage;
  if (counts.sourceRows !== counts.excludedRows + counts.unmappedRows + counts.selectedEntries
    || counts.selectedEntries !== counts.checkedEntries + counts.passwordUnavailableEntries) fail();
  return counts;
}
function status(counts: AuditCoverage): AuditStatus {
  return !counts.selectedEntries ? 'no_scoped_entries' : counts.unmappedRows || counts.passwordUnavailableEntries ? 'partial' : 'screened';
}
function hostname(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 253
    && value.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

export function parsePasswordAudit(text: string, organizationId: string, now = Date.now()): PasswordAuditResult {
  if (new TextEncoder().encode(text).byteLength > passwordAuditMaxBytes) throw new PasswordAuditError('tooLarge');
  let input: unknown;
  try { input = JSON.parse(text); } catch { fail(); }
  const value = record(input, ['schemaVersion', 'organizationId', 'scopeId', 'mode', 'observedAt', 'sourceFreshness',
    'assessmentStatus', 'scope', 'sources', 'policy', 'summary', 'entries', 'limitations']);
  if (value.schemaVersion !== 'password-audit-local-v2' || !isString(value.organizationId, uuid) || !isString(value.scopeId, uuid)
    || !['offline_local_export', 'synthetic_demo'].includes(value.mode as string) || value.sourceFreshness !== 'not_verified') fail();
  if (value.organizationId !== organizationId) throw new PasswordAuditError('wrongOrganization');
  if (!isString(value.observedAt, /^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$/)
    || !Number.isFinite(Date.parse(value.observedAt)) || Date.parse(value.observedAt) > now + 300_000
    || new Date(value.observedAt).toISOString() !== value.observedAt.replace('Z', '.000Z')) fail();
  const total = coverage(value.scope);
  const policy = record(value.policy, ['minimumLength', 'blocklistProvided', 'breachCorpusProvided', 'strengthModel']);
  integer(policy.minimumLength, 8, 128);
  if (typeof policy.blocklistProvided !== 'boolean' || typeof policy.breachCorpusProvided !== 'boolean'
    || policy.strengthModel !== 'length_and_optional_exact_blocklist') fail();
  if (!Array.isArray(value.sources) || !value.sources.length || value.sources.length > 32) fail();
  const sources = new Map<string, { counts: AuditCoverage; status: SourceStatus }>();
  for (const inputSource of value.sources) {
    const row = record(inputSource, ['sourceId', 'application', 'format', 'status', 'coverage']);
    if (!isString(row.sourceId, sourceId) || sources.has(row.sourceId) || typeof row.application !== 'string'
      || !Object.hasOwn(catalog, row.application)) fail();
    const format = catalog[row.application as Application].format;
    if (row.format !== format) fail();
    const counts = coverage(row.coverage);
    const missing = row.status === 'not_provided' || row.status === 'unsupported';
    if (!format && row.status !== 'unsupported' || format && row.status === 'unsupported'
      || missing && coverageKeys.some(key => counts[key] !== 0) || !missing && row.status !== status(counts)) fail();
    sources.set(row.sourceId, { counts, status: row.status as SourceStatus });
  }
  for (const key of coverageKeys) if ([...sources.values()].reduce((sum, row) => sum + row.counts[key], 0) !== total[key]) fail();
  const missing = [...sources.values()].some(row => ['not_provided', 'unsupported'].includes(row.status));
  if (value.assessmentStatus !== (missing && total.selectedEntries ? 'partial' : status(total))) fail();
  if (!Array.isArray(value.entries) || value.entries.length !== total.selectedEntries) fail();
  const ids = new Set<string>();
  const entries: PasswordAuditEntry[] = [];
  for (const inputEntry of value.entries) {
    const row = record(inputEntry, ['sourceId', 'entry', 'accountRef', 'service', 'passwordAvailable', 'policyFlags',
      'otherAccountsSharingPassword', 'breachStatus', 'mfaStatus']);
    if (typeof row.sourceId !== 'string' || !sources.has(row.sourceId) || !isString(row.accountRef, accountRef)
      || !hostname(row.service) || typeof row.passwordAvailable !== 'boolean' || row.mfaStatus !== 'not_checked') fail();
    integer(row.entry, 1, sources.get(row.sourceId)!.counts.sourceRows);
    integer(row.otherAccountsSharingPassword, 0, Math.max(0, total.checkedEntries - 1));
    if (!Array.isArray(row.policyFlags) || row.policyFlags.length > 2 || new Set(row.policyFlags).size !== row.policyFlags.length
      || row.policyFlags.some(flag => !flags.includes(flag)) || !breaches.includes(row.breachStatus as BreachStatus)) fail();
    if (!policy.blocklistProvided && row.policyFlags.includes('in_supplied_blocklist')) fail();
    if (!row.passwordAvailable && (row.policyFlags.length || row.otherAccountsSharingPassword || row.breachStatus !== 'not_checked')) fail();
    if (row.passwordAvailable && (policy.breachCorpusProvided ? row.breachStatus === 'not_checked' : row.breachStatus !== 'not_checked')) fail();
    const id = `${row.sourceId}:${row.entry}`;
    if (ids.has(id)) fail();
    ids.add(id);
    entries.push(row as unknown as PasswordAuditEntry);
  }
  for (const [id, row] of sources) {
    const rows = entries.filter(entry => entry.sourceId === id);
    if (rows.length !== row.counts.selectedEntries || rows.filter(entry => entry.passwordAvailable).length !== row.counts.checkedEntries) fail();
  }
  const distinctAccounts = new Set(entries.filter(row => row.passwordAvailable).map(row => `${row.accountRef}:${row.service}`)).size;
  if (entries.some(row => row.otherAccountsSharingPassword > Math.max(0, distinctAccounts - 1))) fail();
  const summary = record(value.summary, ['policyFlaggedEntries', 'reusedEntries', 'exposedEntries']);
  if (summary.policyFlaggedEntries !== entries.filter(row => row.policyFlags.length).length
    || summary.reusedEntries !== entries.filter(row => row.otherAccountsSharingPassword > 0).length
    || summary.exposedEntries !== (policy.breachCorpusProvided ? entries.filter(row => row.breachStatus === 'found_in_supplied_corpus').length : null)) fail();
  if (!Array.isArray(value.limitations) || value.limitations.length !== limitations.length
    || value.limitations.some((item, index) => item !== limitations[index])) fail();
  // Only this closed, validated object reaches rendering. Never display raw JSON, names, paths, or parse errors.
  return value as unknown as PasswordAuditResult;
}

export async function readPasswordAudit(file: File, organizationId: string): Promise<PasswordAuditResult> {
  if (file.size > passwordAuditMaxBytes) throw new PasswordAuditError('tooLarge');
  let text: string;
  try { text = await file.text(); } catch { throw new PasswordAuditError('unreadable'); }
  return parsePasswordAudit(text, organizationId);
}
