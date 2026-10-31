import { describe, expect, it } from 'vitest';
import demo from '../../../../tools/password_audit/examples/multi-browser-demo.json';
import { parsePasswordAudit, passwordAuditMaxBytes, readPasswordAudit } from './password-audit';

const org = demo.organizationId;
const now = Date.UTC(2027, 0, 1);
const parse = (value: unknown) => parsePasswordAudit(JSON.stringify(value), org, now);
describe('closed local password audit result', () => {
  it('accepts the shared cross-browser engine fixture with explicit missing coverage', () => {
    const value = parse(demo);
    expect(value.assessmentStatus).toBe('partial');
    expect(value.sources.map(row => row.status)).toEqual(['screened', 'screened', 'partial', 'not_provided', 'unsupported']);
    expect(value.entries.every(row => row.mfaStatus === 'not_checked')).toBe(true);
  });
  it.each([
    (value: typeof demo) => ({ ...value, password: 'private-canary' }),
    (value: typeof demo) => ({ ...value, sources: value.sources.map(row => ({ ...row, filePath: 'private-canary' })) }),
    (value: typeof demo) => ({ ...value, entries: value.entries.map(row => ({ ...row, username: 'private-canary' })) }),
    (value: typeof demo) => ({ ...value, summary: { ...value.summary, exposedEntries: 0 } }),
    (value: typeof demo) => ({ ...value, scope: { ...value.scope, checkedEntries: 4 } }),
    (value: typeof demo) => ({ ...value, assessmentStatus: 'screened' }),
    (value: typeof demo) => ({ ...value, sourceFreshness: 'verified' }),
    (value: typeof demo) => ({ ...value, limitations: [] }),
    (value: typeof demo) => ({ ...value, observedAt: '2030-01-01T00:00:00Z' }),
    (value: typeof demo) => ({ ...value, observedAt: '2026-02-31T00:00:00Z' }),
    (value: typeof demo) => ({ ...value, entries: [value.entries[0], value.entries[0], ...value.entries.slice(2)] }),
    (value: typeof demo) => ({ ...value, policy: { ...value.policy, breachCorpusProvided: false } }),
    (value: typeof demo) => ({ ...value, sources: value.sources.map(row => ({ ...row, format: 'unknown' })) }),
    (value: typeof demo) => ({ ...value, entries: value.entries.map(row => ({ ...row, mfaStatus: 'enabled' })) }),
    (value: typeof demo) => ({ ...value, entries: value.entries.map(row => ({ ...row, service: 'https://app.example.test/private' })) }),
    (value: typeof demo) => ({ ...value, entries: value.entries.map(row => ({ ...row, accountRef: 'worker@example.test' })) }),
    (value: typeof demo) => ({ ...value, schemaVersion: 'password-audit-local-v1' }),
  ])('rejects unrecognized, inconsistent or overstated results without echoing their contents %#', mutate => {
    expect(() => parse(mutate(structuredClone(demo)))).toThrow(/^invalid$/);
  });
  it('rejects wrong-customer binding and excessive input before processing', async () => {
    expect(() => parsePasswordAudit(JSON.stringify(demo), '00000000-0000-4000-8000-000000000002', now)).toThrow('wrongOrganization');
    expect(() => parsePasswordAudit('x'.repeat(passwordAuditMaxBytes + 1), org, now)).toThrow('tooLarge');
    let reads = 0;
    const file = { size: passwordAuditMaxBytes + 1, text: async () => { reads++; return ''; } } as File;
    await expect(readPasswordAudit(file, org)).rejects.toThrow('tooLarge');
    expect(reads).toBe(0);
  });
  it('handles no-corpus and no-entry results without inventing a successful assessment', () => {
    const value = structuredClone(demo);
    value.policy.breachCorpusProvided = false;
    for (const row of value.entries) row.breachStatus = 'not_checked';
    const noCorpus = { ...value, summary: { ...value.summary, exposedEntries: null } };
    expect(parse(noCorpus).summary.exposedEntries).toBeNull();
    const empty = { ...value, entries: [], assessmentStatus: 'no_scoped_entries',
      scope: { sourceRows: 0, excludedRows: 0, unmappedRows: 0, selectedEntries: 0, checkedEntries: 0, passwordUnavailableEntries: 0 },
      summary: { policyFlaggedEntries: 0, reusedEntries: 0, exposedEntries: null } };
    empty.sources = empty.sources.map(row => ({ ...row, status: row.format ? 'not_provided' : 'unsupported', coverage: empty.scope }));
    expect(parse(empty).assessmentStatus).toBe('no_scoped_entries');
  });
  it('can review the largest allowed row count with long hostnames within the result file limit', () => {
    const counts = { sourceRows: 5000, excludedRows: 0, unmappedRows: 0, selectedEntries: 5000,
      checkedEntries: 5000, passwordUnavailableEntries: 0 };
    const service = Array.from({ length: 4 }, (_, index) => 'a'.repeat(index === 3 ? 61 : 63)).join('.');
    const entries = Array.from({ length: 5000 }, (_, index) => ({ ...demo.entries[0], entry: index + 1,
      accountRef: 'scope-account-1000', service, policyFlags: ['below_policy_minimum_length', 'in_supplied_blocklist'],
      otherAccountsSharingPassword: 0, breachStatus: 'not_found_in_supplied_corpus' }));
    const value = { ...demo, scope: counts, assessmentStatus: 'screened', entries,
      sources: [{ ...demo.sources[0], status: 'screened', coverage: counts }],
      policy: { ...demo.policy, blocklistProvided: true },
      summary: { policyFlaggedEntries: 5000, reusedEntries: 0, exposedEntries: 0 } };
    const text = JSON.stringify(value, null, 2);
    expect(new TextEncoder().encode(text).byteLength).toBeLessThan(passwordAuditMaxBytes);
    expect(parsePasswordAudit(text, org, now).entries).toHaveLength(5000);
  });
});
