import { describe, expect, it } from 'vitest';
import { validKevPreview } from './software-catalog';

describe('reviewed software catalog preview', () => {
  const valid = { sourceUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    catalogVersion: '2026.10.29', dateReleased: '2026-10-29T18:00:00Z', retrievedAt: '2026-10-30T08:00:00Z', sha256: 'a'.repeat(64), entries: [] };
  it('accepts old catalogs and bounded KEV metadata', () => {
    expect(validKevPreview(undefined)).toBe(true); expect(validKevPreview(null)).toBe(true); expect(validKevPreview(valid)).toBe(true);
  });
  it('rejects metadata that would crash or misrepresent the local preview before API validation', () => {
    for (const value of ['not-an-object', [], {}, { ...valid, entries: null }, { ...valid, entries: 'raw' },
      { ...valid, entries: Array(501).fill({}) }, { ...valid, dateReleased: 'unparseable' },
      { ...valid, catalogVersion: {} }, { ...valid, sha256: '<script>' }, { ...valid, sourceUrl: 'https://attacker.test' }]) expect(validKevPreview(value)).toBe(false);
  });
});
