/** Guard fields that the draft preview renders. The API remains authoritative for the full catalog schema. */
export function validKevPreview(value: unknown): boolean {
  if (value === null || value === undefined) return true;
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const kev = value as Record<string, unknown>;
  return kev.sourceUrl === 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    && typeof kev.catalogVersion === 'string' && /^\d{4}\.\d{2}\.\d{2}$/.test(kev.catalogVersion)
    && typeof kev.dateReleased === 'string' && Number.isFinite(Date.parse(kev.dateReleased))
    && typeof kev.retrievedAt === 'string' && Number.isFinite(Date.parse(kev.retrievedAt))
    && typeof kev.sha256 === 'string' && /^[a-f0-9]{64}$/.test(kev.sha256)
    && Array.isArray(kev.entries) && kev.entries.length <= 500;
}
