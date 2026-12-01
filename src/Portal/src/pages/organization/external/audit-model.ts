import { approved, compatible, scopeState, type Asset, type Capabilities, type Profile, type Scope } from './model';

/** Only exact server-approved profiles are offered by the guided workflow. */
export function auditProfiles(asset: Asset, profiles: Profile[], capabilities: Capabilities | undefined): Profile[] {
  if (asset.status !== 'active') return [];
  return profiles.filter(profile => compatible(profile, asset.target) && approved(profile, capabilities));
}

export const profileKey = (profile: Pick<Profile, 'id' | 'revision'>) => `${profile.id}:${profile.revision}`;
export const scopeKey = (scope: Pick<Scope, 'id' | 'revision'>) => `${scope.id}:${scope.revision}`;

export function currentAuditScope(scope: Scope, asset: Asset, profile: Profile, now: number): boolean {
  return asset.status === 'active' && scope.assetId === asset.id && scope.assetRevision === asset.revision
    && scope.profileId === profile.id && scope.profileRevision === profile.revision
    && Number.isFinite(Date.parse(scope.authorizedFrom)) && Number.isFinite(Date.parse(scope.expiresAt))
    && scopeState(scope, now) === 'active';
}

/** Local form validation is a convenience; the server repeats all authority checks. */
export function auditWindow(start: string, end: string, reference: string, now: number) {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(reference)) return null;
  const parse = (value: string) => {
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)) return null;
    const date = new Date(`${value}:00Z`);
    return Number.isFinite(date.valueOf()) && date.toISOString().slice(0, 16) === value ? date : null;
  };
  const first = parse(start), last = parse(end);
  if (!first || !last || last.valueOf() <= first.valueOf() || last.valueOf() <= now
    || last.valueOf() - first.valueOf() > 366 * 86400_000) return null;
  return { authorizedFrom: first.toISOString(), expiresAt: last.toISOString(), authorityReference: reference };
}
