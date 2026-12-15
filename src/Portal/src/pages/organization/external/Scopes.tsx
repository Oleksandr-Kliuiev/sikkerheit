import { useState } from 'react';
import { idempotencyKey } from '../../../api/client';
import { Button, ErrorMessage, Facts, Field, Section } from '../../../components/ui';
import { useI18n } from '../../../i18n/i18n';
import { useAuth } from '../../../lib/auth';
import { dash, dot, formatDateTime } from '../../../lib/format';
import { useNow } from '../../../lib/use-now';
import { useExternalPage } from './api';
import { compatible, fromUtcInput, scopeState, targetName, utcInput, type Asset, type Profile, type Scope } from './model';
import { AssetName, CheckNames, ListState, PageFooter, ProfileDetails, ProfileName, ProfileReference, State, type Review } from './shared';

export function Scopes({ id, review, active }: { id: string; review: Review; active: boolean }) {
  const { t, locale } = useI18n(); const { isAdmin } = useAuth(); const now = useNow();
  const assetsQuery = useExternalPage<Asset>(id, 'assets'); const profilesQuery = useExternalPage<Profile>(id, 'profiles');
  const page = useExternalPage<Scope>(id, 'scopes');
  const assets = assetsQuery.data?.pages.flatMap(p => p.items) ?? [], profiles = profilesQuery.data?.pages.flatMap(p => p.items) ?? [];
  const scopes = page.data?.pages.flatMap(p => p.items) ?? [];
  const [assetId, setAssetId] = useState(''), [profileKey, setProfileKey] = useState('');
  const [start, setStart] = useState(() => utcInput(Date.now())), [end, setEnd] = useState(() => utcInput(Date.now() + 7 * 86400_000));
  const [reference, setReference] = useState('');
  const asset = assets.find(row => row.id === assetId), profile = profiles.find(row => `${row.id}:${row.revision}` === profileKey);
  const matching = profiles.filter(row => asset && compatible(row, asset.target));
  return <div className="external-columns">
    {isAdmin && <Section title={t('external.addScope')}>
      <p className="external-copy">{t('external.scopeHelp')}</p>
      <ErrorMessage error={assetsQuery.error || profilesQuery.error} />
      <form className="external-form" onSubmit={event => {
        event.preventDefault(); if (!active || !asset || !profile || !compatible(profile, asset.target)) return;
        const authorizedFrom = fromUtcInput(start), expiresAt = fromUtcInput(end);
        review({ title: t('external.addScope'), summary: <><Facts items={[
            [t('external.asset'), <span key="asset" data-raw="canonical-external-target">{targetName(asset.target)}</span>],
            [t('external.authorityReference'), reference],
            [t('external.profile'), <ProfileName key="profile" profile={profile} />],
            [t('external.checks'), <CheckNames key="checks" checks={profile.checks} />],
            [t('external.period'), formatDateTime(authorizedFrom, locale) + dash + formatDateTime(expiresAt, locale)],
          ]} /><ProfileDetails profile={profile} /><p>{t('external.scopeNoSchedule')}</p></>, success: t('external.scopeSaved'), path: 'scopes',
          body: { idempotencyKey: idempotencyKey(), assetId: asset.id, assetRevision: asset.revision, profileId: profile.id,
            profileRevision: profile.revision, authorizedFrom, expiresAt, authorityReference: reference } });
      }}>
        <Field label={t('external.asset')}>{field => <select id={field} required value={assetId} onChange={e => { setAssetId(e.target.value); setProfileKey(''); }}>
          <option value="">{t('external.choose')}</option>{assets.filter(row => row.status === 'active').map(row => <option key={row.id} value={row.id}>{targetName(row.target)}</option>)}
        </select>}</Field><PageFooter page={assetsQuery} />
        <Field label={t('external.profile')}>{field => <select id={field} required value={profileKey} onChange={e => setProfileKey(e.target.value)}>
          <option value="">{t('external.choose')}</option>{matching.map((row, index) => <option key={`${row.id}:${row.revision}`} value={`${row.id}:${row.revision}`}>
            {t('external.profileNumber', { number: index + 1 })}{dot}{t(`external.adapter.${row.adapter}`)}{dot}{row.toolVersion}
          </option>)}
        </select>}</Field><PageFooter page={profilesQuery} />
        {profile && <><p><ProfileName profile={profile} /></p><p className="help"><CheckNames checks={profile.checks} /></p></>}
        <Field label={t('external.authorizedFrom')} help={t('external.utcHelp')}>{field => <input id={field} type="datetime-local" required step={60} value={start} onChange={e => setStart(e.target.value)} />}</Field>
        <Field label={t('external.expiresAt')} help={t('external.utcHelp')}>{field => <input id={field} type="datetime-local" required step={60} min={start} value={end} onChange={e => setEnd(e.target.value)} />}</Field>
        <Field label={t('external.authorityReference')} help={t('external.authorityHelp')}>{field => <input id={field} required maxLength={128}
          pattern="[A-Za-z0-9][A-Za-z0-9_.:\-]*" value={reference} onChange={e => setReference(e.target.value)} />}</Field>
        <Button type="submit" variant="primary" disabled={!active || !asset || !profile}>{t('external.review')}</Button>
      </form>
    </Section>}
    <Section title={t('external.scopes')}>
      <ListState pending={page.isPending} error={page.error} empty={!scopes.length} />
      <ul className="external-list">{scopes.map(scope => <li key={`${scope.id}:${scope.revision}`}>
        <div className="external-item-head">
          <h3><AssetName id={id} assetId={scope.assetId} known={assets.find(row => row.id === scope.assetId)} /></h3>
          <State state={scopeState(scope, now)} />
        </div>
        <p>{scope.authorityReference}</p>
        <p><ProfileReference id={id} profileId={scope.profileId} revision={scope.profileRevision}
          known={profiles.find(row => row.id === scope.profileId && row.revision === scope.profileRevision)} /></p>
        <p className="help">{formatDateTime(scope.authorizedFrom, locale)}{dash}{formatDateTime(scope.expiresAt, locale)}</p>
        {isAdmin && active && !scope.revokedAt && !scope.quarantinedAt && <Button onClick={() => review({ title: t('external.revoke'),
          danger: true, summary: <><Facts items={[[t('external.asset'), <AssetName key="asset" id={id} assetId={scope.assetId} />],
            [t('external.authorityReference'), scope.authorityReference]]} /><p>{t('external.revokeHelp')}</p></>,
          success: t('external.revoked'), path: `scopes/${scope.id}/revisions/${scope.revision}/revoke` })}>{t('external.revoke')}</Button>}
      </li>)}</ul><PageFooter page={page} />
    </Section>
  </div>;
}
