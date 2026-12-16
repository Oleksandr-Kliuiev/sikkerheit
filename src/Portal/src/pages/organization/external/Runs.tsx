import { useState } from 'react';
import { idempotencyKey } from '../../../api/client';
import { Button, ErrorMessage, Facts, Field, Loading, Notice, Section } from '../../../components/ui';
import { useI18n } from '../../../i18n/i18n';
import { useAuth } from '../../../lib/auth';
import { useNow } from '../../../lib/use-now';
import { dash, dot, formatDateTime } from '../../../lib/format';
import { useExternalItem, useExternalPage } from './api';
import { approved, scopeState, type Asset, type Capabilities, type Profile, type Run, type Scope } from './model';
import { AssetName, CheckNames, ListState, PageFooter, ProfileDetails, ProfileName, ScopeName, State, type Review } from './shared';
import { RunDetails } from './RunDetails';

export function Runs({ id, review, active, capabilities }: { id: string; review: Review; active: boolean; capabilities?: Capabilities }) {
  const { t, locale } = useI18n(); const { canWork } = useAuth();
  const page = useExternalPage<Run>(id, 'runs', {}, true), scopesQuery = useExternalPage<Scope>(id, 'scopes');
  const scopes = scopesQuery.data?.pages.flatMap(p => p.items) ?? [], runs = page.data?.pages.flatMap(p => p.items) ?? [];
  const [scopeKey, setScopeKey] = useState(''), [selectedRun, setSelectedRun] = useState<string | null>(null);
  const scope = scopes.find(row => `${row.id}:${row.revision}` === scopeKey);
  return <div className="external-columns">
    {canWork && <Section title={t('external.newRun')}>
      <p className="external-copy">{t('external.runHelp')}</p><ErrorMessage error={scopesQuery.error} />
      <Field label={t('external.authorization')}>{field => <select id={field} value={scopeKey} onChange={e => setScopeKey(e.target.value)}>
        <option value="">{t('external.choose')}</option>{scopes.map((row, index) => <option key={`${row.id}:${row.revision}`} value={`${row.id}:${row.revision}`}>
          {row.authorityReference}{dot}{t('external.authorizationNumber', { number: index + 1 })}
        </option>)}
      </select>}</Field><PageFooter page={scopesQuery} />
      {scope && <RunStart key={`${scope.id}:${scope.revision}`} id={id} scope={scope} review={review} active={active} capabilities={capabilities} />}
      {!scope && <p className="help">{t('external.chooseScopeHelp')}</p>}
    </Section>}
    <Section title={t('external.runs')} actions={<Button busy={page.isFetching} onClick={() => void page.refetch()}>{t('external.refresh')}</Button>}>
      <ListState pending={page.isPending} error={page.error} empty={!runs.length} />
      <ul className="external-list">{runs.map(run => <li key={run.id}>
        <div className="external-item-head">
          <h3><ScopeName id={id} scopeId={run.scopeId} revision={run.scopeRevision} known={scopes.find(s => s.id === run.scopeId && s.revision === run.scopeRevision)} /></h3>
          <State state={run.state} />
        </div><p>{t(`external.mode.${run.executionMode}`)}</p>
        <p className="help">{formatDateTime(run.createdAt, locale)}</p>
        <p>{t(`external.source.${run.sourceKind ?? 'none'}`)}</p>
        <Button onClick={() => setSelectedRun(run.id)}>{t('external.details')}</Button>
      </li>)}</ul><PageFooter page={page} />
    </Section>
    {selectedRun && <RunDetails key={selectedRun} id={id} runId={selectedRun} active={active} review={review} onClose={() => setSelectedRun(null)} />}
  </div>;
}

function RunStart({ id, scope, review, active, capabilities }: { id: string; scope: Scope; review: Review; active: boolean; capabilities?: Capabilities }) {
  const { t, locale } = useI18n(); const now = useNow();
  const profile = useExternalItem<Profile>(id, `profiles/${scope.profileId}/revisions/${scope.profileRevision}`);
  const asset = useExternalItem<Asset>(id, `assets/${scope.assetId}`);
  const state = scopeState(scope, now), current = active && state === 'active' && asset.data?.status === 'active' && asset.data.revision === scope.assetRevision;
  const managed = current && profile.data && approved(profile.data, capabilities);
  const loading = profile.isPending || asset.isPending;
  function start(mode: 'managed' | 'operator') {
    if (!current || !profile.data || mode === 'managed' && !managed) return;
    review({ title: t(mode === 'managed' ? 'external.startManaged' : 'external.prepareImport'),
      summary: <><Facts items={[
          [t('external.asset'), <AssetName key="asset" id={id} assetId={scope.assetId} known={asset.data} />],
          [t('external.authorityReference'), scope.authorityReference],
          [t('external.profile'), <ProfileName key="profile" profile={profile.data} />],
          [t('external.checks'), <CheckNames key="checks" checks={profile.data.checks} />],
          [t('external.period'), formatDateTime(scope.authorizedFrom, locale) + dash + formatDateTime(scope.expiresAt, locale)],
        ]} /><ProfileDetails profile={profile.data} />
        <p>{t(mode === 'managed' ? 'external.managedReview' : 'external.operatorReview')}</p></>,
      success: t(mode === 'managed' ? 'external.runQueued' : 'external.importPrepared'), path: mode === 'managed' ? 'managed-runs' : 'runs',
      body: { id: idempotencyKey(), scopeId: scope.id, scopeRevision: scope.revision } });
  }
  return <div className="external-start">
    <h3><AssetName id={id} assetId={scope.assetId} known={asset.data} /></h3>
    <State state={state} /><p className="help">{formatDateTime(scope.authorizedFrom, locale)}{dash}{formatDateTime(scope.expiresAt, locale)}</p>
    <ErrorMessage error={profile.error || asset.error} />
    {loading && <Loading />}
    {profile.data && <><p><ProfileName profile={profile.data} /></p><p><CheckNames checks={profile.data.checks} /></p></>}
    <div className="external-actions"><Button variant="primary" disabled={!managed} onClick={() => start('managed')}>{t('external.startManaged')}</Button>
      <Button disabled={!current || !profile.data} onClick={() => start('operator')}>{t('external.prepareImport')}</Button></div>
    {!loading && !current && <Notice tone="warn">{t('external.authorizationInactive')}</Notice>}
    {current && !managed && <Notice>{t('external.approvalRequired')}</Notice>}
    <p className="help">{t('external.noRecurrence')}</p>
  </div>;
}
