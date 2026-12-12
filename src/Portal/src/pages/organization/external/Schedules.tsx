import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { idempotencyKey } from '../../../api/client';
import { Button, ErrorMessage, Field, Loading, Notice, Section } from '../../../components/ui';
import { useI18n } from '../../../i18n/i18n';
import { useAuth } from '../../../lib/auth';
import { formatDateTime } from '../../../lib/format';
import { useNow } from '../../../lib/use-now';
import { useExternalItem, useExternalPage } from './api';
import { approved, scopeState, utcInput, type Asset, type Capabilities, type Profile, type Schedule, type Scope } from './model';
import { RunDetails } from './RunDetails';
import { AssetName, CheckNames, ListState, PageFooter, ProfileDetails, ProfileName, ProfileReference, State, type Review } from './shared';

export function Schedules({ id, review, active, capabilities }: { id: string; review: Review; active: boolean; capabilities?: Capabilities }) {
  const { t } = useI18n(); const { isAdmin } = useAuth();
  const client = useQueryClient();
  const page = useExternalPage<Schedule>(id, 'schedules'), scopesQuery = useExternalPage<Scope>(id, 'scopes');
  const rows = page.data?.pages.flatMap(p => p.items) ?? [], scopes = scopesQuery.data?.pages.flatMap(p => p.items) ?? [];
  const [scopeKey, setScopeKey] = useState(''), [runId, setRunId] = useState<string | null>(null);
  const scope = scopes.find(s => `${s.id}:${s.revision}` === scopeKey);
  return <div className="external-columns">
    {isAdmin && capabilities?.enabled && <Section title={t('external.addSchedule')}>
      <p className="external-copy">{t('external.scheduleHelp')}</p><ErrorMessage error={scopesQuery.error} />
      <Field label={t('external.authorization')}>{field => <select id={field} value={scopeKey} onChange={e => setScopeKey(e.target.value)}>
        <option value="">{t('external.choose')}</option>{scopes.map((row, index) => <option key={`${row.id}:${row.revision}`} value={`${row.id}:${row.revision}`}>
          {row.authorityReference} · {t('external.authorizationNumber', { number: index + 1 })}
        </option>)}
      </select>}</Field><PageFooter page={scopesQuery} />
      {scope && <ScheduleForm key={`${scope.id}:${scope.revision}`} id={id} scope={scope} active={active} capabilities={capabilities}
        review={review} duplicate={rows.some(row => row.scopeId === scope.id && row.scopeRevision === scope.revision && !row.disabledAt && !row.quarantinedAt)} />}
    </Section>}
    <Section title={t('external.schedules')} actions={<Button busy={page.isFetching || scopesQuery.isFetching}
      onClick={() => void client.invalidateQueries({ queryKey: ['external', id] })}>{t('external.refresh')}</Button>}>
      <p className="external-copy">{t('external.scheduleBoundary')}</p>
      <ListState pending={page.isPending} error={page.error} empty={!rows.length} />
      <ul className="external-list">{rows.map(row => <ScheduleEntry key={row.id} id={id} row={row} active={active} review={review} openRun={setRunId}
        known={scopes.find(s => s.id === row.scopeId && s.revision === row.scopeRevision)} />)}</ul><PageFooter page={page} />
    </Section>
    {runId && <RunDetails key={runId} id={id} runId={runId} active={active} review={review} onClose={() => setRunId(null)} />}
  </div>;
}

function ScheduleForm({ id, scope, active, capabilities, review, duplicate }: {
  id: string; scope: Scope; active: boolean; capabilities?: Capabilities; review: Review; duplicate: boolean;
}) {
  const { t, locale } = useI18n(); const now = useNow();
  const asset = useExternalItem<Asset>(id, `assets/${scope.assetId}`);
  const profile = useExternalItem<Profile>(id, `profiles/${scope.profileId}/revisions/${scope.profileRevision}`);
  const [cadence, setCadence] = useState<Schedule['cadence']>('daily');
  const [first, setFirst] = useState(() => utcInput(Math.max(Date.now() + 5 * 60_000, Date.parse(scope.authorizedFrom)) + 60_000));
  const firstMs = Date.parse(`${first}:00Z`), state = scopeState(scope, now);
  const eligible = active && ['active', 'future'].includes(state) && asset.data?.status === 'active' && asset.data.revision === scope.assetRevision;
  const approval = profile.data && approved(profile.data, capabilities);
  const validTime = Number.isFinite(firstMs) && firstMs >= now && firstMs >= Date.parse(scope.authorizedFrom)
    && firstMs < Date.parse(scope.expiresAt) && firstMs <= now + 366 * 86400_000;
  const loading = asset.isPending || profile.isPending;
  return <form className="external-form" onSubmit={event => {
    event.preventDefault();
    if (!eligible || !approval || !validTime || duplicate || firstMs < Date.now() || !profile.data) return;
    const firstDueAt = new Date(firstMs).toISOString();
    review({ title: t('external.addSchedule'), summary: <><p><AssetName id={id} assetId={scope.assetId} known={asset.data} /></p>
      <p>{scope.authorityReference}</p><p><ProfileName profile={profile.data} /></p><p><CheckNames checks={profile.data.checks} /></p>
      <p>{t(`external.cadence.${cadence}`)}</p><p>{t('external.firstSlot')}: {utcLabel(firstDueAt)}</p>
      <p>{t('external.localTime')}: {formatDateTime(firstDueAt, locale)}</p>
      <p>{t('external.expiresAt')}: {utcLabel(scope.expiresAt)}</p><ProfileDetails profile={profile.data} />
      <p>{t('external.scheduleReview')}</p></>, success: t('external.scheduleSaved'), path: 'schedules',
      body: { idempotencyKey: idempotencyKey(), scopeId: scope.id, scopeRevision: scope.revision, cadence, firstDueAt } });
  }}>
    <h3><AssetName id={id} assetId={scope.assetId} known={asset.data} /></h3>
    <p>{scope.authorityReference}</p>
    <State state={state} /><p className="help">{formatDateTime(scope.authorizedFrom, locale)} – {formatDateTime(scope.expiresAt, locale)}</p>
    {loading && <Loading />}<ErrorMessage error={asset.error || profile.error} />
    {profile.data && <><p><ProfileName profile={profile.data} /></p><p><CheckNames checks={profile.data.checks} /></p></>}
    <Field label={t('external.cadence')}>{field => <select id={field} value={cadence} onChange={e => setCadence(e.target.value as Schedule['cadence'])}>
      <option value="daily">{t('external.cadence.daily')}</option><option value="weekly">{t('external.cadence.weekly')}</option>
    </select>}</Field>
    <Field label={t('external.firstSlot')} help={t('external.scheduleUtcHelp')}>{field => <input id={field} type="datetime-local" required step={60}
      min={utcInput(Math.max(now, Date.parse(scope.authorizedFrom)))} max={utcInput(Date.parse(scope.expiresAt) - 1)} value={first} onChange={e => setFirst(e.target.value)} />}</Field>
    {!loading && !eligible && <Notice tone="warn">{t('external.authorizationInactive')}</Notice>}
    {!loading && eligible && !approval && <Notice>{t('external.approvalRequired')}</Notice>}
    {duplicate && <Notice>{t('external.scheduleExists')}</Notice>}
    {!validTime && <Notice tone="warn">{t('external.scheduleTimeInvalid')}</Notice>}
    <Button type="submit" variant="primary" disabled={!eligible || !approval || !validTime || duplicate}>{t('external.review')}</Button>
  </form>;
}

function ScheduleEntry({ id, row, active, known, review, openRun }: {
  id: string; row: Schedule; active: boolean; known?: Scope; review: Review; openRun: (run: string) => void;
}) {
  const { t, locale } = useI18n(); const { isAdmin } = useAuth(); const now = useNow();
  const scope = useExternalItem<Scope>(id, `scopes/${row.scopeId}/revisions/${row.scopeRevision}`, known);
  const authorization = known ?? scope.data;
  const enabled = !row.disabledAt && !row.quarantinedAt;
  return <li>
    <h3>{authorization ? <AssetName id={id} assetId={authorization.assetId} /> : t(scope.isPending ? 'common.loading' : 'external.referenceUnavailable')}</h3>
    <State state={row.quarantinedAt ? 'quarantined' : row.disabledAt ? 'schedule_disabled' : 'schedule_enabled'} />
    {authorization && <><p>{authorization.authorityReference}</p><p>{t('external.authorization')}: <State state={scopeState(authorization, now)} /></p>
      <p><ProfileReference id={id} profileId={authorization.profileId} revision={authorization.profileRevision} /></p></>}
    <p>{t(`external.cadence.${row.cadence}`)}</p><dl className="external-facts">
      <dt>{t('external.firstSlot')}</dt><dd>{utcLabel(row.firstDueAt)}</dd>
      <dt>{t('external.nextSlot')}</dt><dd>{enabled ? utcLabel(row.nextDueAt) : t('external.noFutureSlots')}</dd>
      <dt>{t('external.lastSlot')}</dt><dd>{row.lastDueAt ? utcLabel(row.lastDueAt) : t('external.notProcessed')}</dd>
      <dt>{t('external.slotOutcome')}</dt><dd>{row.lastOutcome ? t(`external.slot.${row.lastOutcome}`) : t('external.notProcessed')}</dd>
    </dl><ErrorMessage error={scope.error} />
    {row.lastRunId && <Button onClick={() => openRun(row.lastRunId!)}>{t('external.openScheduledRun')}</Button>}
    {isAdmin && active && !row.disabledAt && <Button disabled={!authorization} onClick={() => review({ title: t('external.disableSchedule'),
      summary: <><p>{authorization ? <AssetName id={id} assetId={authorization.assetId} /> : t('external.referenceUnavailable')}</p>
        {authorization && <p>{authorization.authorityReference}</p>}<p>{t(`external.cadence.${row.cadence}`)} · {utcLabel(row.firstDueAt)}</p>
        <p>{t('external.disableScheduleHelp')}</p></>, success: t('external.scheduleDisabled'), path: `schedules/${row.id}/disable` })}>{t('external.disableSchedule')}</Button>}
    {row.disabledAt && <p className="help">{t('external.disabledAt')}: {formatDateTime(row.disabledAt, locale)}</p>}
  </li>;
}

function utcLabel(value: string): string { return value.slice(0, 16).replace('T', ' ') + ' UTC'; }
