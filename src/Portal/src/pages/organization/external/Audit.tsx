import { useState } from 'react';
import { Link } from 'react-router';
import { idempotencyKey } from '../../../api/client';
import { Button, ErrorMessage, Facts, Field, Notice, Section } from '../../../components/ui';
import { useI18n } from '../../../i18n/i18n';
import { useAuth } from '../../../lib/auth';
import { dash, dot, formatDateTime } from '../../../lib/format';
import { useNow } from '../../../lib/use-now';
import { useExternalPage } from './api';
import { auditProfiles, auditWindow, currentAuditScope, profileKey, scopeKey } from './audit-model';
import { approved, targetName, utcInput, type Asset, type Capabilities, type Profile, type Run, type Scope } from './model';
import { CheckNames, ConfirmAction, ListState, PageFooter, ProfileDetails, ProfileName, State, type Action } from './shared';

type Window = NonNullable<ReturnType<typeof auditWindow>>;
type Intent = { kind: 'scope' | 'run'; action: Action };
type Session = { selectedScope: string; created: Scope | null; run: Run | null; intents: Record<string, Intent> };
const emptySession: Session = { selectedScope: '', created: null, run: null, intents: {} };

export function Audit({ id, active, capabilities }: { id: string; active: boolean; capabilities?: Capabilities }) {
  const { t } = useI18n();
  const page = useExternalPage<Asset>(id, 'assets');
  const assets = page.data?.pages.flatMap(value => value.items) ?? [];
  const [assetId, setAssetId] = useState('');
  const asset = assets.find(value => value.id === assetId);
  return <div className="external-audit stack">
    <Section title={t('external.audit')}>
      <p className="external-copy">{t('external.auditIntro')}</p>
      <div className="external-form">
        <ListState pending={page.isPending} error={page.error} empty={!assets.length} />
        <Field label={t('external.asset')}>{field => <select id={field} value={assetId} onChange={event => setAssetId(event.target.value)}>
          <option value="">{t('external.choose')}</option>{assets.map(value => <option key={value.id} value={value.id} disabled={value.status !== 'active'}>
            {targetName(value.target)}
          </option>)}
        </select>}</Field><PageFooter page={page} />
        <p><Link className="inline-link" to="?view=assets">{t('external.addAsset')}</Link></p>
      </div>
    </Section>
    {asset && <AuditAsset key={`${asset.id}:${asset.revision}`} id={id} asset={asset} active={active} capabilities={capabilities} />}
  </div>;
}

function AuditAsset({ id, asset, active, capabilities }: { id: string; asset: Asset; active: boolean; capabilities?: Capabilities }) {
  const { t } = useI18n(); const { isAdmin } = useAuth(); const now = useNow();
  const page = useExternalPage<Profile>(id, 'profiles');
  const scopesPage = useExternalPage<Scope>(id, 'scopes', { assetId: asset.id });
  const profiles = page.data?.pages.flatMap(value => value.items) ?? [];
  const scopes = scopesPage.data?.pages.flatMap(value => value.items) ?? [];
  const choices = auditProfiles(asset, profiles, capabilities);
  const [selected, setSelected] = useState<string[]>([]);
  const [sessions, setSessions] = useState<Record<string, Session>>({});
  const [start, setStart] = useState(() => utcInput(Date.now()));
  const [end, setEnd] = useState(() => utcInput(Date.now() + 86400_000));
  const [reference, setReference] = useState('');
  const window = auditWindow(start, end, reference, now);
  return <>
    <Section title={t('external.auditProfiles')}>
      <p className="external-copy">{t('external.auditProfilesHelp')}</p>
      <ErrorMessage error={page.error || scopesPage.error} />
      <ListState pending={page.isPending} error={null} empty={false} />
      <fieldset className="external-audit-choices"><legend>{t('external.profiles')}</legend>{choices.map(profile => {
        const key = profileKey(profile);
        return <label key={key}><input type="checkbox" checked={selected.includes(key)} disabled={!active}
          onChange={event => setSelected(previous => event.target.checked ? [...previous, key] : previous.filter(value => value !== key))} />
          <span><ProfileName profile={profile} /><span className="help"><CheckNames checks={profile.checks} /></span></span>
        </label>;
      })}</fieldset>
      {!page.isPending && !choices.length && <Notice>{t('external.auditNoProfiles')}</Notice>}
      <PageFooter page={page} />
      <p><Link className="inline-link" to="?view=profiles">{t('external.profiles')}</Link></p>
    </Section>
    {selected.length > 0 && isAdmin && <Section title={t('external.auditNewAuthorization')}>
      <p className="external-copy">{t('external.auditScopeHelp')}</p>
      <div className="external-form">
        <Field label={t('external.authorizedFrom')} help={t('external.utcHelp')}>{field => <input id={field} type="datetime-local" step={60}
          value={start} onChange={event => setStart(event.target.value)} />}</Field>
        <Field label={t('external.expiresAt')} help={t('external.utcHelp')}>{field => <input id={field} type="datetime-local" step={60} min={start}
          value={end} onChange={event => setEnd(event.target.value)} />}</Field>
        <Field label={t('external.authorityReference')} help={t('external.authorityHelp')}>{field => <input id={field} maxLength={128}
          value={reference} onChange={event => setReference(event.target.value)} />}</Field>
        {!window && <p className="help">{t('external.auditWindowRequired')}</p>}
      </div>
    </Section>}
    <div className="external-audit-cards">{choices.filter(profile => selected.includes(profileKey(profile))).map(profile =>
      <AuditProfile key={profileKey(profile)} id={id} asset={asset} profile={profile} scopes={scopes}
        active={active} capabilities={capabilities} window={window} session={sessions[profileKey(profile)] ?? emptySession}
        save={value => setSessions(previous => ({ ...previous, [profileKey(profile)]: value }))} />)}</div>
    {selected.length > 0 && <><PageFooter page={scopesPage} /><p className="external-copy">{t('external.auditIndependentRuns')}</p>
      <p><Link className="inline-link" to="?view=runs">{t('external.auditHistory')}</Link></p></>}
  </>;
}

function AuditProfile({ id, asset, profile, scopes, active, capabilities, window, session, save }: {
  id: string; asset: Asset; profile: Profile; scopes: Scope[]; active: boolean; capabilities?: Capabilities; window: Window | null;
  session: Session; save: (value: Session) => void;
}) {
  const { t, locale } = useI18n(); const { isAdmin, canWork } = useAuth(); const now = useNow();
  const [intent, setIntent] = useState<Intent | null>(null);
  const { selectedScope, created, run } = session;
  const allScopes = [...new Map([...(created ? [created] : []), ...scopes].map(value => [scopeKey(value), value])).values()];
  const matching = allScopes.filter(value => currentAuditScope(value, asset, profile, now));
  const scope = matching.find(value => scopeKey(value) === selectedScope);
  const enabled = active && asset.status === 'active' && approved(profile, capabilities);
  function review(kind: Intent['kind'], checkedAt: number) {
    if (!enabled || !canWork || run || (kind === 'scope' ? !isAdmin || !window || Date.parse(window.expiresAt) <= checkedAt
      : !scope || !currentAuditScope(scope, asset, profile, checkedAt))) return;
    const key = kind === 'scope' ? JSON.stringify([kind, window]) : `${kind}:${scopeKey(scope!)}`;
    let next = session.intents[key];
    if (!next) {
      const authority = kind === 'scope' ? window! : scope!;
      next = { kind, action: {
        title: t(kind === 'scope' ? 'external.addScope' : 'external.startManaged'),
        summary: <><Facts items={[
            [t('external.asset'), <span key="asset" data-raw="canonical-external-target">{targetName(asset.target)}</span>],
            [t('external.authorityReference'), authority.authorityReference],
            [t('external.profile'), <ProfileName key="profile" profile={profile} />],
            [t('external.checks'), <CheckNames key="checks" checks={profile.checks} />],
            [t('external.period'), formatDateTime(authority.authorizedFrom, locale) + dash + formatDateTime(authority.expiresAt, locale)],
          ]} /><ProfileDetails profile={profile} /><p>{t(kind === 'scope' ? 'external.scopeNoSchedule' : 'external.managedReview')}</p>
          <p>{t('external.auditIndependentRuns')}</p></>,
        success: t(kind === 'scope' ? 'external.scopeSaved' : 'external.auditQueued'), path: kind === 'scope' ? 'scopes' : 'managed-runs',
        body: kind === 'scope' ? { idempotencyKey: idempotencyKey(), assetId: asset.id, assetRevision: asset.revision,
          profileId: profile.id, profileRevision: profile.revision, ...window! }
          : { id: idempotencyKey(), scopeId: scope!.id, scopeRevision: scope!.revision },
      } };
      save({ ...session, intents: { ...session.intents, [key]: next } });
    }
    setIntent(next);
  }
  return <Section title={t(`external.adapter.${profile.adapter}`)}>
    <p><ProfileName profile={profile} /></p><p className="external-copy"><CheckNames checks={profile.checks} /></p>
    <div className="external-form">
      <Field label={t('external.authorization')} help={scope ? formatDateTime(scope.authorizedFrom, locale) + dash + formatDateTime(scope.expiresAt, locale)
        : t('external.auditScopeRequired')}>{field => <select id={field} value={selectedScope} disabled={!!run}
        onChange={event => save({ ...session, selectedScope: event.target.value })}>
        <option value="">{t('external.choose')}</option>{matching.map(value => <option key={scopeKey(value)} value={scopeKey(value)}>
          {value.authorityReference}{dot}{formatDateTime(value.expiresAt, locale)}
        </option>)}
      </select>}</Field>
      {created && !run && <Notice>{t('external.scopeSaved')}</Notice>}
      {!run && (isAdmin || canWork) && <div className="external-actions">
        {isAdmin && <Button disabled={!enabled || !window} onClick={() => review('scope', Date.now())}>{t('external.auditCreateScope')}</Button>}
        {canWork && <Button variant="primary" disabled={!enabled || !scope} onClick={() => review('run', Date.now())}>{t('external.startManaged')}</Button>}
      </div>}
      {run && <Notice tone={['failed', 'cancelled', 'partial'].includes(run.state) ? 'warn' : 'info'}>
        <State state={run.state} /> <span>{t('external.auditQueued')}</span></Notice>}
      {!enabled && <Notice>{t('external.approvalRequired')}</Notice>}
    </div>
    {intent && <ConfirmAction id={id} action={intent.action} onClose={() => setIntent(null)} onSaved={(_, result) => {
      if (intent.kind === 'scope') { const value = result as Scope; save({ ...session, created: value, selectedScope: scopeKey(value) }); }
      else save({ ...session, run: result as Run });
    }} />}
  </Section>;
}
