import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, useOutletContext, useSearchParams } from 'react-router';
import { get } from '../../api/client';
import type { Organization } from '../../api/types';
import { Button, ErrorMessage, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { useOrganizationId } from './OrganizationLayout';
import { externalPath } from './external/api';
import { Assets } from './external/Assets';
import { Profiles } from './external/Profiles';
import { Scopes } from './external/Scopes';
import { Runs } from './external/Runs';
import { Schedules } from './external/Schedules';
import { Audit } from './external/Audit';
import { ConfirmAction, type Action } from './external/shared';
import type { Capabilities, ImportReceipt } from './external/model';
import './external/external.css';

export function ExternalChecksTab() {
  const id = useOrganizationId();
  return <Workspace key={id} id={id} />;
}
function Workspace({ id }: { id: string }) {
  const { t } = useI18n(); const { canWork, isAdmin } = useAuth();
  const organization = useOutletContext<Organization>(); const active = organization.status === 'active';
  const [search, setSearch] = useSearchParams();
  const sections = ['audit', 'assets', 'profiles', 'scopes', 'runs', 'schedules'] as const;
  const view = sections.find(value => value === search.get('view')) ?? 'assets';
  const [action, setAction] = useState<Action | null>(null), [message, setMessage] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<ImportReceipt | null>(null);
  const capabilities = useQuery({ queryKey: ['external', id, 'capabilities'],
    queryFn: () => get<Capabilities>(`${externalPath(id)}/managed-profiles`), staleTime: 60_000 });
  function review(next: Action) { setMessage(null); setReceipt(null); setAction(next); }
  return <div className="stack external-checks">
    <Section icon="external" title={t('external.title')}>
      {capabilities.data && !capabilities.data.enabled && <Notice>{t('ux.manualMode')} <Link className="inline-link" to="?view=runs">{t('external.runs')}</Link></Notice>}
      <details><summary>{t('common.details')}</summary>
        <p className="external-copy">{t('external.intro')}</p>
        <p className="external-copy"><Link to={`/organizations/${id}/policy#domain-settings`}>{t('external.policyLink')}</Link></p>
      </details>
      {!active && <Notice tone="warn">{t('external.inactiveOrganization')}</Notice>}
      {!canWork && <Notice>{t('external.readOnly')}</Notice>}
      {canWork && !isAdmin && <Notice>{t('external.technician')}</Notice>}
      <ErrorMessage error={capabilities.error} />
      <nav className="external-sections" aria-label={t('external.title')}>{sections.map(section => <Button key={section}
        aria-current={view === section ? 'page' : undefined} onClick={() => setSearch(previous => {
          const next = new URLSearchParams(previous); next.set('view', section); return next;
        })}>{t(`external.${section}`)}</Button>)}</nav>
    </Section>
    {message && <Notice tone="good">{message}</Notice>}
    {receipt && <Notice>{t('external.receipt', { executed: receipt.coverage.executed, expected: receipt.coverage.expected,
      skipped: receipt.coverage.skipped, unsupported: receipt.coverage.unsupported, errors: receipt.coverage.errored })}
      {' '}{t('external.operatorUnverified')}</Notice>}
    {view === 'audit' && capabilities.data?.enabled === false && <Section title={t('ux.monitoring')}>
      <div className="jump-links"><Link to="?view=assets">{t('external.assets')}</Link>
        <Link to="?view=runs">{t('external.runs')}</Link><Link to="?view=schedules">{t('external.schedules')}</Link></div>
    </Section>}
    {view === 'audit' && capabilities.data?.enabled && <Audit id={id} active={active} capabilities={capabilities.data} />}
    {view === 'assets' && <Assets id={id} review={review} active={active} />}
    {view === 'profiles' && <Profiles id={id} review={review} active={active} capabilities={capabilities.data} />}
    {view === 'scopes' && <Scopes id={id} review={review} active={active} />}
    {view === 'runs' && <Runs id={id} review={review} active={active} capabilities={capabilities.data} />}
    {view === 'schedules' && <Schedules id={id} review={review} active={active} capabilities={capabilities.data} />}
    {action && <ConfirmAction id={id} action={action} onClose={() => setAction(null)} onSaved={(text, result, imported) => {
      setMessage(text); if (imported) setReceipt(result as ImportReceipt);
    }} />}
  </div>;
}
