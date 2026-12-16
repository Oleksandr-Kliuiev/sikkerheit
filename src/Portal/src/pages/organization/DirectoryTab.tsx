import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { get } from '../../api/client';
import { org } from '../../api/hooks';
import type { DirectoryAccount, DirectoryAccountList } from '../../api/types';
import { Badge, Empty, ErrorMessage, Loading, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { dot, formatDate, formatDateTime } from '../../lib/format';
import { useOrganizationId } from './OrganizationLayout';

type Filter = 'attention' | 'privileged' | 'all';

/**
 * Active Directory accounts from the domain controller (docs/dev/revision-report-plan.md, stage 3). Names are for the
 * technician only: the route is not offered to readers and the customer report shows counts (owner decision 3).
 */
export function DirectoryTab() {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('attention');
  const accounts = useQuery({ queryKey: ['directory', id], queryFn: () => get<DirectoryAccountList>(`${org(id)}/directory-accounts`) });
  const data = accounts.data;
  const items = data?.items ?? [];
  const enabled = items.filter((a) => a.enabled);
  const stale = enabled.filter((a) => a.stale);
  const privileged = enabled.filter((a) => a.privileged);
  const shown = (kind: DirectoryAccount['kind']) => items.filter((a) => a.kind === kind
    && [a.name, a.domain, a.operatingSystem].some(value => value?.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase())) && (filter === 'all'
    || (filter === 'attention' ? a.enabled && (a.stale || a.privileged) : a.enabled && a.privileged)));
  return (
    <div className="stack">
      <p className="muted">{t('directory.lead')}</p>
      {accounts.isPending && <Loading />}
      <ErrorMessage error={accounts.error} onRetry={() => void accounts.refetch()} />
      {data && data.sources.length === 0 && (
        <Section icon="plug" title={t('directory.setup.title')} id="directory-setup-title">
          <Empty>{t('directory.empty')}</Empty>
          <p className="help">{t('directory.setup.lead')}</p>
          <p><code className="wrap">Collect-DirectoryEvidence.ps1 -OrganizationId {id} -Upload</code></p>
        </Section>
      )}
      {data && data.sources.length > 0 && (
        <>
          <Section icon="staff" title={t('directory.summary.title')} id="directory-summary-title">
            <ul className="directory-kpis">
              <li><span className="directory-kpi-value">{enabled.filter((a) => a.kind === 'user').length}</span>
                <span className="muted">{t('directory.kpi.users')}</span></li>
              <li><span className="directory-kpi-value">{stale.filter((a) => a.kind === 'user').length}</span>
                <span className="muted">{t('directory.kpi.staleUsers', { days: String(data.inactiveDays) })}</span></li>
              <li><span className="directory-kpi-value">{stale.filter((a) => a.kind === 'computer').length}</span>
                <span className="muted">{t('directory.kpi.staleComputers', { days: String(data.inactiveDays) })}</span></li>
              <li><span className="directory-kpi-value">{privileged.length}</span>
                <span className="muted">{t('directory.kpi.admins')}</span></li>
            </ul>
            <ul className="directory-sources">
              {data.sources.map((source) => (
                <li key={`${source.keyId}-${source.domain}`}>
                  <strong>{source.domain}</strong>
                  <span className="muted">{t('directory.source', { key: source.keyLabel, time: formatDateTime(source.observedAt, locale) })}</span>
                  {!source.complete && <Badge tone="warn">{t('directory.partial')}</Badge>}
                </li>
              ))}
            </ul>
            <p className="help">{t('directory.privacy')}</p>
          </Section>
          <div className="tool-filters">
            <label>{t('ux.search')}<input type="search" value={query} onChange={e => {
              setQuery(e.target.value); if (e.target.value) setFilter('all');
            }} /></label>
          </div>
          <div className="directory-filter" role="radiogroup" aria-label={t('directory.filter')}>
            {(['attention', 'privileged', 'all'] as const).map((value) => (
              <label key={value} className="directory-chip">
                <input type="radio" name="directory-filter" checked={filter === value} onChange={() => setFilter(value)} />
                {t(`directory.filter.${value}`)}
              </label>
            ))}
          </div>
          {(['user', 'computer'] as const).map((kind) => (
            <Section key={kind} icon={kind === 'user' ? 'user' : 'laptop'} title={t(`directory.kind.${kind}`)} id={`directory-${kind}-title`}>
              {shown(kind).length === 0
                ? <Empty>{t('directory.none')}</Empty>
                : (
                  <ul className="directory-list">
                    {shown(kind).map((account) => (
                      <li key={account.id} className="directory-row">
                        <div className="directory-name">
                          <code className="directory-login">{account.name}</code>
                          <span className="muted small">{account.domain}{account.operatingSystem ? `${dot}${account.operatingSystem}` : ''}</span>
                        </div>
                        <div className="directory-dates">
                          <span>{t('directory.lastLogon')}: {account.lastLogonAt ? formatDate(account.lastLogonAt, locale) : t('directory.never')}</span>
                          <span className="muted small">{t('directory.created')}: {formatDate(account.createdAt, locale)}</span>
                        </div>
                        <div className="directory-badges">
                          {!account.enabled && <Badge>{t('directory.disabled')}</Badge>}
                          {account.stale && <Badge tone="warn">{t('directory.stale')}</Badge>}
                          {account.privileged && <Badge tone="bad">{t('directory.admin')}</Badge>}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
            </Section>
          ))}
        </>
      )}
    </div>
  );
}
