import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { useOrganizations, useRevisionLists } from '../api/hooks';
import { CustomerMark } from '../components/CustomerMark';
import { Icon } from '../components/Icon';
import { ReportCategories, ReportFilterOptions } from '../components/ReportCategories';
import { Badge, Button, Empty, ErrorMessage, Loading, Section } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { dash, dot, formatDate } from '../lib/format';
import type { PortfolioState, ReportCategory } from '../lib/report-categories';

const states = ['all', 'draft', 'final', 'none', 'error'] as const;
type State = typeof states[number] | 'loading';

export function ReportRevisions({ onChoose }: { onChoose: (category: ReportCategory) => void }) {
  const { t, locale } = useI18n();
  const clients = useOrganizations();
  const active = (clients.data ?? []).map(row => row.organization).filter(org => org.status === 'active');
  const lists = useRevisionLists(active.map(org => org.id));
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const location = useLocation();
  const state = location.state as PortfolioState | null;
  const selected = params.get('customer');
  const search = state?.reportSearch ?? '';
  const filter = states.find(value => value === params.get('status')) ?? 'all';

  const rows = active.map((organization, index) => {
    const result = lists[index]!;
    const items = result.data ?? [];
    const draft = items.find(item => item.state === 'draft');
    const latest = items.filter(item => item.state === 'final').sort((a, b) => Date.parse(b.periodEnd) - Date.parse(a.periodEnd))[0];
    const status: State = result.isError ? 'error' : result.isPending ? 'loading' : draft ? 'draft' : latest ? 'final' : 'none';
    return { organization, result, draft, latest, status };
  }).filter(row => row.organization.name.toLocaleLowerCase(locale).includes(search.trim().toLocaleLowerCase(locale)))
    .sort((a, b) => Number(b.organization.id === selected) - Number(a.organization.id === selected) ||
      a.organization.name.localeCompare(b.organization.name, locale));

  const visible = rows.filter(row => filter === 'all' || row.status === filter);
  const pending = rows.some(row => row.status === 'loading');
  const choose = (value: State) => {
    const next = new URLSearchParams(params);
    if (value === filter || value === 'all') next.delete('status');
    else next.set('status', value);
    void navigate({ search: next.toString() }, { state, replace: true });
  };
  return <>
    <div className="page-header daily-header report-header"><div className="page-heading">
      <h1 tabIndex={-1}>{t('nav.reports')}</h1>
      <p className="page-sub">{t('reportNav.revisions')}</p>
    </div></div>
    <ReportCategories active="revision" onChoose={onChoose} />
    <Section icon="history" title={t('nav.organizations')} id="revision-customers">
      <p className="help">{t('reportNav.revisionHelp')}</p>
      {(clients.isPending || active.length > 0) && <div className="report-archive-tools">
        <ReportFilterOptions filter={filter} onChange={choose} choices={states.map(value => ({
          value, count: clients.isPending || pending ? undefined : value === 'all' ? rows.length : rows.filter(row => row.status === value).length,
          label: t(value === 'all' ? 'common.all' : 'reportNav.revision.' + value),
        })).filter(({ value, count }) => value !== 'error' || count || value === filter)} />
        <label className="search-field">
          <Icon name="search" /><span className="visually-hidden">{t('orgs.search')}</span>
          <input type="search" value={search} placeholder={t('orgs.search')} onChange={event =>
            void navigate({ search: location.search }, { replace: true, state: { ...state, reportSearch: event.target.value } })} />
        </label>
      </div>}
      <ErrorMessage error={clients.error} onRetry={() => void clients.refetch()} />
      {(clients.isPending || pending) && <Loading />}
      {clients.isSuccess && !pending && !visible.length && <Empty>{t(active.length ? 'orgs.noMatch' : 'weekly.empty')}
        {active.length > 0 && <Button variant="link" onClick={() => {
          const next = new URLSearchParams(params);
          next.delete('status');
          void navigate({ search: next.toString() }, { replace: true, state: { ...state, reportSearch: '' } });
        }}>{t('reportNav.reset')}</Button>}
      </Empty>}
      {visible.length > 0 && <ul className="report-revision-list">
        {visible.map(({ organization, status, draft, latest, result }) => {
          const path = '/organizations/' + encodeURIComponent(organization.id) + '/revisions';
          return <li key={organization.id}>
            <CustomerMark name={organization.name} />
            <div>
              <Link className="revision-link" to={path}>{organization.name}</Link>
              <div className="actions-row">
                <Badge tone={status === 'draft' ? 'warn' : status === 'final' ? 'good' : status === 'error' ? 'bad' : 'neutral'}>
                  {t(`reportNav.revision.${status}`)}
                </Badge>
                {status === 'error' && <Button variant="link" onClick={() => void result.refetch()}>{t('common.retry')}</Button>}
              </div>
            </div>
            {status !== 'error' && (draft || latest) && <div className="report-revision-docs">
              {[draft, latest].map(item => item && <Link className="inline-link" key={item.id} to={path + '/' + encodeURIComponent(item.id)}>
                <span>{t(item.state === 'draft' ? 'revision.state.draft' : 'reportNav.latestFinal')}{dot}{item.number}</span>
                <span className="small muted">{formatDate(item.periodStart, locale)}{dash}{formatDate(item.periodEnd, locale)}</span>
              </Link>)}
            </div>}
            <Link className="button button-secondary" to={path}>{t('reportNav.openRevisions')}</Link>
          </li>;
        })}
      </ul>}
    </Section>
  </>;
}
