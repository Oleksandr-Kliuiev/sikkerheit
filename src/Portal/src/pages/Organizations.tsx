import { countsByCustomer, groupFindings } from '../lib/finding-groups';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { useLocation, useNavigate, useNavigationType, useSearchParams } from 'react-router';
import { post } from '../api/client';
import { useAllOpenFindings, useOrganizations } from '../api/hooks';
import type { Organization, OrganizationOverview } from '../api/types';
import { CustomerCard } from '../components/CustomerCard';
import { FreshnessLine } from '../components/FreshnessLine';
import { Segments } from '../components/Segments';
import { Rich, Term } from '../components/Hint';
import { Icon } from '../components/Icon';
import { PageIntro } from '../components/PageIntro';
import { Button, Dialog, Empty, ErrorMessage, Field, Loading } from '../components/ui';
import { useI18n, type Language } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { heroCustomerId, rememberHeroCustomer, useFlip } from '../lib/motion';
import { customerState, isFresh, sourcesOf, summarize, type CustomerState } from '../lib/overview';
import { useNow } from '../lib/use-now';
import { dot } from '../lib/format';

export function connectionTone(status: string) {
  return status === 'active' ? 'good' : status === 'consent_pending' ? 'info' : status === 'disconnected' ? 'bad' : 'neutral';
}

const filters = ['all', 'critical', 'warning', 'gap', 'setup', 'ok'] as const;
type CustomerFilter = (typeof filters)[number];
const rank: Record<CustomerState, number> = { critical: 0, warning: 1, gap: 2, setup: 3, ok: 4 };

/** «Mangler ferske data» lists every watched customer with a missing or old source, also one with open findings: the
 * freshness line counts them all and links here. The other filters follow the state of the card. */
function matches(item: OrganizationOverview, state: CustomerState, filter: CustomerFilter, now: number): boolean {
  if (filter === 'all') return true;
  if (item.organization.status !== 'active') return false;
  if (filter === 'gap') {
    const sources = sourcesOf(item);
    return (sources.m365 || sources.devices) && !isFresh(item, now);
  }
  return state === filter;
}

/**
 * The customers as cards, the ones that need a person first. The state filter lives in the address (?state=gap from
 * the freshness line); a card opens into the customer page and becomes its header.
 */
export function OrganizationsPage() {
  const { t, language } = useI18n();
  const { isAdmin } = useAuth();
  const organizations = useOrganizations();
  const now = useNow();
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const location = useLocation();
  const returning = useNavigationType() === 'POP';
  const query = (location.state as { customerQuery?: string } | null)?.customerQuery ?? '';
  const setQuery = (value: string) => setParams(params, { replace: true, state: { customerQuery: value } });
  const findings = useAllOpenFindings(language);
  const totals = useMemo(() => countsByCustomer(findings.data && groupFindings(findings.data, () => '')), [findings.data]);
  const [hero, setHero] = useState(heroCustomerId);
  const asked = params.get('state');
  const filter: CustomerFilter = filters.find((value) => value === asked) ?? 'all';
  const includeInactive = params.get('includeInactive') === '1';
  const summary = useMemo(() => (organizations.data ? summarize(organizations.data, now) : null), [organizations.data, now]);
  const cards = useMemo(() => (organizations.data ?? []).map((item) => ({ item, state: customerState(item, now) }))
    .sort((a, b) => Number(b.item.organization.status === 'active') - Number(a.item.organization.status === 'active')
      || rank[a.state] - rank[b.state] || b.item.openCritical - a.item.openCritical || b.item.openWarning - a.item.openWarning
      || a.item.organization.name.localeCompare(b.item.organization.name)), [organizations.data, now]);
  const activeCards = cards.filter(({ item }) => item.organization.status === 'active');
  const inactiveCount = cards.length - activeCards.length;
  const visibleCards = includeInactive ? cards : activeCards;
  const q = query.trim().toLocaleLowerCase();
  const shown = visibleCards.filter(({ item, state }) => matches(item, state, filter, now)
    && (!q || item.organization.name.toLocaleLowerCase().includes(q)));
  const list = useRef<HTMLUListElement>(null);
  useFlip(list, shown.map(({ item }) => item.organization.id).join('|'));
  const critical = activeCards.reduce((sum, { item }) => sum + (totals?.get(item.organization.id)?.critical ?? 0), 0);
  const restored = useRef(false);
  useEffect(() => {
    if (!returning || !hero || restored.current || !organizations.data) return;
    restored.current = true;
    const card = list.current?.querySelector<HTMLAnchorElement>('[data-hero]');
    if (card) {
      card.focus({ preventScroll: true });
      card.scrollIntoView?.({ block: 'nearest' });
    }
  }, [returning, hero, organizations.data]);

  function showInactive(value: boolean) {
    setParams((current) => {
      const updated = new URLSearchParams(current);
      if (value) updated.set('includeInactive', '1'); else updated.delete('includeInactive');
      if (value) updated.delete('state');
      return updated;
    }, { replace: true, state: { customerQuery: query } });
  }

  function choose(next: CustomerFilter) {
    setParams((current) => {
      const updated = new URLSearchParams(current);
      if (next === 'all') updated.delete('state'); else updated.set('state', next);
      return updated;
    }, { replace: true, state: { customerQuery: query } });
  }

  function showAll() {
    setParams((current) => {
      const updated = new URLSearchParams(current);
      updated.delete('state');
      if (activeCards.length === 0) updated.set('includeInactive', '1');
      return updated;
    }, { replace: true });
  }

  function open(id: string) {
    // The clicked card must carry the shared name before the View Transition takes its first picture.
    rememberHeroCustomer(id);
    flushSync(() => setHero(id));
  }

  return (
    <>
      <div className="page-header daily-header">
        <div className="page-heading">
          <h1 tabIndex={-1}>{t('orgs.title')}</h1>
          {organizations.data && <p className="page-sub">{t('nav.organizations')}: {visibleCards.length}{dot}{t('ux.criticalChecks')}: {totals ? critical : '—'}</p>}
        </div>
        <div className="page-actions">
          <FreshnessLine summary={summary} updatedAt={organizations.dataUpdatedAt} />
          {isAdmin && <Button variant="primary" onClick={() => setCreating(true)}>{t('orgs.create')}</Button>}
        </div>
      </div>
      <PageIntro compact page="organizations" title={t('intro.organizations.title')} lines={[
        <Rich key="1" text={t('intro.organizations.1')} parts={{ fresh: <Term word="fersk" inline /> }} />,
        <Rich key="2" text={t('intro.organizations.2')} parts={{ coverage: <Term word="dekning" inline /> }} />,
        t('intro.organizations.3'),
      ]} />
      {organizations.isPending && <Loading />}
      <ErrorMessage error={organizations.error} onRetry={() => void organizations.refetch()} />
      {organizations.data && cards.length === 0 && <Empty>{t('orgs.empty')}</Empty>}
      {cards.length > 0 && (
        <>
          {inactiveCount > 0 && (
            <label className="customer-archive-toggle">
              <input type="checkbox" checked={includeInactive} onChange={(event) => showInactive(event.target.checked)} />
              <span>{t('orgs.includeInactive', { count: inactiveCount })}</span>
            </label>
          )}
          <div className="list-tools">
            <div className="filter-scroll">
              <Segments className="segmented-auto" aria-label={t('orgs.filter')}>
                {filters.map((value) => (
                  <button key={value} type="button" className="segment" aria-pressed={filter === value} onClick={() => choose(value)}>
                    {value === 'all' ? t('orgs.filterAll') : t(`overview.state.${value}`)}
                    <span className="count-pill">{value === 'all' ? visibleCards.length : activeCards.filter(({ item, state }) => matches(item, state, value, now)).length}</span>
                  </button>
                ))}
              </Segments>
            </div>
            <label className="search-field">
              <Icon name="search" />
              <span className="visually-hidden">{t('orgs.search')}</span>
              <input type="search" placeholder={t('orgs.search')} value={query} onChange={(event) => setQuery(event.target.value)} />
            </label>
          </div>
          {shown.length > 0 ? (
            <ul className="customer-grid" ref={list}>
              {shown.map(({ item, state }) => (
                <li key={item.organization.id} data-flip={item.organization.id}>
                  <CustomerCard item={item} counts={totals?.get(item.organization.id)} state={state} hero={hero === item.organization.id} onOpen={open} />
                </li>
              ))}
            </ul>
          ) : (
            <div className="empty empty-cairn">
              <Icon name="cairn" />
              <p>{t(activeCards.length === 0 && !includeInactive && !q ? 'orgs.noActive' : 'orgs.noMatch')}</p>
              <Button onClick={showAll}>{t('orgs.showAll')}</Button>
            </div>
          )}
          <p className="help">{t('orgs.assessmentHelp')}</p>
        </>
      )}
      <CreateOrganizationDialog open={creating} onClose={() => setCreating(false)} />
    </>
  );
}

const zones = ['Europe/Oslo', 'Europe/Stockholm', 'Europe/Copenhagen', 'Europe/Helsinki', 'Europe/London', 'UTC'];

function CreateOrganizationDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useI18n();
  const client = useQueryClient();
  const navigate = useNavigate();
  const [name, setName] = useState('');
  const [timezone, setTimezone] = useState('Europe/Oslo');
  const [reportLanguage, setReportLanguage] = useState<Language>('nb');
  const create = useMutation({
    mutationFn: () => post<Organization>('/api/v1/organizations', { name: name.trim(), timezone, reportLanguage }),
    onSuccess: async (organization) => {
      await client.invalidateQueries({ queryKey: ['organizations'] });
      onClose();
      setName('');
      void navigate(`/organizations/${organization.id}`);
    },
  });
  return (
    <Dialog open={open} onClose={onClose} title={t('orgs.create')}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={create.isPending} disabled={name.trim().length === 0} onClick={() => create.mutate()}>
            {t('common.create')}
          </Button>
        </>
      }>
      <ErrorMessage error={create.error} />
      <Field label={t('orgs.name')}>
        {(id) => <input id={id} value={name} maxLength={120} required onChange={(event) => setName(event.target.value)} />}
      </Field>
      <Field label={t('orgs.timezone')}>
        {(id) => (
          <select id={id} value={timezone} onChange={(event) => setTimezone(event.target.value)}>
            {zones.map((zone) => (
              <option key={zone}>{zone}</option>
            ))}
          </select>
        )}
      </Field>
      <Field label={t('orgs.reportLanguage')}>
        {(id) => (
          <select id={id} value={reportLanguage} onChange={(event) => setReportLanguage(event.target.value as Language)}>
            {(['nb', 'nn', 'en'] as const).map((value) => (
              <option key={value} value={value}>
                {t(`language.${value}`)}
              </option>
            ))}
          </select>
        )}
      </Field>
    </Dialog>
  );
}
