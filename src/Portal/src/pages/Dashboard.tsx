import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { Link } from 'react-router';
import { useFindings, useOrganizations, useWeeklySummary, type FindingFilters } from '../api/hooks';
import type { Finding } from '../api/types';
import { FindingDrawer, subjectText } from '../components/FindingDrawer';
import { FreshnessLine } from '../components/FreshnessLine';
import { Icon, severityIcon, type IconName } from '../components/Icon';
import { ErrorMessage, Loading } from '../components/ui';
import { WeeklyChart } from '../components/WeeklyChart';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { focusNeighbour, neighboursOf } from '../lib/focus';
import { formatDateTime, isoWeek } from '../lib/format';
import { heroCustomerId, rememberHeroCustomer, useCountUp } from '../lib/motion';
import { customerState, dueFirst, isNew, newestFirst, summarize, type CollectionIssue, type CollectionIssueKind, type CustomerState } from '../lib/overview';
import { useNow } from '../lib/use-now';

const newCriticalFilters: FindingFilters = { technicalState: ['open'], severity: ['critical'], workflowState: ['new'] };
const overdueFilters: FindingFilters = { technicalState: ['open'], overdue: 'true' };
const mineFilters: FindingFilters = { technicalState: ['open'], assignedTo: 'me' };
const states: CustomerState[] = ['critical', 'warning', 'gap', 'setup', 'ok'];
const issueIcon: Record<CollectionIssueKind, IconName> = {
  disconnected: 'plug', consent_pending: 'plug', stale: 'clock', devices_stale: 'laptop', no_sources: 'plug',
};

/** The day's work across all customers: what needs a person now, built only from operations the API already has. */
export function DashboardPage() {
  const { t, locale, language } = useI18n();
  const { canWork, staff } = useAuth();
  const client = useQueryClient();
  const now = useNow();
  const organizations = useOrganizations();
  const summary = useMemo(() => (organizations.data ? summarize(organizations.data, now) : null), [organizations.data, now]);
  const names = useMemo(() => new Map((organizations.data ?? []).map((item) => [item.organization.id, item.organization.name])), [organizations.data]);
  const newCritical = useFindings(null, newCriticalFilters, language, staff.entraUserId);
  const overdue = useFindings(null, overdueFilters, language, staff.entraUserId);
  const mine = useFindings(null, mineFilters, language, staff.entraUserId, canWork);
  const weekly = useWeeklySummary();
  const thisWeek = weekly.data?.weeks.at(-1);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [pointed, setPointed] = useState<string | null>(null);
  const [settled, setSettled] = useState(0);
  const [hero, setHero] = useState(heroCustomerId);
  const attentionHeading = useRef<HTMLHeadingElement>(null);
  const neighbours = useRef<Element[]>([]);

  const firstPage = (query: typeof newCritical) => query.data?.pages[0]?.items ?? [];
  const critical = newestFirst(firstPage(newCritical));
  const late = dueFirst(firstPage(overdue));
  const newToday = critical.filter((finding) => isNew(finding, now)).length;
  const mineCount = firstPage(mine).length;
  const mineMore = Boolean(mine.data?.pages[0]?.nextCursor);
  const freshShare = summary && summary.monitored > 0 ? Math.round((summary.fresh / summary.monitored) * 100) : null;
  const active = (organizations.data ?? []).filter((item) => item.organization.status === 'active');
  const pointedCustomer = active.find((item) => item.organization.id === pointed);
  const today = new Date(now);
  const day = new Intl.DateTimeFormat(locale, { weekday: 'long', day: 'numeric', month: 'long' }).format(today);
  // Norwegian weekdays are lower case; the line starts a sentence.
  const dateLine = t('overview.dateLine', { date: day.charAt(0).toUpperCase() + day.slice(1), week: isoWeek(today).week });

  function closed({ resolved }: { resolved: boolean }) {
    setSelected(null);
    if (resolved) setSettled((count) => count + 1);
    void client.invalidateQueries({ queryKey: ['findings'] });
    void client.invalidateQueries({ queryKey: ['organizations'] });
  }

  // Runs after the drawer has given focus back to the item it was opened from; a resolved finding leaves the list.
  useEffect(() => {
    if (settled > 0) focusNeighbour(neighbours.current, '.attention-item', attentionHeading.current);
  }, [settled]);

  const findingRow = (finding: Finding, meta: string) => (
    <li key={`${finding.organizationId}/${finding.id}`}>
      <button type="button" className="attention-item" onClick={(event) => {
        neighbours.current = neighboursOf(event.currentTarget.closest('li'));
        setSelected(finding);
      }}>
        <span className={`attention-icon tone-${finding.severity === 'critical' ? 'bad' : 'warn'}`}><Icon name={severityIcon(finding.severity)} /></span>
        <span className="attention-body">
          <span className="attention-title">{finding.title}{isNew(finding, now) && <span className="badge badge-bad badge-new">{t('overview.new')}</span>}</span>
          <span className="attention-meta">{meta}</span>
        </span>
        <Icon name="chevron" className="attention-chevron" />
      </button>
    </li>
  );
  const issueRow = (issue: CollectionIssue) => {
    const devices = issue.kind === 'devices_stale';
    // For silent PCs the newest scan of the healthy ones would mislead: the device list names each silent PC.
    const when = issue.kind === 'no_sources' || devices ? null
      : (issue.lastCollectedAt ? t('overview.lastCollected', { time: formatDateTime(issue.lastCollectedAt, locale) }) : t('overview.neverCollected'));
    // PCs open on the device list of the customer, where the silent ones are marked; the rest on the customer.
    const path = `/organizations/${encodeURIComponent(issue.organizationId)}${devices ? '/devices' : ''}`;
    return (
      <li key={`${issue.organizationId}/${issue.kind}`}>
        <Link className="attention-item" to={path}>
          <span className="attention-icon tone-unknown"><Icon name={issueIcon[issue.kind]} /></span>
          <span className="attention-body">
            <span className="attention-title">{t(`overview.issue.${issue.kind}`, { stale: issue.staleDevices ?? 0, devices: issue.devices ?? 0 })}</span>
            <span className="attention-meta">{when ? `${issue.name}\u00a0· ${when}` : issue.name}</span>
          </span>
          <Icon name="chevron" className="attention-chevron" />
        </Link>
      </li>
    );
  };
  const groups: { key: string; label: string; items: ReactNode[]; more?: ReactNode }[] = [
    {
      key: 'critical', label: t('overview.groupCritical'),
      items: critical.slice(0, 5).map((finding) => findingRow(finding,
        `${names.get(finding.organizationId) ?? '—'}\u00a0· ${subjectText(finding, t)}\u00a0· ${t('overview.opened', { time: formatDateTime(finding.openedAt, locale) })}`)),
      more: critical.length > 5 ? <Link className="inline-link" to="/findings?view=new">{t('overview.showAll')}</Link> : undefined,
    },
    {
      key: 'overdue', label: t('overview.groupOverdue'),
      items: late.slice(0, 5).map((finding) => findingRow(finding,
        `${names.get(finding.organizationId) ?? '—'}\u00a0· ${subjectText(finding, t)}\u00a0· ${t('overview.due', { time: formatDateTime(finding.dueAt, locale) })}`)),
      more: late.length > 5 ? <Link className="inline-link" to="/findings?view=overdue">{t('overview.showAll')}</Link> : undefined,
    },
    { key: 'collection', label: t('overview.groupCollection'), items: (summary?.issues ?? []).slice(0, 6).map(issueRow) },
  ].filter((group) => group.items.length > 0);
  const readingFindings = newCritical.isPending || overdue.isPending;
  const attentionCount = groups.reduce((sum, group) => sum + group.items.length, 0);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 tabIndex={-1}>{t('nav.overview')}</h1>
          <p className="page-sub">{dateLine}</p>
        </div>
        <FreshnessLine summary={summary} updatedAt={organizations.dataUpdatedAt} />
      </div>
      <ErrorMessage error={organizations.error} onRetry={() => void organizations.refetch()} />
      <section className="stats" aria-label={t('overview.figures')}>
        <Stat to="/findings?view=critical" tone="bad" icon="critical" label={t('overview.statCritical')} value={summary?.critical}
          foot={t('overview.newToday', { count: newToday })} beacon={newToday > 0} />
        <Stat to="/findings?view=warning" tone="warn" icon="warning" label={t('overview.statWarning')} value={summary?.warning}
          foot={summary ? t('overview.atCustomers', { count: summary.withFindings }) : ''} />
        {/* Fixed by the source and confirmed by a new collection; other closings are not counted as fixes (05). */}
        <Stat to="/reports" tone="good" icon="ok" label={t('overview.statVerified')} value={thisWeek?.verified}
          foot={thisWeek ? t('overview.verifiedFoot', { count: thisWeek.closedOther }) : ''} />
        <Stat to="/organizations" tone={summary && summary.missingData === 0 ? 'good' : 'warn'} icon="clock" label={t('overview.statFresh')}
          value={freshShare ?? undefined} suffix="%" empty={summary !== null && freshShare === null}
          foot={summary ? t('overview.freshFoot', { fresh: summary.fresh, monitored: summary.monitored }) : ''} />
      </section>
      <div className="overview-grid">
        <section className="card attention" aria-labelledby="attention-heading">
          <header className="card-header">
            <h2 id="attention-heading" tabIndex={-1} ref={attentionHeading}>{t('overview.attention')}</h2>
            <span className="attention-tools">
              {!readingFindings && <span className="muted small">{t('overview.attentionCount', { count: attentionCount })}</span>}
              {canWork && !mine.isPending && (
                <Link className="inline-link" to="/findings?view=mine">
                  {t('overview.mine', { count: `${mineCount}${mineMore ? '+' : ''}` })}
                </Link>
              )}
            </span>
          </header>
          {(readingFindings || organizations.isPending) && <Loading />}
          <ErrorMessage error={newCritical.error ?? overdue.error} onRetry={() => { void newCritical.refetch(); void overdue.refetch(); }} />
          {!readingFindings && !organizations.isPending && groups.length === 0 && (
            <div className="empty empty-cairn"><Icon name="cairn" /><p>{t('overview.nothing')}</p></div>
          )}
          {groups.map((group) => (
            <div key={group.key} className="attention-group">
              <h3>{group.label}</h3>
              <ul className="attention-list">{group.items}</ul>
              {group.more}
            </div>
          ))}
        </section>
        <section className="card customer-field" aria-labelledby="field-heading">
          <header className="card-header">
            <h2 id="field-heading">{t('nav.organizations')}</h2>
            <Link className="inline-link" to="/organizations">{t('overview.allCustomers', { count: active.length })}</Link>
          </header>
          {organizations.isPending && <Loading />}
          <div className="tiles" onMouseLeave={() => setPointed(null)}>
            {active.map((item) => {
              const state = customerState(item, now);
              return (
                <Link key={item.organization.id} className={`tile tile-${state}`} to={`/organizations/${encodeURIComponent(item.organization.id)}`}
                  viewTransition data-hero={hero === item.organization.id ? '' : undefined}
                  // The tile opens into the customer page header (the shared View Transition name).
                  onClick={() => { rememberHeroCustomer(item.organization.id); flushSync(() => setHero(item.organization.id)); }}
                  aria-label={`${item.organization.name}: ${t(`overview.state.${state}`)}`}
                  onMouseEnter={() => setPointed(item.organization.id)} onFocus={() => setPointed(item.organization.id)}
                  onBlur={() => setPointed(null)} />
              );
            })}
          </div>
          <p className="tile-info" aria-hidden="true">
            {pointedCustomer
              ? <><strong>{pointedCustomer.organization.name}</strong> · {t(`overview.state.${customerState(pointedCustomer, now)}`)}
                {pointedCustomer.openCritical + pointedCustomer.openWarning > 0
                  && <> · {t('overview.tileCounts', { critical: pointedCustomer.openCritical, warning: pointedCustomer.openWarning })}</>}</>
              : t('overview.tileHint')}
          </p>
          {summary && (
            <ul className="legend">
              {states.map((state) => (
                <li key={state}><span className={`swatch tile-${state}`} aria-hidden="true" />{t(`overview.state.${state}`)} {summary.byState[state]}</li>
              ))}
            </ul>
          )}
        </section>
      </div>
      <ErrorMessage error={weekly.error} onRetry={() => void weekly.refetch()} />
      {weekly.data && <WeeklyChart weeks={weekly.data.weeks} />}
      {selected && (
        <FindingDrawer organizationId={selected.organizationId} findingId={selected.id}
          organizationName={names.get(selected.organizationId)} onClose={closed} />
      )}
    </>
  );
}

function Stat({ to, tone, icon, label, value, suffix = '', foot, beacon = false, empty = false }: {
  to: string;
  tone: 'bad' | 'warn' | 'good' | 'info';
  icon: IconName;
  label: string;
  value: number | undefined;
  suffix?: string;
  foot: string;
  beacon?: boolean;
  empty?: boolean;
}) {
  const shown = useCountUp(value ?? 0);
  // The figure counts up for the eye; the accessible name carries the final value at once.
  const spoken = `${label}: ${value === undefined || empty ? '—' : `${value}${suffix}`}. ${foot}`;
  return (
    <Link to={to} className={`stat stat-${tone}`} aria-label={spoken}>
      <span className="stat-top"><span className="stat-icon" aria-hidden="true"><Icon name={icon} /></span>{label}</span>
      <span className="stat-value">{value === undefined || empty ? '—' : <>{shown}<span className="stat-suffix">{suffix}</span></>}</span>
      <span className="stat-foot">{foot}</span>
      {beacon && <span className="beacon" aria-hidden="true" />}
    </Link>
  );
}
