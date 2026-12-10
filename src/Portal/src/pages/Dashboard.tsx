import { useQueryClient } from '@tanstack/react-query';
import { useMemo, useState, type ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { Link } from 'react-router';
import { useFindings, useOrganizations, usePendingRegistrations, useWeeklySummary, type FindingFilters, type PendingRegistration } from '../api/hooks';
import type { Finding } from '../api/types';
import { subjectText } from '../components/FindingDrawer';
import { scopeText } from '../components/FindingGroupDialog';
import { FindingGroupWalk } from '../components/FindingGroupWalk';
import { FreshnessLine } from '../components/FreshnessLine';
import { Rich, Term } from '../components/Hint';
import { Icon, severityIcon, type IconName } from '../components/Icon';
import { PageIntro } from '../components/PageIntro';
import { ErrorMessage, Loading } from '../components/ui';
import { WeeklyChart } from '../components/WeeklyChart';
import { useI18n } from '../i18n/i18n';
import { formatDateTime, isoWeek } from '../lib/format';
import { heroCustomerId, rememberHeroCustomer, useCountUp } from '../lib/motion';
import { needsTicket } from '../lib/atera-ticket';
import { useAuth } from '../lib/auth';
import { groupFindings, type FindingGroup } from '../lib/finding-groups';
import { customerState, isNew, newestFirst, summarize, type CollectionIssue, type CollectionIssueKind, type CustomerState } from '../lib/overview';
import { useNow } from '../lib/use-now';

const newCriticalFilters: FindingFilters = { technicalState: ['open'], severity: ['critical'], workflowState: ['new'] };
const states: CustomerState[] = ['critical', 'warning', 'gap', 'setup', 'ok'];
const issueIcon: Record<CollectionIssueKind, IconName> = {
  disconnected: 'plug', consent_pending: 'plug', stale: 'clock', devices_stale: 'laptop', no_sources: 'plug',
};

/** The day's work across all customers: what needs a person now, built only from operations the API already has. */
export function DashboardPage() {
  const { t, locale, language } = useI18n();
  const client = useQueryClient();
  const now = useNow();
  const organizations = useOrganizations();
  const summary = useMemo(() => (organizations.data ? summarize(organizations.data, now) : null), [organizations.data, now]);
  const names = useMemo(() => new Map((organizations.data ?? []).map((item) => [item.organization.id, item.organization.name])), [organizations.data]);
  const newCritical = useFindings(null, newCriticalFilters, language);
  const weekly = useWeeklySummary();
  const { isAdmin } = useAuth();
  // A PC that waits for approval expires unseen if only the «Enheter» tab of some customer shows it.
  const pending = usePendingRegistrations(isAdmin);
  const waiting = isAdmin ? (pending.data?.items ?? []) : [];
  const thisWeek = weekly.data?.weeks.at(-1);
  const [walking, setWalking] = useState<Finding | null>(null);
  const [hero, setHero] = useState(heroCustomerId);

  const critical = newestFirst(newCritical.data?.pages[0]?.items ?? []);
  const newToday = critical.filter((finding) => isNew(finding, now)).length;
  // What nobody follows yet, one item per check at a customer (three accounts without MFA are one item, not three).
  // Those that came with the last collection first, then the order of the queue.
  const untracked = useMemo(() => {
    const groups = groupFindings((newCritical.data?.pages[0]?.items ?? []).filter(needsTicket), (item) => subjectText(item, t));
    const older = (group: FindingGroup) => (group.findings.some((finding) => isNew(finding, now)) ? 0 : 1);
    return groups.map((group, index) => ({ group, index })).sort((a, b) => older(a.group) - older(b.group) || a.index - b.index).map((item) => item.group);
  }, [newCritical.data, now, t]);
  const walked = useMemo(() => untracked.flatMap((group) => group.findings), [untracked]);
  const active = (organizations.data ?? []).filter((item) => item.organization.status === 'active');
  const calm = active.filter((item) => customerState(item, now) === 'ok').length;
  const today = new Date(now);
  const day = new Intl.DateTimeFormat(locale, { weekday: 'long', day: 'numeric', month: 'long' }).format(today);
  // Norwegian weekdays are lower case; the line starts a sentence.
  const dateLine = t('overview.dateLine', { date: day.charAt(0).toUpperCase() + day.slice(1), week: isoWeek(today).week });

  // An item opens the deviation dialog with every PC or account of the check at that customer.
  const groupRow = (group: FindingGroup) => (
    <li key={group.key}>
      <button type="button" className="attention-item" onClick={() => setWalking(group.findings[0]!)}>
        <span className={`attention-icon tone-${group.severity === 'critical' ? 'bad' : 'warn'}`}><Icon name={severityIcon(group.severity)} /></span>
        <span className="attention-body">
          <span className="attention-title">
            {group.title}
            {group.findings.some((finding) => isNew(finding, now)) && <span className="badge badge-bad badge-new">{t('overview.new')}</span>}
          </span>
          <span className="attention-meta">
            {`${names.get(group.organizationId) ?? '—'}\u00a0· ${scopeText(group, t)}\u00a0· ${t('overview.opened', { time: formatDateTime(group.openedAt, locale) })}`}
          </span>
        </span>
        <Icon name="chevron" className="attention-chevron" />
      </button>
    </li>
  );
  const registrationRow = (item: PendingRegistration) => (
    <li key={item.requestId}>
      <Link className="attention-item" to="/organizations">
        <span className="attention-icon tone-info"><Icon name="laptop" /></span>
        <span className="attention-body">
          <span className="attention-title">{t('overview.registration.title', { name: item.displayName })}</span>
          <span className="attention-meta">{t('overview.registration.meta', { time: formatDateTime(item.expiresAt, locale) })}</span>
        </span>
        <Icon name="chevron" className="attention-chevron" />
      </Link>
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
      items: untracked.slice(0, 5).map(groupRow),
      more: untracked.length > 5 || newCritical.hasNextPage ? <Link className="inline-link" to="/findings?view=new">{t('overview.showAll')}</Link> : undefined,
    },
    { key: 'collection', label: t('overview.groupCollection'), items: (summary?.issues ?? []).slice(0, 6).map(issueRow) },
    { key: 'registration', label: t('overview.groupRegistration'), items: waiting.map(registrationRow) },
  ].filter((group) => group.items.length > 0);
  const readingFindings = newCritical.isPending;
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
      <PageIntro page="overview" title={t('intro.overview.title')} lines={[
        <Rich key="1" text={t('intro.overview.1')} parts={{ verified: <Term word="verifisert" inline />, fresh: <Term word="fersk" inline /> }} />,
        t('intro.overview.2'),
        <Rich key="3" text={t('intro.overview.3')} parts={{ help: <Link className="inline-link" to="/help">{t('nav.help')}</Link> }} />,
      ]} />
      <section className="stats" aria-label={t('overview.figures')}>
        <Stat to="/findings?view=critical" tone="bad" icon="critical" label={t('overview.statCritical')} value={summary?.critical}
          foot={t('overview.newToday', { count: newToday })} beacon={newToday > 0} />
        <Stat to="/findings?view=warning" tone="warn" icon="warning" label={t('overview.statWarning')} value={summary?.warning}
          foot={summary ? t('overview.atCustomers', { count: summary.withFindings }) : ''} />
        {/* Fixed by the source and confirmed by a new collection; other closings are not counted as fixes (05). */}
        <Stat to={thisWeek ? `/findings?verifiedWeek=${thisWeek.week}` : undefined} tone="good" icon="ok" label={t('overview.statVerified')} value={thisWeek?.verified}
          foot={thisWeek ? t('overview.verifiedFoot', { count: thisWeek.closedOther }) : ''} />
        {/* «7 av 8» says what is counted; a share would hide that a single silent customer is the gap. */}
        <Stat to="/organizations" tone={summary && summary.missingData === 0 ? 'good' : 'warn'} icon="clock" label={t('overview.statFresh')}
          value={summary?.fresh} suffix={summary ? t('overview.ofCount', { count: summary.monitored }) : ''}
          empty={summary !== null && summary.monitored === 0} foot={summary ? t('overview.freshFootAll') : ''} />
      </section>
      <div className="overview-grid">
        <section className="card attention" aria-labelledby="attention-heading">
          <header className="card-header">
            <h2 id="attention-heading">{t('overview.attention')}</h2>
            <span className="attention-tools">
              {!readingFindings && <span className="muted small">{t('overview.attentionCount', { count: attentionCount })}</span>}
            </span>
          </header>
          {(readingFindings || organizations.isPending) && <Loading />}
          <ErrorMessage error={newCritical.error} onRetry={() => void newCritical.refetch()} />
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
          {/* The customers that need a look, by name and the most urgent first (a square of colour alone did not say whose it
              was); those without open issues and with fresh data are one line, so forty customers do not make a long column. */}
          <div className="tiles">
            {active.filter((item) => customerState(item, now) !== 'ok').sort((a, b) => states.indexOf(customerState(a, now)) - states.indexOf(customerState(b, now))
              || b.openCritical - a.openCritical || b.openWarning - a.openWarning
              || a.organization.name.localeCompare(b.organization.name, locale)).map((item) => {
              const state = customerState(item, now);
              const open = [
                item.openCritical > 0 ? t(`overview.tileCritical.${item.openCritical === 1 ? 'one' : 'other'}`, { count: item.openCritical }) : null,
                item.openWarning > 0 ? t(`overview.tileWarning.${item.openWarning === 1 ? 'one' : 'other'}`, { count: item.openWarning }) : null,
              ].filter(Boolean).join(' · ');
              const counts = open || t(`overview.state.${state}`);
              return (
                <Link key={item.organization.id} className={`tile tile-${state}`} to={`/organizations/${encodeURIComponent(item.organization.id)}`}
                  viewTransition data-hero={hero === item.organization.id ? '' : undefined}
                  // The tile opens into the customer page header (the shared View Transition name).
                  onClick={() => { rememberHeroCustomer(item.organization.id); flushSync(() => setHero(item.organization.id)); }}
                  aria-label={`${item.organization.name}: ${t(`overview.state.${state}`)}${open ? `, ${open}` : ''}`}>
                  <span className="tile-mark" aria-hidden="true" />
                  <span className="tile-text" aria-hidden="true">
                    <span className="tile-name">{item.organization.name}</span>
                    <span className="tile-counts">{counts}</span>
                  </span>
                </Link>
              );
            })}
          </div>
          {calm > 0 && (
            <p className="tiles-ok">
              <span className="swatch tile-ok" aria-hidden="true" />
              <Link className="inline-link" to="/organizations">{t(`overview.calmCustomers.${calm === 1 ? 'one' : 'other'}`, { count: calm })}</Link>
            </p>
          )}
          {summary && (
            <ul className="legend">
              {states.filter((state) => summary.byState[state] > 0).map((state) => (
                <li key={state}><span className={`swatch tile-${state}`} aria-hidden="true" />{t(`overview.state.${state}`)} {summary.byState[state]}</li>
              ))}
            </ul>
          )}
        </section>
      </div>
      <ErrorMessage error={weekly.error} onRetry={() => void weekly.refetch()} />
      {weekly.data && <WeeklyChart weeks={weekly.data.weeks} />}
      {walking && (
        <FindingGroupWalk findings={walked} start={walking} organizationNames={names}
          onClose={() => {
            setWalking(null);
            void client.invalidateQueries({ queryKey: ['findings'] });
            void client.invalidateQueries({ queryKey: ['organizations'] });
          }} />
      )}
    </>
  );
}

function Stat({ to, tone, icon, label, value, suffix = '', foot, beacon = false, empty = false }: {
  to?: string;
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
  const contents = (
    <>
      <span className="stat-top"><span className="stat-icon" aria-hidden="true"><Icon name={icon} /></span>{label}</span>
      <span className="stat-value">{value === undefined || empty ? '—' : <>{shown}<span className="stat-suffix">{suffix}</span></>}</span>
      <span className="stat-foot">{foot}</span>
      {beacon && <span className="beacon" aria-hidden="true" />}
    </>
  );
  return to ? <Link to={to} className={`stat stat-${tone}`} aria-label={spoken}>{contents}</Link>
    : <div className={`stat stat-${tone}`}>{contents}</div>;
}
