import { useQueryClient } from '@tanstack/react-query';
import { useMemo, useState, type ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { Link } from 'react-router';
import { useAllOpenFindings, useOrganizations, usePendingRegistrations, useWeeklySummary, type PendingRegistration } from '../api/hooks';
import type { Finding, FindingWeek } from '../api/types';
import { subjectText } from '../components/FindingDrawer';
import { scopeText } from '../components/FindingGroupDialog';
import { FindingGroupWalk } from '../components/FindingGroupWalk';
import { CustomerMark } from '../components/CustomerMark';
import { FreshnessTerrain } from '../components/FreshnessTerrain';
import { FreshnessLine } from '../components/FreshnessLine';
import { Rich, Term } from '../components/Hint';
import { Icon, type IconName } from '../components/Icon';
import { PageIntro } from '../components/PageIntro';
import { Empty, ErrorMessage, Loading, SeverityBadge } from '../components/ui';
import { Whole } from '../components/Whole';
import { VerifiedTrend, WeeklyChart } from '../components/WeeklyChart';
import { useI18n } from '../i18n/i18n';
import { capital, dot, formatDateTime, isoWeek } from '../lib/format';
import { heroCustomerId, rememberHeroCustomer, useCountUp } from '../lib/motion';
import { isUntracked } from '../lib/queue-groups';
import { useAuth } from '../lib/auth';
import { rowCountText, countsByCustomer, groupFindings, type FindingGroup } from '../lib/finding-groups';
import { customerState, isNew, summarize, type CollectionIssue, type CollectionIssueKind, type CustomerState } from '../lib/overview';
import { useNow } from '../lib/use-now';

const states: CustomerState[] = ['critical', 'warning', 'gap', 'setup', 'ok'];
const issueIcon: Record<CollectionIssueKind, IconName> = {
  failed: 'plug', partial: 'clock', disconnected: 'plug', consent_pending: 'plug', stale: 'clock', devices_stale: 'laptop', no_sources: 'plug',
};

/** The day's work across all customers: what needs a person now, built only from operations the API already has. */
export function DashboardPage() {
  const { t, locale, language } = useI18n();
  const client = useQueryClient();
  const now = useNow();
  const organizations = useOrganizations();
  const summary = useMemo(() => (organizations.data ? summarize(organizations.data, now) : null), [organizations.data, now]);
  const names = useMemo(() => new Map((organizations.data ?? []).map((item) => [item.organization.id, item.organization.name])), [organizations.data]);
  const open = useAllOpenFindings(language);
  const weekly = useWeeklySummary();
  const { isAdmin } = useAuth();
  // A PC that waits for approval expires unseen if only the «Enheter» tab of some customer shows it.
  const pending = usePendingRegistrations(isAdmin);
  const waiting = isAdmin ? (pending.data?.items ?? []) : [];
  const thisWeek = weekly.data?.weeks.at(-1);
  const [walking, setWalking] = useState<Finding | null>(null);
  const [hero, setHero] = useState(heroCustomerId);

  const [expanded, setExpanded] = useState(false);
  // Count and open the same checks as the queue. A ticket on one device must not hide the others.
  const checks = useMemo(() => open.data && groupFindings(open.data, (item) => subjectText(item, t)), [open.data, t]);
  const totals = countsByCustomer(checks);
  const critical = checks?.filter((group) => group.severity === 'critical');
  const warnings = checks?.filter((group) => group.severity === 'warning');
  const newToday = critical?.filter((group) => isNew(group, now)).length ?? 0;
  const untracked = useMemo(() => (checks ?? []).filter((group) => group.severity === 'critical' && isUntracked(group))
    .sort((a, b) => Number(isNew(b, now)) - Number(isNew(a, now))), [checks, now]);
  const walked = useMemo(() => untracked.flatMap((group) => group.findings), [untracked]);
  const affected = (groups: FindingGroup[] | undefined) => {
    if (!groups) return '';
    const count = new Set(groups.map((group) => group.organizationId)).size;
    return t(count === 1 ? 'overview.affectedOne' : 'overview.affectedMany', { count });
  };
  const active = (organizations.data ?? []).filter((item) => item.organization.status === 'active');
  const calm = active.filter((item) => customerState(item, now) === 'ok').length;
  const today = new Date(now);
  const day = new Intl.DateTimeFormat(locale, { weekday: 'long', day: 'numeric', month: 'long' }).format(today);
  // Norwegian weekdays are lower case; the line starts a sentence.
  const dateLine = t('overview.dateLine', { date: capital(day, locale), week: isoWeek(today).week });

  // An item opens the deviation dialog with every PC or account of the check at that customer.
  const groupRow = (group: FindingGroup) => (
    <li key={group.key}>
      <button type="button" className="attention-item" onClick={event => {
        event.currentTarget.focus({ preventScroll: true });
        setWalking(group.findings[0]!);
      }}>
        <CustomerMark name={names.get(group.organizationId) ?? '—'} />
        <span className="attention-body">
          <span className="attention-title">
            <Whole text={group.title} />
            {isNew(group, now) && <span className="badge badge-bad badge-new">{t('overview.new')}</span>}
          </span>
          <span className="attention-meta">
            <Whole text={`${names.get(group.organizationId) ?? '—'}\u00a0· ${scopeText(group, t)}\u00a0· ${t('overview.opened', { time: formatDateTime(group.openedAt, locale) })}`} />
          </span>
        </span>
        <SeverityBadge severity={group.severity} />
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
    const when = (issue.kind === 'failed' || issue.kind === 'partial') && issue.lastCollectionAttemptAt
      ? [t('overview.attempt', { time: formatDateTime(issue.lastCollectionAttemptAt, locale) }),
        issue.lastFullCollectionAt ? t('overview.full', { time: formatDateTime(issue.lastFullCollectionAt, locale) }) : t('overview.noFull'),
        t('overview.unchecked', { count: issue.unchecked ?? 0 })].join(dot)
      : issue.kind === 'no_sources' || devices ? null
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
  const groups: { key: string; label: string; items: ReactNode[] }[] = [
    {
      key: 'critical', label: t('overview.groupCritical'),
      items: untracked.map(groupRow),
    },
    { key: 'registration', label: t('overview.groupRegistration'), items: waiting.map(registrationRow) },
    { key: 'collection', label: t('overview.groupCollection'), items: (summary?.issues ?? []).map(issueRow) },
  ].filter((group) => group.items.length > 0);
  const loading = open.isPending || organizations.isPending || (isAdmin && pending.isPending);
  const failed = open.isError || organizations.isError || (isAdmin && pending.isError);
  const attentionCount = groups.reduce((sum, group) => sum + group.items.length, 0);
  const limit = 4;
  const overflow = attentionCount > limit;
  const shown = groups.map((group, index) => {
    const before = groups.slice(0, index).reduce((sum, previous) => sum + previous.items.length, 0);
    return expanded ? group : { ...group, items: group.items.slice(0, Math.max(0, limit - before)) };
  }).filter((group) => group.items.length);

  return (
    <>
      <div className="page-header overview-header">
        <div className="page-heading">
          <h1 tabIndex={-1}>{t('nav.overview')}</h1>
          <p className="page-sub">{dateLine}</p>
        </div>
        <div className="page-actions">
          <FreshnessLine showLink={false} summary={summary} updatedAt={organizations.dataUpdatedAt} />
          <Link className="button button-secondary" to="/overview/today">{t('care.title')}</Link>
        </div>
      </div>
      <ErrorMessage error={organizations.error} onRetry={() => void organizations.refetch()} />
      {summary && <FreshnessTerrain summary={summary} />}
      <section className="stats" aria-label={t('overview.figures')}>
        <Stat to="/findings?view=critical" tone="bad" icon="critical" label={t('overview.statCritical')} value={critical?.length}
          foot={affected(critical)} detail={critical && t('overview.newToday', { count: newToday })} beacon={newToday > 0} />
        <Stat to="/findings?view=warning" tone="warn" icon="warning" label={t('overview.statWarning')} value={warnings?.length}
          foot={affected(warnings)} />
        <Stat to={thisWeek ? `/findings?verifiedWeek=${thisWeek.week}` : undefined} tone="good" icon="ok" label={t('overview.statVerified')}
          value={thisWeek?.verified} foot={t('overview.thisWeek')} trend={weekly.data?.weeks}
          detail={thisWeek ? t('overview.verifiedFoot', { count: thisWeek.closedOther }) : ''} />
      </section>
      <div className="overview-grid">
        <section className="card attention" aria-labelledby="attention-heading">
          <header className="card-header">
            <h2 id="attention-heading">{t('overview.attention')}</h2>
            {overflow ? (
              <button type="button" className="link-button attention-toggle" aria-expanded={expanded}
                aria-controls="attention-groups" onClick={() => setExpanded(!expanded)}>
                {expanded ? t('overview.collapse') : t('overview.expand', { count: attentionCount })}<Icon name="chevron" />
              </button>
            ) : <Link className="inline-link attention-queue" to="/findings">{t('overview.showAll')} <Icon name="arrow" /></Link>}
          </header>
          {loading && <Loading />}
          <ErrorMessage error={open.error} onRetry={() => void open.refetch()} />
          {isAdmin && pending.isError && (
            <div className="attention-group"><h3>{t('overview.groupRegistration')}</h3><ErrorMessage error={pending.error} onRetry={() => void pending.refetch()} /></div>
          )}
          {!loading && !failed && !attentionCount && (
            <div className="empty empty-cairn"><Icon name="cairn" /><p>{t('overview.nothing')}</p></div>
          )}
          <div id="attention-groups">
            {shown.map((group) => (
              <div key={group.key} className="attention-group">
                <h3>{group.label}</h3>
                <ul className="attention-list">{group.items}</ul>
              </div>
            ))}
          </div>
        </section>
        <div className="overview-trend">
          <ErrorMessage error={weekly.error} onRetry={() => void weekly.refetch()} />
          {weekly.isPending && <Loading />}
          {weekly.data && <WeeklyChart weeks={weekly.data.weeks} />}
        </div>
      </div>
      {(organizations.isPending || organizations.data) && <section className="card customer-field" aria-labelledby="field-heading">
        <header className="card-header">
          <h2 id="field-heading">{t('nav.organizations')}</h2>
          {active.length > 0 && <Link className="inline-link" to="/organizations">{t('overview.allCustomers', { count: active.length })}</Link>}
        </header>
        {organizations.isPending && <Loading />}
        {organizations.data && !active.length && <Empty>{t(organizations.data.length ? 'orgs.noActive' : 'orgs.empty')}</Empty>}
        {/* The customers that need a look, by name and the most urgent first (a square of colour alone did not say whose it
            was); those without open issues and with fresh data are one line, so forty customers do not make a long column. */}
        {active.some((item) => customerState(item, now) !== 'ok') && <div className="tiles">
          {active.filter((item) => customerState(item, now) !== 'ok').sort((a, b) => states.indexOf(customerState(a, now)) - states.indexOf(customerState(b, now))
            || b.openCritical - a.openCritical || b.openWarning - a.openWarning
            || a.organization.name.localeCompare(b.organization.name, locale)).map((item) => {
            const state = customerState(item, now);
            const count = totals?.get(item.organization.id);
            const rows = count?.rows ?? item.openCritical + item.openWarning;
            const open = rows ? [count && t('orgs.counts', { critical: count.critical, warning: count.warning }),
              rowCountText(t, rows)].filter(Boolean).join(dot) : '';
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
        </div>}
        {calm > 0 && (
          <p className="tiles-ok">
            <span className="swatch tile-ok" aria-hidden="true" />
            <Link className="inline-link" to="/organizations">{t(`overview.calmCustomers.${calm === 1 ? 'one' : 'other'}`, { count: calm })}</Link>
          </p>
        )}
        {summary && states.some((state) => summary.byState[state] > 0) && (
          <ul className="legend">
            {states.filter((state) => summary.byState[state] > 0).map((state) => (
              <li key={state}><span className={`swatch tile-${state}`} aria-hidden="true" />{t(`overview.state.${state}`)} {summary.byState[state]}</li>
            ))}
          </ul>
        )}
      </section>}
      <PageIntro page="overview" title={t('intro.overview.title')} lines={[
        <Rich key="1" text={t('intro.overview.1')} parts={{ verified: <Term word="verifisert" inline />, fresh: <Term word="fersk" inline /> }} />,
        t('intro.overview.2'),
        <Rich key="3" text={t('intro.overview.3')} parts={{ help: <Link className="inline-link" to="/help">{t('nav.help')}</Link> }} />,
      ]} />
      {walking && (
        <FindingGroupWalk expand={false} findings={walked} start={walking} organizationNames={names}
          onClose={() => {
            setWalking(null);
            void client.invalidateQueries({ queryKey: ['findings'] });
            void client.invalidateQueries({ queryKey: ['organizations'] });
          }} />
      )}
    </>
  );
}

function Stat({ to, tone, icon, label, value, foot, detail, trend, beacon = false }: {
  to?: string;
  tone: 'bad' | 'warn' | 'good';
  icon: IconName;
  label: string;
  value: number | undefined;
  foot: string;
  detail?: string;
  trend?: FindingWeek[];
  beacon?: boolean;
}) {
  const shown = useCountUp(value ?? 0);
  const spoken = `${label}: ${value ?? '—'}. ${detail || foot}${detail && foot ? `. ${foot}` : ''}`;
  const contents = (
    <>
      <span className="stat-top"><span className="stat-icon"><Icon name={icon} /></span>{label}</span>
      <span className="stat-bottom">
        <span className="stat-value">{value === undefined ? '—' : shown}</span>
        <span className="stat-foot">{value !== undefined && foot}</span>
        {trend && trend.length > 1 && <VerifiedTrend weeks={trend} />}
      </span>
      {beacon && <span className="beacon" aria-hidden="true" />}
    </>
  );
  return to ? <Link to={to} className={`stat stat-${tone}`} title={detail} aria-label={spoken}>{contents}</Link>
    : <div className={`stat stat-${tone}`}>{contents}</div>;
}
