import { useLayoutEffect, useRef } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { post } from '../api/client';
import { org, usePeriodReports } from '../api/hooks';
import type { OrganizationWeekReports, Report } from '../api/types';
import logoUrl from '../assets/vardahei-logo.png';
import { CustomerMark } from '../components/CustomerMark';
import { Segments } from '../components/Segments';
import { Rich, Term } from '../components/Hint';
import { Icon, type IconName } from '../components/Icon';
import { PageIntro } from '../components/PageIntro';
import { ReportDownload } from '../components/ReportDownload';
import { useToast } from '../components/Toasts';
import { Button, Empty, ErrorMessage, Loading, Notice, useProblemText } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { formatPercent } from '../lib/format';
import { monthName, monthOf, parseMonthKey, shiftMonth } from '../lib/months';
import { useMatches } from '../lib/use-narrow';
import { useNow } from '../lib/use-now';
import { parseWeekKey, primaryReport, shiftWeek, unknownPoints, weekOf, weekRange, weekReportStatus, type WeekReportStatus } from '../lib/weekly';

const statusOrder: WeekReportStatus[] = ['ready', 'reserved', 'queued', 'failed', 'missing', 'notYet'];
const statusLook: Record<WeekReportStatus, { tone: string; icon: IconName }> = {
  ready: { tone: 'good', icon: 'ok' },
  reserved: { tone: 'neutral', icon: 'unknown' },
  queued: { tone: 'info', icon: 'clock' },
  failed: { tone: 'bad', icon: 'warning' },
  missing: { tone: 'neutral', icon: 'report' },
  notYet: { tone: 'neutral', icon: 'clock' },
};

/** The state of a customer's report in words with its mark, never colour alone. */
function StatusBadge({ status }: { status: WeekReportStatus }) {
  const { t } = useI18n();
  const look = statusLook[status];
  return <span className={`badge badge-${look.tone} badge-icon`}><Icon name={look.icon} />{t(`weekly.state.${status}`)}</span>;
}

/** A week or a month of «Rapporter»: its key in the address, what it is called and how to step through them. */
interface Period {
  kind: 'week' | 'month';
  key: string;
  current: string;
  shift: (key: string, delta: number) => string;
  /** «Uke 48 · 23.–29. november 2026» or «November 2026». */
  title: string;
  /** The label between the arrows: «Uke 48» or «nov. 2026». */
  label: string;
  /** «Ukerapport · uke 48» or «Månedsrapport · november 2026». */
  kicker: string;
}

function usePeriod(): Period {
  const { t, locale } = useI18n();
  const now = useNow();
  const [params] = useSearchParams();
  if (params.has('month')) {
    const current = monthOf(new Date(now));
    const asked = params.get('month');
    const key = asked && parseMonthKey(asked) && asked <= current ? asked : shiftMonth(current, -1);
    const name = monthName(key, locale);
    return { kind: 'month', key, current, shift: shiftMonth, title: name.charAt(0).toLocaleUpperCase(locale) + name.slice(1),
      label: monthName(key, locale, 'short'), kicker: t('monthly.preview', { month: name }) };
  }
  const current = weekOf(new Date(now));
  const asked = params.get('week');
  const key = asked && parseWeekKey(asked) && asked <= current ? asked : shiftWeek(current, -1);
  const number = parseWeekKey(key)!.week;
  return { kind: 'week', key, current, shift: shiftWeek, title: t('weekly.weekTitle', { week: number, range: weekRange(key, locale) }),
    label: t('chart.week', { week: number }), kicker: t('weekly.preview', { week: number }) };
}

/**
 * «Rapporter»: the reports of one week or one month for every active customer on one page (listReportsAcrossOrganizations).
 * The period is in the address (?week=2026-W42 or ?month=2026-11); the default is the last finished week.
 */
export function WeeklyReportsPage() {
  const { t } = useI18n();
  const { staff } = useAuth();
  const now = useNow();
  const navigate = useNavigate();
  const period = usePeriod();
  const { kind, key: week, current } = period;
  // Texts that differ between a week and a month live under weekly.* and monthly.*.
  const words = kind === 'month' ? 'monthly' : 'weekly';
  const rows = usePeriodReports(kind, week);
  const [params] = useSearchParams();
  const chosen = params.get('customer');
  const location = useLocation();
  const state = location.state as { reportFilter?: WeekReportStatus | 'attention' | ''; reportSearch?: string; previous?: Partial<Record<Period['kind'], string>> } | null;
  const search = state?.reportSearch ?? '';
  const previous = { ...state?.previous, [kind]: week };
  const filter = state?.reportFilter ?? '';
  const historyState = { reportSearch: search, previous, reportFilter: filter };
  const selectFilter = (reportFilter: typeof filter) => void navigate({ search: location.search }, {
    replace: true, state: { ...historyState, reportFilter: reportFilter === filter ? '' : reportFilter },
  });
  const narrow = useMatches('(max-width: 1179px)');
  const query = search.trim().toLocaleLowerCase();
  const matches = (rows.data ?? []).filter((row) => row.organization.name.toLocaleLowerCase().includes(query));
  const attention = matches.filter(row => ['reserved', 'failed', 'missing'].includes(weekReportStatus(row)));
  const items = !filter ? matches : filter === 'attention' ? attention : matches.filter(row => weekReportStatus(row) === filter);
  const selected = items.find((row) => row.organization.id === chosen) ?? items[0];
  const target = useRef<HTMLButtonElement | null>(null);
  useLayoutEffect(() => {
    const button = target.current;
    if (!narrow || !button) return;
    target.current = null;
    button.focus({ preventScroll: true });
    button.scrollIntoView?.({ block: 'start' });
  }, [narrow, location.key]);
  const address = (type: Period['kind'], value: string, customer = chosen) => {
    const next = new URLSearchParams({ [type]: value });
    if (customer) next.set('customer', customer);
    return '?' + next.toString();
  };
  const counts = statusOrder.map((status) => ({ status, count: matches.filter((row) => weekReportStatus(row) === status).length }))
    .filter((part) => part.count > 0);
  const automation = staff.reportAutomation;
  const next = period.shift(week, 1);
  const choose = (to: 'week' | 'month') => {
    if (to === kind) return;
    const last = to === 'month' ? shiftMonth(monthOf(new Date(now)), -1) : shiftWeek(weekOf(new Date(now)), -1);
    void navigate(address(to, previous[to] ?? last), { state: historyState });
  };

  return (
    <>
      <div className="page-header daily-header">
        <div className="page-heading">
          <h1 tabIndex={-1}>{t('nav.reports')}</h1>
          <p className="page-sub">{period.title}</p>
        </div>
        <div className="rep-period">
          <Segments aria-label={t('reports.periodKind')}>
            <button type="button" className="segment" aria-pressed={kind === 'week'} onClick={() => choose('week')}>{t('reports.week')}</button>
            <button type="button" className="segment" aria-pressed={kind === 'month'} onClick={() => choose('month')}>{t('reports.month')}</button>
          </Segments>
          <nav className="week-nav" aria-label={t(kind === 'month' ? 'reports.month' : 'reports.week')}>
            <Link className="icon-button" state={historyState} to={address(kind, period.shift(week, -1))} aria-label={t(`${words}.previous`)}>
              <Icon name="chevron" className="icon-flip" />
            </Link>
            <span className="week-nav-label">{period.label}</span>
            {next <= current
              ? <Link className="icon-button" state={historyState} to={address(kind, next)} aria-label={t(`${words}.next`)}><Icon name="chevron" /></Link>
              : <span className="icon-button icon-button-off" aria-hidden="true"><Icon name="chevron" /></span>}
          </nav>
        </div>
      </div>
      <details className="report-info" open={!narrow}>
        <summary>{t('common.details')}</summary>
      <p className="muted page-lead">{t(`${words}.lead`)}</p>
      <PageIntro compact page="reports" title={t('intro.reports.title')} lines={[
        <Rich key="1" text={t('intro.reports.1')} parts={{ unknown: <Term word="ukjent" inline /> }} />,
        t('intro.reports.2'),
        t('intro.reports.3'),
        t('intro.reports.4'),
      ]} />
      {automation && <Notice>{t(!automation.scheduledReportsEnabled ? 'reports.automationManual' : kind === 'month' ? 'monthly.automationScheduled' : 'reports.automationScheduled')}</Notice>}
      </details>
      {automation && !automation.processingEnabled && <Notice>{t('reports.processingPaused')}</Notice>}
      {week === current && <Notice>{t(`${words}.current`)}</Notice>}
      <ErrorMessage error={rows.error} onRetry={() => void rows.refetch()} />
      <div className="rep-grid">
        <section className="card rep-list" aria-labelledby="rep-list-heading">
          <header className="card-header">
            <h2 id="rep-list-heading">{t('nav.organizations')}</h2>
          </header>
          <div className="report-filters" role="group" aria-label={t('ux.filters')}>
            <button type="button" aria-pressed={!filter} onClick={() => selectFilter('')}>{t('common.all')} · {matches.length}</button>
            <button type="button" aria-pressed={filter === 'attention'} onClick={() => selectFilter('attention')}>{t('ux.attention')} · {attention.length}</button>
            {counts.map(part => <button type="button" key={part.status} aria-pressed={filter === part.status}
              onClick={() => selectFilter(part.status)}>{t(`weekly.state.${part.status}`)} · {part.count}</button>)}
          </div>
          <label className="search-field report-search">
            <Icon name="search" />
            <span className="visually-hidden">{t('orgs.search')}</span>
            <input type="search" placeholder={t('orgs.search')} value={search} onChange={(event) => void navigate({ search: location.search }, { replace: true, state: { ...historyState, reportSearch: event.target.value } })} />
          </label>
          {rows.isPending && <Loading />}
          {rows.data && items.length === 0 && <Empty>{t(filter || search.trim() ? 'orgs.noMatch' : 'weekly.empty')}</Empty>}
          {items.length > 0 && (
            <ul className="rep-rows">
              {items.map((row) => (
                <li key={row.organization.id} className={narrow && row === selected ? 'rep-open' : undefined}>
                  <button type="button" className="rep-row" aria-pressed={row === selected} onClick={event => { target.current = event.currentTarget; void navigate(address(kind, week, row.organization.id), { replace: true, state: historyState }); }}>
                    <CustomerMark name={row.organization.name} />
                    <span className="rep-name">{row.organization.name}</span>
                    <StatusBadge status={weekReportStatus(row)} />
                    <Icon name="chevron" className="rep-chevron" />
                  </button>
                  {narrow && row === selected && <ReportPreview row={row} period={period} now={now} />}
                </li>
              ))}
            </ul>
          )}
        </section>
        {selected && !narrow && <ReportPreview row={selected} period={period} now={now} />}
      </div>
    </>
  );
}

function ReportPreview({ row, period, now }: {
  row: OrganizationWeekReports;
  period: Period;
  now: number;
}) {
  const week = period.key;
  const reportKind = period.kind === 'month' ? 'monthly' : 'weekly';
  const words = reportKind;
  const { t, locale } = useI18n();
  const { canWork, staff } = useAuth();
  const client = useQueryClient();
  const toast = useToast();
  const problem = useProblemText();
  const report: Report | null = primaryReport(row);
  const status = weekReportStatus(row);
  const summary = report?.state === 'ready' ? report.summary : null;
  const finished = Date.parse(row.periodEnd) <= now;
  const processing = staff.reportAutomation?.processingEnabled !== false;
  const id = row.organization.id;
  const create = useMutation({
    mutationFn: () => post<Report>(`${org(id)}/reports`, { kind: reportKind, periodStart: row.periodStart, periodEnd: row.periodEnd, format: 'html' }),
    onSuccess: async () => {
      toast({ tone: 'good', text: t('weekly.queuedToast', { name: row.organization.name }) });
      await client.invalidateQueries({ queryKey: [`${period.kind}-reports`, week] });
      await client.invalidateQueries({ queryKey: ['reports', id] });
    },
    onError: (error) => toast({ tone: 'warn', text: problem(error) }),
  });
  const percent = (value: number | null) => formatPercent(value, locale, t('common.noData'));
  const builder = `/organizations/${encodeURIComponent(id)}/reports/new?kind=${reportKind}&period=${encodeURIComponent(week)}`;
  const canRebuild = canWork && processing && row.organization.status === 'active' && report?.state === 'ready' && report.language === row.organization.reportLanguage;
  const canChoose = canWork && processing && finished && status === 'missing' && row.organization.status === 'active';
  return (
    <section className="card rep-preview" aria-labelledby="rep-preview-heading">
      <div key={`${id}:${week}`} className="paper">
        <img className="paper-logo" src={logoUrl} alt="Vardahei IT" width={96} height={22} />
        <div>
          <p className="paper-kicker">{period.kicker}</p>
          <h2 id="rep-preview-heading" className="paper-title">{row.organization.name}</h2>
        </div>
        {summary && (
          <>
            <dl className="paper-kpis">
              <div><dt>{t('weekly.kpiCritical')}</dt><dd>{summary.openCritical}</dd></div>
              <div><dt><Term word="verifisert">{t('weekly.kpiVerified')}</Term></dt><dd>{summary.verified}</dd></div>
              <div><dt><Term word="dekning">{t('weekly.kpiCoverage')}</Term></dt><dd>{summary.requiredPairs
                ? t('weekly.kpiCoverageCount', { fresh: summary.freshPairs ?? 0, required: summary.requiredPairs })
                : percent(summary.coverageAt)}</dd></div>
            </dl>
            <dl className="paper-facts">
              <div><dt>{t('weekly.kpiOpened')}</dt><dd>{summary.opened}</dd></div>
              <div><dt>{t('weekly.kpiWarning')}</dt><dd>{summary.openWarning}</dd></div>
            </dl>
          </>
        )}
        {status === 'reserved' && summary && (
          <div className="paper-note">
            <Icon name="unknown" />
            <p>
              {t('weekly.reserved')}{' '}
              {[unknownPoints(summary) > 0 ? t(unknownPoints(summary) === 1 ? 'weekly.unavailableOne' : 'weekly.unavailable', { count: unknownPoints(summary) }) : null,
                summary.lastRunState === 'partial' || summary.lastRunState === 'failed'
                  ? t('weekly.lastRun', { state: t(`runState.${summary.lastRunState}`).toLowerCase() }) : null]
                .filter(Boolean).join(' · ')}
            </p>
          </div>
        )}
        {report?.state === 'ready' && !report.summary && <p className="paper-muted">{t('weekly.noSummary')}</p>}
        {status === 'missing' && <p className="paper-muted">{t(`${words}.missingText`)}</p>}
        {status === 'notYet' && <p className="paper-muted">{t(`${words}.notYetText`)}</p>}
        {status === 'queued' && <p className="paper-muted">{t('weekly.queuedText')}</p>}
        {status === 'failed' && report?.failureCode && (
          <p className="paper-muted">{t('weekly.failedText', { reason: t(`reportFailure.${report.failureCode}`) })}</p>
        )}
      </div>
      <div className="rep-actions">
        <span className="muted small">{report ? t('weekly.languageLine', { language: t(`language.${report.language}`) }) : ''}</span>
        <div className="rep-action-buttons">
          {report?.state === 'ready' && (
            <>
              <Link className="button button-primary" to={`/organizations/${encodeURIComponent(id)}/reports/${encodeURIComponent(report.id)}`}
                aria-label={t('view.openLabel', { report: t(report.kind === 'monthly' ? 'reports.monthly' : 'reports.weekly'), customer: row.organization.name })}>
                {t('view.open')}
              </Link>
              <ReportDownload variant="secondary" href={`${org(id)}/reports/${report.id}/download`} />
            </>
          )}
          {canRebuild && <Link className="button button-secondary" to={`${builder}&replaces=${encodeURIComponent(report.id)}`}>{t('reports.newVersion')}</Link>}
          {canChoose && <Link className="button button-secondary" to={builder}>{t('weekly.chooseContent')}</Link>}
          {canWork && finished && (status === 'missing' || status === 'failed') && row.organization.status === 'active' && (
            <Button variant="primary" busy={create.isPending} disabled={!processing} onClick={() => create.mutate()}>
              {t(status === 'failed' ? 'weekly.retry' : 'reports.create')}
            </Button>
          )}
        </div>
      </div>
    </section>
  );
}
