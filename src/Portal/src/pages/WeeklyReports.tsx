import { useLayoutEffect, useRef } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { post } from '../api/client';
import { org, usePeriodReports } from '../api/hooks';
import type { OrganizationWeekReports, Report } from '../api/types';
import logoUrl from '../assets/vardahei-logo.png';
import { CustomerMark } from '../components/CustomerMark';
import { ReportCategories, ReportFilters, ReportStatusBadge } from '../components/ReportCategories';
import { matchesReportStatus, reportOrigin, statusFrom, type PortfolioState, type ReportCategory } from '../lib/report-categories';
import { ReportRevisions } from './ReportRevisions';
import { Icon } from '../components/Icon';
import { ReportDownload } from '../components/ReportDownload';
import { useToast } from '../components/Toasts';
import { Button, Empty, ErrorMessage, Loading, Notice, useProblemText } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { ReportFigures } from '../components/ReportFigures';
import { monthName, monthOf, parseMonthKey, shiftMonth } from '../lib/months';
import { useMatches } from '../lib/use-narrow';
import { useNow } from '../lib/use-now';
import { capital, dot, unbroken } from '../lib/format';
import { parseWeekKey, primaryReport, shiftWeek, weekOf, weekRange, weekReportStatus } from '../lib/weekly';

/** A week or a month of «Rapporter»: its key in the address, what it is called and how to step through them. */
interface Period {
  kind: 'week' | 'month';
  key: string;
  current: string;
  shift: (key: string, delta: number) => string;
  /** «Uke 48 · 23.–29. november 2026» or «November 2026». */
  title: string;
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
    return { kind: 'month', key, current, shift: shiftMonth, title: capital(name, locale),
      kicker: t('monthly.preview', { month: name }) };
  }
  const current = weekOf(new Date(now));
  const asked = params.get('week');
  const key = asked && parseWeekKey(asked) && asked <= current ? asked : shiftWeek(current, -1);
  const number = parseWeekKey(key)!.week;
  return { kind: 'week', key, current, shift: shiftWeek, title: t('weekly.weekTitle', { week: number, range: weekRange(key, locale) }),
    kicker: t('weekly.preview', { week: number, range: unbroken(weekRange(key, locale)) }) };
}

/**
 * «Rapporter»: the reports of one week or one month for every active customer on one page (listReportsAcrossOrganizations).
 * The period is in the address (?week=2026-W42 or ?month=2026-11); the default is the last finished week.
 */
export function WeeklyReportsPage() {
  const period = usePeriod();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const location = useLocation();
  const now = useNow();
  const revision = params.get('kind') === 'revision';
  const state = location.state as PortfolioState | null;
  const historyState: PortfolioState = {
    reportSearch: state?.reportSearch ?? '',
    previous: revision ? state?.previous : { ...state?.previous, [period.kind]: period.key },
  };
  const choose = (category: ReportCategory) => {
    const next = new URLSearchParams();
    if (category === 'revision') next.set('kind', 'revision');
    else {
      const month = category === 'monthly';
      const kind = month ? 'month' : 'week';
      const last = month ? shiftMonth(monthOf(new Date(now)), -1) : shiftWeek(weekOf(new Date(now)), -1);
      next.set(kind, historyState.previous?.[kind] ?? last);
      const filter = statusFrom(params);
      if (!revision && filter) next.set('status', filter);
    }
    const id = params.get('customer');
    if (id) next.set('customer', id);
    void navigate({ search: next.toString() }, { state: historyState });
  };
  return revision ? <ReportRevisions onChoose={choose} />
    : <PeriodicReports period={period} historyState={historyState} choose={choose} now={now} />;
}

function PeriodicReports({ period, historyState, choose, now }: {
  period: Period; historyState: PortfolioState; choose: (category: ReportCategory) => void; now: number;
}) {
  const { t, locale } = useI18n();
  const { staff } = useAuth();
  const navigate = useNavigate();
  const { kind, key: week, current } = period;
  const words = kind === 'month' ? 'monthly' : 'weekly';
  const rows = usePeriodReports(kind, week);
  const [params] = useSearchParams();
  const chosen = params.get('customer');
  const location = useLocation();
  const search = historyState.reportSearch ?? '';
  const filter = statusFrom(params);
  const narrow = useMatches('(max-width: 1179px)');
  const query = search.trim().toLocaleLowerCase();
  const matches = (rows.data ?? []).filter((row) => row.organization.name.toLocaleLowerCase().includes(query));
  const items = matches.filter(row => matchesReportStatus(weekReportStatus(row, now), filter));
  const selected = items.find((row) => row.organization.id === chosen) ?? items[0];
  const target = useRef<HTMLButtonElement | null>(null);
  useLayoutEffect(() => {
    const button = target.current;
    if (!narrow || !button) return;
    target.current = null;
    button.focus({ preventScroll: true });
    button.scrollIntoView?.({ block: 'start' });
  }, [narrow, location.key]);
  const address = (type: Period['kind'], value: string, customer = chosen, status = filter) => {
    const next = new URLSearchParams({ [type]: value });
    if (customer) next.set('customer', customer);
    if (status) next.set('status', status);
    return '?' + next.toString();
  };
  const automation = staff.reportAutomation;
  const next = period.shift(week, 1);
  const keys = Array.from({ length: kind === 'month' ? 13 : 54 }, (_, i) => period.shift(current, -i));
  if (!keys.includes(week)) keys.push(week);
  const origin = selected && reportOrigin(selected.organization.id, address(kind, week, selected.organization.id), historyState);

  return (
    <>
      <div className="page-header daily-header report-header">
        <div className="page-heading">
          <h1 tabIndex={-1}>{t('nav.reports')}</h1>
          <p className="page-sub">{period.title}</p>
        </div>
        <div className="rep-period">
          <nav className="week-nav" aria-label={t(kind === 'month' ? 'reports.month' : 'reports.week')}>
            <Link className="icon-button" state={historyState} to={address(kind, period.shift(week, -1))} aria-label={t(`${words}.previous`)}>
              <Icon name="chevron" className="icon-flip" />
            </Link>
            <select className="report-period-picker" aria-label={t('reportNav.jump')} value={week}
              onChange={event => void navigate(address(kind, event.target.value), { state: historyState })}>
              {keys.map(key => {
                const iso = parseWeekKey(key);
                return <option key={key} value={key}>
                  {iso ? t('reports.weekLabel', { year: iso.year, week: iso.week }) : capital(monthName(key, locale), locale)}
                </option>;
              })}
            </select>
            {next <= current
              ? <Link className="icon-button" state={historyState} to={address(kind, next)} aria-label={t(`${words}.next`)}><Icon name="chevron" /></Link>
              : <span className="icon-button icon-button-off" aria-hidden="true"><Icon name="chevron" /></span>}
          </nav>
        </div>
      </div>
      <ReportCategories active={words} onChoose={choose} />
      <details className="report-info report-guide">
        <summary>{t('reportNav.guide')}</summary>
        <p>{t(words + '.lead')}</p>
        <p>{t('intro.reports.1')}</p>
        <p>{t('intro.reports.4')}</p>
        <p>{t(!automation ? 'reports.automationUnknown' : !automation.scheduledReportsEnabled ? 'reports.automationManual'
          : kind === 'month' ? 'monthly.automationScheduled' : 'reports.automationScheduled')}</p>
      </details>
      {automation && !automation.processingEnabled && <Notice>{t('reports.processingPaused')}</Notice>}
      {week === current && <Notice>{t(`${words}.current`)}</Notice>}
      <ErrorMessage error={rows.error} onRetry={() => void rows.refetch()} />
      {(rows.isPending || rows.data) && <div className="rep-grid">
        <section className="card rep-list" aria-labelledby="rep-list-heading">
          <header className="card-header">
            <h2 id="rep-list-heading">{t('nav.organizations')}</h2>
          </header>
          {rows.data?.length !== 0 && <>
            <ReportFilters statuses={rows.data && matches.map(row => weekReportStatus(row, now))} filter={filter}
              onChange={value => void navigate(address(kind, week, chosen, value), { replace: true, state: historyState })} />
            <label className="search-field report-search">
              <Icon name="search" />
              <span className="visually-hidden">{t('orgs.search')}</span>
              <input type="search" placeholder={t('orgs.search')} value={search} onChange={(event) => void navigate({ search: location.search }, { replace: true, state: { ...historyState, reportSearch: event.target.value } })} />
            </label>
          </>}
          {rows.isPending && <Loading />}
          {rows.data && items.length === 0 && <Empty>{t(rows.data.length ? 'orgs.noMatch' : 'weekly.empty')}
            {rows.data.length > 0 && <Button variant="link" onClick={() => void navigate(address(kind, week, chosen, ''), {
              replace: true, state: { ...historyState, reportSearch: '' },
            })}>{t('reportNav.reset')}</Button>}
          </Empty>}
          {items.length > 0 && (
            <ul className="rep-rows">
              {items.map((row) => (
                <li key={row.organization.id} className={narrow && row === selected ? 'rep-open' : undefined}>
                  <button type="button" className="rep-row" aria-pressed={row === selected} onClick={event => { target.current = event.currentTarget; void navigate(address(kind, week, row.organization.id), { replace: true, state: historyState }); }}>
                    <CustomerMark name={row.organization.name} />
                    <span className="rep-name">{row.organization.name}</span>
                    <ReportStatusBadge status={weekReportStatus(row, now)} />
                    <Icon name="chevron" className="rep-chevron" />
                  </button>
                  {narrow && row === selected && <ReportPreview row={row} period={period} now={now} origin={origin} />}
                </li>
              ))}
            </ul>
          )}
        </section>
        {selected && !narrow && <ReportPreview row={selected} period={period} now={now} origin={origin} />}
      </div>}
    </>
  );
}

function ReportPreview({ row, period, now, origin }: {
  origin: ReturnType<typeof reportOrigin> | undefined;
  row: OrganizationWeekReports;
  period: Period;
  now: number;
}) {
  const week = period.key;
  const reportKind = period.kind === 'month' ? 'monthly' : 'weekly';
  const words = reportKind;
  const { t } = useI18n();
  const { canWork, staff } = useAuth();
  const client = useQueryClient();
  const toast = useToast();
  const problem = useProblemText();
  const report: Report | null = primaryReport(row);
  const status = weekReportStatus(row, now);
  const summary = report?.state === 'ready' ? report.summary : null;
  const finished = Date.parse(row.periodEnd) <= now;
  const processing = staff.reportAutomation?.processingEnabled === true;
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
  const builder = `/organizations/${encodeURIComponent(id)}/reports/new?kind=${reportKind}&period=${encodeURIComponent(week)}`;
  const canRebuild = canWork && processing && row.organization.status === 'active' && report?.state === 'ready' && report.language === row.organization.reportLanguage;
  const canChoose = canWork && processing && finished && status === 'missing' && row.organization.status === 'active';
  const actions = (
    <div className="rep-actions">
      <span className="muted small">{report && [t(`language.${report.language}`), report.version && t('reports.versionValue', { version: report.version })].filter(Boolean).join(dot)}</span>
      <div className="rep-action-buttons">
        {report?.state === 'ready' && (
          <>
            <Link state={origin} className="button button-primary" to={`/organizations/${encodeURIComponent(id)}/reports/${encodeURIComponent(report.id)}`}
              aria-label={t('view.openLabel', { report: t(report.kind === 'monthly' ? 'reports.monthly' : 'reports.weekly'), customer: row.organization.name })}>
              {t('view.open')}
            </Link>
            <ReportDownload variant="secondary" href={`${org(id)}/reports/${report.id}/download`} />
          </>
        )}
        {canRebuild && <Link state={origin} className="button button-secondary" to={`${builder}&replaces=${encodeURIComponent(report.id)}`}>{t('reports.newVersion')}</Link>}
        {canChoose && <Link state={origin} className="button button-secondary" to={builder}>{t('weekly.chooseContent')}</Link>}
        {canWork && finished && (status === 'missing' || status === 'failed') && row.organization.status === 'active' && (
          <Button variant="primary" busy={create.isPending} disabled={!processing} onClick={() => create.mutate()}>
            {t(status === 'failed' ? 'weekly.retry' : 'reports.create')}
          </Button>
        )}
      </div>
    </div>
  );
  return (
    <section className="card rep-preview" aria-labelledby="rep-preview-heading">
      {report?.state === 'ready' && actions}
      <div key={`${id}:${week}`} className="paper">
        <img className="paper-logo" src={logoUrl} alt="Vardahei IT" width={96} height={22} />
        <div>
          <p className="paper-kicker">{period.kicker}</p>
          <h2 id="rep-preview-heading" className="paper-title">{row.organization.name}</h2>
        </div>
        {summary && <ReportFigures summary={summary} monthly={reportKind === 'monthly'} />}
        {report?.state === 'ready' && !report.summary && <p className="paper-muted">{t('weekly.noSummary')}</p>}
        {status === 'ongoing' && <p className="paper-muted">{t(words + '.current')}</p>}
        {status === 'missing' && <p className="paper-muted">{t(`${words}.missingText`)}</p>}
        {status === 'notYet' && <p className="paper-muted">{t(`${words}.notYetText`)}</p>}
        {status === 'queued' && <p className="paper-muted">{t('weekly.queuedText')}</p>}
        {status === 'failed' && report?.failureCode && (
          <p className="paper-muted">{t('weekly.failedText', { reason: t(`reportFailure.${report.failureCode}`) })}</p>
        )}
      </div>
      {report?.state !== 'ready' && actions}
      <Link className="inline-link report-crosslink" to={'/organizations/' + encodeURIComponent(id) + '/reports?' + period.kind + '=' + week}>
        {t('reportNav.atCustomer', { name: row.organization.name })}<Icon name="chevron" />
      </Link>
    </section>
  );
}
