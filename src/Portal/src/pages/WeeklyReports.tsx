import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { post } from '../api/client';
import { org, useWeekReports } from '../api/hooks';
import type { OrganizationWeekReports, Report } from '../api/types';
import logoUrl from '../assets/vardahei-logo.png';
import { Rich, Term } from '../components/Hint';
import { Icon, type IconName } from '../components/Icon';
import { PageIntro } from '../components/PageIntro';
import { ReportDownload } from '../components/ReportDownload';
import { useToast } from '../components/Toasts';
import { Button, Empty, ErrorMessage, Loading, Notice, useProblemText } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { formatPercent } from '../lib/format';
import { useNarrow } from '../lib/use-narrow';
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

/**
 * «Ukerapporter»: the reports of one week for every active customer on one page (listReportsAcrossOrganizations). The
 * week is in the address (?week=2026-W42); the default is the last finished week.
 */
export function WeeklyReportsPage() {
  const { t, locale } = useI18n();
  const { staff } = useAuth();
  const now = useNow();
  const [params] = useSearchParams();
  const current = weekOf(new Date(now));
  const asked = params.get('week');
  const week = asked && parseWeekKey(asked) && asked <= current ? asked : shiftWeek(current, -1);
  const number = parseWeekKey(week)!.week;
  const rows = useWeekReports(week);
  const [chosen, setChosen] = useState<string | null>(null);
  const narrow = useNarrow();
  const items = rows.data ?? [];
  const selected = items.find((row) => row.organization.id === chosen) ?? items[0];
  const counts = statusOrder.map((status) => ({ status, count: items.filter((row) => weekReportStatus(row) === status).length }))
    .filter((part) => part.count > 0);
  const automation = staff.reportAutomation;
  const next = shiftWeek(week, 1);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 tabIndex={-1}>{t('nav.reports')}</h1>
          <p className="page-sub">{t('weekly.weekTitle', { week: number, range: weekRange(week, locale) })}</p>
        </div>
        <nav className="week-nav" aria-label={t('reports.week')}>
          <Link className="icon-button" to={`?week=${shiftWeek(week, -1)}`} aria-label={t('weekly.previous')}>
            <Icon name="chevron" className="icon-flip" />
          </Link>
          <span className="week-nav-label">{t('chart.week', { week: number })}</span>
          {next <= current
            ? <Link className="icon-button" to={`?week=${next}`} aria-label={t('weekly.next')}><Icon name="chevron" /></Link>
            : <span className="icon-button icon-button-off" aria-hidden="true"><Icon name="chevron" /></span>}
        </nav>
      </div>
      <p className="muted page-lead">{t('weekly.lead')}</p>
      <PageIntro page="reports" title={t('intro.reports.title')} lines={[
        <Rich key="1" text={t('intro.reports.1')} parts={{ unknown: <Term word="ukjent" inline /> }} />,
        t('intro.reports.2'),
        t('intro.reports.3'),
        t('intro.reports.4'),
      ]} />
      {automation && <Notice>{t(automation.scheduledReportsEnabled ? 'reports.automationScheduled' : 'reports.automationManual')}</Notice>}
      {automation && !automation.processingEnabled && <Notice>{t('reports.processingPaused')}</Notice>}
      {week === current && <Notice>{t('weekly.current')}</Notice>}
      <ErrorMessage error={rows.error} onRetry={() => void rows.refetch()} />
      <div className="rep-grid">
        <section className="card rep-list" aria-labelledby="rep-list-heading">
          <header className="card-header">
            <h2 id="rep-list-heading">{t('nav.organizations')}</h2>
            {counts.length > 0 && (
              <span className="muted small">{counts.map((part) => `${t(`weekly.count.${part.status}`)}: ${part.count}`).join(' · ')}</span>
            )}
          </header>
          {rows.isPending && <Loading />}
          {rows.data && items.length === 0 && <Empty>{t('weekly.empty')}</Empty>}
          {items.length > 0 && (
            <ul className="rep-rows">
              {items.map((row) => (
                <li key={row.organization.id} className={narrow && row === selected ? 'rep-open' : undefined}>
                  <button type="button" className="rep-row" aria-pressed={row === selected} onClick={() => setChosen(row.organization.id)}>
                    <span className="rep-name">{row.organization.name}</span>
                    <StatusBadge status={weekReportStatus(row)} />
                  </button>
                  {narrow && row === selected && <ReportPreview row={row} week={week} weekNumber={number} now={now} />}
                </li>
              ))}
            </ul>
          )}
        </section>
        {selected && !narrow && <ReportPreview row={selected} week={week} weekNumber={number} now={now} />}
      </div>
    </>
  );
}

function ReportPreview({ row, week, weekNumber, now }: {
  row: OrganizationWeekReports;
  week: string;
  weekNumber: number;
  now: number;
}) {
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
    mutationFn: () => post<Report>(`${org(id)}/reports`, { kind: 'weekly', periodStart: row.periodStart, periodEnd: row.periodEnd, format: 'html' }),
    onSuccess: async () => {
      toast({ tone: 'good', text: t('weekly.queuedToast', { name: row.organization.name }) });
      await client.invalidateQueries({ queryKey: ['week-reports', week] });
      await client.invalidateQueries({ queryKey: ['reports', id] });
    },
    onError: (error) => toast({ tone: 'warn', text: problem(error) }),
  });
  const percent = (value: number | null) => formatPercent(value, locale, t('common.noData'));
  const builder = `/organizations/${encodeURIComponent(id)}/reports/new?kind=weekly&period=${encodeURIComponent(week)}`;
  const canRebuild = canWork && processing && row.organization.status === 'active' && report?.state === 'ready' && report.language === row.organization.reportLanguage;
  const canChoose = canWork && processing && finished && status === 'missing' && row.organization.status === 'active';
  return (
    <section className="card rep-preview" aria-labelledby="rep-preview-heading">
      <div key={`${id}:${week}`} className="paper">
        <img className="paper-logo" src={logoUrl} alt="Vardahei IT" width={96} height={22} />
        <div>
          <p className="paper-kicker">{t('weekly.preview', { week: weekNumber })}</p>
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
        {status === 'missing' && <p className="paper-muted">{t('weekly.missingText')}</p>}
        {status === 'notYet' && <p className="paper-muted">{t('weekly.notYetText')}</p>}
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
