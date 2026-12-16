import { Link } from 'react-router';
import { useReports } from '../../api/hooks';
import type { Report } from '../../api/types';
import { ReportDataNote } from '../../components/ReportFigures';
import { Badge, ErrorMessage, Loading, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { reportOrigin } from '../../lib/report-categories';
import { reportPeriodText } from '../../lib/report-builder';
import { hasReservation, lacksResults } from '../../lib/weekly';
import { useOrganizationId } from './OrganizationLayout';
import { dot } from '../../lib/format';

/** Show both periods. A replacement being prepared must not hide the version that can still be opened. */
export function ReportsSummaryCard({ language }: { language: Report['language'] | undefined }) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const path = `/organizations/${encodeURIComponent(id)}/reports`;
  const reports = useReports(id);
  const items = (reports.data?.items ?? []).filter(report => !report.replacedByReportId)
    .sort((a, b) => Date.parse(b.periodEnd) - Date.parse(a.periodEnd)
      || Number(b.language === language) - Number(a.language === language)
      || Date.parse(b.createdAt) - Date.parse(a.createdAt) || b.version - a.version);
  return (
    <Section title={t('reports.title')} id="reports-summary-title"
      actions={<Link className="inline-link" to={path}>{t('reportsCard.open')}</Link>}>
      {reports.isPending && <Loading />}
      <ErrorMessage error={reports.error} />
      {reports.data && !items.length && <p className="muted">{t('reportsCard.none')}</p>}
      {(['weekly', 'monthly'] as const).map(kind => {
        const first = items.find(report => report.kind === kind);
        if (!first) return null;
        const latest = items.find(report => report.kind === kind && report.state === 'ready');
        const summary = latest?.summary;
        const title = t(`reports.${kind}`);
        return (
          <div key={kind} className="report-latest">
            <h3><Link to={path + '?kind=' + kind} className="inline-link">{title}</Link></h3>
            {first.state !== 'ready' && (
              <p><Badge tone={first.state === 'queued' ? 'info' : 'bad'}>{t(`reportState.${first.state}`)}</Badge>{' '}
                {reportPeriodText(first, locale)}{dot}{t('reports.versionValue', { version: first.version })}</p>
            )}
            {latest ? <>
              <p className="muted small">
                {first !== latest && <>{t('reportsCard.last')}{dot}</>}
                {reportPeriodText(latest, locale)}{dot}{t('reports.versionValue', { version: latest.version })}{dot}{t(`language.${latest.language}`)}
              </p>
              <p>{summary ? <>{t('reportsCard.summary')}<br />{t('orgs.counts', { critical: summary.openCritical, warning: summary.openWarning })}</>
                : t('weekly.noSummary')}</p>
              {summary && hasReservation(summary) && (
                <details open={lacksResults(summary)}>
                  <summary>{t('weekly.state.reserved')}</summary>
                  <ReportDataNote summary={summary} />
                </details>
              )}
              <Link state={reportOrigin(id, '?kind=' + kind)} to={`${path}/${encodeURIComponent(latest.id)}`} className="inline-link"
                aria-label={t('view.openLabel', { report: title, customer: reportPeriodText(latest, locale) })}>{t('reportsCard.view')}</Link>
            </> : <p className="muted">{t('reportsCard.pending')}</p>}
          </div>
        );
      })}
    </Section>
  );
}
