import type { ReportSummary } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { formatPercent, unbroken } from '../lib/format';
import { lacksResults, reportGaps } from '../lib/weekly';
import { Term } from './Hint';
import { Icon } from './Icon';

/** The customer overview and the all-customer preview describe the same frozen report. */
export function ReportDataNote({ summary, paper = false }: { summary: ReportSummary; paper?: boolean }) {
  const { t, locale } = useI18n();
  const gaps = reportGaps(summary);
  if (!gaps.length) return null;
  return (
    <div className={paper ? 'paper-note' : 'report-data-note'}>
      <Icon name="unknown" />
      <div>
        <strong>{t('weekly.reserved')}</strong>
        <ul>
          {gaps.map(({ key, date, ...counts }) => {
            // The first day of observation is a local calendar day, independent of the viewer’s time zone.
            const values: Record<string, string | number> = counts;
            if (date) values.date = unbroken(new Intl.DateTimeFormat(locale, { dateStyle: 'long', timeZone: 'UTC' }).format(Date.parse(date)));
            if (key === 'weekly.lastRun') values.state = t(`runState.${summary.lastRunState}`).toLowerCase();
            return <li key={key}>{t(key, values)}</li>;
          })}
        </ul>
      </div>
    </div>
  );
}

export function ReportFigures({ summary, monthly }: { summary: ReportSummary; monthly: boolean }) {
  const { t, locale } = useI18n();
  const { period, freshPairs, requiredPairs } = summary;
  const share = (fresh: number, required: number) => t('weekly.kpiCoverageCount', { fresh, required });
  const results = requiredPairs != null && freshPairs != null && requiredPairs > 0
    ? share(freshPairs, requiredPairs) : formatPercent(summary.coverageAt, locale, t('common.noData'));
  const distinctFindings = period?.returnedFindings != null;
  const noAnswers = lacksResults(summary);
  return (
    <>
      {noAnswers && <ReportDataNote summary={summary} paper />}
      <div className="paper-section">
        <h3>{t('weekly.position')}</h3>
        <dl className="paper-kpis">
          <div><dt>{t('weekly.kpiCritical')}</dt><dd>{summary.openCritical}</dd></div>
          <div><dt>{t('weekly.kpiWarning')}</dt><dd>{summary.openWarning}</dd></div>
        </dl>
        {(period?.unconfirmedOpen ?? 0) > 0 && (
          <p className="report-recheck">{t('weekly.recheck', { count: period?.unconfirmedOpen ?? 0, critical: period?.unconfirmedCritical ?? 0 })}</p>
        )}
        {summary.openCritical + summary.openWarning > 0 && <p className="paper-muted">{t('weekly.carried')}</p>}
      </div>
      <div className="paper-section">
        <h3>{t(monthly ? 'weekly.monthChanges' : 'weekly.weekChanges')}</h3>
        <dl className="paper-facts">
          <div><dt>{t(distinctFindings ? 'weekly.kpiOpened' : 'weekly.sourceEvents')}</dt><dd>{period?.newFindings ?? summary.opened}</dd></div>
          {distinctFindings && <div><dt>{t('weekly.returned')}</dt><dd>{period?.returnedFindings}</dd></div>}
          <div><dt><Term word="verifisert">{t(distinctFindings ? 'weekly.kpiVerified' : 'weekly.closeEvents')}</Term></dt><dd>{period?.confirmedFixes ?? summary.verified}</dd></div>
        </dl>
        {period && period.fromCheckChanges > 0 && (
          <p>{t(monthly && !distinctFindings ? 'weekly.included' : 'weekly.additional', { count: period.fromCheckChanges })}</p>
        )}
        {period && period.otherClosures > 0 && <p>{t('weekly.otherClosures', { count: period.otherClosures })}</p>}
        <p className="paper-muted">{t(distinctFindings ? 'weekly.distinct' : 'weekly.legacy')}</p>
      </div>
      <div className="paper-section">
        <h3>{t('weekly.evidence')}</h3>
        <dl className="paper-coverage">
          {period && period.devices > 0 && (
            <div><dt>{t('weekly.freshPcs')}</dt><dd>{share(period.freshDevices, period.devices)}</dd></div>
          )}
          <div><dt><Term word="dekning">{t('weekly.kpiCoverage')}</Term></dt><dd>{results}</dd></div>
        </dl>
        <p className="paper-muted">{t('weekly.resultUnit')}</p>
      </div>
      {!noAnswers && <ReportDataNote summary={summary} paper />}
    </>
  );
}
