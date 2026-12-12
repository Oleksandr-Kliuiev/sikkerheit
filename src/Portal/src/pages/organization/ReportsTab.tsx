import { useMemo, useState } from 'react';
import { Link, useOutletContext } from 'react-router';
import { org, useReports } from '../../api/hooks';
import type { Organization, Report } from '../../api/types';
import { ReportDownload } from '../../components/ReportDownload';
import { Badge, Button, Empty, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { completedMonths, monthLabel } from '../../lib/months';
import { inVersionOrder, newestVersions, reportPeriodText, versionsOf, type ReportKind } from '../../lib/report-builder';
import { weekKey } from '../../lib/weekly';
import { completedWeeks } from '../../lib/weeks';
import { useOrganizationId } from './OrganizationLayout';

/** The way into the builder; while the reports cannot be processed it stays visible but closed, and the notice above says why. */
function BuilderLink({ to, open, variant = 'secondary', label, children }: { to: string; open: boolean; variant?: 'primary' | 'secondary'; label?: string; children: string }) {
  return open ? <Link className={`button button-${variant}`} to={to} aria-label={label}>{children}</Link>
    : <Button variant={variant} disabled aria-label={label}>{children}</Button>;
}

/**
 * The reports of one customer. A new report is made in the builder, where the technician chooses what goes in and reads the
 * draft; a ready report never changes, a correction is a new version and the old one stays downloadable. Replaced versions are
 * folded away by default: the list shows what is valid for each period, the old ones open with one click.
 */
export function ReportsTab() {
  const { t, locale } = useI18n();
  const { canWork, staff } = useAuth();
  const automation = staff.reportAutomation;
  const processing = automation?.processingEnabled === true;
  const id = useOrganizationId();
  const organization = useOutletContext<Organization>();
  const reports = useReports(id);
  const weeks = useMemo(() => completedWeeks(organization.timezone, new Date(), 8), [organization.timezone]);
  const months = useMemo(() => completedMonths(organization.timezone, new Date(), 12), [organization.timezone]);
  const [month, setMonth] = useState(0);
  const [week, setWeek] = useState(0);
  const all = useMemo(() => reports.data?.items ?? [], [reports.data]);
  const items = useMemo(() => inVersionOrder(all), [all]);
  const newest = useMemo(() => newestVersions(all), [all]);
  const [showReplaced, setShowReplaced] = useState(false);
  const replacedCount = items.filter((report) => report.replacedByReportId !== null).length;
  const shown = showReplaced ? items : items.filter((report) => report.replacedByReportId === null);
  const canCreate = canWork && organization.status === 'active';
  const builder = (kind: ReportKind, period: string) => `/organizations/${encodeURIComponent(id)}/reports/new?kind=${kind}&period=${encodeURIComponent(period)}`;
  const newVersion = (report: Report) => `/organizations/${encodeURIComponent(id)}/reports/new?kind=${report.kind}&replaces=${encodeURIComponent(report.id)}`;
  const chosenMonth = months[month]!;
  const chosenWeek = weeks[week]!;
  const weekName = t('reports.weekLabel', { week: chosenWeek.week, year: chosenWeek.year });

  /** What a new report for the chosen period will be, when the period already has one. */
  function note(kind: ReportKind, periodStart: string, period: string): string | null {
    const latest = versionsOf(all, kind, periodStart, organization.reportLanguage)[0];
    if (latest?.state === 'queued') return t('reports.periodQueued', { period });
    if (latest?.state === 'ready') return t('reports.periodHasReport', { period, version: latest.version + 1 });
    return null;
  }
  const monthNote = note('monthly', chosenMonth.periodStart, monthLabel(chosenMonth.periodStart, organization.timezone, locale));
  const weekNote = note('weekly', chosenWeek.periodStart, weekName);

  function versionWords(report: Report): string | null {
    if (report.replacedByReportId) {
      const next = all.find((item) => item.id === report.replacedByReportId);
      return next ? t('reports.replacedBy', { version: next.version }) : null;
    }
    const earlier = report.replacesReportId ? all.find((item) => item.id === report.replacesReportId) : undefined;
    return earlier ? t('reports.replaces', { version: earlier.version }) : null;
  }

  return (
    <Section icon="report" title={t('reports.title')} id="reports-title">
      <p className="muted">{t('reports.lead')}</p>
      <Notice>{t(!automation ? 'reports.automationUnknown' : automation.scheduledReportsEnabled ? 'reports.automationScheduled' : 'reports.automationManual')}</Notice>
      {automation && !processing && <Notice>{t('reports.processingPaused')}</Notice>}
      {reports.isPending && <Loading />}
      <ErrorMessage error={reports.error} />
      {reports.data && items.length === 0 && <Empty>{t('reports.empty')}</Empty>}
      {items.length > 0 && (
        <div className="table-wrap reports-table">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('reports.period')}</th>
                <th scope="col">{t('reports.kind')}</th>
                <th scope="col">{t('reports.version')}</th>
                <th scope="col">{t('reports.language')}</th>
                <th scope="col">{t('reports.state')}</th>
                <th scope="col">
                  <span className="visually-hidden">{t('common.actions')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {shown.map((report) => {
                const period = reportPeriodText(report, locale);
                const kindName = t(report.kind === 'monthly' ? 'reports.monthly' : 'reports.weekly');
                const replaced = report.replacedByReportId !== null;
                const canRebuild = canCreate && report.state === 'ready' && newest.has(report.id) && report.language === organization.reportLanguage;
                const words = versionWords(report);
                return (
                  <tr key={report.id} className={replaced ? 'report-replaced' : undefined}>
                    <td className="report-period">{period}</td>
                    <td data-label={t('reports.kind')}>{kindName}</td>
                    <td data-label={t('reports.version')}>
                      {t('reports.versionValue', { version: report.version })}
                      {words && <span className="muted report-version-note">{words}</span>}
                    </td>
                    <td data-label={t('reports.language')}>{t(`language.${report.language}`)}</td>
                    <td data-label={t('reports.state')}>
                      <Badge tone={replaced ? 'neutral' : report.state === 'ready' ? 'good' : report.state === 'failed' ? 'bad' : 'info'}>
                        {replaced ? t('reports.replaced') : t(`reportState.${report.state}`)}
                      </Badge>
                      {report.failureCode && <span className="muted"> · {t(`reportFailure.${report.failureCode}`)}</span>}
                    </td>
                    <td className="actions report-actions">
                      <div className="report-action-row">
                        {report.state === 'ready' && (
                          <Link className="button button-secondary" to={`/organizations/${encodeURIComponent(id)}/reports/${encodeURIComponent(report.id)}`}
                            aria-label={t('view.openLabel', { report: kindName, customer: `${period}, ${t('reports.versionValue', { version: report.version })}` })}>
                            {t('view.open')}
                          </Link>
                        )}
                        {report.state === 'ready' && <ReportDownload variant="secondary" href={`${org(id)}/reports/${report.id}/download`} />}
                        {canRebuild && (
                          <BuilderLink to={newVersion(report)} open={processing} label={t('reports.newVersionLabel', { kind: kindName, period })}>
                            {t('reports.newVersion')}
                          </BuilderLink>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {replacedCount > 0 && (
        <Button variant="link" aria-expanded={showReplaced} onClick={() => setShowReplaced((value) => !value)}>
          {showReplaced ? t('reports.hideReplaced') : t('reports.showReplaced', { count: replacedCount })}
        </Button>
      )}
      {canCreate && (
        <div className="report-new-grid">
          <div className="report-new">
            <h3>{t('reports.monthly')}</h3>
            <p className="help">{t('reports.newMonthlyHelp')}</p>
            <div className="report-new-row">
              <Field label={t('reports.month')}>
                {(fieldId) => (
                  <select id={fieldId} value={month} onChange={(event) => setMonth(Number(event.target.value))}>
                    {months.map((item, index) => <option key={item.key} value={index}>{monthLabel(item.periodStart, organization.timezone, locale)}</option>)}
                  </select>
                )}
              </Field>
              <BuilderLink to={builder('monthly', chosenMonth.key)} open={processing} variant="primary">{t('builder.titleMonthly')}</BuilderLink>
            </div>
            {monthNote && <p className="help">{monthNote}</p>}
          </div>
          <div className="report-new">
            <h3>{t('reports.weekly')}</h3>
            <p className="help">{t('reports.newWeeklyHelp')}</p>
            <div className="report-new-row">
              <Field label={t('reports.week')}>
                {(fieldId) => (
                  <select id={fieldId} value={week} onChange={(event) => setWeek(Number(event.target.value))}>
                    {weeks.map((item, index) => <option key={item.periodStart} value={index}>{t('reports.weekLabel', { week: item.week, year: item.year })}</option>)}
                  </select>
                )}
              </Field>
              <BuilderLink to={builder('weekly', weekKey(chosenWeek.year, chosenWeek.week))} open={processing}>{t('builder.titleWeekly')}</BuilderLink>
            </div>
            {weekNote && <p className="help">{weekNote}</p>}
          </div>
        </div>
      )}
    </Section>
  );
}
