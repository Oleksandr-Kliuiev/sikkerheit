import { useMemo, useState } from 'react';
import { Link, useOutletContext, useSearchParams } from 'react-router';
import { org, useReports } from '../../api/hooks';
import type { Organization, Report } from '../../api/types';
import { ReportDownload } from '../../components/ReportDownload';
import { ReportCategories, ReportFilters, ReportStatusBadge } from '../../components/ReportCategories';
import { Badge, Button, Empty, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { monthLabel, monthName } from '../../lib/months';
import { inVersionOrder, newestVersions, periodFromKey, periodsFor, reportPeriodText, versionsOf, type ReportKind } from '../../lib/report-builder';
import { archiveSelection, matchesReportStatus, periodField, portfolioURL, reportOrigin, reportPeriodKey } from '../../lib/report-categories';
import { useNow } from '../../lib/use-now';
import { parseWeekKey, reportStatus } from '../../lib/weekly';
import { useOrganizationId } from './OrganizationLayout';
import { capital, dot } from '../../lib/format';

type Origin = ReturnType<typeof reportOrigin>;
const pageSize = 12;

function BuilderLink({ to, open, variant = 'secondary', label, origin, children }: {
  to: string; open: boolean; variant?: 'primary' | 'secondary'; label?: string; origin: Origin; children: string;
}) {
  return open ? <Link state={origin} className={`button button-${variant}`} to={to} aria-label={label}>{children}</Link>
    : <Button variant={variant} disabled aria-label={label}>{children}</Button>;
}

export function ReportsTab() {
  const { t, locale } = useI18n();
  const { canWork, staff } = useAuth();
  const automation = staff.reportAutomation;
  const processing = automation?.processingEnabled === true;
  const id = useOrganizationId();
  const organization = useOutletContext<Organization>();
  const canCreate = canWork && organization.status === 'active';
  const reports = useReports(id);
  const [params, setParams] = useSearchParams();
  const { category, period: picked, filter, archived } = archiveSelection(params);
  const origin = reportOrigin(id, params.size ? '?' + params.toString() : '');
  const update = (patch: Record<string, string>, replace = false) => {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(patch)) {
      if (value) next.set(key, value);
      else next.delete(key);
    }
    setParams(next, { replace });
  };

  const all = useMemo(() => reports.data?.items ?? [], [reports.data]);
  const newest = useMemo(() => newestVersions(all), [all]);
  // Keep earlier versions next to the current report, including at the edge of a page.
  const current = useMemo(() => inVersionOrder(all).filter(r => !r.replacedByReportId)
    .sort((a, b) => Date.parse(b.periodEnd) - Date.parse(a.periodEnd) || Date.parse(b.periodStart) - Date.parse(a.periodStart))
    .map(report => ({ report, key: reportPeriodKey(report), status: reportStatus(report) })), [all]);
  const byKind = current.filter(row => category === 'all' || row.report.kind === category);
  const byPeriod = byKind.filter(row => !picked || row.key === picked);
  const matches = byPeriod.filter(row => matchesReportStatus(row.status, filter));
  const periods = [...new Set([...byKind.map(row => row.key), ...(picked ? [picked] : [])])];
  const displayKey = (key: string) => {
    const week = parseWeekKey(key);
    return week ? t('reports.weekLabel', { year: week.year, week: week.week })
      : t('reports.month') + dot + monthName(key, locale);
  };
  const pages = Number(params.get('pages'));
  const limit = Number.isSafeInteger(pages) && pages > 0 ? pages * pageSize : pageSize;
  const group = (r: Report) => [r.kind, Date.parse(r.periodStart), r.language].join('|');
  const page = matches.slice(0, limit);
  const selectedGroups = new Set(page.map(row => group(row.report)));
  const replaced = all.filter(r => r.replacedByReportId && selectedGroups.has(group(r)));
  const included = new Set<string>();
  const shown = page.flatMap(({ report }) => {
    const key = group(report);
    if (!archived || included.has(key)) return [report];
    included.add(key);
    return [report, ...inVersionOrder(replaced.filter(r => group(r) === key))];
  });
  const newVersion = (report: Report) => `/organizations/${encodeURIComponent(id)}/reports/new?kind=${report.kind}&replaces=${encodeURIComponent(report.id)}`;
  function versionWords(report: Report): string | null {
    const related = all.find(item => item.id === (report.replacedByReportId ?? report.replacesReportId));
    return related ? t(report.replacedByReportId ? 'reports.replacedBy' : 'reports.replaces', { version: related.version }) : null;
  }
  const selectPeriod = (key: string) => {
    const week = !!parseWeekKey(key);
    update({ week: week ? key : '', month: week ? '' : key,
      kind: key || category === 'all' ? '' : category, pages: '', versions: '' });
  };
  const mode = category === 'all' ? 'reportNav.schedule' : category === 'weekly' ? 'reports.automationScheduled' : 'monthly.automationScheduled';
  return <div className="report-archive">
    <ReportCategories active={category} organizationId={id} onChoose={value => {
      update({ kind: value === 'all' ? '' : value, month: '', week: '', pages: '', versions: '' });
    }} />
    <Section icon="report" title={t('reports.title')} id="reports-title" actions={canCreate && processing &&
      <a className="inline-link" href="#report-new">{t('reportNav.prepare')}</a>}>
      <details className="report-info report-guide">
        <summary>{t('reportNav.guide')}</summary>
        <p>{t('reports.lead')}</p>
        {automation?.scheduledReportsEnabled && <p>{t(mode)}</p>}
      </details>
      {!automation?.scheduledReportsEnabled && <Notice>{t(automation ? 'reports.automationManual' : 'reports.automationUnknown')}</Notice>}
      {automation && !processing && <Notice>{t('reports.processingPaused')}</Notice>}
      {reports.isPending && <Loading />}
      <ErrorMessage error={reports.error} onRetry={() => void reports.refetch()} />
      {reports.data && <>
        <div className="report-archive-tools">
          <select aria-label={t('reportNav.period')} value={picked} onChange={e => selectPeriod(e.target.value)}>
            <option value="">{t('reportNav.allPeriods')}</option>
            {periods.map(key => <option key={key} value={key}>{displayKey(key)}</option>)}
          </select>
          {(byPeriod.length > 1 || filter) && <ReportFilters statuses={byPeriod.map(row => row.status)} filter={filter}
            onChange={status => update({ status, pages: '', versions: '' }, true)} />}
        </div>
        {!matches.length && <Empty>
          {filter ? t('reportNav.noStatus') : picked ? t('reportNav.noPeriod', { period: displayKey(picked) })
            : category === 'all' ? t('reports.empty') : t(`reportNav.empty.${category}`)}
          {(picked || filter) && <Button variant="link"
            onClick={() => update({ kind: category === 'all' ? '' : category, status: '', month: '', week: '', pages: '', versions: '' })}>
            {t('reportNav.reset')}
          </Button>}
        </Empty>}
        {replaced.length > 0 && (
          <Button variant="link" className="report-versions-toggle" aria-expanded={archived} onClick={() => update({ versions: archived ? '' : 'all' }, true)}>
            {archived ? t('reports.hideReplaced') : t('reports.showReplaced', { count: replaced.length })}
          </Button>
        )}
        {shown.length > 0 && (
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
                const key = reportPeriodKey(report);
                const canRebuild = canCreate && report.state === 'ready' && newest.has(report.id) && report.language === organization.reportLanguage;
                const words = versionWords(report);
                return (
                  <tr key={report.id} className={replaced ? 'report-replaced' : undefined}>
                    <td className="report-period">
                      <span>{capital(period, locale)}</span>
                      {organization.status === 'active' && <Link className="report-period-link" to={portfolioURL(id, report.kind, key)}
                        aria-label={t('reportNav.forEveryone', { period })}>{t('reportNav.compare')}</Link>}
                    </td>
                    <td data-label={t('reports.kind')}>{kindName}</td>
                    <td data-label={t('reports.version')}>
                      {t('reports.versionValue', { version: report.version })}
                      {words && <span className="muted report-version-note">{words}</span>}
                    </td>
                    <td data-label={t('reports.language')}>{t(`language.${report.language}`)}</td>
                    <td data-label={t('reports.state')}>
                      {replaced ? <Badge tone="neutral">{t('reports.replaced')}</Badge>
                        : <ReportStatusBadge status={reportStatus(report)} />}
                      {report.failureCode && <span className="muted">{dot}{t(`reportFailure.${report.failureCode}`)}</span>}
                    </td>
                    <td className="actions report-actions">
                      <div className="report-action-row">
                        {report.state === 'ready' && (
                          <Link state={origin} className="button button-secondary" to={`/organizations/${encodeURIComponent(id)}/reports/${encodeURIComponent(report.id)}`}
                            aria-label={t('view.openLabel', { report: kindName, customer: `${period}, ${t('reports.versionValue', { version: report.version })}` })}>
                            {t('view.open')}
                          </Link>
                        )}
                        {report.state === 'ready' && <ReportDownload variant="secondary" href={`${org(id)}/reports/${report.id}/download`} />}
                        {canRebuild && (
                          <BuilderLink origin={origin} to={newVersion(report)} open={processing} label={t('reports.newVersionLabel', { kind: kindName, period })}>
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
        {matches.length > limit && <Button variant="secondary" className="report-more"
          onClick={() => update({ pages: String(limit / pageSize + 1) }, true)}>
          {t('reportNav.more', { count: Math.min(matches.length - limit, pageSize) })}
        </Button>}
        {canCreate && <div className="report-new-grid" id="report-new">
          {(['weekly', 'monthly'] as const).filter(kind => category === 'all' || kind === category).map(kind =>
            <ReportCreation key={kind + picked} kind={kind} picked={picked} organization={organization}
              all={all} processing={processing} origin={origin} />)}
        </div>}
      </>}
    </Section>
  </div>;
}

function ReportCreation({ kind, picked, organization, all, processing, origin }: {
  kind: ReportKind; picked: string; organization: Organization; all: Report[]; processing: boolean; origin: Origin;
}) {
  const { t, locale } = useI18n();
  const now = useNow();
  const monthly = kind === 'monthly';
  const zone = organization.timezone;
  const periods = useMemo(() => {
    const list = periodsFor(kind, zone, new Date(now));
    const extra = picked && !list.some(p => p.key === picked) && periodFromKey(kind, picked, zone, new Date(now));
    return extra ? [...list, extra] : list;
  }, [kind, zone, now, picked]);
  const [selected, setSelected] = useState(picked);
  const index = Math.max(0, periods.findIndex(p => p.key === selected));
  const chosen = periods[index]!;
  const label = (p: typeof chosen) => {
    const week = parseWeekKey(p.key);
    return week ? t('reports.weekLabel', { year: week.year, week: week.week }) : monthLabel(p.periodStart, zone, locale);
  };
  const latest = versionsOf(all, kind, chosen.periodStart, organization.reportLanguage)[0];
  const to = '/organizations/' + encodeURIComponent(organization.id) + '/reports/new?kind=' + kind + '&period=' + chosen.key;
  const unavailable = picked && !periods.some(p => p.key === picked);
  if (unavailable) return <p className="help">{t(kind + '.current')}</p>;
  return <div className="report-new">
    <h3>{t(`reports.${kind}`)}</h3>
    <p className="help">{t(monthly ? 'reports.newMonthlyHelp' : 'reports.newWeeklyHelp')}</p>
    <div className="report-new-row">
      <Field label={t(`reports.${periodField(kind)}`)}>
        {fieldId => <select id={fieldId} value={index} onChange={e => setSelected(periods[Number(e.target.value)]!.key)}>
          {periods.map((p, i) => <option key={p.key} value={i}>{capital(label(p), locale)}</option>)}
        </select>}
      </Field>
      <BuilderLink origin={origin} to={to} open={processing && latest?.state !== 'queued'} variant="primary">
        {t(monthly ? 'builder.titleMonthly' : 'builder.titleWeekly')}
      </BuilderLink>
    </div>
    {latest?.state === 'queued' && <p className="help">{t('reports.periodQueued', { period: label(chosen) })}</p>}
    {latest?.state === 'ready' && <p className="help">{t('reports.periodHasReport', { period: label(chosen), version: latest.version + 1 })}</p>}
  </div>;
}
