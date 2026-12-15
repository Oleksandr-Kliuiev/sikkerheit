import { useCallback, useEffect, useRef, useState } from 'react';
import { reportReturn } from '../../lib/report-categories';
import { Link, useLocation, useParams } from 'react-router';
import { org, useOrganization, useReports } from '../../api/hooks';
import type { Organization, Report } from '../../api/types';
import { Icon } from '../../components/Icon';
import { ReportDownload } from '../../components/ReportDownload';
import { PageHeading, Empty, ErrorMessage, Loading, Notice } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { dot, formatDateTime } from '../../lib/format';
import { reportPeriodText, versionsOf } from '../../lib/report-builder';
import { holdsReport } from './ReportPreviewFrames';

const LOAD_LIMIT_MS = 30_000;

/**
 * A ready report read in the portal before anyone downloads it (owner 2026-12-02): the stored HTML, the same bytes the
 * download gives, in its own document with the print endpoint's headers. The frame takes the report's full height, so
 * the page scrolls once; download and print stay one press away.
 */
export function ReportViewPage() {
  const { organizationId = '', reportId = '' } = useParams();
  const organization = useOrganization(organizationId);
  const reports = useReports(organizationId);
  if (organization.isPending || reports.isPending) return <Loading />;
  if (!organization.data) return <ErrorMessage error={organization.error} onRetry={() => void organization.refetch()} />;
  if (!reports.data) return <ErrorMessage error={reports.error} onRetry={() => void reports.refetch()} />;
  const items = reports.data.items;
  return <ReportView organization={organization.data} report={items.find((item) => item.id === reportId)} all={items} />;
}

function ReportView({ organization, report, all }: { organization: Organization; report: Report | undefined; all: Report[] }) {
  const { t, locale } = useI18n();
  const location = useLocation();
  const backTo = reportReturn(organization.id, location.state);
  const customerPath = `/organizations/${encodeURIComponent(organization.id)}`;
  const reportsPath = `${customerPath}/reports`;
  const kindName = report ? t(report.kind === 'monthly' ? 'reports.monthly' : 'reports.weekly') : t('tabs.reports');
  const period = report ? reportPeriodText(report, locale) : '';
  const heading = report ? `${kindName}\u00a0· ${period}` : t('view.missingTitle');
  const download = report ? `${org(organization.id)}/reports/${report.id}/download` : '';
  const newer = report?.replacedByReportId
    ? versionsOf(all, report.kind, report.periodStart, report.language).find(item => item.state === 'ready' && item.version > report.version)
    : undefined;

  return (
    <div className="report-view-page">
      <nav className="crumbs" aria-label={t('orgs.crumbs')}>
        <Link to="/organizations" viewTransition>{t('orgs.title')}</Link>
        <Icon name="chevron" />
        <Link to={customerPath} viewTransition>{organization.name}</Link>
        <Icon name="chevron" />
        <Link {...backTo} viewTransition>{t(backTo.state ? 'ux.allCustomers' : 'tabs.reports')}</Link>
        <Icon name="chevron" />
        <span aria-current="page">{heading}</span>
      </nav>
      <PageHeading className="report-view-header" icon="report" title={heading}
        lead={report ? [organization.name, t('reports.versionValue', { version: report.version }), t(`language.${report.language}`),
          t('view.created', { at: formatDateTime(report.createdAt, locale) })].join(dot) : undefined}>
        {report?.state === 'ready' && <div className="page-actions"><ReportDownload href={download} /></div>}
      </PageHeading>
      {!report && <Empty>{t('view.missing')} <Link className="inline-link" {...backTo}>{t('view.toReports')}</Link></Empty>}
      {report && report.state !== 'ready' && (
        <Empty>{t(report.state === 'failed' ? 'view.failedReport' : 'view.notReady')} <Link className="inline-link" {...backTo}>{t('view.toReports')}</Link></Empty>
      )}
      {report?.state === 'ready' && (
        <>
          {newer && (
            <Notice>
              {t('view.replaced', { version: newer.version })}{' '}
              <Link className="inline-link" state={location.state} to={`${reportsPath}/${encodeURIComponent(newer.id)}`}>{t('view.openNewer', { version: newer.version })}</Link>
            </Notice>
          )}
          <p className="help">{t('view.snapshot')} <Link className="inline-link" to={customerPath}>{t('view.current')}</Link></p>
          <ReportFrame href={download.replace(/\/download$/, '/print')} title={t('view.frameTitle', { report: kindName, customer: organization.name, period })} />
        </>
      )}
    </div>
  );
}

/** The stored report in a frame as tall as the report itself; a refusal or an error page of the browser is said in words. */
function ReportFrame({ href, title }: { href: string; title: string }) {
  const { t } = useI18n();
  const frame = useRef<HTMLIFrameElement>(null);
  const [state, setState] = useState<'loading' | 'shown' | 'failed'>('loading');

  useEffect(() => {
    if (state !== 'loading') return;
    const timer = window.setTimeout(() => setState('failed'), LOAD_LIMIT_MS);
    return () => window.clearTimeout(timer);
  }, [state]);

  // The report lays itself out for the frame's width (it is responsive), so its height follows every change of width.
  // Its own box and not scrollHeight, which is never less than the frame: a wider window left a blank band under the report.
  const fit = useCallback(() => {
    const target = frame.current;
    const page = target?.contentDocument?.documentElement;
    if (target && page) target.style.setProperty('height', `${Math.ceil(page.getBoundingClientRect().height)}px`);
  }, []);

  useEffect(() => {
    if (state !== 'shown') return;
    const target = frame.current;
    if (!target) return;
    // The report runs no scripts and loads nothing after its fonts: only a new width or its fonts change its height.
    const observer = new ResizeObserver(fit);
    observer.observe(target);
    void target.contentDocument?.fonts?.ready.then(fit);
    return () => observer.disconnect();
  }, [state, fit]);

  return (
    <div className="card report-view-card">
      {state === 'loading' && <p className="report-view-wait muted" role="status">{t('view.loading')}</p>}
      {state === 'failed' && <Notice tone="warn">{t('view.frameFailed')}</Notice>}
      {state !== 'failed' && (
        <iframe ref={frame} className={`report-view-frame${state === 'shown' ? '' : ' report-view-frame-hidden'}`} src={href} title={title}
          sandbox="allow-same-origin"
          onLoad={(event) => {
            if (!holdsReport(event.currentTarget)) {
              setState('failed');
              return;
            }
            setState('shown');
            fit();
          }} />
      )}
    </div>
  );
}
