import { DraftGuard } from '../../components/DraftGuard';
import { Segments } from '../../components/Segments';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { reportReturn } from '../../lib/report-categories';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router';
import { ApiError, post } from '../../api/client';
import { org, useOrganization, useReportBlocks, useReports } from '../../api/hooks';
import type { Organization, Report, ReportComposition, ReportKindBlocks, ReportPreview } from '../../api/types';
import { Icon } from '../../components/Icon';
import { useToast } from '../../components/Toasts';
import { PageHeading, Button, Dialog, ErrorMessage, Facts, Field, Loading, Notice } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { capital, dot, formatTime } from '../../lib/format';
import { monthLabel } from '../../lib/months';
import { periodFromKey, periodsFor, reportPeriodText, unsafeComment, versionsOf, type BuilderPeriod, type ReportKind } from '../../lib/report-builder';
import { useDebounced } from '../../lib/use-debounced';
import { useMatches } from '../../lib/use-narrow';
import { useNow } from '../../lib/use-now';
import { parseWeekKey } from '../../lib/weekly';
import { isDraftLink, ReportPreviewFrames } from './ReportPreviewFrames';

/** Below this width the two panes take turns (the same width as the CSS). */
const ONE_COLUMN = '(max-width: 999px)';
const SETTLE_MS = 400;
/** A link to a draft lives for 30 minutes: a new one is fetched a minute before it runs out. */
const RENEW_BEFORE_MS = 60_000;
/** At least this long between renewals, also when the clocks of the browser and the service disagree. */
const RENEW_AT_MOST_EVERY_MS = 30_000;

export function ReportBuilderPage() {
  const { t } = useI18n();
  const { canWork } = useAuth();
  const { organizationId = '' } = useParams();
  const organization = useOrganization(organizationId, canWork);
  if (!canWork) return <Notice>{t('problem.forbidden')}</Notice>;
  if (organization.isPending) return <Loading />;
  if (!organization.data) return <ErrorMessage error={organization.error} onRetry={() => void organization.refetch()} />;
  return <BuilderData key={organization.data.id} organization={organization.data} />;
}

/** Everything the page starts from: the standard blocks of the kind, the customer's reports and the period in the address. */
function BuilderData({ organization }: { organization: Organization }) {
  const { t, locale } = useI18n();
  const [params, setParams] = useSearchParams();
  const catalog = useReportBlocks();
  const [drafts, setDrafts] = useState<Record<string, { text: string; name: string }>>({});
  const reports = useReports(organization.id);
  const replaces = params.get('replaces');
  const target = replaces ? reports.data?.items.find((report) => report.id === replaces) : undefined;
  const kind: ReportKind = target?.kind ?? (params.get('kind') === 'weekly' ? 'weekly' : 'monthly');
  const timeZone = organization.timezone;
  const asked = params.get('period');
  const now = useNow();
  const listed = periodsFor(kind, timeZone, new Date(now));
  // A week older than the list (from the page of weekly reports) is offered as well; an unfinished or unknown period falls back.
  const named = asked && !listed.some((period) => period.key === asked) ? periodFromKey(kind, asked, timeZone, new Date(now)) : null;
  const periods = named ? [...listed, named] : listed;
  const period: BuilderPeriod = target ? { key: '', periodStart: target.periodStart, periodEnd: target.periodEnd }
    : periods.find((item) => item.key === asked) ?? periods[0]!;
  const periodName = (item: BuilderPeriod) => {
    const week = parseWeekKey(item.key);
    return kind === 'monthly' ? monthLabel(item.periodStart, timeZone, locale) : t('reports.weekLabel', { week: week?.week ?? 0, year: week?.year ?? 0 });
  };
  const location = useLocation();
  const backTo = reportReturn(organization.id, location.state);

  if (organization.status !== 'active') return <Notice tone="warn">{t('problem.organization_inactive')}</Notice>;
  if (catalog.isPending || reports.isPending) return <Loading />;
  const blocks = catalog.data?.kinds.find((entry) => entry.kind === kind);
  if (!blocks || !reports.data) {
    return <ErrorMessage error={catalog.error ?? reports.error} onRetry={() => { void catalog.refetch(); void reports.refetch(); }} />;
  }
  if (replaces && (!target || target.state !== 'ready' || target.language !== organization.reportLanguage)) {
    return <Notice tone="warn">{t('builder.replaceMissing')} <Link className="inline-link" {...backTo}>{t('builder.backToReports')}</Link></Notice>;
  }
  const latest = versionsOf(reports.data.items, kind, period.periodStart, organization.reportLanguage)[0];
  const scope = [organization.id, kind, organization.reportLanguage, ''].join(':');
  const key = scope + [period.periodStart, target?.id ?? latest?.id ?? 'new'].join(':');
  const previous = Object.entries(drafts).reverse().find(([k, v]) => k !== key && k.startsWith(scope) && v.text.trim());
  return (
    <Builder key={key} initialText={drafts[key]?.text} previous={previous?.[1]} dirty={Object.keys(drafts).length > 0}
      updateText={(text, original) => setDrafts(entries => {
        const next = { ...entries };
        delete next[key];
        if (text !== original) next[key] = { text, name: periodName(period) };
        return next;
      })} organization={organization} catalog={blocks} reports={reports.data.items} target={target}
      period={period} periods={periods} periodName={target ? reportPeriodText(target, locale) : periodName(period)} nameOf={periodName} backTo={backTo}
      onPeriod={(key) => setParams({ kind, period: key }, { replace: true, state: location.state })} />
  );
}

function Part({ title, lead, children }: { title: ReactNode; lead?: ReactNode; children?: ReactNode }) {
  return <div className="builder-part"><h2>{title}</h2>{lead && <p className="help">{lead}</p>}{children}</div>;
}

interface BuilderProps {
  initialText?: string | undefined;
  dirty: boolean;
  previous: { text: string; name: string } | undefined;
  updateText: (text: string, original: string) => void;
  organization: Organization;
  catalog: ReportKindBlocks;
  reports: Report[];
  target: Report | undefined;
  period: BuilderPeriod;
  periods: BuilderPeriod[];
  periodName: string;
  nameOf: (period: BuilderPeriod) => string;
  backTo: ReturnType<typeof reportReturn>;
  onPeriod: (key: string) => void;
}

/**
 * A new report for one customer and one period: the standard report of its kind for every customer (owner decision 2026-12-01),
 * so the page only asks for the period and, in a monthly report, the technician's comment. The draft comes from live data and is
 * stored nowhere; «Lag rapport» locks what the report holds, and the service never sends anything.
 */
function Builder({ initialText, previous, updateText, dirty, organization, catalog, reports, target, period, periods, periodName, nameOf, backTo, onPeriod }: BuilderProps) {
  const { t, locale } = useI18n();
  const { staff } = useAuth();
  const navigate = useNavigate();
  const client = useQueryClient();
  const toast = useToast();
  const kind = catalog.kind;
  const customer = organization.name;
  const processing = staff.reportAutomation?.processingEnabled === true;
  const onePane = useMatches(ONE_COLUMN);

  const versions = versionsOf(reports, kind, period.periodStart, organization.reportLanguage);
  const latest = versions[0];
  const corrects = latest?.state === 'ready' ? latest : null;

  const original = (target ?? corrects)?.composition?.comment ?? '';
  const [comment, setComment] = useState(initialText ?? original);
  const [acceptedComment, setAcceptedComment] = useState(unsafeComment(comment) ? '' : comment);
  const [pane, setPane] = useState<'config' | 'preview'>('config');
  const workspace = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    // Give the draft its whole viewport, including the final lines above the action bar.
    if (onePane && pane === 'preview') workspace.current?.scrollIntoView?.({ block: 'start' });
  }, [onePane, pane]);
  const [confirming, setConfirming] = useState(false);

  const withComment = kind === 'monthly' && catalog.defaultBlocks.some((block) => block.id === 'comment');
  const sentComment = withComment && acceptedComment.trim() ? acceptedComment : undefined;
  const composition: ReportComposition = useMemo(() => ({ blocks: catalog.defaultBlocks, ...(sentComment ? { comment: sentComment } : {}) }),
    [catalog, sentComment]);
  const requested = JSON.stringify({ kind, periodStart: period.periodStart, periodEnd: period.periodEnd, composition });
  const settled = useDebounced(requested, SETTLE_MS);

  const preview = useQuery({
    queryKey: ['report-preview', organization.id, settled],
    queryFn: () => post<ReportPreview>(`${org(organization.id)}/reports/preview`, JSON.parse(settled)),
    placeholderData: keepPreviousData,
    gcTime: 0,
    staleTime: Infinity,
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });
  // The last draft the service answered with: it stays while the next one is read, and when that fails.
  const [draft, setDraft] = useState<ReportPreview | null>(null);
  const [draftRead, setDraftRead] = useState(0);
  if (preview.data && !preview.isPlaceholderData && preview.data !== draft) {
    setDraft(preview.data);
    setDraftRead(preview.dataUpdatedAt);
  }
  const [loadedHref, setLoadedHref] = useState<string | null>(null);
  const [failedHref, setFailedHref] = useState<string | null>(null);
  const refetch = preview.refetch;
  const expiresAt = draft?.expiresAt;
  useEffect(() => {
    if (!expiresAt) return;
    const renew = () => {
      if (document.visibilityState !== 'hidden' && Date.parse(expiresAt) - Date.now() <= RENEW_BEFORE_MS) void refetch();
    };
    const timer = window.setTimeout(renew, Math.max(RENEW_AT_MOST_EVERY_MS, Date.parse(expiresAt) - Date.now() - RENEW_BEFORE_MS));
    document.addEventListener('visibilitychange', renew);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', renew);
    };
  }, [expiresAt, refetch]);
  const onFrameLoaded = useCallback((href: string) => setLoadedHref(href), []);
  const onFrameFailed = useCallback((href: string) => {
    // A link that ran out (a laptop that slept) gets a new one; any other failure is shown.
    if (expiresAt && Date.parse(expiresAt) <= Date.now()) void refetch();
    else setFailedHref(href);
  }, [expiresAt, refetch]);

  const hold = onePane && pane === 'config';
  const upToDate = settled === requested && preview.isSuccess && !preview.isPlaceholderData && !preview.isFetching;
  const badLink = draft !== null && !isDraftLink(draft.href);
  const frameFailed = badLink || (draft !== null && failedHref === draft.href);
  const previewError: unknown = preview.error ?? (frameFailed ? new ApiError(0, 'temporarily_unavailable') : null);
  const frameReady = hold || (draft !== null && loadedHref === draft.href);
  const previewReady = upToDate && frameReady && !previewError;
  const commentOk = !unsafeComment(comment);
  const queued = latest?.state === 'queued';
  const canCreate = previewReady && processing && !queued && commentOk;

  const create = useMutation({
    mutationFn: () => post<Report>(`${org(organization.id)}/reports`, {
      kind, periodStart: period.periodStart, periodEnd: period.periodEnd, format: 'html', composition,
      ...(corrects ? { replacesReportId: corrects.id } : {}),
    }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['reports', organization.id] });
      await client.invalidateQueries({ queryKey: ['week-reports'] });
      await client.invalidateQueries({ queryKey: ['month-reports'] });
      toast({ tone: 'good', text: corrects ? t('builder.createdVersion', { version: corrects.version + 1, name: customer }) : t('builder.created', { name: customer }) });
      const destination = new URL(backTo.to, window.location.origin);
      destination.searchParams.delete('status');
      if (period.key && (destination.searchParams.has('week') || destination.searchParams.has('month'))) {
        destination.searchParams.set(kind === 'monthly' ? 'month' : 'week', period.key);
      }
      void navigate(destination.pathname + destination.search, { state: backTo.state });
    },
  });

  function onComment(text: string) {
    updateText(text, original);
    setComment(text);
    if (!unsafeComment(text)) setAcceptedComment(text);
  }

  const kindName = t(kind === 'monthly' ? 'reports.monthly' : 'reports.weekly');
  const heading = t(corrects ? (kind === 'monthly' ? 'builder.titleVersionMonthly' : 'builder.titleVersionWeekly')
    : (kind === 'monthly' ? 'builder.titleMonthly' : 'builder.titleWeekly'));
  const barText = create.isPending ? t('builder.making')
    : queued ? t('builder.queuedExisting', { period: periodName })
    : !processing ? t('builder.processingPaused')
    : !commentOk ? t('builder.commentInvalid')
    : previewError || !draft ? t('builder.waitForDraft')
    : t('builder.barDraft');
  const customerPath = `/organizations/${encodeURIComponent(organization.id)}`;

  return (
    <div className="builder-page">
      <DraftGuard dirty={dirty && !create.isSuccess} />
      <nav className="crumbs" aria-label={t('orgs.crumbs')}>
        <Link to="/organizations" viewTransition>{t('orgs.title')}</Link>
        <Icon name="chevron" />
        <Link to={customerPath} viewTransition>{customer}</Link>
        <Icon name="chevron" />
        <Link {...backTo} viewTransition>{t(backTo.state ? 'ux.allCustomers' : 'tabs.reports')}</Link>
        <Icon name="chevron" />
        <span aria-current="page">{heading}</span>
      </nav>
      <PageHeading className="builder-header" icon="reportTemplates" title={heading}
        lead={t('builder.sub', { customer, period: periodName })} />
      <div ref={workspace} className="builder" data-pane={pane}>
        <Segments className="builder-switch" aria-label={t('builder.viewLabel')}>
          <button type="button" className="segment" aria-pressed={pane === 'config'} onClick={() => setPane('config')}>{t('builder.paneConfig')}</button>
          <button type="button" className="segment" aria-pressed={pane === 'preview'} onClick={() => setPane('preview')}>{t('builder.panePreview')}</button>
        </Segments>

        <section className="card builder-config" aria-label={t('builder.configLabel')}>
          {corrects && <Notice>{t('builder.versionNote', { period: periodName, version: corrects.version, next: corrects.version + 1 })}</Notice>}
          {latest?.state === 'failed' && <Notice tone="warn">{t('builder.failedExisting', { period: periodName })}</Notice>}
          <Part title={t('builder.aboutTitle')} lead={t('builder.standardText')}>
            <div className="builder-fields">
              {target ? (
                <div className="field">
                  <span className="field-label">{t('reports.period')}</span>
                  <span className="static-field">{periodName}</span>
                  <p className="help">{t('builder.periodFixed')}</p>
                </div>
              ) : (
                <Field label={t('reports.period')}>
                  {(id) => (
                    <select id={id} value={period.key} onChange={(event) => onPeriod(event.target.value)}>
                      {periods.map((item) => <option key={item.key} value={item.key}>{capital(nameOf(item), locale)}</option>)}
                    </select>
                  )}
                </Field>
              )}
              <div className="field">
                <span className="field-label">{t('reports.language')}</span>
                <span className="static-field">{t(`language.${organization.reportLanguage}`)}</span>
                <p className="help">{t('builder.languageHelp')}</p>
              </div>
            </div>
          </Part>

          {withComment && (
            <Part title={t('reportBlock.comment.name')}>
              <div className="builder-comment">
                {!comment && previous && <Button onClick={() => onComment(previous.text)}>
                  {t('ux.usePrevious', { period: previous.name })}
                </Button>}
                <Field label={t('builder.commentLabel')} help={t('builder.commentHelp')}>
                  {(fieldId) => <textarea id={fieldId} rows={4} maxLength={1000} value={comment} placeholder={t('builder.commentPlaceholder')}
                    aria-invalid={commentOk ? undefined : true} onChange={(event) => onComment(event.target.value)} />}
                </Field>
                {!commentOk && <p className="builder-field-error" role="alert">{t('builder.commentInvalid')}</p>}
              </div>
            </Part>
          )}
        </section>

        <section className="card builder-preview" aria-label={t('builder.panePreview')}>
          <div className="builder-preview-head">
            <p className="builder-preview-facts">
              <strong>{t('builder.draftLive')}</strong>
              {draft && <span>{t('builder.readAt', { time: formatTime(draftRead, locale) })}</span>}
              <span className="builder-updating" role="status">{!previewError && draft && (!upToDate || !frameReady) ? t('builder.updating') : ''}</span>
            </p>
            <ErrorMessage error={previewError} onRetry={() => {
              setFailedHref(null);
              void refetch();
            }} />
          </div>
          <ReportPreviewFrames href={hold || badLink ? null : draft?.href ?? null} title={t('builder.frameTitle', { report: kindName, customer, period: periodName })}
            waiting={preview.isError ? '' : t('builder.previewLoading')} onLoaded={onFrameLoaded} onFailed={onFrameFailed} />
        </section>

        <div className="builder-bar">
          <p className="builder-bar-text" role="status">{barText}</p>
          <div className="builder-bar-actions">
            <Button variant="primary" disabled={!canCreate} busy={create.isPending} onClick={() => setConfirming(true)}>
              <Icon name="check" />{t('reports.create')}
            </Button>
          </div>
        </div>
      </div>

      <Dialog open={confirming} title={t('builder.confirm.title')} onClose={() => { if (!create.isPending) setConfirming(false); }}
        footer={<>
          <Button disabled={create.isPending} onClick={() => setConfirming(false)}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={create.isPending} disabled={!canCreate} onClick={() => create.mutate()}>{t('reports.create')}</Button>
        </>}>
        <ErrorMessage error={create.error} />
        <Facts items={[
          [t('builder.confirm.customer'), customer],
          [t('builder.confirm.report'), `${kindName}${dot}${periodName}`],
          ...(corrects ? [[t('builder.confirm.version'), t('builder.confirm.versionValue', { next: corrects.version + 1, version: corrects.version })] as [string, string]] : []),
          ...(withComment ? [[t('builder.commentLabel'), sentComment ?? t('ux.noComment')] as [string, string]] : []),
          [t('builder.confirm.delivery'), t('builder.confirm.deliveryValue')],
          [t('reports.language'), t(`language.${organization.reportLanguage}`)],
        ]} />
        {previous && <Notice tone="warn">{t('ux.otherDraft', { period: previous.name })}</Notice>}
        <p className="help">{t('builder.confirm.note')}</p>
      </Dialog>
    </div>
  );
}
