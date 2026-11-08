import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router';
import { ApiError, post } from '../../api/client';
import { org, useOrganization, useReportBlocks, useReports, useReportSettings, useReportTemplates } from '../../api/hooks';
import type { Organization, Report, ReportComposition, ReportKindBlocks, ReportPreview, ReportTemplate } from '../../api/types';
import { Tip } from '../../components/Hint';
import { Icon } from '../../components/Icon';
import { useToast } from '../../components/Toasts';
import { Button, Dialog, ErrorMessage, Facts, Field, Loading, Notice } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { formatTime } from '../../lib/format';
import { monthLabel } from '../../lib/months';
import {
  canMove, choicesFrom, compositionOf, defaultTemplate, joinList, moved, periodFromKey, periodsFor, reportPeriodText, shownOrder, templateNameProblem,
  unsafeComment, versionsOf, type BlockChoices, type BlockId, type BuilderPeriod, type ReportKind,
} from '../../lib/report-builder';
import { useDebounced } from '../../lib/use-debounced';
import { useMatches } from '../../lib/use-narrow';
import { useNow } from '../../lib/use-now';
import { parseWeekKey } from '../../lib/weekly';
import { isDraftLink, ReportPreviewFrames } from './ReportPreviewFrames';

/** The value of the template picker while the draft is what an earlier version of the report held. */
const FROM_REPORT = 'from-report';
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

/** Everything the builder starts from: the block catalog, the templates, the customer's reports and the period in the address. */
function BuilderData({ organization }: { organization: Organization }) {
  const { t, locale } = useI18n();
  const [params, setParams] = useSearchParams();
  const catalog = useReportBlocks();
  const reports = useReports(organization.id);
  const replaces = params.get('replaces');
  const target = replaces ? reports.data?.items.find((report) => report.id === replaces) : undefined;
  const kind: ReportKind = target?.kind ?? (params.get('kind') === 'weekly' ? 'weekly' : 'monthly');
  const templates = useReportTemplates(kind);
  const settings = useReportSettings(organization.id, kind === 'weekly');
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
  const backTo = `/organizations/${encodeURIComponent(organization.id)}/reports`;

  if (organization.status !== 'active') return <Notice tone="warn">{t('problem.organization_inactive')}</Notice>;
  if (catalog.isPending || reports.isPending || templates.isPending || (kind === 'weekly' && settings.isPending)) return <Loading />;
  const blocks = catalog.data?.kinds.find((entry) => entry.kind === kind);
  if (!blocks || !reports.data) {
    return <ErrorMessage error={catalog.error ?? reports.error} onRetry={() => { void catalog.refetch(); void reports.refetch(); }} />;
  }
  if (replaces && (!target || target.state !== 'ready' || target.language !== organization.reportLanguage)) {
    return <Notice tone="warn">{t('builder.replaceMissing')} <Link to={backTo}>{t('builder.backToReports')}</Link></Notice>;
  }
  return (
    <Builder key={`${kind}:${replaces ?? ''}`} organization={organization} catalog={blocks} reports={reports.data.items} templates={templates.data ?? []}
      templatesError={templates.error} weeklyTemplateId={settings.data?.weeklyTemplateId ?? null} target={target} period={period} periods={periods}
      periodName={target ? reportPeriodText(target, locale) : periodName(period)} nameOf={periodName} backTo={backTo}
      onPeriod={(key) => setParams({ kind, period: key }, { replace: true })} />
  );
}

/** Where a draft starts: the earlier version it corrects, the customer's weekly template, or the built-in template of the kind. */
function startingPoint(catalog: ReportKindBlocks, templates: readonly ReportTemplate[], weeklyTemplateId: string | null, source: Report | null | undefined) {
  if (source?.composition) return { blocks: source.composition.blocks, templateId: FROM_REPORT, comment: source.composition.comment ?? '' };
  const customers = catalog.kind === 'weekly' ? templates.find((template) => template.id === weeklyTemplateId) : undefined;
  const template = customers ?? defaultTemplate(catalog, templates);
  return { blocks: template?.composition.blocks ?? catalog.defaultBlocks, templateId: template?.id ?? '', comment: '' };
}

function Part({ title, lead, children }: { title: ReactNode; lead?: ReactNode; children?: ReactNode }) {
  return <div className="builder-part"><h2>{title}</h2>{lead && <p className="help">{lead}</p>}{children}</div>;
}

interface BuilderProps {
  organization: Organization;
  catalog: ReportKindBlocks;
  reports: Report[];
  templates: ReportTemplate[];
  templatesError: unknown;
  weeklyTemplateId: string | null;
  target: Report | undefined;
  period: BuilderPeriod;
  periods: BuilderPeriod[];
  periodName: string;
  nameOf: (period: BuilderPeriod) => string;
  backTo: string;
  onPeriod: (key: string) => void;
}

/**
 * The report builder for one customer and one period: the choices on one side, the draft on the other. The draft comes from
 * live data and is stored nowhere; «Lag rapport» locks what the report holds, and the service never sends anything.
 */
function Builder({ organization, catalog, reports, templates, templatesError, weeklyTemplateId, target, period, periods, periodName, nameOf, backTo, onPeriod }: BuilderProps) {
  const { t, locale } = useI18n();
  const { isAdmin, staff } = useAuth();
  const navigate = useNavigate();
  const client = useQueryClient();
  const toast = useToast();
  const baseId = useId();
  const kind = catalog.kind;
  const customer = organization.name;
  const processing = staff.reportAutomation?.processingEnabled === true;
  const onePane = useMatches(ONE_COLUMN);

  const versions = versionsOf(reports, kind, period.periodStart, organization.reportLanguage);
  const latest = versions[0];
  const corrects = latest?.state === 'ready' ? latest : null;

  // A new version starts from what its report held; the first render decides, later changes of the list do not move the draft.
  const [start] = useState(() => startingPoint(catalog, templates, weeklyTemplateId, target ?? corrects));
  const [startedFrom] = useState(() => target ?? corrects);
  const [choices, setChoices] = useState<BlockChoices>(() => choicesFrom(catalog, start.blocks));
  const [templateId, setTemplateId] = useState(start.templateId);
  const [comment, setComment] = useState(start.comment);
  const [acceptedComment, setAcceptedComment] = useState(start.comment);
  const [pane, setPane] = useState<'config' | 'preview'>('config');
  const [moveNote, setMoveNote] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [saving, setSaving] = useState(false);
  const focusAfterMove = useRef<{ id: BlockId; step: -1 | 1 } | null>(null);

  const blocks = useMemo(() => compositionOf(catalog, choices), [catalog, choices]);
  const commentOn = kind === 'monthly' && choices.on.comment === true;
  const sentComment = commentOn && acceptedComment.trim() ? acceptedComment : undefined;
  const composition: ReportComposition = useMemo(() => ({ blocks, ...(sentComment ? { comment: sentComment } : {}) }), [blocks, sentComment]);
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

  const facts = useMemo(() => new Map(draft?.blocks.map((block) => [block.id, block])), [draft]);
  const locked = useMemo(() => new Set(catalog.blocks.filter((block) => block.lock === 'always' || facts.get(block.id)?.locked).map((block) => block.id)),
    [catalog, facts]);
  const order = useMemo(() => shownOrder(kind, choices.order, locked), [kind, choices.order, locked]);
  const lastBlocks = useMemo(() => new Set(catalog.blocks.filter((block) => block.tail).map((block) => block.id)), [catalog]);
  const movable = (id: BlockId) => !locked.has(id) && !lastBlocks.has(id);
  const nameOfBlock = (id: BlockId) => t(`reportBlock.${id}.name`);
  const left = order.filter((id) => !locked.has(id) && choices.on[id] !== true).map(nameOfBlock);
  const leftText = left.length ? joinList(locale, left) : t('builder.omittedNothing');

  useLayoutEffect(() => {
    const wanted = focusAfterMove.current;
    if (!wanted) return;
    focusAfterMove.current = null;
    const button = (step: -1 | 1) => document.getElementById(`${baseId}-${wanted.id}-${step === -1 ? 'up' : 'down'}`) as HTMLButtonElement | null;
    const same = button(wanted.step);
    (same && !same.disabled ? same : button(wanted.step === -1 ? 1 : -1))?.focus();
  }, [order, baseId]);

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
      toast({ tone: 'good', text: corrects ? t('builder.createdVersion', { version: corrects.version + 1, name: customer }) : t('builder.created', { name: customer }) });
      void navigate(backTo);
    },
  });

  const nameOfTemplate = (id: string) => (id === FROM_REPORT ? t('builder.fromReport', { version: startedFrom?.version ?? 1 })
    : templates.find((template) => template.id === id)?.name ?? '');

  function switchTemplate(id: string) {
    const blocksOfChoice = id === FROM_REPORT ? startedFrom?.composition?.blocks : templates.find((template) => template.id === id)?.composition.blocks;
    if (!blocksOfChoice) return;
    const before = { choices, templateId };
    const previous = nameOfTemplate(templateId);
    setChoices(choicesFrom(catalog, blocksOfChoice));
    setTemplateId(id);
    const commentLost = kind === 'monthly' && comment.trim() !== '' && !blocksOfChoice.some((block) => block.id === 'comment');
    toast({
      text: commentLost ? t('builder.templateSwitchedNoComment', { name: nameOfTemplate(id) }) : t('builder.templateSwitched', { name: nameOfTemplate(id), old: previous }),
      undo: () => {
        setChoices(before.choices);
        setTemplateId(before.templateId);
      },
    });
  }

  function toggle(id: BlockId, on: boolean) {
    setChoices((current) => ({ ...current, on: { ...current.on, [id]: on } }));
  }

  function setOption(id: BlockId, option: string, value: string) {
    setChoices((current) => ({ ...current, options: { ...current.options, [id]: { ...current.options[id], [option]: value } } }));
  }

  function move(id: BlockId, step: -1 | 1) {
    const next = moved(order, id, step);
    focusAfterMove.current = { id, step };
    setChoices((current) => ({ ...current, order: next }));
    setMoveNote(t('builder.moved', { name: nameOfBlock(id), position: next.indexOf(id) + 1, total: next.length }));
  }

  function onComment(text: string) {
    setComment(text);
    if (!unsafeComment(text)) setAcceptedComment(text);
  }

  function countText(id: BlockId): string | null {
    if (id === 'comment') return acceptedComment.trim() ? t('builder.commentWritten') : t('builder.commentEmpty');
    const count = facts.get(id)?.count ?? null;
    if (count === null) return null;
    if (id === 'asks' && count === 0) return t('builder.countNone');
    if (id === 'glance') return t(count === 1 ? 'builder.countCriticalOne' : 'builder.countCritical', { count });
    if (id === 'coverage') return t(count === 1 ? 'builder.countSourceOne' : 'builder.countSource', { count });
    if (id === 'wunknown') return t('builder.countUnknown', { count });
    return String(count);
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
  const ruleKeys = kind === 'weekly' ? ['builder.rule.weekly1', 'builder.rule.weekly2'] : ['builder.rule.monthly1', 'builder.rule.monthly2', 'builder.rule.monthly3'];
  const customerPath = `/organizations/${encodeURIComponent(organization.id)}`;

  return (
    <div className="builder-page">
      <nav className="crumbs" aria-label={t('orgs.crumbs')}>
        <Link to="/organizations" viewTransition>{t('orgs.title')}</Link>
        <Icon name="chevron" />
        <Link to={customerPath} viewTransition>{customer}</Link>
        <Icon name="chevron" />
        <Link to={backTo} viewTransition>{t('tabs.reports')}</Link>
        <Icon name="chevron" />
        <span aria-current="page">{heading}</span>
      </nav>
      <div className="page-header builder-header">
        <div>
          <h1 tabIndex={-1}>{heading}</h1>
          <p className="page-sub">{t('builder.sub', { customer, period: periodName })}</p>
        </div>
      </div>
      <div className="builder" data-pane={pane}>
        <div className="segmented-control builder-switch" role="group" aria-label={t('builder.viewLabel')}>
          <button type="button" className="segment" aria-pressed={pane === 'config'} onClick={() => setPane('config')}>{t('builder.paneConfig')}</button>
          <button type="button" className="segment" aria-pressed={pane === 'preview'} onClick={() => setPane('preview')}>{t('builder.panePreview')}</button>
        </div>

        <section className="card builder-config" aria-label={t('builder.configLabel')}>
          {corrects && <Notice>{t('builder.versionNote', { period: periodName, version: corrects.version, next: corrects.version + 1 })}</Notice>}
          {latest?.state === 'failed' && <Notice tone="warn">{t('builder.failedExisting', { period: periodName })}</Notice>}
          <Part title={t('builder.aboutTitle')}>
            <ErrorMessage error={templatesError} />
            <Field label={t('builder.template')} help={templateId === FROM_REPORT ? t('builder.fromReportHelp', { version: startedFrom?.version ?? 1 })
              : templates.find((template) => template.id === templateId)?.description}>
              {(id) => (
                <select id={id} value={templateId} onChange={(event) => switchTemplate(event.target.value)}>
                  {startedFrom?.composition && <option value={FROM_REPORT}>{nameOfTemplate(FROM_REPORT)}</option>}
                  {templates.map((template) => <option key={template.id} value={template.id}>{template.name}</option>)}
                </select>
              )}
            </Field>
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
                      {periods.map((item) => <option key={item.key} value={item.key}>{nameOf(item)}</option>)}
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

          <Part title={t('builder.content')} lead={<>{t('builder.contentLead')} <Tip label={t('builder.lockTip')} title={t('builder.lockTitle')} text={t('builder.lockText')} /></>}>
            <ul className="builder-blocks">
              {order.map((id) => {
                const info = catalog.blocks.find((block) => block.id === id)!;
                const name = nameOfBlock(id);
                const isLocked = locked.has(id);
                const on = isLocked || choices.on[id] === true;
                const describedBy = `${baseId}-${id}-text`;
                const chip = countText(id);
                const up = canMove(order, id, -1, movable);
                const down = canMove(order, id, 1, movable);
                return (
                  <li key={id} className={`builder-block${on ? '' : ' builder-block-off'}`}>
                    <label className="builder-block-label">
                      <input type="checkbox" checked={on} disabled={isLocked} aria-describedby={describedBy}
                        onChange={(event) => toggle(id, event.target.checked)} />
                      <span className="builder-block-name">{name}</span>
                    </label>
                    {(chip || up || down) && (
                      <div className="builder-block-side">
                        {chip && <span className="badge builder-count">{chip}<span className="visually-hidden"> {t('builder.countNote')}</span></span>}
                        {(up || down) && (
                          <>
                            <button type="button" id={`${baseId}-${id}-up`} className="icon-button builder-move" disabled={!up}
                              aria-label={t('builder.moveUp', { name })} onClick={() => move(id, -1)}><Icon name="arrowUp" /></button>
                            <button type="button" id={`${baseId}-${id}-down`} className="icon-button builder-move" disabled={!down}
                              aria-label={t('builder.moveDown', { name })} onClick={() => move(id, 1)}><Icon name="arrowDown" /></button>
                          </>
                        )}
                      </div>
                    )}
                    <div className="builder-block-body" id={describedBy}>
                      <span className="builder-block-text">{t(`reportBlock.${id}.desc`)}</span>
                      {isLocked && <span className="builder-lock"><Icon name="lock" />{t(`reportBlock.${id}.lock`)}</span>}
                    </div>
                    {info.options.map((option) => (
                      <div key={option.id} className="segmented-control builder-options" role="group" aria-label={t('builder.optionsLabel', { name })}>
                        {option.values.map((item) => (
                          <button key={item.value} type="button" className="segment" disabled={!on} aria-pressed={choices.options[id]?.[option.id] === item.value}
                            onClick={() => setOption(id, option.id, item.value)}>
                            {t(`reportBlock.option.${option.id}.${item.value}`)}
                          </button>
                        ))}
                      </div>
                    ))}
                    {id === 'comment' && kind === 'monthly' && (
                      <div className="builder-comment">
                        <Field label={t('builder.commentLabel')} help={t('builder.commentHelp')}>
                          {(fieldId) => <textarea id={fieldId} rows={4} maxLength={1000} value={comment} placeholder={t('builder.commentPlaceholder')} disabled={!on}
                            aria-invalid={commentOk ? undefined : true} onChange={(event) => onComment(event.target.value)} />}
                        </Field>
                        {!commentOk && <p className="builder-field-error" role="alert">{t('builder.commentInvalid')}</p>}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
            <p className="visually-hidden" role="status">{moveNote}</p>
          </Part>

          <Part title={t('builder.rulesTitle')}>
            <ul className="builder-rules">
              {[...ruleKeys, 'builder.rule.common1', 'builder.rule.common2', 'builder.rule.common3', 'builder.rule.common4'].map((key) => (
                <li key={key}><Icon name="check" /><span>{t(key)}</span></li>
              ))}
            </ul>
          </Part>

          <Part title={t('builder.deliveryTitle')} lead={t('builder.deliveryText')} />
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
            <p className="builder-omitted">
              <strong>{t('builder.omitted')}</strong> {leftText}{commentOn && !acceptedComment.trim() ? ` · ${t('builder.commentOmitted')}` : ''}
            </p>
          </div>
          <ReportPreviewFrames href={hold || badLink ? null : draft?.href ?? null} title={t('builder.frameTitle', { report: kindName, customer, period: periodName })}
            waiting={preview.isError ? '' : t('builder.previewLoading')} onLoaded={onFrameLoaded} onFailed={onFrameFailed} />
        </section>

        <div className="builder-bar">
          <p className="builder-bar-text" role="status">{barText}</p>
          <div className="builder-bar-actions">
            {isAdmin && <Button onClick={() => setSaving(true)}>{t('builder.saveAs')}</Button>}
            <Button variant="primary" disabled={!canCreate} busy={create.isPending} onClick={() => setConfirming(true)}>
              <Icon name="check" />{t('reports.create')}
            </Button>
          </div>
        </div>
      </div>

      <Dialog open={confirming} title={t('builder.confirm.title')} onClose={() => setConfirming(false)}
        footer={<>
          <Button onClick={() => setConfirming(false)}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={create.isPending} onClick={() => create.mutate()}>{t('reports.create')}</Button>
        </>}>
        <ErrorMessage error={create.error} />
        <Facts items={[
          [t('builder.confirm.customer'), customer],
          [t('builder.confirm.report'), `${kindName} · ${periodName}`],
          ...(corrects ? [[t('builder.confirm.version'), t('builder.confirm.versionValue', { next: corrects.version + 1, version: corrects.version })] as [string, string]] : []),
          [t('builder.confirm.omitted'), leftText],
          [t('builder.confirm.delivery'), t('builder.confirm.deliveryValue')],
          [t('reports.language'), t(`language.${organization.reportLanguage}`)],
        ]} />
        <p className="help">{t('builder.confirm.note')}</p>
      </Dialog>

      <SaveTemplateDialog open={saving} onClose={() => setSaving(false)} kind={kind} templates={templates} templateName={templateId === FROM_REPORT ? '' : nameOfTemplate(templateId)}
        blocks={blocks} onSaved={(template) => {
          setTemplateId(template.id);
          setSaving(false);
          toast({ tone: 'good', text: t('builder.saved', { name: template.name }) });
        }} />
    </div>
  );
}

/** «Lagre som mal»: the blocks, their order and options under a name of its own; data and the comment stay out of it. */
function SaveTemplateDialog({ open, onClose, kind, templates, templateName, blocks, onSaved }: {
  open: boolean;
  onClose: () => void;
  kind: ReportKind;
  templates: ReportTemplate[];
  templateName: string;
  blocks: ReportComposition['blocks'];
  onSaved: (template: ReportTemplate) => void;
}) {
  const { t } = useI18n();
  const client = useQueryClient();
  const formId = useId();
  const errorId = useId();
  const [name, setName] = useState('');
  const [wasOpen, setWasOpen] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  // The field starts with a proposal each time the dialog opens.
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) {
      setName(templateName ? t('builder.saveCopy', { name: templateName }) : '');
      setProblem(null);
    }
  }
  const save = useMutation({
    mutationFn: (chosen: string) => post<ReportTemplate>('/api/v1/report-templates', {
      kind, name: chosen, description: templateName ? t('builder.saveDescription', { name: templateName }) : '', composition: { blocks },
    }),
    onSuccess: async (created) => {
      await client.invalidateQueries({ queryKey: ['report-templates'] });
      onSaved(created);
    },
    onError: (error) => {
      if (error instanceof ApiError && error.code === 'validation_failed') setProblem('templateName.taken');
    },
  });
  function submit(event: FormEvent) {
    event.preventDefault();
    const found = templateNameProblem(name, templates);
    setProblem(found);
    if (!found) save.mutate(name.trim());
  }
  return (
    <Dialog open={open} title={t('builder.saveTitle')} onClose={onClose}
      footer={<>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button variant="primary" type="submit" form={formId} busy={save.isPending}>{t('builder.saveSubmit')}</Button>
      </>}>
      <form id={formId} noValidate onSubmit={submit}>
        <p className="help builder-dialog-lead">{t('builder.saveLead')}</p>
        {!problem && <ErrorMessage error={save.error instanceof ApiError && save.error.code === 'validation_failed' ? null : save.error} />}
        <Field label={t('builder.saveName')}>
          {(id) => <input id={id} value={name} maxLength={80} aria-invalid={problem ? true : undefined} aria-describedby={problem ? errorId : undefined}
            onChange={(event) => { setName(event.target.value); setProblem(null); }} />}
        </Field>
        {problem && <p id={errorId} className="builder-field-error" role="alert">{t(problem)}</p>}
        <p className="help">{t('builder.saveScope')}</p>
      </form>
    </Dialog>
  );
}
