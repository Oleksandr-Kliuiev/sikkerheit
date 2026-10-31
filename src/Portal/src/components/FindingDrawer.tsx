import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { idempotencyKey, patch, post, request } from '../api/client';
import { org, useFinding, useFindingEvents, useRuns, useStaff } from '../api/hooks';
import type { CollectionRun, Finding, ScanRequest } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { formatDateTime, fromLocalInput, toLocalInput } from '../lib/format';
import { runFinished, verificationOutcome, verificationRoute, type VerificationOutcome } from '../lib/verification';
import { Icon } from './Icon';
import { FindingAteraLink } from './FindingAteraLink';
import { useToast } from './Toasts';
import { Badge, Button, Dialog, ErrorMessage, Facts, Field, Loading, Notice, SeverityBadge, useProblemText } from './ui';

export function subjectText(finding: Pick<Finding, 'subject'>, t: (key: string) => string): string {
  const { type, displayName, key } = finding.subject;
  if (type === 'tenant') return t('subject.tenant');
  // Customer-level checks (SYS-004..009) carry an internal key, not a name.
  if (type === 'organization') return displayName ?? t('subject.wholeOrganization');
  return displayName ?? key;
}

type Request = { kind: 'collection'; runId: string } | { kind: 'device'; expiresAt: string } | null;

function useFindingRefresh(organizationId: string, findingId: string) {
  const client = useQueryClient();
  return async (list = true) => {
    await client.invalidateQueries({ queryKey: ['finding', organizationId, findingId] });
    await client.invalidateQueries({ queryKey: ['finding-events', organizationId, findingId] });
    if (list) await client.invalidateQueries({ queryKey: ['findings'] });
  };
}

/**
 * A finding in a side panel (a sheet on phones). «Be om ny innsamling» asks the source that can prove the fix;
 * the panel shows the run and closes the case only when the fresh result is «Bestått» (cause source_change).
 * onClose tells whether the finding left the open queue, so the list can play the row out before it re-reads.
 */
export function FindingDrawer({ organizationId, findingId, organizationName, onClose }: {
  organizationId: string;
  findingId: string;
  organizationName?: string;
  onClose: (result: { resolved: boolean }) => void;
}) {
  const { t, locale, language } = useI18n();
  const { canWork } = useAuth();
  const toast = useToast();
  const [requested, setRequested] = useState<Request>(null);
  const poll = requested?.kind === 'device' ? 30_000 : undefined;
  const detail = useFinding(organizationId, findingId, language, poll);
  const events = useFindingEvents(organizationId, findingId, poll);
  const finding = detail.data?.finding;
  const outcome: VerificationOutcome = finding ? verificationOutcome(finding, events.data ?? []) : { kind: 'open' };
  const translated = detail.data?.contentLanguage === null || detail.data?.contentLanguage === language;

  // A fix confirmed while the panel is open is announced once.
  const announced = useRef<string | null>(null);
  useEffect(() => {
    if (!finding || !requested) return;
    if (outcome.kind === 'verified' && announced.current !== 'verified') {
      announced.current = 'verified';
      toast({ tone: 'good', text: t('verify.toastVerified', { title: finding.title }) });
    }
  }, [finding, outcome.kind, requested, t, toast]);

  return (
    <Dialog open variant="drawer" onClose={() => onClose({ resolved: finding?.technicalState === 'resolved' })}
      title={finding ? finding.title : t('common.loading')}
      header={finding && (
        <div className="drawer-badges">
          <SeverityBadge severity={finding.severity} resolved={finding.technicalState === 'resolved'} />
          <span className="mono muted">{finding.checkId}</span>
        </div>
      )}
      // Without actions (a reader, or a closed finding) there is no footer bar at all.
      footer={finding && detail.data && canWork && outcome.kind === 'open' ? (
        <DrawerActions organizationId={organizationId} finding={finding} etag={detail.data.etag}
          requested={requested} onRequested={setRequested} />
      ) : undefined}>
      {detail.isPending && <Loading />}
      <ErrorMessage error={detail.error} />
      {finding && detail.data && (
        <div className="finding">
          <p className="drawer-customer">
            {organizationName
              ? <Link to={`/organizations/${encodeURIComponent(organizationId)}`}>{organizationName}</Link>
              : <span className="muted">{subjectText(finding, t)}</span>}
          </p>
          {!translated && <Notice>{t('common.translationMissing')}</Notice>}
          <VerifyCard organizationId={organizationId} finding={finding} outcome={outcome} requested={requested}
            organizationName={organizationName} />
          {finding.technicalState === 'open' && finding.freshness === 'stale' && <Notice tone="warn">{t('finding.staleWarning')}</Notice>}
          <Facts items={[
            [t('findings.workflow'), <Badge key="w" tone={finding.workflowState === 'in_progress' ? 'info' : 'neutral'}>{t(`workflow.${finding.workflowState}`)}</Badge>],
            [t('findings.subject'), subjectText(finding, t)],
            [t('findings.opened'), formatDateTime(finding.openedAt, locale)],
            [t('findings.observed'), formatDateTime(finding.latestObservedAt, locale)],
          ]} />
          <section className="drawer-section">
            <h3>{t('finding.recommendation')}</h3>
            <p>{finding.recommendation}</p>
          </section>
          <WorkPanel organizationId={organizationId} finding={finding} etag={detail.data.etag} />
          <FindingAteraLink key={finding.id} finding={finding} etag={detail.data.etag} />
          <DecisionPanel organizationId={organizationId} finding={finding} etag={detail.data.etag} />
          <section className="drawer-section">
            <h3>{t('finding.history')}</h3>
            {events.isPending && <Loading />}
            <ol className="timeline">
              {[...(events.data ?? [])].reverse().map((event) => (
                <li key={event.id} className={event.eventType === 'resolved' && event.cause === 'source_change' ? 'timeline-good' : undefined}>
                  <time>{formatDateTime(event.occurredAt, locale)}</time>
                  <span>
                    {t(`event.${event.eventType}`)} <span className="muted">({t(`cause.${event.cause}`)})</span>
                    {event.toWorkflowState && <> → {t(`workflow.${event.toWorkflowState}`)}</>}
                  </span>
                </li>
              ))}
            </ol>
          </section>
        </div>
      )}
    </Dialog>
  );
}

function VerifyCard({ organizationId, finding, outcome, requested, organizationName }: {
  organizationId: string;
  finding: Finding;
  outcome: VerificationOutcome;
  requested: Request;
  organizationName?: string;
}) {
  const { t, locale } = useI18n();
  const runs = useRuns(organizationId, requested?.kind === 'collection');
  const refresh = useFindingRefresh(organizationId, finding.id);
  const run: CollectionRun | undefined = requested?.kind === 'collection' ? runs.data?.items.find((item) => item.id === requested.runId) : undefined;
  const finished = runFinished(run);
  const refreshed = useRef<string | null>(null);
  useEffect(() => {
    if (run && finished && refreshed.current !== run.id) {
      refreshed.current = run.id;
      // The queue re-reads when the panel closes, so its row can leave visibly.
      void refresh(false);
    }
  }, [run, finished, refresh]);

  if (outcome.kind === 'verified') {
    return (
      <div className="verify-card verify-good" role="status">
        <Icon name="check" className="verify-check" />
        <p><strong>{t('verify.verified', { time: formatDateTime(outcome.at, locale) })}</strong> {t('verify.verifiedHelp')}</p>
      </div>
    );
  }
  if (outcome.kind === 'closed') {
    return (
      <div className="verify-card" role="status">
        <Icon name="info" />
        <p>{t('verify.closed', { time: formatDateTime(outcome.at, locale), cause: outcome.cause ? t(`cause.${outcome.cause}`) : t('common.unknown') })}</p>
      </div>
    );
  }
  if (requested?.kind === 'device') {
    return (
      <div className="verify-card verify-running" role="status">
        <Icon name="clock" />
        <p>{t('devices.scanRequested', { time: formatDateTime(requested.expiresAt, locale) })} {t('verify.deviceHelp')}</p>
      </div>
    );
  }
  if (requested?.kind === 'collection') {
    if (run && finished && run.state === 'failed') {
      return (
        <div className="verify-card verify-warn" role="status">
          <Icon name="warning" />
          <p>{t('verify.failed', { reason: run.failureCode ? t(`runFailure.${run.failureCode}`) : t('runState.failed') })}</p>
        </div>
      );
    }
    if (run && finished) {
      return (
        <div className="verify-card verify-warn" role="status">
          <Icon name="warning" />
          <p><strong>{t('verify.still')}</strong> {t('verify.stillHelp', { time: formatDateTime(run.completedAt, locale) })}</p>
        </div>
      );
    }
    // The run's own progress (05 «Подключение M365 и сбор»): the module read now, then «Vurdering» once all are read.
    const progress = run?.state === 'running' ? run.progress : null;
    const step = !run || run.state === 'queued' ? 0 : progress?.phase === 'assessing' ? 2 : 1;
    const done = run?.capabilities.length ?? 0;
    const phase = step === 0 ? t('runState.queued') : progress ? t(`runPhase.${progress.phase}`) : t('runState.running');
    return (
      <div className="verify-card verify-running">
        <p>{t('verify.running', { name: organizationName ?? t('verify.theCustomer') })}</p>
        {/* Only a new phase is announced; the modules change every few seconds and stay in the trail. */}
        <p className="visually-hidden" role="status">{t('verify.phase', { phase })}</p>
        <ol className="trail" aria-label={t('verify.progress')}>
          {(['verify.stepQueued', 'verify.stepRunning', 'verify.stepAssess'] as const).map((key, index) => (
            <li key={key} className={index < step ? 'trail-done' : index === step ? 'trail-active' : undefined}>
              <span className="trail-stone" aria-hidden="true"><Icon name="check" /></span>
              <span className="trail-text">
                <span>{t(key)}</span>
                {index === 1 && step === 1 && progress?.module && (
                  <span className="trail-detail">
                    {t('verify.module', { module: t(`module.${progress.module}`), done, total: progress.modulesTotal })}
                  </span>
                )}
                {index === 2 && step === 2 && <span className="trail-detail">{t('verify.assessing')}</span>}
              </span>
            </li>
          ))}
        </ol>
        {progress && (
          <progress className="trail-progress" max={progress.modulesTotal} value={progress.phase === 'assessing' ? progress.modulesTotal : done}
            aria-label={t('verify.progress')} />
        )}
        <p className="help">{t('verify.runningHelp')}</p>
      </div>
    );
  }
  return null;
}

function DrawerActions({ organizationId, finding, etag, requested, onRequested }: {
  organizationId: string;
  finding: Finding;
  etag: string | null;
  requested: Request;
  onRequested: (request: Request) => void;
}) {
  const { t } = useI18n();
  const { staff } = useAuth();
  const toast = useToast();
  const problem = useProblemText();
  const client = useQueryClient();
  const refresh = useFindingRefresh(organizationId, finding.id);
  const route = verificationRoute(finding);
  const path = `${org(organizationId)}/findings/${finding.id}`;
  const runs = useRuns(organizationId, requested?.kind === 'collection');
  const run = requested?.kind === 'collection' ? runs.data?.items.find((item) => item.id === requested.runId) : undefined;
  const collecting = requested?.kind === 'collection' && !runFinished(run);
  const externalHelp = finding.subject.type === 'service' ? 'service.verify' : 'domain.verify';

  const take = useMutation({
    mutationFn: () => patch<Finding>(path, { assigneeId: staff.entraUserId, workflowState: 'in_progress' }, etag),
    onSuccess: async () => {
      const before = { assigneeId: finding.assigneeId, workflowState: finding.workflowState };
      await refresh();
      toast({
        tone: 'info', text: t('take.done'), undo: () => {
          void (async () => {
            try {
              const fresh = await request<Finding>(path);
              await patch<Finding>(path, before, fresh.etag);
              await refresh();
            } catch (error) {
              toast({ tone: 'warn', text: problem(error) });
            }
          })();
        },
      });
    },
  });
  const verify = useMutation({
    mutationFn: async (): Promise<Request> => {
      if (route.kind === 'external' || route.kind === 'scheduled') throw new Error(t(route.kind === 'external' ? externalHelp : 'verify.scheduled'));
      if (route.kind === 'device') {
        const scan = await post<ScanRequest>(`${org(organizationId)}/devices/${encodeURIComponent(route.deviceId)}/scan-requests`,
          { idempotencyKey: idempotencyKey(), reason: 'verify_remediation' });
        return { kind: 'device', expiresAt: scan.expiresAt };
      }
      // A second request while a run is open joins that run (05 «Подключение M365 и сбор»).
      const created = await post<CollectionRun>(`${org(organizationId)}/collection-runs`, { idempotencyKey: idempotencyKey() });
      return { kind: 'collection', runId: created.id };
    },
    onSuccess: async (next) => {
      onRequested(next);
      await client.invalidateQueries({ queryKey: ['runs', organizationId] });
    },
  });

  const decided = finding.workflowState === 'risk_accepted' || finding.workflowState === 'suppressed';
  const canTake = !decided && finding.assigneeId !== staff.entraUserId;
  return (
    <div className="drawer-actions">
      <ErrorMessage error={take.error ?? verify.error} />
      {route.kind === 'scheduled' && <p className="help">{t('verify.scheduled')}</p>}
      {route.kind === 'external' && <p className="help">{t(externalHelp)}{' '}
        <Link to={`/organizations/${finding.organizationId}/external-checks?view=runs`}>{t('external.open')}</Link></p>}
      <div className="button-row">
        {canTake && (
          <Button busy={take.isPending} onClick={() => take.mutate()}>{t('take.action')}</Button>
        )}
        {route.kind !== 'scheduled' && route.kind !== 'external' && (
          <Button variant="primary" busy={verify.isPending} disabled={collecting || requested?.kind === 'device'} onClick={() => verify.mutate()}>
            <Icon name="refresh" className={collecting ? 'spin' : undefined} />
            {collecting ? t('verify.collecting') : requested?.kind === 'device' ? t('verify.waiting') : t('verify.request')}
          </Button>
        )}
      </div>
    </div>
  );
}

function WorkPanel({ organizationId, finding, etag }: { organizationId: string; finding: Finding; etag: string | null }) {
  const { t } = useI18n();
  const { canWork } = useAuth();
  const staff = useStaff();
  const refresh = useFindingRefresh(organizationId, finding.id);
  const [assigneeId, setAssigneeId] = useState(finding.assigneeId ?? '');
  const [dueAt, setDueAt] = useState(toLocalInput(finding.dueAt));
  const path = `${org(organizationId)}/findings/${finding.id}`;
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => patch<Finding>(path, body, etag),
    onSuccess: () => refresh(),
  });
  if (!canWork) {
    return null;
  }
  const workers = (staff.data ?? []).filter((member) => member.active && member.roles.some((role) => role !== 'Reader'));
  const decided = finding.workflowState === 'risk_accepted' || finding.workflowState === 'suppressed';
  return (
    <section className="panel">
      <h3>{t('finding.work')}</h3>
      <ErrorMessage error={save.error} />
      <div className="form-row">
        <Field label={t('finding.assignee')}>
          {(id) => (
            <select id={id} value={assigneeId} onChange={(event) => setAssigneeId(event.target.value)}>
              <option value="">{t('finding.noAssignee')}</option>
              {workers.map((member) => (
                <option key={member.entraUserId} value={member.entraUserId}>
                  {member.displayName ?? member.entraUserId}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label={t('finding.dueAt')}>
          {(id) => <input id={id} type="datetime-local" value={dueAt} onChange={(event) => setDueAt(event.target.value)} />}
        </Field>
      </div>
      <div className="button-row">
        <Button busy={save.isPending} onClick={() => save.mutate({ assigneeId: assigneeId || null, dueAt: fromLocalInput(dueAt) })}>
          {t('finding.saveWork')}
        </Button>
        {!decided && finding.workflowState === 'new' && finding.technicalState === 'open' && (
          <Button busy={save.isPending} onClick={() => save.mutate({ workflowState: 'in_progress' })}>
            {t('finding.startWork')}
          </Button>
        )}
        {!decided && finding.workflowState === 'in_progress' && finding.technicalState === 'open' && (
          <Button busy={save.isPending} onClick={() => save.mutate({ workflowState: 'new' })}>
            {t('finding.backToNew')}
          </Button>
        )}
      </div>
    </section>
  );
}

function DecisionPanel({ organizationId, finding, etag }: { organizationId: string; finding: Finding; etag: string | null }) {
  const { t, locale } = useI18n();
  const { isAdmin, canWork } = useAuth();
  const refresh = useFindingRefresh(organizationId, finding.id);
  const [reason, setReason] = useState('');
  const [reviewAt, setReviewAt] = useState('');
  const decide = useMutation({
    mutationFn: (body: Record<string, unknown>) => post<Finding>(`${org(organizationId)}/findings/${finding.id}/risk-decisions`, body, etag),
    onSuccess: async () => {
      setReason('');
      setReviewAt('');
      await refresh();
    },
  });
  const decided = finding.workflowState === 'risk_accepted' || finding.workflowState === 'suppressed';
  if (!decided && (!isAdmin || finding.technicalState !== 'open')) {
    // A technician sees why the risk decision is missing instead of a silent gap; readers see no work controls.
    return canWork && !isAdmin && finding.technicalState === 'open'
      ? <p className="hint"><Icon name="info" />{t('finding.decisionAdminOnly')}</p>
      : null;
  }
  return (
    <section className="panel">
      <h3>{t('finding.decision')}</h3>
      {decided && (
        <p>
          <Badge tone="info">{t(`workflow.${finding.workflowState}`)}</Badge>{' '}
          {finding.workflowReason && t('finding.decidedReason', { reason: finding.workflowReason })}{' '}
          {finding.reviewAt && <span className="muted">{t('finding.reviewUntil', { time: formatDateTime(finding.reviewAt, locale) })}</span>}
        </p>
      )}
      {isAdmin && (
        <>
          <ErrorMessage error={decide.error} />
          {finding.technicalState === 'open' && (
            <>
              <p className="help">{t('finding.decisionHelp')}</p>
              <Field label={t('finding.reason')}>
                {(id) => <textarea id={id} value={reason} maxLength={1000} rows={3} onChange={(event) => setReason(event.target.value)} />}
              </Field>
              <Field label={t('finding.reviewAt')}>
                {(id) => <input id={id} type="datetime-local" value={reviewAt} onChange={(event) => setReviewAt(event.target.value)} />}
              </Field>
            </>
          )}
          <div className="button-row">
            {finding.technicalState === 'open' && (['risk_accepted', 'suppressed'] as const).map((decision) => (
              <Button key={decision} busy={decide.isPending} disabled={!reason.trim() || !reviewAt}
                onClick={() => decide.mutate({ decision, reason: reason.trim(), reviewAt: fromLocalInput(reviewAt) })}>
                {t(decision === 'risk_accepted' ? 'finding.accept' : 'finding.suppress')}
              </Button>
            ))}
            {decided && (
              <Button variant="danger" busy={decide.isPending} onClick={() => decide.mutate({ decision: 'withdrawn' })}>
                {t('finding.withdraw')}
              </Button>
            )}
          </div>
        </>
      )}
    </section>
  );
}
