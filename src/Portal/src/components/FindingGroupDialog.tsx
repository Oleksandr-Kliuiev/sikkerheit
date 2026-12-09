import { useMutation, useQueries, useQueryClient } from '@tanstack/react-query';
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type MouseEvent } from 'react';
import { get, idempotencyKey, post } from '../api/client';
import { org, useCheckAssessments, usePolicyRevisions, useRuns } from '../api/hooks';
import type { components } from '../api/schema';
import type { Assessment, CollectionRun, ScanRequest } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { needsTicket } from '../lib/atera-ticket';
import { useAuth } from '../lib/auth';
import { sourceOf } from '../lib/check-sources';
import { factTable } from '../lib/finding-facts';
import { ageInDays, type FindingGroup } from '../lib/finding-groups';
import { codeParts, findingHelp } from '../lib/finding-help';
import { formatDateTime } from '../lib/format';
import { subjectsLine, type TicketLine } from '../lib/group-follow-up';
import generatedDefaults from '../lib/policy-defaults.g.json';
import { runFinished, verificationRoute } from '../lib/verification';
import { FindingWork } from './FindingAteraLink';
import { subjectText } from './FindingDrawer';
import { GroupFollowUp, GroupHistory } from './GroupFollowUp';
import { GroupTicketChangeDialog, GroupTicketDialog } from './GroupTicketDialog';
import { Icon } from './Icon';
import { RunTrail } from './RunTrail';
import { useToast } from './Toasts';
import { Button, Dialog, ErrorMessage, Notice, SeverityBadge } from './ui';

type DeviceCheckReview = components['schemas']['DeviceCheckReview'];
const defaults = generatedDefaults as { checks: Record<string, { parameters?: Record<string, unknown> }> };

/** «Gjelder»: the PCs or accounts of a group in words, at most three names and the rest as a number. */
export function scopeText(group: FindingGroup, t: (key: string, values?: Record<string, string | number>) => string): string {
  const first = group.findings[0];
  if (group.findings.length === 1 && first && (first.subject.type === 'organization' || first.subject.type === 'tenant')) {
    return subjectText(first, t);
  }
  return subjectsLine(group.area, group.findings, (finding) => subjectText(finding, t), t);
}

/** A command too long for a line of text stands on its own lines and is selected whole with one click, ready to copy. */
const longCommand = 60;

function Code({ value }: { value: string }) {
  return <>{codeParts(value).map((part, index) => (part.code
    ? <code key={index} className={part.text.length > longCommand ? 'code-command' : undefined}>{part.text}</code>
    : <span key={index}>{part.text}</span>))}</>;
}

type Recheck = { kind: 'device'; count: number } | { kind: 'collection'; runId: string };

/**
 * A deviation of one check at one customer, for every PC or account it holds: the facts the service saw, why it matters,
 * how to check by hand, the steps, and what closes it. «Forrige» and «Neste» walk the list as filtered. The work on it is
 * here too, for all its PCs or accounts at once: the Atera tickets, accepted risk and the history (owner review 2026-12-09:
 * one dialog, no side panel for an open deviation).
 */
export function FindingGroupDialog({ groups, index, organizationName, onIndex, onClose }: {
  groups: FindingGroup[];
  index: number;
  organizationName?: string;
  onIndex: (index: number) => void;
  onClose: () => void;
}) {
  const { t, locale, language } = useI18n();
  const { canWork } = useAuth();
  const client = useQueryClient();
  const toast = useToast();
  const group = groups[index]!;
  const { organizationId, checkId } = group;
  const assessments = useCheckAssessments(organizationId, checkId, language);
  const policy = usePolicyRevisions(organizationId).data?.items?.[0]?.configuration as
    { checks?: Record<string, { parameters?: Record<string, unknown> }> } | undefined;
  const parameters = policy?.checks?.[checkId]?.parameters ?? defaults.checks[checkId]?.parameters ?? {};
  const deviceIds = checkId === 'WIN-016'
    ? [...new Set(group.findings.map((finding) => finding.subject.deviceId ?? finding.subject.key))] : [];
  const reviews = useQueries({
    queries: deviceIds.map((deviceId) => ({
      queryKey: ['device-check-review', organizationId, deviceId],
      queryFn: () => get<DeviceCheckReview>(`${org(organizationId)}/devices/${encodeURIComponent(deviceId)}/check-review`),
    })),
  });

  const byFinding = useMemo(() => {
    const map = new Map<string, Assessment | null | undefined>();
    if (!assessments.data) return map;
    const bySubject = new Map(assessments.data.map((item) => [`${item.subject.type}:${item.subject.key}`, item]));
    for (const finding of group.findings) map.set(finding.id, bySubject.get(`${finding.subject.type}:${finding.subject.key}`) ?? null);
    return map;
  }, [assessments.data, group.findings]);
  const reviewMap = new Map(deviceIds.map((deviceId, position) => [deviceId, reviews[position]?.data]));
  const table = factTable(checkId, {
    findings: group.findings, assessments: byFinding, parameters, reviews: reviewMap,
    subject: (finding) => subjectText(finding, t), t, locale,
  });
  const help = findingHelp(checkId, group.findings[0]?.recommendation ?? '', t);
  const observed = group.findings.map((finding) => finding.latestObservedAt).sort().at(-1);

  // «Neste» shows the next deviation from its top, not where the reader left the previous one.
  const top = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const body = top.current?.closest('.dialog-body');
    if (body) body.scrollTop = 0;
  }, [group.key]);

  const route = verificationRoute(group.findings[0]!);
  const recheck = useMutation({
    mutationFn: async (): Promise<Recheck> => {
      if (route.kind === 'collection') {
        // A second request while a run is open joins that run (05 «Подключение M365 и сбор»).
        const run = await post<CollectionRun>(`${org(organizationId)}/collection-runs`, { idempotencyKey: idempotencyKey() });
        return { kind: 'collection', runId: run.id };
      }
      const devices = [...new Set(group.findings.flatMap((finding) => {
        const each = verificationRoute(finding);
        return each.kind === 'device' ? [each.deviceId] : [];
      }))];
      await Promise.all(devices.map((deviceId) => post<ScanRequest>(
        `${org(organizationId)}/devices/${encodeURIComponent(deviceId)}/scan-requests`,
        { idempotencyKey: idempotencyKey(), reason: 'verify_remediation' })));
      return { kind: 'device', count: devices.length };
    },
    onSuccess: () => void client.invalidateQueries({ queryKey: ['runs', organizationId] }),
  });
  const { reset } = recheck;
  useEffect(() => reset(), [group.key, reset]);

  // A Microsoft 365 collection is followed here until it ends; the lists are then read again. A deviation that is gone
  // leaves the list and this dialog with it, so that is said in a notice that outlives the dialog.
  const runId = recheck.data?.kind === 'collection' ? recheck.data.runId : null;
  const runs = useRuns(organizationId, runId !== null);
  const run = runId ? runs.data?.items.find((item) => item.id === runId) : undefined;
  const collecting = runId !== null && !runFinished(run);
  const settled = useRef<string | null>(null);
  const { title } = group;
  useEffect(() => {
    if (!run || !runFinished(run) || settled.current === run.id) return;
    settled.current = run.id;
    void (async () => {
      await Promise.all([
        client.invalidateQueries({ queryKey: ['findings'] }),
        client.invalidateQueries({ queryKey: ['assessments-check', organizationId, checkId] }),
      ]);
      const open = client.getQueryData<{ checkId: string }[]>(['findings', organizationId, 'open-all', language]);
      if (run.state !== 'failed' && open && !open.some((finding) => finding.checkId === checkId)) {
        toast({ tone: 'good', text: t('verify.toastVerified', { title }) });
      }
    })();
  }, [run, client, organizationId, checkId, language, title, t, toast]);

  const ticketable = group.findings.filter(needsTicket);
  // The dialog on top: a new ticket for the deviation, or the link of one ticket that follows it already.
  const [ticket, setTicket] = useState<'create' | TicketLine | null>(null);
  const ticketOpener = useRef<HTMLElement | null>(null);
  function openTicket(event: MouseEvent<HTMLElement>, which: 'create' | TicketLine = 'create') {
    ticketOpener.current = event.currentTarget;
    setTicket(which);
  }
  function closeTicket() {
    setTicket(null);
    // The button may be gone: a saved link leaves nothing to create, a removed one no line to change.
    window.requestAnimationFrame(() => (ticketOpener.current?.isConnected ? ticketOpener.current : follow.current)?.focus());
  }
  const follow = useRef<HTMLDivElement>(null);

  const canRecheck = route.kind === 'collection' || route.kind === 'device';
  const columns = table.columns.length;
  return (
    <>
      {ticket === 'create' && (
        <GroupTicketDialog group={group} findings={ticketable} organizationName={organizationName} help={help}
          subjects={table.rows.map((row) => row.subject)} onClose={closeTicket} />
      )}
      {ticket && ticket !== 'create' && <GroupTicketChangeDialog line={ticket} onClose={closeTicket} />}
      <Dialog open wide closeOnBackdrop className="group-dialog" title={group.title} onClose={onClose}
        header={(
          <div className="drawer-badges">
            <SeverityBadge severity={group.severity} />
            <span className="muted">
              <span className="mono">{checkId}</span>
              {' · '}{t('groupDialog.opened', { date: formatDateTime(group.openedAt, locale), count: ageInDays(group.openedAt) })}
            </span>
          </div>
        )}
        footer={(
          <div className="group-dialog-footer">
            <div className="group-dialog-nav">
              <Button disabled={index === 0} onClick={() => onIndex(index - 1)}>
                <Icon name="chevron" className="icon-flip" />{t('groupDialog.previous')}
              </Button>
              <span className="muted" aria-live="polite">{t('groupDialog.position', { current: index + 1, total: groups.length })}</span>
              <Button disabled={index >= groups.length - 1} onClick={() => onIndex(index + 1)}>
                {t('groupDialog.next')}<Icon name="chevron" />
              </Button>
            </div>
            {canWork && (
              <div className="button-row">
                {canRecheck && (
                  <Button busy={recheck.isPending} disabled={collecting || recheck.data?.kind === 'device'} onClick={() => recheck.mutate()}>
                    <Icon name="refresh" className={collecting ? 'spin' : undefined} />
                    {collecting ? t('verify.collecting') : recheck.data?.kind === 'device' ? t('verify.waiting') : t('verify.request')}
                  </Button>
                )}
                {ticketable.length > 0 && (
                  <Button variant="primary" onClick={(event) => openTicket(event)}><Icon name="copy" />{t('ateraLink.create')}</Button>
                )}
              </div>
            )}
          </div>
        )}>
        <div ref={top} className="group-dialog-content">
          <p className="group-dialog-scope">
            {scopeText(group, t)}
            {organizationName && <> · {organizationName}</>}
          </p>
          {recheck.data?.kind === 'device' && (
            <Notice tone="good">
              {t(`groupDialog.recheckDevices.${recheck.data.count === 1 ? 'one' : 'other'}`, { count: recheck.data.count })}
            </Notice>
          )}
          {runId !== null && collecting && <RunTrail run={run} name={organizationName ?? t('verify.theCustomer')} />}
          {run && !collecting && (
            <div className="verify-card verify-warn" role="status">
              <Icon name="warning" />
              {run.state === 'failed'
                ? <p>{t('verify.failed', { reason: run.failureCode ? t(`runFailure.${run.failureCode}`) : t('runState.failed') })}</p>
                : <p><strong>{t('verify.still')}</strong> {t('verify.stillHelp', { time: formatDateTime(run.completedAt, locale) })}</p>}
            </div>
          )}
          {!canRecheck && <p className="help">{t(route.kind === 'external' ? 'domain.verify' : 'verify.scheduled')}</p>}
          <ErrorMessage error={recheck.error} />

          <section className="group-section" aria-labelledby={`facts-${group.key}`}>
            <h3 id={`facts-${group.key}`}>{t('groupDialog.facts')}</h3>
            <p className="help">
              {t('groupDialog.source', { source: t(`how.source.${sourceOf(checkId)}.name`) })}
              {observed && <> · {t('groupDialog.observed', { date: formatDateTime(observed, locale) })}</>}
            </p>
            <ErrorMessage error={assessments.error} onRetry={() => void assessments.refetch()} />
            <div className="table-wrap facts-table-wrap">
              <table className="table facts-table">
                <thead>
                  <tr>
                    <th scope="col">{t(`groupDialog.subject.${group.area}`)}</th>
                    {table.columns.map((column) => <th key={column} scope="col">{column}</th>)}
                    <th scope="col">{t('findings.workflow')}</th>
                  </tr>
                </thead>
                <tbody>
                  {table.rows.map((row, position) => (
                    <tr key={`${row.finding.id}:${position}`}>
                      <th scope="row">{row.subject}</th>
                      {row.cells.length < columns
                        ? <td colSpan={columns}>{row.cells[0]?.text}</td>
                        : row.cells.map((cell, cellIndex) => (
                          <td key={cellIndex} data-label={table.columns[cellIndex]}
                            className={[cell.bad ? 'fact-bad' : '', cell.mono ? 'mono fact-mono' : ''].filter(Boolean).join(' ') || undefined}>
                            {cell.text}
                          </td>
                        ))}
                      {/* Where the work is followed, once per finding: rows of the same finding (Atera agents of SYS-004) share the first row's. */}
                      {position === 0 || table.rows[position - 1]!.finding.id !== row.finding.id
                        ? <td className="fact-work" data-label={t('findings.workflow')}><FindingWork finding={row.finding} /></td>
                        : <td className="fact-work fact-work-same" />}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {help.note && <p className="help group-note">{help.note}</p>}
          </section>

          {help.risk && (
            <section className="group-section">
              <h3>{t('groupDialog.risk')}</h3>
              <p>{help.risk}</p>
            </section>
          )}
          {help.verify && (
            <section className="group-section">
              <h3>{t('groupDialog.verify')}</h3>
              <p><Code value={help.verify} /></p>
            </section>
          )}
          {help.steps.length > 0 && (
            <section className="group-section">
              <h3>{t('groupDialog.steps')}</h3>
              <ol className="group-steps">{help.steps.map((step, position) => <li key={position}><Code value={step} /></li>)}</ol>
              {help.closes && <p className="help">{help.closes}</p>}
            </section>
          )}

          <div ref={follow} tabIndex={-1} className="group-follow-anchor">
            <GroupFollowUp key={group.key} group={group} onChangeTicket={(line, event) => openTicket(event, line)} />
          </div>
          <GroupHistory key={`history:${group.key}`} group={group} />
          <details className="group-technical">
            <summary>{t('groupDialog.technical')}</summary>
            {group.findings.map((finding) => {
              const assessment = byFinding.get(finding.id);
              return (
                <div key={finding.id} className="group-technical-item">
                  <p><strong>{subjectText(finding, t)}</strong>{assessment?.explanation ? ` — ${assessment.explanation}` : ''}</p>
                  {assessment?.evidence && <pre className="mono">{JSON.stringify(assessment.evidence, null, 2)}</pre>}
                </div>
              );
            })}
          </details>
        </div>
      </Dialog>
    </>
  );
}
