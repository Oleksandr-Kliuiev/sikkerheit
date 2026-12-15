import { useDraftAction } from './DraftGuard';
import { useMutation, useQueries, useQueryClient } from '@tanstack/react-query';
import { useEffect, useLayoutEffect, useId, useRef, useState, type FormEvent, type MouseEvent } from 'react';
import { Link } from 'react-router';
import { complete, reviewDates, writeGroup } from '../lib/finding-batch';
import { BatchStatus } from './BatchStatus';
import { all, org, useStaff } from '../api/hooks';
import type { Finding, FindingEvent } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { isDecided, needsTicket, previousTicket } from '../lib/atera-ticket';
import { useAuth } from '../lib/auth';
import type { FindingGroup } from '../lib/finding-groups';
import { dot, formatDate, formatDateTime } from '../lib/format';
import { decisionLines, extendable, mergeHistory, subjectsLine, subjectsShort, ticketLines, type TicketLine } from '../lib/group-follow-up';
import { historyText } from '../lib/history';
import { useNow } from '../lib/use-now';
import { subjectText } from './FindingDrawer';
import { AteraTicketLink } from './FindingAteraLink';
import { Icon } from './Icon';
import { useToast } from './Toasts';
import { Badge, Button, ErrorMessage, Field, Loading } from './ui';
import { Whole } from './Whole';

/**
 * «Arbeid» of a deviation, for all its PCs or accounts at once: the Atera tickets that follow it and the risk decisions.
 * What the side panel held per PC or account is here per deviation (owner review 2026-12-09: one dialog, no panel).
 */
export function GroupFollowUp({ group, onChangeTicket, onDraft }: {
  onDraft?: (dirty: boolean) => void;
  group: FindingGroup;
  /** Opens the dialog that changes or removes the link of one ticket on every finding it follows. */
  onChangeTicket: (line: TicketLine, event: MouseEvent<HTMLElement>) => void;
}) {
  const { t, locale } = useI18n();
  const { canWork } = useAuth();
  const heading = useId();
  const name = (finding: Finding) => subjectText(finding, t);
  const several = group.findings.length > 1;
  const tickets = ticketLines(group.findings);
  const without = group.findings.filter(needsTicket);
  return (
    <section className="group-section group-follow" aria-labelledby={heading}>
      <h3 id={heading}>{t('findings.workflow')}</h3>
      <div className="group-follow-block">
        <h4>{t('ateraLink.title')}</h4>
        {tickets.length === 0 && <p>{t(without.length > 0 ? 'ateraLink.none' : 'groupFollow.ticketNotNeeded')}</p>}
        {tickets.length > 0 && (
          <ul className="group-follow-list">
            {tickets.map((line) => (
              <li key={line.url}>
                <span>
                  <AteraTicketLink url={line.url} />
                  {several && <>{dot}<Whole text={subjectsLine(group.area, line.findings, name, t)} /></>}
                  <span className="muted">{dot}<span className="whole">{t('groupFollow.linked', { time: formatDate(line.linkedAt, locale) })}</span></span>
                </span>
                {line.findings.some(previousTicket) && <strong className="group-follow-returned">{t('ateraLink.recurrence')}</strong>}
                {canWork && <Button variant="link" onClick={(event) => onChangeTicket(line, event)}>{t('ateraLink.change')}</Button>}
              </li>
            ))}
            {without.length > 0 && <li><Whole text={t('groupFollow.noTicket', { scope: subjectsLine(group.area, without, name, t) })} /></li>}
          </ul>
        )}
        <p className="help">{t('groupFollow.ticketHelp')}</p>
      </div>
      <GroupDecision group={group} onDraft={onDraft} />
    </section>
  );
}

type Decision = { findings: Finding[]; body: { decision: 'risk_accepted'; reason: string; reviewAt: string } | { decision: 'withdrawn' } };

/**
 * Accepted risk for a deviation: one reason and one review date for the PCs or accounts chosen, all of them by default.
 * The service keeps one decision per finding, so each is saved with its own revision, read just before.
 */
function GroupDecision({ group, onDraft }: { group: FindingGroup; onDraft: ((dirty: boolean) => void) | undefined }) {
  const { t, locale } = useI18n();
  const { isAdmin, canWork } = useAuth();
  const client = useQueryClient();
  const toast = useToast();
  const name = (finding: Finding) => subjectText(finding, t);
  const several = group.findings.length > 1;
  const decisions = decisionLines(group.findings);
  const available = group.findings.filter((finding) => !isDecided(finding));
  const now = useNow();

  const [form, setForm] = useState<Finding[] | null>(null);
  const undecided = form ?? available;
  const [excluded, setExcluded] = useState<ReadonlySet<string>>(new Set());
  const [reason, setReason] = useState('');
  // Reviewed in half a year unless the administrator picks another date; the service allows at most one year.
  const dates = reviewDates(now);
  const [reviewAt, setReviewAt] = useState(dates.preset);
  const dirty = !!form && (!!reason || excluded.size > 0 || reviewAt !== dates.preset);
  const guard = useDraftAction(dirty);
  const dateError = useId();
  useLayoutEffect(() => { onDraft?.(dirty); }, [onDraft, dirty]);
  const reviewEnd = new Date(`${reviewAt}T23:59`).getTime();
  const validDate = reviewAt >= dates.min && reviewAt <= dates.max && reviewEnd > now && reviewEnd <= dates.limit;
  const chosen = undecided.filter((finding) => !excluded.has(finding.id));
  const master = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (master.current) master.current.indeterminate = chosen.length > 0 && chosen.length < undecided.length;
  });
  const reasonField = useRef<HTMLTextAreaElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const block = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (form) reasonField.current?.focus();
  }, [form]);

  const decide = useMutation({
    mutationFn: async ({ findings, body }: Decision) => {
      const accept = body.decision === 'risk_accepted';
      try {
        const result = await writeGroup(findings, 'risk-decisions', body, row => isDecided(row) !== accept);
        return { accept, result };
      } finally {
        // Also after an error half-way: the list shows which PCs or accounts the decision reached.
        await Promise.all([
          client.invalidateQueries({ queryKey: ['findings'] }),
          client.invalidateQueries({ queryKey: ['finding'] }),
          client.invalidateQueries({ queryKey: ['finding-events'] }),
          client.invalidateQueries({ queryKey: ['organizations'] }),
        ]);
      }
    },
    onSuccess: ({ accept, result }) => {
      if (!complete(result)) {
        if (accept && form) {
          const pending = [...result.failed, ...result.remaining];
          setForm(pending.length ? pending : null);
          setExcluded(new Set());
        }
        return;
      }
      const saved = result.saved.length;
      if (accept) {
        setForm(null);
        setReason('');
        setExcluded(new Set());
      }
      toast({ tone: 'good', text: t(`groupFollow.${accept ? 'accepted' : 'withdrawn'}.${saved === 1 ? 'one' : 'other'}`, { count: saved }) });
      // The button that was pressed is gone with the form or the decision: focus stays in this block.
      window.requestAnimationFrame(() => (opener.current?.isConnected ? opener.current : block.current)?.focus());
    },
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!reason.trim() || !validDate || chosen.length === 0) return;
    // The end of the chosen day, local time.
    decide.mutate({ findings: chosen, body: { decision: 'risk_accepted', reason: reason.trim(), reviewAt: new Date(reviewEnd).toISOString() } });
  }

  function cancel() {
    setForm(null);
    setExcluded(new Set());
    setReason('');
    setReviewAt(dates.preset);
    decide.reset();
    window.requestAnimationFrame(() => opener.current?.focus());
  }

  if (decisions.length === 0 && !canWork) return null;
  return (
    <div ref={block} tabIndex={-1} className="group-follow-block">
      <h4>{t('groupFollow.risk')}</h4>
      {decisions.length === 0 && <p>{t('groupFollow.noDecision')}</p>}
      {decisions.map((line) => (
        <div key={line.key} className="group-follow-decision">
          <p>
            <Badge tone="info">{t(`workflow.${line.state}`)}</Badge>
            {several && <> <Whole text={subjectsLine(group.area, line.findings, name, t)} /></>}
          </p>
          <p className="help">
            {line.reason && <>{t('finding.decidedReason', { reason: line.reason })} </>}
            {line.reviewAt && t('finding.reviewUntil', { time: formatDate(line.reviewAt, locale) })}
          </p>
          {isAdmin && (
            <span className="group-follow-decision-actions">
              {/* A PC or account that came after the decision: the same decision for it, not a new form. */}
              {undecided.length > 0 && extendable(line, now) && (
                <Button variant="link" busy={decide.isPending && decide.variables?.findings === undecided} disabled={decide.isPending}
                  onClick={() => decide.mutate({ findings: undecided, body: { decision: 'risk_accepted', reason: line.reason!, reviewAt: line.reviewAt! } })}>
                  <Whole text={t('groupFollow.extend', { scope: subjectsShort(group.area, undecided, group.findings.length, name, t) })} />
                </Button>
              )}
              <Button variant="link" busy={decide.isPending && decide.variables?.findings === line.findings} disabled={decide.isPending}
                onClick={() => decide.mutate({ findings: line.findings, body: { decision: 'withdrawn' } })}>
                {t('finding.withdraw')}
              </Button>
            </span>
          )}
        </div>
      ))}
      {decisions.length > 0 && undecided.length > 0 && (
        <p className="group-follow-undecided"><Whole text={t('groupFollow.undecided', { scope: subjectsLine(group.area, undecided, name, t) })} /></p>
      )}
      <BatchStatus result={decide.data?.result} />
      {!form && <ErrorMessage error={decide.error} />}
      {!isAdmin && canWork && undecided.length > 0 && <p className="hint"><Icon name="info" />{t('finding.decisionAdminOnly')}</p>}
      {isAdmin && undecided.length > 0 && !form && (
        <div className="actions-row group-follow-open">
          <Button ref={opener} disabled={decide.isPending} onClick={() => { decide.reset(); setForm([...available]); }}>{t('groupFollow.open')}</Button>
        </div>
      )}
      {isAdmin && undecided.length > 0 && form && (
        <form className="group-follow-form" noValidate onSubmit={submit}>
          <p className="help">{t('groupFollow.acceptHelp')}</p>
          {undecided.length > 1 && (
            <fieldset className="group-follow-subjects">
              <legend>{t('groupFollow.applies')}</legend>
              <label className="check">
                <input ref={master} type="checkbox" checked={chosen.length === undecided.length} disabled={decide.isPending}
                  onChange={(event) => setExcluded(event.target.checked ? new Set() : new Set(undecided.map((finding) => finding.id)))} />
                {t('groupFollow.all', { count: undecided.length })}
              </label>
              <div className="group-follow-choices">
                {undecided.map((finding) => (
                  <label key={finding.id} className="check">
                    <input type="checkbox" checked={!excluded.has(finding.id)} disabled={decide.isPending}
                      onChange={(event) => setExcluded((before) => {
                        const next = new Set(before);
                        if (event.target.checked) next.delete(finding.id);
                        else next.add(finding.id);
                        return next;
                      })} />
                    <Whole text={name(finding)} />
                  </label>
                ))}
              </div>
            </fieldset>
          )}
          <Field label={t('finding.reason')}>
            {(id) => <textarea id={id} ref={reasonField} value={reason} maxLength={1000} rows={3} disabled={decide.isPending}
              onChange={(event) => setReason(event.target.value)} />}
          </Field>
          <Field label={t('finding.reviewAt')} help={t('groupFollow.reviewHelp')}>
            {(id) => <input id={id} type="date" value={reviewAt} min={dates.min} max={dates.max}
              aria-invalid={!validDate} aria-describedby={validDate ? undefined : dateError} disabled={decide.isPending} onChange={(event) => setReviewAt(event.target.value)} />}
          </Field>
          {!validDate && <p className="atera-link-error" id={dateError} role="alert">
            {t('batch.date', { min: formatDate(`${dates.min}T12:00`, locale), max: formatDate(`${dates.max}T12:00`, locale) })}</p>}
          <ErrorMessage error={decide.error} />
          {guard.question}
          <div className="button-row">
            <Button disabled={decide.isPending} onClick={() => guard.ask(cancel)}>{t('common.cancel')}</Button>
            <Button variant="primary" type="submit" busy={decide.isPending} disabled={!reason.trim() || !validDate || chosen.length === 0}>
              {t(`groupFollow.submit.${chosen.length === 1 ? 'one' : 'other'}`, { count: chosen.length })}
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}

const SHORT_HISTORY = 20;

/** «Historikk»: what happened to the deviation on all its PCs or accounts, read when the reader opens it. */
export function GroupHistory({ group, closedHistoryHref }: { group: FindingGroup; closedHistoryHref?: string }) {
  const { t, locale } = useI18n();
  const [open, setOpen] = useState(false);
  const [whole, setWhole] = useState(false);
  // Who made a change, by name; a former colleague or an unknown id reads «en ansatt».
  const staff = useStaff();
  const names = new Map((staff.data ?? []).flatMap((member) => (member.displayName ? [[member.entraUserId, member.displayName] as const] : [])));
  const results = useQueries({
    queries: group.findings.map((finding) => ({
      queryKey: ['finding-events', finding.organizationId, finding.id],
      queryFn: ({ signal }) => all<FindingEvent>(`${org(finding.organizationId)}/findings/${encodeURIComponent(finding.id)}/events`, signal),
      enabled: open,
    })),
  });
  const pending = results.some((result) => result.isPending);
  const failed = results.find((result) => result.error);
  const lines = mergeHistory(group.findings.flatMap((finding, index) => {
    const events = results[index]?.data;
    return events ? [{ finding, events }] : [];
  }));
  const shown = whole ? lines : lines.slice(0, SHORT_HISTORY);
  return (
    <details className="group-technical group-history" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>{t('finding.history')}</summary>
      {open && closedHistoryHref && <p><Link className="inline-link" to={closedHistoryHref}>{t('closed.forCheck')}</Link></p>}
      {open && pending && <Loading />}
      {failed && <ErrorMessage error={failed.error} onRetry={() => void failed.refetch()} />}
      {open && !pending && (
        <>
          <ol className="timeline">
            {shown.map((line) => (
              <li key={line.key} className={line.eventType === 'resolved' && line.cause === 'source_change' ? 'timeline-good' : undefined}>
                <time>{formatDateTime(line.at, locale)}</time>
                <span>
                  {historyText(line.eventType, line.cause, t, { state: line.state, actor: line.actorId ? names.get(line.actorId) : null })}
                  {group.findings.length > 1 && (
                    <span className="muted">{dot}<span className={line.findings.length === group.findings.length ? 'whole' : undefined}>
                      <Whole text={subjectsShort(group.area, line.findings, group.findings.length, (finding) => subjectText(finding, t), t)} /></span></span>
                  )}
                </span>
              </li>
            ))}
          </ol>
          {lines.length > shown.length && (
            <div className="actions-row">
              <Button onClick={() => setWhole(true)}>{t('groupFollow.wholeHistory', { count: lines.length })}</Button>
            </div>
          )}
        </>
      )}
    </details>
  );
}
