import { Link } from 'react-router';
import { DraftGuard, useDraftAction } from './DraftGuard';
import { useQueries } from '@tanstack/react-query';
import { Fragment, useLayoutEffect, useMemo, useRef, useState, type MouseEvent } from 'react';
import { get } from '../api/client';
import { org, useCheckAssessments, usePolicyRevisions } from '../api/hooks';
import type { components } from '../api/schema';
import type { Assessment } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { DeviceRecheckStatus, useDeviceRechecks } from './DeviceRechecks';
import { withReasons } from '../lib/assessment-reasons';
import { needsTicket, previousTicket } from '../lib/atera-ticket';
import { useAuth } from '../lib/auth';
import { sourceOf } from '../lib/check-sources';
import { factTable, type FactCell } from '../lib/finding-facts';
import { rowCountText, ageInDays, type FindingGroup } from '../lib/finding-groups';
import { codeParts } from '../lib/finding-help';
import { dash, dot, formatDateTime, typeset } from '../lib/format';
import { scopeLine, type TicketLine } from '../lib/group-follow-up';
import generatedDefaults from '../lib/policy-defaults.g.json';
import { verificationRoute } from '../lib/verification';
import { FindingWork } from './FindingAteraLink';
import { subjectText } from './FindingDrawer';
import { GroupFollowUp, GroupHistory } from './GroupFollowUp';
import { GroupTicketChangeDialog, GroupTicketDialog } from './GroupTicketDialog';
import { CustomerMark } from './CustomerMark';
import { Icon } from './Icon';
import { GroupCollectionResult, useGroupCollection } from './GroupCollection';
import { guidanceFor, ticketFacts } from '../lib/finding-guidance';
import { Button, Dialog, ErrorMessage, Loading, SeverityBadge } from './ui';
import { Whole } from './Whole';

type DeviceCheckReview = components['schemas']['DeviceCheckReview'];
const defaults = generatedDefaults as { checks: Record<string, { parameters?: Record<string, unknown> }> };

/** «Gjelder»: the PCs or accounts of a group in words, at most three names and the rest as a number. */
export function scopeText(group: FindingGroup, t: (key: string, values?: Record<string, string | number>) => string): string {
  return scopeLine(group.area, group.findings, (finding) => subjectText(finding, t), t);
}

/** The words of a command: a line ends between them, in a long path after a slash, in a long name after a dot, never after a hyphen. */
const commandWord = /(\S*[-/\\]\S*)/;
const wholeWord = (word: string) => word.length <= 32 || /^-[^-/.]+$/.test(word);
function commandText(text: string) {
  return text.split(commandWord).map((word, index) => {
    if (index % 2 === 0) return word;
    const pieces = wholeWord(word) ? [word] : word.split(/[/\\]/.test(word) ? /(?<=[/\\])(?=[^/\\])/ : /(?<=\.)/);
    return <Fragment key={index}>{pieces.map((piece, at) => <Fragment key={at}>
      {at > 0 && <wbr />}{wholeWord(piece) ? <span className="whole">{piece}</span> : piece}</Fragment>)}</Fragment>;
  });
}

/** What a cell of the facts says. Several facts stand a little apart: once one of them wraps, nothing else tells where the next begins. */
function CellText({ cell }: { cell: FactCell }) {
  if (!cell.facts) return <Whole text={typeset(cell.text)} />;
  return (
    <span className="fact-lines">
      {cell.facts.map((fact, index) => <span key={index}><Whole text={typeset(fact)} /></span>)}
      {cell.note && <small>{cell.note}</small>}
    </span>
  );
}

/** A text of the guidance with its commands marked; `Whole` keeps the names in the words between them in one piece. */
function Code({ value }: { value: string }) {
  return <>{codeParts(value).map((part, index) => {
    if (!part.code) return <span key={index}><Whole text={part.text} /></span>;
    return part.block ? <code key={index} className="code-command">{commandText(part.text)}</code>
      : <span key={index} className="code-piece">{part.before}<code>{commandText(part.text)}</code>{part.after}</span>;
  })}</>;
}

/**
 * A deviation of one check at one customer, for every PC or account it holds: the facts the service saw, why it matters,
 * how to check by hand, the steps, and what closes it. «Forrige» and «Neste» walk the list as filtered. The work on it is
 * here too, for all its PCs or accounts at once: the Atera tickets, accepted risk and the history (owner review 2026-12-09:
 * one dialog, no side panel for an open deviation).
 */
interface DialogProps {
  groups: FindingGroup[];
  index: number;
  organizationName?: string;
  closedHistoryHref?: string;
  onIndex: (index: number) => void;
  onClose: () => void;
}

export function FindingGroupDialog(props: DialogProps) {
  return <GroupDialog key={props.groups[props.index]!.key} {...props} />;
}

function GroupDialog({ groups, index, organizationName, closedHistoryHref, onIndex, onClose }: DialogProps) {
  const { t, locale, language } = useI18n();
  const { canWork } = useAuth();
  const group = groups[index]!;
  const { organizationId, checkId } = group;
  const assessments = useCheckAssessments(organizationId, checkId, language);
  const revisions = usePolicyRevisions(organizationId);
  const versions = new Set(assessments.data?.map(item => item.evaluatedPolicyVersion).filter(Boolean));
  const policy = (versions.size === 0 ? revisions.data?.items?.[0] :
    versions.size === 1 ? revisions.data?.items?.find(item => versions.has(item.version)) : undefined)?.configuration as
    { checks?: Record<string, { parameters?: Record<string, unknown> }> } | undefined;
  const parameters = { ...defaults.checks[checkId]?.parameters, ...policy?.checks?.[checkId]?.parameters };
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
  const input = {
    evaluatedOnly: true, unread: assessments.isError, findings: group.findings, assessments: byFinding, parameters, reviews: reviewMap,
    subject: (finding: FindingGroup['findings'][number]) => subjectText(finding, t), t, locale,
  };
  const table = factTable(checkId, input);
  const guidance = (findings: FindingGroup['findings']) => guidanceFor(checkId, { ...input, findings },
    Boolean(policy?.checks?.[checkId]), policy?.checks?.['M365-001']?.parameters?.phoneMethodsAccepted);
  const help = guidance(group.findings);
  const preparingTicket = assessments.isPending || assessments.isFetching ||
    (checkId === 'M365-002' && (revisions.isPending || revisions.isFetching)) || reviews.some(review => review.isPending || review.isFetching);
  const dates = group.findings.map(f => f.latestObservedAt).sort((a, b) => Date.parse(a) - Date.parse(b));
  const observed = dates[0];

  // «Neste» shows the next deviation from its top, not where the reader left the previous one.
  const top = useRef<HTMLDivElement>(null);
  function showTop() {
    const body = top.current?.closest('.dialog-body');
    if (body) body.scrollTop = 0;
  }
  useLayoutEffect(showTop, [group.key]);

  const route = verificationRoute(group.findings[0]!);
  const collection = useGroupCollection(group, route.kind === 'collection' && canWork);
  const scans = useDeviceRechecks(organizationId, route.kind === 'device'
    ? [...new Set(group.findings.map(f => f.subject.deviceId ?? f.subject.key))] : []);
  const deviceRequest = scans.request;
  const recheck = route.kind === 'device' ? deviceRequest : collection.request;
  const collecting = collection.collecting;
  function requestRecheck() {
    // The status appears above the evidence, even when the action was started from the history below.
    showTop();
    recheck.mutate();
  }
  const ticketable = group.findings.filter(row => needsTicket(row) && !previousTicket(row));
  // The dialog on top: a new ticket for the deviation, or the link of one ticket that follows it already.
  const [ticket, setTicket] = useState<'create' | TicketLine | null>(null);
  const ticketRows = table.rows.filter(row => ticketable.includes(row.finding));
  const confirmed = (row: typeof ticketable[number]) => {
    const answer = byFinding.get(row.id);
    return answer?.result === 'fail' && Boolean(answer.evidence) && !assessments.isError && answer.evidenceAvailability !== 'expired' &&
      (!withReasons.has(checkId) || Boolean(answer.reasons?.length)) &&
      (checkId !== 'WIN-016' || Boolean(reviewMap.get(row.subject.deviceId ?? row.subject.key))) &&
      (checkId !== 'M365-002' || Boolean(policy?.checks?.[checkId]));
  };
  const confirmedTargets = ticketable.filter(confirmed);
  const incomplete = ticketable.filter(row => !confirmed(row));
  const draftHelp = confirmedTargets.length ? guidance(confirmedTargets) :
    { risk: t('cause.unconfirmed'), steps: [t('cause.retry')], verify: null, note: null, closes: null };
  const draftFacts = [...ticketFacts(checkId, { ...table, rows: ticketRows.filter(row => confirmed(row.finding)) }),
    ...incomplete.map(row => subjectText(row, t) + dot + t('cause.unconfirmed'))];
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

  const [dirty, setDirty] = useState(false);
  const guard = useDraftAction(dirty);
  const move = (next: number) => guard.ask(() => onIndex(next));
  const canRecheck = route.kind === 'collection' || route.kind === 'device';
  // Nothing to ask for while every PC has its request already: no «0 PC-er» on the button.
  const recheckScope = route.kind === 'collection' ? 'Microsoft 365' : scans.targets.length === 0 ? null
    : scans.targets.length === 1 ? t('ux.deviceOne') : t('ux.devices', { n: scans.targets.length });
  const columns = table.columns.length;
  return (
    <>
      {ticket === 'create' && (
        <GroupTicketDialog group={group} findings={ticketable} organizationName={organizationName} help={draftHelp}
          facts={draftFacts} subjects={[...new Set(ticketRows.map(row => row.subject))]} onClose={closeTicket} />
      )}
      {ticket && ticket !== 'create' && <GroupTicketChangeDialog line={ticket} onClose={closeTicket} />}
      <Dialog open wide closeOnBackdrop variant="group" className="group-dialog" title={group.title} onClose={() => guard.ask(onClose)}
        onKeyDown={(event) => {
          if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
          const target = event.target;
          if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey
            || !(target instanceof HTMLElement) || target.closest('dialog') !== event.currentTarget
            || target.closest('input, select, textarea, [contenteditable], [role="tablist"], .table-wrap, [popover]')) return;
          const next = index + (event.key === 'ArrowLeft' ? -1 : 1);
          if (groups[next]) {
            event.preventDefault();
            move(next);
          }
        }}
        header={(
          <div className="deviation-heading">
            {organizationName && <strong><CustomerMark name={organizationName} />{organizationName}</strong>}
            <div className="drawer-badges">
              <SeverityBadge severity={group.severity} />
              <span className="muted">
                <span className="mono">{checkId}</span>
                {dot}{t('groupDialog.opened', { date: formatDateTime(group.openedAt, locale), count: ageInDays(group.openedAt) })}
              </span>
            </div>
          </div>
        )}
        footer={(
          <div className="group-dialog-footer">
            <div className="group-dialog-nav">
              <Button disabled={index === 0} onClick={() => move(index - 1)}>
                <Icon name="chevron" className="icon-flip" />{t('groupDialog.previous')}
              </Button>
              <span className="muted" aria-live="polite">{t('groupDialog.position', { current: index + 1, total: groups.length })}</span>
              <Button disabled={index >= groups.length - 1} onClick={() => move(index + 1)}>
                {t('groupDialog.next')}<Icon name="chevron" />
              </Button>
            </div>
            {canWork && (
              <div className="button-row">
                {canRecheck && (
                  <Button aria-label={collecting ? t('verify.collecting') : scans.waiting ? t('verify.waiting') : t('verify.request')}
                    aria-describedby={recheckScope ? 'recheck-scope' : undefined} busy={recheck.isPending} disabled={collecting || (route.kind === 'collection' && collection.checking) || (route.kind === 'device' && (scans.checking || scans.waiting))} onClick={requestRecheck}>
                    <Icon name="refresh" className={collecting ? 'spin' : undefined} />
                    <span className="action-long">{collecting ? t('verify.collecting') : scans.waiting ? t('verify.waiting') : t('verify.request')}</span>
                    <span className="action-short">{t(collecting || scans.waiting ? 'ux.waitingShort' : 'ux.recheckShort')}</span>
                    {recheckScope && <span className="scope-count" id="recheck-scope">{recheckScope}</span>}
                  </Button>
                )}
                {ticketable.length > 0 && (
                  <Button variant="primary" aria-label={t('ateraLink.create')} aria-describedby="ticket-scope" busy={preparingTicket} onClick={(event) => openTicket(event)}><Icon name="copy" /><span className="action-long">{t('ateraLink.create')}</span>
                    <span className="action-short">{t('ux.ticketShort')}</span>
                    <span className="scope-count" id="ticket-scope">{rowCountText(t, ticketable.length)}</span></Button>
                )}
              </div>
            )}
          </div>
        )}>
        {guard.question}
        <DraftGuard dirty={dirty && !ticket} />
        <div ref={top} className="group-dialog-content">
          {/* Whom it is about, whom the actions reach and how the last request went: one group under the title. */}
          <div className="group-dialog-lead">
            <p className="group-dialog-scope"><Whole text={scopeText(group, t)} /></p>
            {canWork && (ticketable.length > 1 || group.findings.length > 1) && <details className="action-targets">
              <summary>{t('batch.targets')}</summary>
              {ticketable.length > 0 && <p>{t('ateraLink.create')} ({ticketable.length}){dot}<Whole text={ticketable.map(row => subjectText(row, t)).join(', ')} /></p>}
              {route.kind === 'collection' && <p>{t('verify.request')} ({group.findings.length}){dot}<Whole text={group.findings.map(row => subjectText(row, t)).join(', ')} /></p>}
              {route.kind === 'device' && <p>{t('verify.request')} ({scans.targets.length}){dot}<Whole text={scans.targets.map(row => row.displayName).join(', ')} /></p>}
            </details>}
            {route.kind === 'device' && <DeviceRecheckStatus status={scans} />}
            <GroupCollectionResult collection={collection} name={organizationName ?? t('verify.theCustomer')} />
            {!canRecheck && <p className="help">{t(route.kind === 'external' ? 'domain.verify' : 'verify.scheduled')}</p>}
            <ErrorMessage error={deviceRequest.error} />
          </div>

          <section className="group-section" aria-labelledby={`facts-${group.key}`}>
            <h3 id={`facts-${group.key}`}>{t('groupDialog.facts')}</h3>
            <p className="help">
              {t('groupDialog.source', { source: t(`how.source.${sourceOf(checkId)}.name`) })}
              {observed && <>{dot}{t('groupDialog.observed', { date: formatDateTime(observed, locale) })}
                {dates.at(-1) !== observed && <>{dash}{formatDateTime(dates.at(-1)!, locale)}</>}</>}
            </p>
            {incomplete.length > 0 && !preparingTicket && !assessments.isError && canWork &&
              <p className="help"><Whole text={group.findings.length === 1 ? t('cause.unconfirmed')
                : t('cause.unconfirmedFor', { names: incomplete.map(row => subjectText(row, t)).join(', ') })} /></p>}
            <ErrorMessage error={revisions.error} onRetry={() => void revisions.refetch()} />
            {reviews.map((review, index) => review.error &&
              <ErrorMessage key={deviceIds[index]} error={review.error} onRetry={() => void review.refetch()} />)}
            <ErrorMessage error={assessments.error} onRetry={() => void assessments.refetch()} />
            {assessments.isPending ? <Loading /> : <div className="table-wrap facts-table-wrap">
              <table className="table facts-table">
                <thead>
                  <tr>
                    <th scope="col">{t(`groupDialog.subject.${group.area}`)}</th>
                    {table.columns.map((column) => <th key={column} scope="col">{column}</th>)}
                    <th scope="col" className="fact-work">{t('findings.workflow')}</th>
                  </tr>
                </thead>
                <tbody>
                  {table.rows.map((row, position) => (
                    <tr key={`${row.finding.id}:${position}`}>
                      <th scope="row" aria-label={row.subject}><span className="fact-subject"><span><Whole text={row.subject} /></span>
                        {group.findings.length > 1 && <Link className="fact-history" state={{ subject: row.finding.subject.key }}
                          to={`/organizations/${encodeURIComponent(group.organizationId)}/assessments?check=${group.checkId}`}
                          aria-label={`${t('ux.allHistory')} · ${row.subject}`}><Icon name="history" /></Link>}</span>
                        <small className="fact-time">{formatDateTime(row.finding.latestObservedAt, locale)}
                          {row.finding.freshness === 'stale' && <strong>{dot}{t('freshness.stale')}</strong>}
                        </small>
                      </th>
                      {row.cells.length < columns
                        ? <td colSpan={columns}>{row.cells[0] && <CellText cell={row.cells[0]} />}</td>
                        : row.cells.map((cell, cellIndex) => (
                          <td key={cellIndex} data-label={table.columns[cellIndex]}
                            className={[cell.bad ? 'fact-bad' : '', cell.mono ? 'mono fact-mono' : ''].filter(Boolean).join(' ') || undefined}>
                            <CellText cell={cell} />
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
            </div>}
            {help.note && <p className="help group-note"><Code value={help.note} /></p>}
          </section>

          {help.risk && (
            <section className="group-section">
              <h3>{t('groupDialog.risk')}</h3>
              {help.risk.split('\n').map(line => <p key={line}><Whole text={line} /></p>)}
            </section>
          )}
          {help.verify && (
            <section className="group-section">
              <h3>{t('groupDialog.verify')}</h3>
              {help.verify.split('\n').map(line => <p key={line}><Code value={line} /></p>)}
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
            <GroupFollowUp onDraft={setDirty} key={group.key} group={group} onChangeTicket={(line, event) => openTicket(event, line)} />
          </div>
          <Link className="inline-link" to={`/organizations/${encodeURIComponent(group.organizationId)}/assessments?check=${group.checkId}`}
            state={group.findings.length === 1 ? { subject: group.findings[0]!.subject.key } : null}>{t('ux.allHistory')}</Link>
          <GroupHistory key={`history:${group.key}`} group={group} closedHistoryHref={closedHistoryHref} />
          <details className="group-technical">
            <summary>{t('groupDialog.technical')}</summary>
            {group.findings.map((finding) => {
              const assessment = byFinding.get(finding.id);
              return (
                <div key={finding.id} className="group-technical-item">
                  <p><strong><Whole text={subjectText(finding, t)} /></strong>{assessment?.explanation && <>{'\u00a0— '}<Whole text={assessment.explanation} /></>}</p>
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
