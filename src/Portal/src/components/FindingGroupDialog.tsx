import { useQueries } from '@tanstack/react-query';
import { useLayoutEffect, useMemo, useRef, useState, type MouseEvent } from 'react';
import { get } from '../api/client';
import { org, useCheckAssessments, usePolicyRevisions } from '../api/hooks';
import type { components } from '../api/schema';
import type { Assessment } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { DeviceRecheckStatus, useDeviceRechecks } from './DeviceRechecks';
import { needsTicket } from '../lib/atera-ticket';
import { useAuth } from '../lib/auth';
import { sourceOf } from '../lib/check-sources';
import { factTable } from '../lib/finding-facts';
import { ageInDays, type FindingGroup } from '../lib/finding-groups';
import { codeParts } from '../lib/finding-help';
import { formatDateTime } from '../lib/format';
import { subjectsLine, type TicketLine } from '../lib/group-follow-up';
import generatedDefaults from '../lib/policy-defaults.g.json';
import { verificationRoute } from '../lib/verification';
import { FindingWork } from './FindingAteraLink';
import { subjectText } from './FindingDrawer';
import { GroupFollowUp, GroupHistory } from './GroupFollowUp';
import { GroupTicketChangeDialog, GroupTicketDialog } from './GroupTicketDialog';
import { Icon } from './Icon';
import { GroupCollectionResult, useGroupCollection } from './GroupCollection';
import { guidanceFor, ticketFacts } from '../lib/finding-guidance';
import { Button, Dialog, ErrorMessage, SeverityBadge } from './ui';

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
  const policy = revisions.data?.items?.[0]?.configuration as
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
    findings: group.findings, assessments: byFinding, parameters, reviews: reviewMap,
    subject: (finding: FindingGroup['findings'][number]) => subjectText(finding, t), t, locale,
  };
  const table = factTable(checkId, input);
  const guidance = (findings: FindingGroup['findings']) => guidanceFor(checkId, { ...input, findings },
    Boolean(policy?.checks?.[checkId]), policy?.checks?.['M365-001']?.parameters?.phoneMethodsAccepted);
  const help = guidance(group.findings);
  const preparingTicket = ['M365-002', 'WIN-016', 'WIN-017', 'SYS-009'].includes(checkId)
    && (assessments.isPending || revisions.isPending || reviews.some(review => review.isPending));
  const observed = group.findings.map((finding) => finding.latestObservedAt).sort().at(-1);

  // «Neste» shows the next deviation from its top, not where the reader left the previous one.
  const top = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const body = top.current?.closest('.dialog-body');
    if (body) body.scrollTop = 0;
  }, [group.key]);

  const route = verificationRoute(group.findings[0]!);
  const collection = useGroupCollection(group);
  const scans = useDeviceRechecks(organizationId, route.kind === 'device'
    ? [...new Set(group.findings.map(f => f.subject.deviceId ?? f.subject.key))] : []);
  const deviceRequest = scans.request;
  const recheck = route.kind === 'device' ? deviceRequest : collection.request;
  const collecting = collection.collecting;
  const ticketable = group.findings.filter(needsTicket);
  // The dialog on top: a new ticket for the deviation, or the link of one ticket that follows it already.
  const [ticket, setTicket] = useState<'create' | TicketLine | null>(null);
  const ticketRows = table.rows.filter(row => needsTicket(row.finding));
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
        <GroupTicketDialog group={group} findings={ticketable} organizationName={organizationName} help={guidance(ticketable)}
          facts={ticketFacts(checkId, { ...table, rows: ticketRows })} subjects={[...new Set(ticketRows.map(row => row.subject))]} onClose={closeTicket} />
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
                  <Button busy={recheck.isPending} disabled={collecting || (route.kind === 'device' && (!scans.query.data || scans.waiting))} onClick={() => recheck.mutate()}>
                    <Icon name="refresh" className={collecting ? 'spin' : undefined} />
                    {collecting ? t('verify.collecting') : scans.waiting ? t('verify.waiting') : t('verify.request')}
                  </Button>
                )}
                {ticketable.length > 0 && (
                  <Button variant="primary" busy={preparingTicket} onClick={(event) => openTicket(event)}><Icon name="copy" />{t('ateraLink.create')}</Button>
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
          {route.kind === 'device' && <DeviceRecheckStatus status={scans} />}
          <GroupCollectionResult collection={collection} name={organizationName ?? t('verify.theCustomer')} />
          {!canRecheck && <p className="help">{t(route.kind === 'external' ? 'domain.verify' : 'verify.scheduled')}</p>}
          <ErrorMessage error={deviceRequest.error} />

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
          <GroupHistory key={`history:${group.key}`} group={group} closedHistoryHref={closedHistoryHref} />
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
