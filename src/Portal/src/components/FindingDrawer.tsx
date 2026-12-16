import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useRef, useState, type MouseEvent } from 'react';
import { Link } from 'react-router';
import { post } from '../api/client';
import { org, useFinding, useFindingEvents, usePolicyRevisions, useStaff } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { frequencyOf, sourceOf } from '../lib/check-sources';
import { useAuth } from '../lib/auth';
import { formatDateTime } from '../lib/format';
import { historyText } from '../lib/history';
import { verificationOutcome, type VerificationOutcome } from '../lib/verification';
import { Icon } from './Icon';
import { AteraTicketDialog, FindingAteraLink } from './FindingAteraLink';
import { Badge, Button, Dialog, ErrorMessage, Facts, Loading, Notice, SeverityBadge } from './ui';

export const INTERNAL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function subjectText(finding: Pick<Finding, 'subject'>, t: (key: string) => string): string {
  const { type, displayName, key } = finding.subject;
  if (type === 'tenant') return t('subject.tenant');
  // Customer-level checks (SYS-004..009) carry an internal key, not a name.
  if (type === 'organization') return displayName ?? t('subject.wholeOrganization');
  // A PC or an account that has lost its name: its key is an id nobody can read.
  return displayName ?? (INTERNAL_ID.test(key) ? t('subject.unnamed') : key);
}

function useFindingRefresh(organizationId: string, findingId: string) {
  const client = useQueryClient();
  return async () => {
    await client.invalidateQueries({ queryKey: ['finding', organizationId, findingId] });
    await client.invalidateQueries({ queryKey: ['finding-events', organizationId, findingId] });
    await client.invalidateQueries({ queryKey: ['findings'] });
  };
}

/**
 * A closed finding in a side panel (a sheet on phones): how it was closed, its ticket, the decision of the team and
 * its history. An open finding has the deviation dialog (FindingGroupDialog) with the work on it; the lists and the
 * persistent link choose between the two. A finding that came back after its row was read shows here without actions:
 * the list re-reads when the panel closes, and the row then opens the dialog.
 * onClose tells whether the finding is closed, so the list can play the row out before it re-reads.
 */
export function FindingDrawer({ organizationId, findingId, organizationName, onClose }: {
  organizationId: string;
  findingId: string;
  organizationName?: string;
  onClose: (result: { resolved: boolean }) => void;
}) {
  const { t, locale, language } = useI18n();
  const [ticketDialog, setTicketDialog] = useState(false);
  const ticketOpener = useRef<HTMLElement | null>(null);
  const ticketHeading = useRef<HTMLHeadingElement>(null);
  const detail = useFinding(organizationId, findingId, language);
  const events = useFindingEvents(organizationId, findingId);
  // Who made a change, by name; a former colleague or an unknown id reads «en ansatt».
  const staff = useStaff();
  const staffNames = new Map((staff.data ?? []).flatMap((member) => (member.displayName ? [[member.entraUserId, member.displayName] as const] : [])));
  const finding = detail.data?.finding;
  const policy = usePolicyRevisions(organizationId).data?.items?.[0]?.configuration;
  const often = frequencyOf(finding?.checkId ?? '', policy);
  const outcome: VerificationOutcome = finding && events.data ? verificationOutcome(finding, events.data) : { kind: 'open' };
  const translated = detail.data?.contentLanguage === null || detail.data?.contentLanguage === language;

  function openTicketDialog(event: MouseEvent<HTMLElement>) {
    ticketOpener.current = event.currentTarget;
    setTicketDialog(true);
  }

  function closeTicketDialog() {
    setTicketDialog(false);
    // The panel can take focus once the dialog above it is gone. Its button may be gone too: a removed link has no «Endre».
    window.requestAnimationFrame(() => (ticketOpener.current?.isConnected ? ticketOpener.current : ticketHeading.current)?.focus());
  }

  return (
    <>
      {/* Beside the panel, not inside it: React would carry this dialog's close event up to the panel's handler. It comes
          first because stacking follows the order of showModal, and the layout audit takes the first open modal for the top one. */}
      {ticketDialog && finding && detail.data && (
        <AteraTicketDialog key={finding.id} finding={finding} etag={detail.data.etag} subject={subjectText(finding, t)}
          organizationName={organizationName} onClose={closeTicketDialog} />
      )}
      <Dialog open variant="drawer" onClose={() => onClose({ resolved: finding?.technicalState === 'resolved' })}
        title={finding ? finding.title : t('common.loading')}
        header={finding && (
          <div className="drawer-badges">
            <SeverityBadge severity={finding.severity} resolved={finding.technicalState === 'resolved'} />
            <span className="mono muted">{finding.checkId}</span>
          </div>
        )}>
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
            <ClosedCard outcome={outcome} />
            <Facts items={[
              [t('findings.subject'), subjectText(finding, t)],
              [t('findings.opened'), formatDateTime(finding.openedAt, locale)],
              [t('findings.observed'), formatDateTime(finding.latestObservedAt, locale)],
              [t('finding.howKnown'), t(`how.source.${sourceOf(finding.checkId)}.name`)],
              [t('finding.howOften'), t(often.key, often.values)],
            ]} />
            <section className="drawer-section">
              <h3>{t('finding.recommendation')}</h3>
              <p>{finding.recommendation}</p>
            </section>
            <FindingAteraLink finding={finding} onManage={openTicketDialog} headingRef={ticketHeading} />
            <DecisionPanel organizationId={organizationId} finding={finding} etag={detail.data.etag} />
            <section className="drawer-section">
              <h3>{t('finding.history')}</h3>
              {events.isPending && <Loading />}
              <ol className="timeline">
                {[...(events.data ?? [])].reverse().map((event) => (
                  <li key={event.id} className={event.eventType === 'resolved' && event.cause === 'source_change' ? 'timeline-good' : undefined}>
                    <time>{formatDateTime(event.occurredAt, locale)}</time>
                    <span>
                      {historyText(event.eventType, event.cause, t, { state: event.toWorkflowState,
                        actor: event.actorId ? staffNames.get(event.actorId) : null })}
                    </span>
                  </li>
                ))}
              </ol>
            </section>
          </div>
        )}
      </Dialog>
    </>
  );
}

/** How the finding was closed: by a new collection that shows the fix, or for another reason, named. */
function ClosedCard({ outcome }: { outcome: VerificationOutcome }) {
  const { t, locale } = useI18n();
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
        <p>{outcome.at ? t('verify.closed', { time: formatDateTime(outcome.at, locale),
          cause: outcome.eventType && outcome.cause ? historyText(outcome.eventType, outcome.cause, t) : t('verify.closedWhyUnknown') })
          : t('verify.closedNoHistory')}</p>
      </div>
    );
  }
  return null;
}

/** The decision of the team that the finding carried when it closed. An administrator can withdraw it. */
function DecisionPanel({ organizationId, finding, etag }: { organizationId: string; finding: Finding; etag: string | null }) {
  const { t, locale } = useI18n();
  const { isAdmin } = useAuth();
  const refresh = useFindingRefresh(organizationId, finding.id);
  const decide = useMutation({
    mutationFn: (body: Record<string, unknown>) => post<Finding>(`${org(organizationId)}/findings/${finding.id}/risk-decisions`, body, etag),
    onSuccess: () => refresh(),
  });
  if (finding.workflowState !== 'risk_accepted' && finding.workflowState !== 'suppressed') return null;
  return (
    <section className="panel">
      <h3>{t('finding.decision')}</h3>
      <p>
        <Badge tone="info">{t(`workflow.${finding.workflowState}`)}</Badge>{' '}
        {finding.workflowReason && t('finding.decidedReason', { reason: finding.workflowReason })}{' '}
        {finding.reviewAt && <span className="muted">{t('finding.reviewUntil', { time: formatDateTime(finding.reviewAt, locale) })}</span>}
      </p>
      {isAdmin && (
        <>
          <ErrorMessage error={decide.error} />
          <div className="button-row">
            <Button variant="danger" busy={decide.isPending} onClick={() => decide.mutate({ decision: 'withdrawn' })}>
              {t('finding.withdraw')}
            </Button>
          </div>
        </>
      )}
    </section>
  );
}
