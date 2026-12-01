import type { CollectionRun, Finding, FindingEvent } from '../api/types';

/**
 * How a technician confirms a fix (05 «Состояния проблем»: only a fresh pass closes a finding).
 * Graph checks: a new Microsoft 365 collection.
 * Agent checks and server checks of a device: a scan request to that device, delivered at its next check-in.
 * Other server checks (coverage, backup, restore and the mail checks SYS-007…009, which read the customer's mail
 * snapshot file, not a Microsoft 365 collection): the next scheduled assessment, nothing to request.
 */
export type VerificationRoute = { kind: 'collection' } | { kind: 'device'; deviceId: string } | { kind: 'scheduled' } | { kind: 'external' };

export function verificationRoute(finding: Pick<Finding, 'checkId' | 'subject'>): VerificationRoute {
  if (['DNS-', 'TLS-', 'SSH-', 'WEB-'].some(prefix => finding.checkId.startsWith(prefix))) return { kind: 'external' };
  const deviceId = finding.subject.deviceId ?? (finding.subject.type === 'device' ? finding.subject.key : null);
  if (deviceId) return { kind: 'device', deviceId };
  if (finding.checkId.startsWith('M365-')) return { kind: 'collection' };
  return { kind: 'scheduled' };
}

export type VerificationOutcome =
  | { kind: 'open' }
  | { kind: 'verified'; at: string }
  | { kind: 'closed'; at: string | null; eventType: string | null; cause: string | null };

/** The events that close a finding: a resolution, a policy that turned the check off, or a retired subject. */
const closings = new Set(['resolved', 'policy_changed', 'subject_retired']);

/**
 * «Verified» only when the latest closing is a resolution caused by a change at the source. A finding verified once,
 * reopened and then closed by policy or a retired PC is not verified any more.
 */
export function verificationOutcome(finding: Pick<Finding, 'technicalState'>, events: FindingEvent[]): VerificationOutcome {
  if (finding.technicalState === 'open') return { kind: 'open' };
  const closing = events
    .filter((event) => closings.has(event.eventType))
    .sort((a, b) => Date.parse(b.occurredAt) - Date.parse(a.occurredAt))[0];
  if (closing?.eventType === 'resolved' && closing.cause === 'source_change') return { kind: 'verified', at: closing.occurredAt };
  return { kind: 'closed', at: closing?.occurredAt ?? null, eventType: closing?.eventType ?? null, cause: closing?.cause ?? null };
}

export function runFinished(run: Pick<CollectionRun, 'state'> | undefined): boolean {
  return run !== undefined && (run.state === 'completed' || run.state === 'partial' || run.state === 'failed');
}
