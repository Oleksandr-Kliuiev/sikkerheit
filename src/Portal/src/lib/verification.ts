import type { CollectionRun, Finding, FindingEvent } from '../api/types';

/**
 * How a technician confirms a fix (05 «Состояния проблем»: only a fresh pass closes a finding).
 * Graph checks and the mail checks derived from Graph data: a new Microsoft 365 collection.
 * Agent checks and server checks of a device: a scan request to that device, delivered at its next check-in.
 * Other server checks (coverage, backup, restore): the next scheduled assessment, nothing to request.
 */
export type VerificationRoute = { kind: 'collection' } | { kind: 'device'; deviceId: string } | { kind: 'scheduled' } | { kind: 'external' };

const graphDerived = new Set(['SYS-007', 'SYS-008', 'SYS-009']);

export function verificationRoute(finding: Pick<Finding, 'checkId' | 'subject'>): VerificationRoute {
  if (['DNS-', 'TLS-', 'SSH-', 'WEB-'].some(prefix => finding.checkId.startsWith(prefix))) return { kind: 'external' };
  const deviceId = finding.subject.deviceId ?? (finding.subject.type === 'device' ? finding.subject.key : null);
  if (deviceId) return { kind: 'device', deviceId };
  if (finding.checkId.startsWith('M365-') || graphDerived.has(finding.checkId)) return { kind: 'collection' };
  return { kind: 'scheduled' };
}

export type VerificationOutcome =
  | { kind: 'open' }
  | { kind: 'verified'; at: string }
  | { kind: 'closed'; at: string | null; cause: string | null };

/** «Verified» only for a resolution caused by a change at the source; policy changes or retired subjects are told apart. */
export function verificationOutcome(finding: Pick<Finding, 'technicalState'>, events: FindingEvent[]): VerificationOutcome {
  if (finding.technicalState === 'open') return { kind: 'open' };
  const resolved = events
    .filter((event) => event.eventType === 'resolved')
    .sort((a, b) => Date.parse(b.occurredAt) - Date.parse(a.occurredAt))[0];
  if (resolved?.cause === 'source_change') return { kind: 'verified', at: resolved.occurredAt };
  return { kind: 'closed', at: resolved?.occurredAt ?? null, cause: resolved?.cause ?? null };
}

export function runFinished(run: Pick<CollectionRun, 'state'> | undefined): boolean {
  return run !== undefined && (run.state === 'completed' || run.state === 'partial' || run.state === 'failed');
}
