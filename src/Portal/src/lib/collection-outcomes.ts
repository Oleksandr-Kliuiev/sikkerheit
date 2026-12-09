import type { Assessment, CollectionRun, Finding, FindingEvent } from '../api/types';
import { verificationOutcome } from './verification';

export type CollectionVerdict = 'verified' | 'failed' | 'unchecked' | 'inapplicable' | 'closed';
export type SubjectVerdict = { finding: Finding; verdict: CollectionVerdict };

/** A later collection, a policy recalculation or a previously open finding cannot prove what this run observed. */
export function collectionVerdict(run: CollectionRun, finding: Finding | undefined, assessment: Assessment | undefined,
  events: FindingEvent[]): CollectionVerdict {
  const start = Date.parse(run.startedAt ?? run.queuedAt);
  const end = Date.parse(run.completedAt ?? '');
  const during = (at: string | null) => at !== null && Date.parse(at) >= start && Date.parse(at) <= end;
  if (!finding) return 'unchecked';
  if (finding.technicalState === 'resolved') {
    const closure = verificationOutcome(finding, events);
    if (closure.kind === 'open' || !during(closure.at)) return 'unchecked';
    if (closure.kind === 'verified') {
      const freshPass = assessment?.result === 'pass' && assessment.assessmentMode === 'assessed' && assessment.freshness === 'fresh';
      return freshPass && during(assessment.observedAt) ? 'verified' : 'unchecked';
    }
    return closure.cause === 'applicability_change' || closure.eventType === 'subject_retired' ? 'inapplicable' : 'closed';
  }
  if (assessment?.assessmentMode === 'assessed' && assessment.freshness === 'fresh' && during(assessment.observedAt)
      && assessment.result === 'fail' && finding.assessmentResult === 'fail') return 'failed';
  return 'unchecked';
}
