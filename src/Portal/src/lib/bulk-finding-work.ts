import { ApiError, patch, request } from '../api/client';
import { org } from '../api/hooks';
import type { Finding } from '../api/types';

export const BULK_FINDING_LIMIT = 50;
export type WorkChange = { assigneeId?: string | null; dueAt?: string | null };
export interface FindingWorkPlan { finding: Finding; etag: string; change: WorkChange }
export interface FindingWorkResult { finding: Finding; outcome: 'applied' | 'failed' | 'unknown' | 'skipped'; error?: unknown }
export const findingKey = (finding: Pick<Finding, 'id' | 'organizationId'>) => `${finding.organizationId}:${finding.id}`;
export const canBulkWork = (finding: Finding) => finding.technicalState === 'open'
  && (finding.workflowState === 'new' || finding.workflowState === 'in_progress');
const path = (finding: Finding) => `${org(finding.organizationId)}/findings/${encodeURIComponent(finding.id)}`;

/** Refresh every row before review. An unreadable or no longer actionable row aborts the whole preview. */
export async function prepareFindingWork(selected: Finding[], proposed: WorkChange): Promise<FindingWorkPlan[]> {
  const unique = [...new Map(selected.map((finding) => [findingKey(finding), finding])).values()];
  if (unique.length === 0 || unique.length > BULK_FINDING_LIMIT) throw new ApiError(400, 'validation_failed');
  const plans: FindingWorkPlan[] = [];
  for (const selectedFinding of unique) {
    const current = await request<Finding>(path(selectedFinding));
    const finding = current.data;
    if (findingKey(finding) !== findingKey(selectedFinding) || !canBulkWork(finding) || !current.etag) {
      throw new ApiError(409, 'workflow_transition_forbidden');
    }
    const change: WorkChange = {};
    if ('assigneeId' in proposed && proposed.assigneeId !== finding.assigneeId) change.assigneeId = proposed.assigneeId;
    const sameDue = proposed.dueAt === finding.dueAt || (proposed.dueAt && finding.dueAt
      && Date.parse(proposed.dueAt) === Date.parse(finding.dueAt));
    if ('dueAt' in proposed && !sameDue) change.dueAt = proposed.dueAt;
    if (Object.keys(change).length > 0) plans.push({ finding, etag: current.etag, change });
  }
  return plans;
}

/** Per-row optimistic concurrency and audit stay on the existing API. Never retry an ambiguous mutation. */
export async function applyFindingWork(plans: FindingWorkPlan[]): Promise<FindingWorkResult[]> {
  if (plans.length > BULK_FINDING_LIMIT) throw new ApiError(400, 'validation_failed');
  const results: FindingWorkResult[] = [];
  let stopped = false;
  for (const plan of plans) {
    if (stopped) { results.push({ finding: plan.finding, outcome: 'skipped' }); continue; }
    try {
      await patch<Finding>(path(plan.finding), plan.change, plan.etag);
      results.push({ finding: plan.finding, outcome: 'applied' });
    } catch (error) {
      const ambiguous = !(error instanceof ApiError) || error.status === 0 || error.status >= 500;
      results.push({ finding: plan.finding, outcome: ambiguous ? 'unknown' : 'failed', error });
      stopped = ambiguous || (error instanceof ApiError && (error.status === 401 || error.status === 403 || error.status === 429));
    }
  }
  return results;
}

export interface TakenFinding { finding: Finding; before: Pick<Finding, 'assigneeId' | 'workflowState'> }

const stops = (error: unknown) => !(error instanceof ApiError) || error.status === 0 || error.status >= 500
  || error.status === 401 || error.status === 403 || error.status === 429;
const outcomeOf = (error: unknown): FindingWorkResult['outcome'] =>
  !(error instanceof ApiError) || error.status === 0 || error.status >= 500 ? 'unknown' : 'failed';

/**
 * «Ta sakene»: every selected finding is read again and taken (assigned to this person, «Under arbeid») with its own
 * If-Match, as one «Ta saken» would. Work that is already this person's, decided or closed is left as it is.
 */
export async function takeFindings(selected: Finding[], me: string): Promise<{ results: FindingWorkResult[]; taken: TakenFinding[] }> {
  const unique = [...new Map(selected.map((finding) => [findingKey(finding), finding])).values()];
  if (unique.length === 0 || unique.length > BULK_FINDING_LIMIT) throw new ApiError(400, 'validation_failed');
  const results: FindingWorkResult[] = [];
  const taken: TakenFinding[] = [];
  let stopped = false;
  for (const selectedFinding of unique) {
    if (stopped) { results.push({ finding: selectedFinding, outcome: 'skipped' }); continue; }
    try {
      const current = await request<Finding>(path(selectedFinding));
      const finding = current.data;
      const change: { assigneeId?: string; workflowState?: 'in_progress' } = {};
      if (finding.assigneeId !== me) change.assigneeId = me;
      if (finding.workflowState !== 'in_progress') change.workflowState = 'in_progress';
      if (!canBulkWork(finding) || !current.etag || Object.keys(change).length === 0) {
        results.push({ finding, outcome: 'skipped' });
        continue;
      }
      await patch<Finding>(path(finding), change, current.etag);
      results.push({ finding, outcome: 'applied' });
      taken.push({ finding, before: { assigneeId: finding.assigneeId, workflowState: finding.workflowState } });
    } catch (error) {
      results.push({ finding: selectedFinding, outcome: outcomeOf(error), error });
      stopped = stops(error);
    }
  }
  return { results, taken };
}

/** «Angre»: gives back what this person took, unless someone changed the finding in the meantime. */
export async function releaseFindings(taken: TakenFinding[], me: string): Promise<FindingWorkResult[]> {
  const results: FindingWorkResult[] = [];
  let stopped = false;
  for (const { finding, before } of taken) {
    if (stopped) { results.push({ finding, outcome: 'skipped' }); continue; }
    try {
      const current = await request<Finding>(path(finding));
      const now = current.data;
      const change: Partial<Pick<Finding, 'assigneeId' | 'workflowState'>> = {};
      if (before.assigneeId !== me) change.assigneeId = before.assigneeId;
      if (before.workflowState !== 'in_progress') change.workflowState = before.workflowState;
      if (now.assigneeId !== me || now.workflowState !== 'in_progress' || !current.etag || Object.keys(change).length === 0) {
        results.push({ finding: now, outcome: 'skipped' });
        continue;
      }
      await patch<Finding>(path(now), change, current.etag);
      results.push({ finding: now, outcome: 'applied' });
    } catch (error) {
      results.push({ finding, outcome: outcomeOf(error), error });
      stopped = stops(error);
    }
  }
  return results;
}
