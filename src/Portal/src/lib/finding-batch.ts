import { ApiError, post, request } from '../api/client';
import { toLocalInput } from './format';
import { org } from '../api/hooks';
import type { Finding } from '../api/types';

export interface BatchResult {
  saved: Finding[];
  changed: Finding[];
  failed: Finding[];
  remaining: Finding[];
  error?: unknown;
}

export function sameVersion(shown: Finding, current: Finding, tag: string | null) {
  return Boolean(tag) && shown.id === current.id && shown.organizationId === current.organizationId &&
    shown.revision === current.revision && shown.reopenedAt === current.reopenedAt &&
    shown.technicalState === 'open' && current.technicalState === 'open' &&
    shown.workflowState === current.workflowState && shown.workflowReason === current.workflowReason &&
    shown.reviewAt === current.reviewAt && shown.workflowDecidedBy === current.workflowDecidedBy &&
    shown.ateraTicket?.url === current.ateraTicket?.url && shown.ateraTicket?.linkedAt === current.ateraTicket?.linkedAt;
}

/** A retry re-reads each unsaved row. A new revision requires a new, explicit decision. */
export async function writeGroup(rows: readonly Finding[], action: 'risk-decisions' | 'atera-link', body: unknown,
  eligible: (finding: Finding) => boolean, previous?: BatchResult): Promise<BatchResult> {
  const result: BatchResult = { saved: [...previous?.saved ?? []], changed: [], failed: [], remaining: [] };
  for (const [index, row] of rows.entries()) {
    if (result.saved.some(saved => saved.id === row.id)) continue;
    const path = `${org(row.organizationId)}/findings/${encodeURIComponent(row.id)}`;
    try {
      const { data, etag } = await request<Finding>(path);
      if (!sameVersion(row, data, etag) || !eligible(data)) {
        result.changed.push(row);
        continue;
      }
      await post(`${path}/${action}`, body, etag);
      result.saved.push(row);
    } catch (error) {
      if (error instanceof ApiError && error.status === 412) result.changed.push(row);
      else result.failed.push(row);
      result.error = error;
      result.remaining = rows.slice(index + 1);
      break;
    }
  }
  return result;
}

export const complete = (r: BatchResult) => !r.changed.length && !r.failed.length && !r.remaining.length;

const DAY = 86_400_000;
const dateInput = (time: number) => toLocalInput(new Date(time).toISOString()).slice(0, 10);

/** The service caps an instant at 365×24 h. Submit the local end of the selected calendar day. */
export function reviewDates(now: number) {
  const limit = now + 365 * DAY;
  const last = new Date(limit);
  last.setHours(23, 59, 0, 0);
  if (last.getTime() > limit) last.setDate(last.getDate() - 1);
  const tomorrow = new Date(now);
  tomorrow.setDate(tomorrow.getDate() + 1);
  return { preset: dateInput(now + 182 * DAY), min: dateInput(tomorrow.getTime()), max: dateInput(last.getTime()), limit };
}
