import type { Finding, FindingEvent } from '../api/types';
import { isDecided } from './atera-ticket';
import type { FindingArea } from './finding-groups';

type Translate = (key: string, values?: Record<string, string | number>) => string;

/** «3 PC-er: A, B, C og 2 til»: how many PCs or accounts, the first three by name and the rest as a number. */
export function subjectsLine(area: FindingArea, findings: readonly Finding[], name: (finding: Finding) => string, t: Translate): string {
  const unit = area === 'm365' ? 'accounts' : area === 'pc' ? 'pcs' : 'subjects';
  const count = findings.length;
  const names = findings.slice(0, 3).map(name);
  const more = count > 3 ? ` ${t('groups.more', { count: count - 3 })}` : '';
  return `${t(`groups.scope.${unit}.${count === 1 ? 'one' : 'other'}`, { count })}: ${names.join(', ')}${more}`;
}

/** «Gjelder»: the customer alone when the deviation is about the whole customer, the PCs or accounts otherwise. */
export function scopeLine(area: FindingArea, findings: readonly Finding[], name: (finding: Finding) => string, t: Translate): string {
  const only = findings.length === 1 ? findings[0] : undefined;
  return only && (only.subject.type === 'organization' || only.subject.type === 'tenant') ? name(only) : subjectsLine(area, findings, name, t);
}

/** The same for a line of history: «alle 7 PC-er» when it is every one of them, only the names when they are few. */
export function subjectsShort(area: FindingArea, findings: readonly Finding[], total: number, name: (finding: Finding) => string, t: Translate): string {
  const unit = area === 'm365' ? 'accounts' : area === 'pc' ? 'pcs' : 'subjects';
  if (findings.length === total) return t('groupFollow.every', { scope: t(`groups.scope.${unit}.${total === 1 ? 'one' : 'other'}`, { count: total }) });
  return findings.length <= 3 ? findings.map(name).join(', ') : subjectsLine(area, findings, name, t);
}

/** One Atera ticket and the PCs or accounts of a deviation it follows. */
export interface TicketLine {
  url: string;
  /** The latest time the link was saved on one of the findings. */
  linkedAt: string;
  findings: Finding[];
}

/** The tickets that follow a deviation, in the order of its PCs or accounts. */
export function ticketLines(findings: readonly Finding[]): TicketLine[] {
  const lines = new Map<string, TicketLine>();
  for (const finding of findings) {
    const ticket = finding.ateraTicket;
    if (!ticket) continue;
    const line = lines.get(ticket.url);
    if (!line) {
      lines.set(ticket.url, { url: ticket.url, linkedAt: ticket.linkedAt, findings: [finding] });
      continue;
    }
    line.findings.push(finding);
    if (Date.parse(ticket.linkedAt) > Date.parse(line.linkedAt)) line.linkedAt = ticket.linkedAt;
  }
  return [...lines.values()];
}

/** One risk decision as it was made: the same state, reason and review date on one or more PCs or accounts. */
export interface DecisionLine {
  key: string;
  state: Finding['workflowState'];
  reason: string | null;
  reviewAt: string | null;
  findings: Finding[];
}

export function decisionLines(findings: readonly Finding[]): DecisionLine[] {
  const lines = new Map<string, DecisionLine>();
  for (const finding of findings) {
    if (!isDecided(finding)) continue;
    const key = [finding.workflowState, finding.workflowReason ?? '', finding.reviewAt ?? ''].join('\n');
    const line = lines.get(key);
    if (line) line.findings.push(finding);
    else lines.set(key, { key, state: finding.workflowState, reason: finding.workflowReason, reviewAt: finding.reviewAt, findings: [finding] });
  }
  return [...lines.values()];
}

/**
 * A risk acceptance that still holds and can be given to the PCs or accounts that have no decision yet, with the same
 * reason and review date: a PC that joined the customer after the decision opens the same deviation without one.
 */
export function extendable(line: Pick<DecisionLine, 'state' | 'reason' | 'reviewAt'>, now: number): boolean {
  return line.state === 'risk_accepted' && Boolean(line.reason?.trim()) && line.reviewAt !== null && Date.parse(line.reviewAt) > now;
}

/** Every PC or account of the deviation carries a risk decision: nobody is going to fix it before the review date. */
export const allDecided = (findings: readonly Pick<Finding, 'workflowState'>[]) => findings.length > 0 && findings.every(isDecided);

/** One line of a deviation's history: the same event on one or more PCs or accounts. */
export interface HistoryLine {
  key: string;
  at: string;
  eventType: FindingEvent['eventType'];
  cause: FindingEvent['cause'];
  state: FindingEvent['toWorkflowState'];
  actorId: string | null;
  findings: Finding[];
}

/**
 * The histories of the findings of a deviation as one list, newest first. What touched several PCs or accounts together is
 * one line with their names, not one line per PC: a decision of a person within the same minute, and what the collections
 * found within the same day (each PC reports at its own time).
 */
export function mergeHistory(items: readonly { finding: Finding; events: readonly FindingEvent[] }[]): HistoryLine[] {
  const lines = new Map<string, HistoryLine>();
  for (const { finding, events } of items) {
    for (const event of events) {
      const time = new Date(event.occurredAt);
      const together = event.actorId ? Math.floor(time.getTime() / 60_000) : `${time.getFullYear()}-${time.getMonth()}-${time.getDate()}`;
      const key = [event.eventType, event.cause, event.toWorkflowState ?? '', event.actorId ?? '', together].join('|');
      const line = lines.get(key);
      if (!line) {
        lines.set(key, { key, at: event.occurredAt, eventType: event.eventType, cause: event.cause, state: event.toWorkflowState,
          actorId: event.actorId, findings: [finding] });
        continue;
      }
      if (!line.findings.includes(finding)) line.findings.push(finding);
      if (Date.parse(event.occurredAt) > Date.parse(line.at)) line.at = event.occurredAt;
    }
  }
  return [...lines.values()].sort((a, b) => Date.parse(b.at) - Date.parse(a.at) || a.key.localeCompare(b.key));
}
