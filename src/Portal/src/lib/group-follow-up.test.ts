import { expect, it } from 'vitest';
import type { Finding, FindingEvent } from '../api/types';
import { allDecided, decisionLines, mergeHistory, scopeLine, subjectsLine, subjectsShort, ticketLines } from './group-follow-up';

const finding = (id: string, patch: Partial<Finding> = {}) => ({
  id, organizationId: 'org', checkId: 'WIN-018', title: 'Login policy', severity: 'warning', technicalState: 'open', workflowState: 'new',
  workflowReason: null, reviewAt: null, ateraTicket: null, subject: { type: 'device', key: id, displayName: id, deviceId: id }, ...patch,
} as Finding);
const ticket = (number: number, linkedAt: string) => ({ url: `https://app.atera.com/new/ticket/${number}`, linkedAt, linkedBy: 'worker' });
const event = (occurredAt: string, patch: Partial<FindingEvent> = {}) => ({
  id: occurredAt, occurredAt, eventType: 'opened', cause: 'source_change', assessmentId: null, actorId: null, fromWorkflowState: null,
  toWorkflowState: null, ...patch,
} as FindingEvent);
const t = (key: string, values?: Record<string, string | number>) => `${key}${values ? `(${Object.values(values).join(',')})` : ''}`;

it('names the customer alone when the deviation is about the whole customer', () => {
  const whole = finding('alle', { subject: { type: 'organization', key: 'org', displayName: 'Hele kunden', deviceId: null } } as Partial<Finding>);
  expect(scopeLine('cov', [whole], (item) => item.subject.displayName ?? '', t)).toBe('Hele kunden');
  expect(scopeLine('pc', [finding('A'), finding('B')], (item) => item.id, t)).toBe('groups.scope.pcs.other(2): A, B');
});

it('names at most three PCs and counts the rest', () => {
  const line = subjectsLine('pc', ['A', 'B', 'C', 'D', 'E'].map((id) => finding(id)), (item) => item.id, t);
  expect(line).toBe('groups.scope.pcs.other(5): A, B, C groups.more(2)');
  expect(subjectsLine('m365', [finding('ola')], (item) => item.id, t)).toBe('groups.scope.accounts.one(1): ola');
  // In a line of history: every PC as a number, a few by name only.
  const pcs = ['A', 'B', 'C', 'D', 'E'].map((id) => finding(id));
  expect(subjectsShort('pc', pcs, 5, (item) => item.id, t)).toBe('groupFollow.every(groups.scope.pcs.other(5))');
  expect(subjectsShort('pc', pcs.slice(0, 2), 5, (item) => item.id, t)).toBe('A, B');
  expect(subjectsShort('pc', pcs.slice(0, 4), 5, (item) => item.id, t)).toBe('groups.scope.pcs.other(4): A, B, C groups.more(1)');
});

it('lists each Atera ticket once with the PCs it follows and its latest link time', () => {
  const lines = ticketLines([
    finding('A', { ateraTicket: ticket(100, '2026-12-01T10:00:00Z') }), finding('B'),
    finding('C', { ateraTicket: ticket(200, '2026-12-02T10:00:00Z') }), finding('D', { ateraTicket: ticket(100, '2026-12-03T10:00:00Z') }),
  ]);
  expect(lines.map((line) => [line.url.slice(-3), line.linkedAt, line.findings.map((item) => item.id)])).toEqual([
    ['100', '2026-12-03T10:00:00Z', ['A', 'D']], ['200', '2026-12-02T10:00:00Z', ['C']],
  ]);
});

it('joins the PCs that share one risk decision and tells when every PC has one', () => {
  const accepted = { workflowState: 'risk_accepted', workflowReason: 'Customer accepts', reviewAt: '2027-06-01T00:00:00Z' } as const;
  const findings = [finding('A', accepted), finding('B', accepted), finding('C', { ...accepted, workflowReason: 'Old PC' }), finding('D')];
  expect(decisionLines(findings).map((line) => [line.reason, line.findings.map((item) => item.id)])).toEqual([
    ['Customer accepts', ['A', 'B']], ['Old PC', ['C']],
  ]);
  expect(allDecided(findings)).toBe(false);
  expect(allDecided(findings.slice(0, 3))).toBe(true);
  expect(allDecided([])).toBe(false);
});

it('merges a decision on several PCs within a minute, and what the collections found within a day, newest first', () => {
  const a = finding('A');
  const b = finding('B');
  const decision = { eventType: 'workflow_changed', cause: 'manual_action', actorId: 'admin', toWorkflowState: 'risk_accepted' } as const;
  const lines = mergeHistory([
    { finding: a, events: [event('2026-11-30T10:00:05Z'), event('2026-12-09T12:00:01Z', decision)] },
    { finding: b, events: [event('2026-11-30T11:20:00Z'), event('2026-12-09T12:00:03Z', decision), event('2026-12-05T08:00:00Z', { eventType: 'quality_changed', cause: 'data_quality' }),
      event('2026-12-09T12:05:00Z', { ...decision, toWorkflowState: 'new' })] },
  ]);
  expect(lines.map((line) => [line.eventType, line.at, line.findings.map((item) => item.id)])).toEqual([
    ['workflow_changed', '2026-12-09T12:05:00Z', ['B']],
    ['workflow_changed', '2026-12-09T12:00:03Z', ['A', 'B']],
    ['quality_changed', '2026-12-05T08:00:00Z', ['B']],
    ['opened', '2026-11-30T11:20:00Z', ['A', 'B']],
  ]);
});
