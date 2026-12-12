import { expect, it } from 'vitest';
import type { Finding } from '../api/types';
import { groupFindings } from './finding-groups';
import { byCustomer, inScope, queueScope, ticketCoverage } from './queue-groups';

const finding = (id: string, organizationId: string, checkId: string, patch: Partial<Finding> = {}) => ({
  id, organizationId, checkId, title: checkId, severity: 'warning', technicalState: 'open', workflowState: 'new', freshness: 'fresh',
  ateraTicket: null, openedAt: '2026-11-30T10:00:00Z', subject: { type: 'device', key: id, displayName: id, deviceId: id }, ...patch,
} as Finding);
const ticket = { url: 'https://app.atera.com/new/ticket/48213', linkedAt: '2026-12-08T09:00:00Z', linkedBy: 'worker' };

it('reads the scope from the address and falls back to everything', () => {
  expect(queueScope('critical')).toBe('critical');
  expect(queueScope('new')).toBe('new');
  expect(queueScope('rows')).toBe('all');
  expect(queueScope(null)).toBe('all');
});

it('keeps a deviation whole in a scope', () => {
  const [group] = groupFindings([
    finding('a', 'o1', 'WIN-018', { ateraTicket: ticket }), finding('b', 'o1', 'WIN-018', { severity: 'critical', freshness: 'stale' }),
  ], () => '');
  expect(group!.findings).toHaveLength(2);
  // The worst severity decides; one PC without a ticket keeps it among those nobody follows yet.
  expect(inScope(group!, 'critical')).toBe(true);
  expect(inScope(group!, 'warning')).toBe(false);
  expect(inScope(group!, 'untracked')).toBe(true);
  expect(inScope(group!, 'new')).toBe(true);
  expect(inScope(group!, 'stale')).toBe(true);
});

it('does not count a deviation as untracked when every PC has a ticket or a decision', () => {
  const [group] = groupFindings([
    finding('a', 'o1', 'WIN-018', { ateraTicket: ticket }), finding('b', 'o1', 'WIN-018', { workflowState: 'risk_accepted' }),
  ], () => '');
  expect(inScope(group!, 'untracked')).toBe(false);
  expect(ticketCoverage(group!.findings)).toEqual({ linked: 1, total: 1, url: ticket.url });
});

it('says how many PCs to fix have a ticket and names the ticket only when it is the same one', () => {
  const other = { ...ticket, url: 'https://app.atera.com/new/ticket/50001' };
  expect(ticketCoverage([finding('a', 'o', 'WIN-018', { ateraTicket: ticket }), finding('b', 'o', 'WIN-018')])).toEqual({ linked: 1, total: 2, url: ticket.url });
  expect(ticketCoverage([finding('a', 'o', 'WIN-018', { ateraTicket: ticket }), finding('b', 'o', 'WIN-018', { ateraTicket: other })])).toEqual({ linked: 2, total: 2, url: null });
});

it('puts the deviations under their customers by name and keeps their order inside', () => {
  const groups = groupFindings([
    finding('a', 'o2', 'WIN-018'), finding('b', 'o1', 'WIN-018'), finding('c', 'o2', 'M365-002', { severity: 'critical' }),
  ], () => '');
  const sections = byCustomer(groups, (id) => (id === 'o1' ? 'Åsen Bygg' : 'Berg Regnskap'), 'nb');
  expect(sections.map((section) => [section.name, section.groups.map((group) => group.checkId)])).toEqual([
    ['Berg Regnskap', ['M365-002', 'WIN-018']], ['Åsen Bygg', ['WIN-018']],
  ]);
});

it('keeps an older ticket visible without counting it for a new episode', () => {
  const rows = [
    finding('before', 'test', 'WIN-018', { ateraTicket: ticket, reopenedAt: '2026-12-09T09:00:00Z' }),
    finding('after', 'test', 'WIN-018', { ateraTicket: ticket, reopenedAt: '2026-12-07T09:00:00Z' }),
    finding('accepted', 'test', 'WIN-018', { workflowState: 'risk_accepted' }),
  ];
  expect(ticketCoverage(rows)).toMatchObject({ linked: 1, total: 2 });
  expect(inScope(groupFindings(rows, f => f.id)[0]!, 'untracked')).toBe(true);
});
