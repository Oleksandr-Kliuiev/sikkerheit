import { expect, it } from 'vitest';
import type { Assessment, CollectionRun, Finding, FindingEvent } from '../api/types';
import { collectionVerdict } from './collection-outcomes';

const observedAt = '2026-12-09T10:02:00Z';
const run = {startedAt: '2026-12-09T10:00:00Z', completedAt: '2026-12-09T10:05:00Z'} as CollectionRun;
const finding = {technicalState: 'open', assessmentResult: 'fail'} as Finding;
const fresh = {result: 'fail', assessmentMode: 'assessed', freshness: 'fresh', observedAt} as Assessment;
const event = {eventType: 'resolved', cause: 'source_change', occurredAt: observedAt} as FindingEvent;

it('does not attribute a previous result or an unanswered assessment to the run', () => {
  expect(collectionVerdict(run, finding, fresh, [])).toBe('failed');
  for (const patch of [{observedAt: '2026-12-09T09:59:59Z'}, {observedAt: '2026-12-09T10:06:00Z'},
    {freshness: 'stale'}, {result: 'unknown'}] as const) {
    expect(collectionVerdict(run, finding, {...fresh, ...patch}, [])).toBe('unchecked');
  }
});

it('distinguishes a verified pass, a changed scope and a closure from a different run', () => {
  const resolved: Finding = {...finding, technicalState: 'resolved'};
  expect(collectionVerdict(run, resolved, {...fresh, result: 'pass'}, [event])).toBe('verified');
  expect(collectionVerdict(run, resolved, {...fresh, result: 'unknown'}, [event])).toBe('unchecked');
  expect(collectionVerdict(run, resolved, fresh, [{...event, cause: 'applicability_change'}])).toBe('inapplicable');
  expect(collectionVerdict(run, resolved, fresh, [{...event, cause: 'policy_change'}])).toBe('closed');
  expect(collectionVerdict(run, resolved, fresh, [{...event, occurredAt: '2026-12-08T10:00:00Z'}])).toBe('unchecked');
});
