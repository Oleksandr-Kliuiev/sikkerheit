import { expect, it } from 'vitest';
import { readFindingViews } from './finding-views';

it('restores only known, bounded filter preferences', () => {
  expect(readFindingViews(JSON.stringify([{ name: 'Critical', filters: { severity: ['critical'], technicalState: ['open'] } }]))).toHaveLength(1);
  expect(readFindingViews(JSON.stringify([{ name: 'bad', filters: { organizationId: ['other'] } }]))).toEqual([]);
  expect(readFindingViews(JSON.stringify([{ name: 'bad', filters: { severity: ['unknown'] } }]))).toEqual([]);
  expect(readFindingViews(JSON.stringify([{ name: 'bad', filters: { checkId: ['WIN-999'] } }]))).toEqual([]);
  expect(readFindingViews('{broken')).toEqual([]);
  expect(readFindingViews('x'.repeat(10001))).toEqual([]);
});

it('opens a view saved with filters the portal no longer has, without those filters', () => {
  const view = { name: 'Mine overdue', filters: { assignedTo: 'me', overdue: 'true', severity: ['critical'] } };
  expect(readFindingViews(JSON.stringify([view]))).toEqual([{ name: 'Mine overdue', filters: { severity: ['critical'] } }]);
  expect(readFindingViews(JSON.stringify([{ name: 'Old', filters: { assignedTo: 'someone', overdue: false } }]))).toEqual([{ name: 'Old', filters: {} }]);
  expect(readFindingViews(JSON.stringify([{ name: 'Work', filters: { technicalState: ['open'], workflowState: ['in_progress'] } }])))
    .toEqual([{ name: 'Work', filters: { technicalState: ['open'] } }]);
  expect(readFindingViews(JSON.stringify([{ name: 'Mixed', filters: { workflowState: ['in_progress', 'risk_accepted'] } }])))
    .toEqual([{ name: 'Mixed', filters: { workflowState: ['risk_accepted'] } }]);
});
