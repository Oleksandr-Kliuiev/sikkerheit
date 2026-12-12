import { expect, it } from 'vitest';
import { searchSubjects } from './subject-search';

const devices = [
  { organizationId: 'org-a', devices: [{ id: 'd1', displayName: 'GLENN' }, { id: 'd2', displayName: 'PC-ANGLE' }] },
  { organizationId: 'org-b', devices: [{ id: 'd3', displayName: 'Glenn-MacBook' }] },
];
const finding = (organizationId: string, checkId: string, subject: object, severity = 'warning', openedAt = '2026-12-01T10:00:00Z') =>
  ({ organizationId, checkId, severity, openedAt, subject }) as Parameters<typeof searchSubjects>[2][number];
const user = (key: string, displayName: string | null = key) => ({ type: 'user', key, displayName, deviceId: null });
const findings = [
  finding('org-a', 'WIN-007', { type: 'device', key: 'd1', displayName: 'GLENN', deviceId: 'd1' }),
  finding('org-a', 'WIN-001', { type: 'volume', key: 'v1', displayName: 'C:', deviceId: 'd1' }),
  finding('org-a', 'M365-004', user('glenn@fjord.example')),
  finding('org-a', 'M365-001', user('glenn@fjord.example'), 'critical', '2026-12-05T10:00:00Z'),
  finding('org-b', 'M365-001', user('u-17', null), 'critical'),
];

it('finds PCs of every customer by name, a name that starts with the query first, with their open deviations', () => {
  const hits = searchSubjects(' gle ', devices, findings).filter((hit) => hit.kind === 'device');
  expect(hits.map((hit) => [hit.title, hit.organizationId, hit.open, hit.to])).toEqual([
    ['GLENN', 'org-a', 2, '/organizations/org-a/devices?device=d1'],
    ['Glenn-MacBook', 'org-b', 0, '/organizations/org-b/devices?device=d3'],
    ['PC-ANGLE', 'org-a', 0, '/organizations/org-a/devices?device=d2'],
  ]);
});

it('finds an account once and opens all its deviations in its own organization', () => {
  const hits = searchSubjects('glenn@', devices, findings);
  expect(hits).toEqual([{
    kind: 'account', key: 'account:org-a:glenn@fjord.example', title: 'glenn@fjord.example', organizationId: 'org-a', open: 2,
    to: '/organizations/org-a/findings?account=glenn%40fjord.example',
  }]);
});

it('uses the key of an account that has no name and needs two characters', () => {
  expect(searchSubjects('u-17', devices, findings).map((hit) => hit.title)).toEqual(['u-17']);
  expect(searchSubjects('g', devices, findings)).toEqual([]);
});

it('combines customer and device terms in either order', () => {
  const names = new Map([['org-a', 'North'], ['org-b', 'Hills']]);
  for (const query of ['Glenn Hills', 'Hills Glenn']) {
    expect(searchSubjects(query, devices, [], names).map(row => row.organizationId)).toEqual(['org-b']);
  }
});
