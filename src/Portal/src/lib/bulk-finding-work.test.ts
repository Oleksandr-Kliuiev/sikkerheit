import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/client';
import type { Finding } from '../api/types';
import { applyFindingWork, prepareFindingWork, releaseFindings, takeFindings } from './bulk-finding-work';

const first = { id: 'first', organizationId: 'org-a', technicalState: 'open', workflowState: 'new', title: 'First', assigneeId: null, dueAt: null } as Finding;
const second = { ...first, id: 'second', organizationId: 'org-b', title: 'Second' };
afterEach(() => vi.unstubAllGlobals());

it('refreshes selected findings and preserves the exact reviewed revision for each organization', async () => {
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const finding = url.includes('org-a') ? first : second;
    if (init?.method === 'PATCH') return Response.json({ ...finding, assigneeId: 'worker' });
    return Response.json(finding, { headers: { ETag: finding === first ? '"7"' : '"9"' } });
  });
  vi.stubGlobal('fetch', fetch);
  const plans = await prepareFindingWork([first, second, first], { assigneeId: 'worker' });
  expect(fetch).toHaveBeenCalledTimes(2);
  expect(fetch.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(true);
  const results = await applyFindingWork(plans);
  expect(results.map((result) => result.outcome)).toEqual(['applied', 'applied']);
  const writes = fetch.mock.calls.filter(([, init]) => init?.method === 'PATCH');
  expect(writes.map(([, init]) => new Headers(init!.headers).get('If-Match'))).toEqual(['"7"', '"9"']);
  expect(writes.map(([url]) => url)).toEqual(['/api/v1/organizations/org-a/findings/first', '/api/v1/organizations/org-b/findings/second']);
});

it('does not overwrite a conflicting revision and never retries mutations automatically', async () => {
  const fetch = vi.fn(async (url: string) => url.includes('/first')
    ? Response.json({ code: 'precondition_failed' }, { status: 412 }) : Response.json(second));
  vi.stubGlobal('fetch', fetch);
  const results = await applyFindingWork([
    { finding: first, etag: '"7"', change: { dueAt: null } }, { finding: second, etag: '"9"', change: { dueAt: null } },
  ]);
  expect(results.map((result) => result.outcome)).toEqual(['failed', 'applied']);
  expect(fetch).toHaveBeenCalledTimes(2);
});

it('stops after an ambiguous network result and leaves remaining findings unattempted', async () => {
  const fetch = vi.fn(async () => { throw new Error('network disconnected after commit'); });
  vi.stubGlobal('fetch', fetch);
  const results = await applyFindingWork([
    { finding: first, etag: '"7"', change: { assigneeId: 'worker' } }, { finding: second, etag: '"9"', change: { assigneeId: 'worker' } },
  ]);
  expect(results.map((result) => result.outcome)).toEqual(['unknown', 'skipped']);
  expect(fetch).toHaveBeenCalledTimes(1);
});

it('refuses an unsafe preview when one finding is no longer actionable or lacks a revision', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => Response.json({ ...first, workflowState: 'risk_accepted' }, { headers: { ETag: '"8"' } })));
  await expect(prepareFindingWork([first], { assigneeId: 'worker' })).rejects.toBeInstanceOf(ApiError);
  vi.stubGlobal('fetch', vi.fn(async () => Response.json(first)));
  await expect(prepareFindingWork([first], { assigneeId: 'worker' })).rejects.toBeInstanceOf(ApiError);
});

it('stops the batch when access is revoked', async () => {
  const fetch = vi.fn(async () => Response.json({ code: 'forbidden' }, { status: 403 }));
  vi.stubGlobal('fetch', fetch);
  const results = await applyFindingWork([
    { finding: first, etag: '"7"', change: { assigneeId: 'worker' } }, { finding: second, etag: '"9"', change: { assigneeId: 'worker' } },
  ]);
  expect(results.map((result) => result.outcome)).toEqual(['failed', 'skipped']);
  expect(fetch).toHaveBeenCalledTimes(1);
});

it('does not create changes for the same deadline in another timezone representation', async () => {
  const finding = { ...first, dueAt: '2026-10-20T12:00:00+00:00' };
  vi.stubGlobal('fetch', vi.fn(async () => Response.json(finding, { headers: { ETag: '"8"' } })));
  expect(await prepareFindingWork([finding], { dueAt: '2026-10-20T14:00:00+02:00' })).toEqual([]);
});

describe('takeFindings and releaseFindings', () => {
  /** A service that keeps each finding's state and revision and checks If-Match. */
  function service(findings: Finding[]) {
    const state = new Map(findings.map((finding) => [finding.id, { ...finding, revision: 1 }]));
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      const id = url.split('/').pop()!;
      const finding = state.get(id)!;
      if (init?.method === 'PATCH') {
        if (new Headers(init.headers).get('If-Match') !== `"${finding.revision}"`) return Response.json({ code: 'revision_mismatch' }, { status: 412 });
        Object.assign(finding, JSON.parse(String(init.body)), { revision: finding.revision + 1 });
      }
      return Response.json(finding, { headers: { ETag: `"${finding.revision}"` } });
    });
    vi.stubGlobal('fetch', fetch);
    return { state, fetch };
  }

  it('takes new and other people\'s findings, skips work that is already mine, and gives it all back', async () => {
    const mine = { ...second, id: 'mine', assigneeId: 'kari', workflowState: 'in_progress' } as Finding;
    const theirs = { ...second, id: 'theirs', assigneeId: 'ola', workflowState: 'in_progress' } as Finding;
    const { state, fetch } = service([first, theirs, mine]);
    const { results, taken } = await takeFindings([first, theirs, mine], 'kari');
    expect(results.map((result) => result.outcome)).toEqual(['applied', 'applied', 'skipped']);
    const bodies = fetch.mock.calls.filter(([, init]) => init?.method === 'PATCH').map(([, init]) => JSON.parse(String(init!.body)));
    expect(bodies).toEqual([{ assigneeId: 'kari', workflowState: 'in_progress' }, { assigneeId: 'kari' }]);
    expect(state.get('first')).toMatchObject({ assigneeId: 'kari', workflowState: 'in_progress' });

    const back = await releaseFindings(taken, 'kari');
    expect(back.map((result) => result.outcome)).toEqual(['applied', 'applied']);
    expect(state.get('first')).toMatchObject({ assigneeId: null, workflowState: 'new' });
    expect(state.get('theirs')).toMatchObject({ assigneeId: 'ola', workflowState: 'in_progress' });
  });

  it('does not give back a finding someone changed after it was taken', async () => {
    const { state } = service([first]);
    const { taken } = await takeFindings([first], 'kari');
    Object.assign(state.get('first')!, { assigneeId: 'siri' });
    const back = await releaseFindings(taken, 'kari');
    expect(back.map((result) => result.outcome)).toEqual(['skipped']);
    expect(state.get('first')).toMatchObject({ assigneeId: 'siri', workflowState: 'in_progress' });
  });

  it('stops after an ambiguous network result', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('connection reset'); }));
    const { results, taken } = await takeFindings([first, second], 'kari');
    expect(results.map((result) => result.outcome)).toEqual(['unknown', 'skipped']);
    expect(taken).toEqual([]);
  });
});
