import { afterEach, expect, it, vi } from 'vitest';
import type { Finding } from '../api/types';
import { complete, reviewDates, sameVersion, writeGroup } from './finding-batch';

const row = (id: string) => ({ id, organizationId: 'lab', revision: 3, technicalState: 'open', workflowState: 'new' } as Finding);
afterEach(() => vi.unstubAllGlobals());

it('never substitutes another revision, episode or decision when applying a change', () => {
  const shown = row('one');
  expect(sameVersion(shown, shown, null)).toBe(false);
  for (const patch of [{revision: 4}, {reopenedAt: '2026-12-01'}, {workflowReason: 'B'}, {reviewAt:'2027-01-01'}]) {
    expect(sameVersion(shown, {...shown, ...patch}, '"3"')).toBe(false);
  }
});

it('retains a partial success and only retries rows without a receipt', async () => {
  const rows = ['1', '2', '3', '4', '5'].map(row);
  const posts: string[] = [];
  vi.stubGlobal('fetch', vi.fn(async (path: string, options: RequestInit) => {
    const id = path.split('/findings/')[1]!.split('/')[0]!;
    if (options.method === 'GET') return Response.json(row(id), { headers: { ETag: '"3"' } });
    posts.push(id);
    if (posts.length === 2) return Response.json({ code: 'temporarily_unavailable' }, { status: 503 });
    return new Response(null, { status: 204 });
  }));
  const first = await writeGroup(rows, 'atera-link', {}, () => true);
  expect(first.saved).toEqual(rows.slice(0, 1));
  expect(first.failed).toEqual(rows.slice(1, 2));
  expect(first.remaining).toEqual(rows.slice(2));
  expect(complete(await writeGroup(rows, 'atera-link', {}, () => true, first))).toBe(true);
  expect(posts).toEqual(['1', '2', '2', '3', '4', '5']);
});

it.each(['2026-03-29T01:59:00+01:00', '2026-10-25T02:10:00+02:00', '2026-12-12T23:58:00+01:00', '2027-03-01T00:10:00-07:00'])(
  'allows exactly the last local end of day inside the server limit from %s', time => {
    const now = Date.parse(time);
    const dates = reviewDates(now);
    const end = new Date(dates.max + 'T23:59');
    expect(end.getTime()).toBeLessThanOrEqual(now + 365 * 86400000);
    end.setDate(end.getDate() + 1);
    expect(end.getTime()).toBeGreaterThan(now + 365 * 86400000);
  });
