import { afterEach, expect, it, vi } from 'vitest';
import { all } from './hooks';

afterEach(() => vi.unstubAllGlobals());

it.each([501, 2001])('reads the last of %i items', async size => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    const index = Number(new URL(url, 'https://example.test').searchParams.get('cursor'));
    const items = Array.from({ length: Math.min(size - index, 100) }, (_, i) => index + i + 1);
    return Response.json({ items, nextCursor: index + 100 < size ? String(index + 100) : null });
  }));
  const rows = await all<number>('/items');
  expect(rows.at(-1)).toBe(size);
  expect(rows).toHaveLength(size);
});

it('stops repeated cursors and does not return a partial list', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => Response.json({ items:[1], nextCursor:'repeat' })));
  await expect(all('/items')).rejects.toThrow('Repeated pagination cursor');
  expect(fetch).toHaveBeenCalledTimes(2);
});

it('stops before reading the next page on cancellation', async () => {
  const controller = new AbortController();
  vi.stubGlobal('fetch', vi.fn(async () => {
    controller.abort();
    return Response.json({ items:[1], nextCursor:'more' });
  }));
  await expect(all('/items', controller.signal)).rejects.toMatchObject({name:'AbortError'});
  expect(fetch).toHaveBeenCalledTimes(1);
});
