import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { get, query } from '../../../api/client';
import { org } from '../../../api/hooks';
import type { Page } from '../../../api/types';

export const externalPath = (id: string) => `${org(id)}/external-checks`;
export function useExternalPage<T>(id: string, collection: string, filter: Record<string, string | undefined> = {}, poll = false) {
  return useInfiniteQuery({
    queryKey: ['external', id, collection, filter], initialPageParam: null as string | null,
    queryFn: ({ pageParam }) => get<Page<T>>(`${externalPath(id)}/${collection}${query({ ...filter, limit: 25, cursor: pageParam })}`),
    getNextPageParam: last => last.nextCursor,
    // Never refetch a long history automatically: cursor pages are requested explicitly.
    refetchInterval: q => poll && q.state.data?.pages.length === 1 && q.state.data.pages[0]?.items.some(row =>
      row && typeof row === 'object' && 'state' in row && (row.state === 'queued' || row.state === 'running')) ? 15_000 : false,
  });
}

export function useExternalItem<T>(id: string, path: string, known?: T, enabled = true) {
  return useQuery({ queryKey: ['external', id, path], enabled: enabled && known === undefined,
    queryFn: () => get<T>(`${externalPath(id)}/${path}`), initialData: known, staleTime: 60_000, retry: false });
}
