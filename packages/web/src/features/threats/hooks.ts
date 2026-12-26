/** Lists of threat indicators (S27): the requests about them and their hooks. */
import {
  indicatorFileResultSchema,
  indicatorListSchema,
  indicatorListsSchema,
  indicatorPageSchema,
  type IndicatorFileQuery,
  type IndicatorListCreateBody,
  type IndicatorListPatchBody,
  type IndicatorLists,
  type IndicatorPage,
} from '@centinela/shared';
import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { z } from 'zod';
import { apiRequest } from '../../api/client';
import { ALERT_DEPENDENT_KEYS } from '../../api/hooks';

const ROOT = ['indicators'] as const;
const PAGE = 50;
/** While something is looked for in what is stored. */
const PROGRESS_MS = 1_500;

const isLooking = (lists: IndicatorLists | undefined): boolean =>
  lists?.items.some(
    ({ lookBack }) => lookBack?.state === 'waiting' || lookBack?.state === 'running',
  ) === true;

export function useThreatLists() {
  return useQuery({
    queryKey: [...ROOT, 'lists'],
    queryFn: ({ signal }) => apiRequest('/indicators/lists', indicatorListsSchema, { signal }),
    refetchInterval: ({ state }) => (isLooking(state.data) ? PROGRESS_MS : false),
  });
}

/** A list raises alerts, what it finds shows up in them, and each change is in the audit log. */
function useListsChanged() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all(
      [ROOT, ['auth', 'audit'], ['coverage'], ...ALERT_DEPENDENT_KEYS].map((queryKey) =>
        queryClient.invalidateQueries({ queryKey }),
      ),
    );
}

export function useCreateList() {
  const changed = useListsChanged();
  return useMutation({
    mutationFn: (json: IndicatorListCreateBody) =>
      apiRequest('/indicators/lists', indicatorListSchema, { method: 'POST', json }),
    onSuccess: changed,
  });
}

export function useChangeList(id: string) {
  const changed = useListsChanged();
  return useMutation({
    mutationFn: (json: IndicatorListPatchBody) =>
      apiRequest(`/indicators/lists/${id}`, indicatorListSchema, { method: 'PATCH', json }),
    onSuccess: changed,
  });
}

export function useDeleteList(id: string) {
  const changed = useListsChanged();
  return useMutation({
    mutationFn: () => apiRequest(`/indicators/lists/${id}`, z.undefined(), { method: 'DELETE' }),
    onSuccess: changed,
  });
}

/** What a file would change in a list, or changing it. */
export function useListFile(id: string) {
  const changed = useListsChanged();
  return useMutation({
    mutationFn: ({ body, ...params }: IndicatorFileQuery & { body: string | Blob }) =>
      apiRequest(`/indicators/lists/${id}/file`, indicatorFileResultSchema, {
        method: 'POST',
        params,
        text: body,
      }),
    onSuccess: async ({ applied }) => {
      if (applied) await changed();
    },
  });
}

export function useIndicators(id: string, q: string) {
  return useInfiniteQuery({
    queryKey: [...ROOT, 'of', id, q],
    queryFn: ({ pageParam, signal }) =>
      apiRequest(`/indicators/lists/${id}/indicators`, indicatorPageSchema, {
        params: { q, offset: pageParam, limit: PAGE },
        signal,
      }),
    initialPageParam: 0,
    getNextPageParam: (last: IndicatorPage, pages) => {
      const shown = pages.reduce((sum, { items }) => sum + items.length, 0);
      return last.items.length > 0 && shown < last.total ? shown : undefined;
    },
    placeholderData: keepPreviousData,
  });
}
