/** TanStack Query hooks for what a search of events finds. */
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { QueryParams } from '../../api/client';
import { eventsApi } from './api';

/** Under `events`, so an upload refreshes the counts with the list. */
const keys = {
  histogram: (params: QueryParams) => ['events', 'histogram', params] as const,
  values: (params: QueryParams) => ['events', 'values', params] as const,
  saved: ['searches'] as const,
};

export function useEventHistogram(params: QueryParams) {
  return useQuery({
    queryKey: keys.histogram(params),
    queryFn: ({ signal }) => eventsApi.histogram(params, signal),
    placeholderData: keepPreviousData,
  });
}

export function useEventValues(params: QueryParams) {
  return useQuery({
    queryKey: keys.values(params),
    queryFn: ({ signal }) => eventsApi.values(params, signal),
    placeholderData: keepPreviousData,
  });
}

export function useSavedSearches() {
  return useQuery({
    queryKey: keys.saved,
    queryFn: ({ signal }) => eventsApi.savedSearches(signal),
  });
}

/** Keeping or forgetting a search changes the list and the audit log. */
function useInvalidateSaved() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: keys.saved }),
      queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
    ]);
}

export function useSaveSearch() {
  const invalidate = useInvalidateSaved();
  return useMutation({ mutationFn: eventsApi.saveSearch, onSuccess: invalidate });
}

export function useDeleteSearch() {
  const invalidate = useInvalidateSaved();
  return useMutation({ mutationFn: eventsApi.deleteSearch, onSettled: invalidate });
}
