/** Cases (S33): the requests about them and their hooks. */
import {
  caseDetailSchema,
  caseNearSchema,
  casePageSchema,
  casePeopleSchema,
  caseTimesSchema,
  type CaseCloseBody,
  type CaseCreateBody,
  type CaseDetail,
  type CaseState,
  type CaseUpdateBody,
} from '@centinela/shared';
import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { apiRequest } from '../../api/client';
import { ALERT_DEPENDENT_KEYS } from '../../api/hooks';

const ROOT = ['cases'] as const;
/** How often a case is asked for while an action of it is on its way. */
const SENDING_REFRESH_MS = 3_000;
const caseKey = (id: string) => [...ROOT, 'detail', id] as const;

export interface CaseFilters {
  /** Undefined: open and closed. */
  state: CaseState | undefined;
  owner: 'me' | 'nobody' | undefined;
  q: string | undefined;
}

export function useCases(filters: CaseFilters) {
  return useInfiniteQuery({
    queryKey: [...ROOT, 'list', filters],
    queryFn: ({ pageParam, signal }) =>
      apiRequest('/cases', casePageSchema, { params: { ...filters, cursor: pageParam }, signal }),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (page) => page.nextCursor ?? undefined,
    placeholderData: keepPreviousData,
  });
}

export function useCaseTimes() {
  return useQuery({
    queryKey: [...ROOT, 'times'],
    queryFn: ({ signal }) => apiRequest('/cases/times', caseTimesSchema, { signal }),
  });
}

export function useCase(id: string) {
  return useQuery({
    queryKey: caseKey(id),
    queryFn: ({ signal }) => apiRequest(`/cases/${id}`, caseDetailSchema, { signal }),
    // The server says when an action ended (S36). This is for when that does not arrive.
    refetchInterval: ({ state }) =>
      state.data?.runs.some((run) => run.state === 'sending') ? SENDING_REFRESH_MS : false,
  });
}

/** Who can have a case. */
export function useCasePeople() {
  return useQuery({
    queryKey: [...ROOT, 'people'],
    queryFn: ({ signal }) => apiRequest('/cases/people', casePeopleSchema, { signal }),
  });
}

/** What could go with an alert in a case: other alerts, and the open cases about the same. */
export function useNear(alertId: string | undefined) {
  return useQuery({
    queryKey: [...ROOT, 'near', alertId],
    queryFn: ({ signal }) =>
      apiRequest('/cases/near', caseNearSchema, { params: { alert: alertId }, signal }),
    enabled: alertId !== undefined,
  });
}

/**
 * Each change answers with the case as it is after it, so it is on the page at once. Its alerts
 * may have changed too: what shows them is asked for again, which the promise waits for.
 */
export function useCaseChanged() {
  const queryClient = useQueryClient();
  return async (detail: CaseDetail): Promise<void> => {
    queryClient.setQueryData(caseKey(detail.case.id), detail);
    await Promise.all(
      [...ALERT_DEPENDENT_KEYS, ['auth', 'audit']].map((queryKey) =>
        queryClient.invalidateQueries({ queryKey }),
      ),
    );
  };
}

export function useOpenCase() {
  const changed = useCaseChanged();
  return useMutation({
    mutationFn: (json: CaseCreateBody) =>
      apiRequest('/cases', caseDetailSchema, { method: 'POST', json }),
    onSuccess: (detail) => void changed(detail),
  });
}

/** Puts alerts in a case that there is. It ends when the pages of its alerts say so. */
export function useAddToCase() {
  const onSuccess = useCaseChanged();
  return useMutation({
    mutationFn: ({ id, alertIds }: { id: string; alertIds: string[] }) =>
      apiRequest(`/cases/${id}/alerts`, caseDetailSchema, { method: 'POST', json: { alertIds } }),
    onSuccess,
  });
}

/** What is done in one case. */
export function useCaseActions(id: string) {
  const changed = useCaseChanged();
  const onSuccess = (detail: CaseDetail) => void changed(detail);
  const act = (what: string, json: unknown = {}) =>
    apiRequest(`/cases/${id}/${what}`, caseDetailSchema, { method: 'POST', json });
  return {
    update: useMutation({
      mutationFn: (json: CaseUpdateBody) =>
        apiRequest(`/cases/${id}`, caseDetailSchema, { method: 'PATCH', json }),
      onSuccess,
    }),
    remove: useMutation({
      mutationFn: (alertIds: string[]) => act('alerts/remove', { alertIds }),
      onSuccess,
    }),
    comment: useMutation({ mutationFn: (text: string) => act('comments', { text }), onSuccess }),
    close: useMutation({ mutationFn: (body: CaseCloseBody) => act('close', body), onSuccess }),
    reopen: useMutation({ mutationFn: () => act('reopen'), onSuccess }),
  };
}
