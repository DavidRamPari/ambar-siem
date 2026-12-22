/** A rule over the stored events (S21): its requests and their hooks. */
import { huntResponseSchema, type HuntBody } from '@centinela/shared';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '../../api/client';

const path = (ruleId: string) => `/rules/${encodeURIComponent(ruleId)}/hunt`;

export const huntKey = (ruleId: string) => ['hunt', ruleId.toLowerCase()] as const;

/**
 * How long to wait before looking again at a hunt that runs: a second, and longer the longer it
 * takes. Each look brings the events it found, and one over a year can take half an hour.
 */
export function huntRefreshMs(startedAt: string, now = Date.now()): number {
  return Math.min(10_000, Math.max(1000, (now - Date.parse(startedAt)) / 10));
}

/** The last hunt of a rule, followed while it runs. */
export function useHunt(ruleId: string) {
  return useQuery({
    queryKey: huntKey(ruleId),
    queryFn: ({ signal }) => apiRequest(path(ruleId), huntResponseSchema, { signal }),
    refetchInterval: ({ state: { data } }) =>
      data?.hunt?.state === 'running' ? huntRefreshMs(data.hunt.startedAt) : false,
  });
}

/** Starting and stopping answer with the hunt as it is then. */
function useHuntChange<T>(ruleId: string, request: (input: T) => ReturnType<typeof change>) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: request,
    onSuccess: async (answer) => {
      await queryClient.cancelQueries({ queryKey: huntKey(ruleId) });
      queryClient.setQueryData(huntKey(ruleId), answer);
    },
  });
}

const change = (to: string, json?: HuntBody) =>
  apiRequest(to, huntResponseSchema, { method: 'POST', ...(json === undefined ? {} : { json }) });

export const useStartHunt = (ruleId: string) =>
  useHuntChange(ruleId, (body: HuntBody) => change(path(ruleId), body));

export const useStopHunt = (ruleId: string) =>
  useHuntChange(ruleId, () => change(`${path(ruleId)}/stop`));
