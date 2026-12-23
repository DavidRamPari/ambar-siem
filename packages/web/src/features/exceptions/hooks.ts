/** Exceptions and the noise they are for (S26): the requests about them and their hooks. */
import {
  exceptionCreatedSchema,
  exceptionListSchema,
  exceptionReachSchema,
  noiseSchema,
  ruleExceptionSchema,
  type ExceptionBody,
  type ExceptionPatchBody,
  type ExceptionReachBody,
} from '@centinela/shared';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { api, apiRequest } from '../../api/client';
import { ALERT_DEPENDENT_KEYS, queryKeys } from '../../api/hooks';

const ROOT = ['exceptions'] as const;
const NOISE = ['noise'] as const;

export function useExceptions(filter: { ruleId?: string; state: 'active' | 'past' }, on = true) {
  return useQuery({
    queryKey: [...ROOT, 'list', filter],
    queryFn: ({ signal }) =>
      apiRequest('/exceptions', exceptionListSchema, { params: { ...filter }, signal }),
    enabled: on,
  });
}

export function useNoise(days: number) {
  return useQuery({
    queryKey: [...NOISE, days],
    queryFn: ({ signal }) => apiRequest('/noise', noiseSchema, { params: { days }, signal }),
    placeholderData: keepPreviousData,
  });
}

/** Typing a value asks once it stops, not at every letter. */
const REACH_DELAY_MS = 400;

function useSettled<T>(value: T, ms: number): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(value), ms);
    return () => window.clearTimeout(timer);
  }, [value, ms]);
  return settled;
}

/** What an exception would have done in the last days; nothing is asked without conditions. */
export function useReach(body: ExceptionReachBody | null) {
  const asked = useSettled(body === null ? null : JSON.stringify(body), REACH_DELAY_MS);
  return {
    /** The answer is for what is written now. */
    current: body === null ? asked === null : asked === JSON.stringify(body),
    ...useQuery({
      queryKey: [...ROOT, 'reach', asked],
      queryFn: ({ signal }) =>
        apiRequest('/exceptions/reach', exceptionReachSchema, {
          method: 'POST',
          json: JSON.parse(asked ?? 'null') as unknown,
          signal,
        }),
      enabled: asked !== null,
    }),
  };
}

function useExceptionsChanged() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all(
      [ROOT, NOISE, ['auth', 'audit']].map((queryKey) =>
        queryClient.invalidateQueries({ queryKey }),
      ),
    );
}

export function useCreateException() {
  const queryClient = useQueryClient();
  const changed = useExceptionsChanged();
  return useMutation({
    mutationFn: (json: ExceptionBody) =>
      apiRequest('/exceptions', exceptionCreatedSchema, { method: 'POST', json }),
    onSuccess: ({ closed }) =>
      Promise.all([
        changed(),
        ...(closed === 0
          ? []
          : ALERT_DEPENDENT_KEYS.map((queryKey) => queryClient.invalidateQueries({ queryKey }))),
      ]),
  });
}

export function useChangeException(id: string) {
  const changed = useExceptionsChanged();
  return useMutation({
    mutationFn: (json: ExceptionPatchBody) =>
      apiRequest(`/exceptions/${id}`, ruleExceptionSchema, { method: 'PATCH', json }),
    onSuccess: changed,
  });
}

export function useEndException(id: string) {
  const changed = useExceptionsChanged();
  return useMutation({
    mutationFn: () => apiRequest(`/exceptions/${id}/end`, ruleExceptionSchema, { method: 'POST' }),
    onSuccess: changed,
  });
}

const RECENT_MS = 90 * 24 * 60 * 60 * 1000;

/**
 * The alert that shows what the events of a rule are like: the one that is given or, without
 * it, the newest one of the rule. `none` once it is known that there is not any.
 */
export function useExample(ruleId: string, alertId: string | undefined) {
  const newest = useQuery({
    queryKey: ['alerts', 'newest', ruleId],
    queryFn: ({ signal }) => {
      const from = new Date(Date.now() - RECENT_MS).toISOString();
      return api.listAlerts({ ruleId, from, limit: 1 }, signal);
    },
    enabled: alertId === undefined,
  });
  const id = alertId ?? newest.data?.items[0]?.id;
  const alert = useQuery({
    queryKey: queryKeys.alert(id ?? ''),
    queryFn: ({ signal }) => api.getAlert(id ?? '', signal),
    enabled: id !== undefined,
  });
  return {
    data: alert.data,
    none: newest.data !== undefined && id === undefined,
    error: alert.error ?? newest.error,
  };
}
