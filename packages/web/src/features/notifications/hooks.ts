/** Where Ámbar tells people about new alerts and cases (S34): the requests and their hooks. */
import {
  destinationCreatedSchema,
  destinationListSchema,
  destinationMessagesSchema,
  destinationTestSchema,
  type DestinationCreateBody,
  type DestinationUpdateBody,
} from '@centinela/shared';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { apiRequest } from '../../api/client';

const ROOT = ['destinations'] as const;
/** Messages go out by the clock of the server, not when somebody looks. */
const REFRESH_MS = 15_000;
/** While there is something about to go. */
const REFRESH_SOON_MS = 4_000;

export function useDestinations() {
  return useQuery({
    queryKey: [...ROOT, 'list'],
    queryFn: ({ signal }) => apiRequest('/destinations', destinationListSchema, { signal }),
    refetchInterval: ({ state }) =>
      state.data?.items.some(({ waiting }) => waiting > 0) ? REFRESH_SOON_MS : REFRESH_MS,
  });
}

export function useLastMessages(id: string) {
  return useQuery({
    queryKey: [...ROOT, 'messages', id],
    queryFn: ({ signal }) =>
      apiRequest(`/destinations/${id}/messages`, destinationMessagesSchema, { signal }),
    refetchInterval: ({ state }) =>
      state.data?.items.some(({ sentAt }) => sentAt === null) ? REFRESH_SOON_MS : REFRESH_MS,
  });
}

/** Each change is in the audit log too. */
function useChanged() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all(
      [ROOT, ['auth', 'audit']].map((queryKey) => queryClient.invalidateQueries({ queryKey })),
    );
}

/**
 * What these two send and get has secrets in it, an address, a password or the key of the
 * signatures: with no time in the cache they are forgotten when their form goes away.
 */
const FORGET = { gcTime: 0 } as const;

export function useAddDestination() {
  const changed = useChanged();
  return useMutation({
    ...FORGET,
    mutationFn: (json: DestinationCreateBody) =>
      apiRequest('/destinations', destinationCreatedSchema, { method: 'POST', json }),
    onSuccess: changed,
  });
}

export function useChangeDestination(id: string) {
  const changed = useChanged();
  return useMutation({
    ...FORGET,
    mutationFn: (json: DestinationUpdateBody) =>
      apiRequest(`/destinations/${id}`, destinationCreatedSchema, { method: 'PATCH', json }),
    onSuccess: changed,
  });
}

export function useDeleteDestination(id: string) {
  const changed = useChanged();
  return useMutation({
    mutationFn: () => apiRequest(`/destinations/${id}`, z.undefined(), { method: 'DELETE' }),
    onSuccess: changed,
  });
}

export function useTestDestination(id: string) {
  const changed = useChanged();
  return useMutation({
    mutationFn: () =>
      apiRequest(`/destinations/${id}/test`, destinationTestSchema, { method: 'POST' }),
    onSuccess: changed,
  });
}
