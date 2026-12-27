/** TanStack Query hooks for the hosts page. */
import type { DevicePatchBody, HostPatchBody } from '@centinela/shared';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { authKeys } from '../auth/hooks';
import { devicesApi, hostsApi } from './api';

export const hostKeys = {
  list: ['hosts', 'list'] as const,
  devices: ['hosts', 'devices'] as const,
  unread: (name: string) => ['hosts', 'unread', name] as const,
};

/** The hosts are wall-clock state: a minute old is old enough to look again. */
export const HOSTS_REFRESH_MS = 60_000;

export function useHosts(every = HOSTS_REFRESH_MS) {
  return useQuery({
    queryKey: hostKeys.list,
    queryFn: ({ signal }) => hostsApi.list(signal),
    refetchInterval: every,
  });
}

/** Those that send syslog, and the collector that takes it (S65). */
export function useDevices(every = HOSTS_REFRESH_MS) {
  return useQuery({
    queryKey: hostKeys.devices,
    queryFn: ({ signal }) => devicesApi.list(signal),
    refetchInterval: every,
  });
}

/** What a host sent that nobody could read (S59). */
export function useUnreadLines(name: string) {
  return useQuery({
    queryKey: hostKeys.unread(name),
    queryFn: ({ signal }) => hostsApi.unread(name, signal),
    refetchInterval: HOSTS_REFRESH_MS,
  });
}

/** Host changes show up in the audit log; a new host also adds a token. */
function useInvalidate() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: hostKeys.list }),
      queryClient.invalidateQueries({ queryKey: hostKeys.devices }),
      queryClient.invalidateQueries({ queryKey: authKeys.tokens }),
      queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
    ]);
}

export function useUpdateHost() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ name, body }: { name: string; body: HostPatchBody }) =>
      hostsApi.update(name, body),
    onSuccess: invalidate,
  });
}

export function useCreateHost() {
  const invalidate = useInvalidate();
  return useMutation({ mutationFn: hostsApi.create, onSuccess: invalidate });
}

export function useRemoveHost() {
  const invalidate = useInvalidate();
  return useMutation({ mutationFn: hostsApi.remove, onSuccess: invalidate });
}

/** It is not going to send any more (S67). */
export function useRetireHost() {
  const invalidate = useInvalidate();
  return useMutation({ mutationFn: hostsApi.retire, onSuccess: invalidate });
}

export function useCreateDevice() {
  const invalidate = useInvalidate();
  return useMutation({ mutationFn: devicesApi.create, onSuccess: invalidate });
}

export function useUpdateDevice(name: string) {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (body: DevicePatchBody) => devicesApi.update(name, body),
    onSuccess: invalidate,
  });
}

export function useRemoveDevice(name: string) {
  const invalidate = useInvalidate();
  return useMutation({ mutationFn: () => devicesApi.remove(name), onSuccess: invalidate });
}
