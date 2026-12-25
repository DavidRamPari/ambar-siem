/** How the server itself is (S46), over the typed client and TanStack Query. */
import { statusSchema } from '@centinela/shared';
import { useQuery } from '@tanstack/react-query';
import { apiRequest } from '../../api/client';

/** It looks at itself once a minute, and so does the dashboard. */
const STATUS_REFRESH_MS = 60_000;

export function useStatus() {
  return useQuery({
    queryKey: ['status'],
    queryFn: ({ signal }) => apiRequest('/status', statusSchema, { signal }),
    refetchInterval: STATUS_REFRESH_MS,
  });
}
