/** Hosts, users and addresses with their risk (S28): the requests about them and their hooks. */
import {
  entityDetailSchema,
  entityListSchema,
  entitySchema,
  inventoryResultSchema,
  type EntityKind,
  type EntityList,
  type EntityPatchBody,
  type InventoryBody,
} from '@centinela/shared';
import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { apiRequest } from '../../api/client';

/** Among the keys that a change in the alerts asks for again (`ALERT_DEPENDENT_KEYS`). */
const ROOT = ['entities'] as const;
const PAGE = 50;

const pathOf = (kind: EntityKind, name: string) => `/entities/${kind}/${encodeURIComponent(name)}`;

export interface EntityFilters {
  kind: EntityKind;
  q: string | undefined;
  show: 'risk' | 'all';
}

export function useEntities(filters: EntityFilters) {
  return useInfiniteQuery({
    queryKey: [...ROOT, 'list', filters],
    queryFn: ({ pageParam, signal }) =>
      apiRequest('/entities', entityListSchema, {
        params: { ...filters, offset: pageParam, limit: PAGE },
        signal,
      }),
    initialPageParam: 0,
    getNextPageParam: (last: EntityList, pages) => {
      const shown = pages.reduce((sum, { items }) => sum + items.length, 0);
      return last.items.length > 0 && shown < last.total ? shown : undefined;
    },
    placeholderData: keepPreviousData,
  });
}

export function useEntity(kind: EntityKind, name: string) {
  return useQuery({
    queryKey: [...ROOT, 'detail', kind, name],
    queryFn: ({ signal }) => apiRequest(pathOf(kind, name), entityDetailSchema, { signal }),
  });
}

/** What an analyst says shows up in the alerts too, and in the audit log. */
function useEntitiesChanged() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all(
      [ROOT, ['alerts', 'detail'], ['auth', 'audit']].map((queryKey) =>
        queryClient.invalidateQueries({ queryKey }),
      ),
    );
}

export function useSayOfEntity(kind: EntityKind, name: string) {
  const changed = useEntitiesChanged();
  return useMutation({
    mutationFn: (json: EntityPatchBody) =>
      apiRequest(pathOf(kind, name), entitySchema, { method: 'PATCH', json }),
    onSuccess: changed,
  });
}

/** What a file would change, or changing it. */
export function useInventoryFile() {
  const changed = useEntitiesChanged();
  return useMutation({
    mutationFn: (json: InventoryBody) =>
      apiRequest('/inventory', inventoryResultSchema, { method: 'POST', json }),
    onSuccess: async ({ applied }) => {
      if (applied) await changed();
    },
  });
}
