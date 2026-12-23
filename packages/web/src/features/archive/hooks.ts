/** Days of events that left the database (S22): the requests about them and their hooks. */
import {
  archiveResponseSchema,
  MAX_RESTORE_DAYS,
  type ArchivedDay,
  type ReleaseBody,
  type RestoreBody,
} from '@centinela/shared';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef } from 'react';
import { apiRequest } from '../../api/client';

const DAY_MS = 24 * 60 * 60 * 1000;

/** Days in UTC, `2026-09-23`, which is how events are kept. Both are included. */
export interface DayRange {
  from: string;
  to: string;
}

/** The days that have the events of a period. */
export const daysOf = (from: string, to: string | undefined, now = Date.now()): DayRange => ({
  from: from.slice(0, 10),
  to: (to ?? new Date(now).toISOString()).slice(0, 10),
});

/** From the first of these days to the last, or the newest ones when they are too many. */
export function spanOf(days: readonly ArchivedDay[]): DayRange {
  const [from = '', to = ''] = [days[0]?.day, days.at(-1)?.day];
  const earliest = new Date(Date.parse(to) - (MAX_RESTORE_DAYS - 1) * DAY_MS);
  const limit = earliest.toISOString().slice(0, 10);
  return { from: from < limit ? limit : from, to };
}

export interface ArchivedDays {
  /** In the archive only. */
  away: ArchivedDay[];
  /** On their way to the database. */
  coming: ArchivedDay[];
  /** In the database for a while. */
  back: ArchivedDay[];
  /** In the database until the server removes them, within minutes. */
  leaving: ArchivedDay[];
  failed: ArchivedDay[];
}

export function byState(days: readonly ArchivedDay[], now = Date.now()): ArchivedDays {
  const over = ({ until }: ArchivedDay) => until !== null && Date.parse(until) <= now;
  const restored = days.filter(({ state }) => state === 'restored');
  return {
    away: days.filter(({ state }) => state === 'archived'),
    coming: days.filter(({ state }) => state === 'waiting' || state === 'restoring'),
    back: restored.filter((day) => !over(day)),
    leaving: restored.filter(over),
    failed: days.filter(({ state }) => state === 'failed'),
  };
}

/** How long until something can have changed; false when nothing changes by itself. */
export function refreshMs(days: readonly ArchivedDay[]): number | false {
  const { coming, leaving } = byState(days);
  if (coming.length > 0) return 2000;
  return leaving.length > 0 ? 30_000 : false;
}

const ROOT = ['archive'] as const;

/** The archived days of a range, followed while they come and go: the events follow them. */
export function useArchive(range: DayRange) {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: [...ROOT, range],
    queryFn: ({ signal }) =>
      apiRequest('/archive', archiveResponseSchema, { params: { ...range }, signal }),
    refetchInterval: ({ state: { data } }) => refreshMs(data?.days ?? []),
  });
  const here = query.data?.days
    .filter(({ state }) => state === 'restored')
    .map(({ day }) => day)
    .join();
  const before = useRef(here);
  useEffect(() => {
    if (before.current !== undefined && here !== undefined && here !== before.current) {
      void queryClient.invalidateQueries({ queryKey: ['events'] });
      void queryClient.invalidateQueries({ queryKey: ['stats'] });
    }
    before.current = here;
  }, [here, queryClient]);
  return query;
}

function useArchiveChange<T extends RestoreBody | ReleaseBody>(path: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (json: T) => apiRequest(path, archiveResponseSchema, { method: 'POST', json }),
    onSettled: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ROOT }),
        queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
      ]),
  });
}

export const useRestoreDays = () => useArchiveChange<RestoreBody>('/archive/restore');
export const useReleaseDays = () => useArchiveChange<ReleaseBody>('/archive/release');
