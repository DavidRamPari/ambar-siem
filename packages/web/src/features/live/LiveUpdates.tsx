/**
 * Subscribes to the live source while the app is mounted: new alerts raise a toast and are
 * tinted for a moment in the lists, every change refreshes the alert views, and after a
 * reconnect the lists are refetched because changes may have been missed while disconnected.
 *
 * The views are asked for again one time after another, never two at once: a change that comes
 * while they are being asked for only says that they have to be asked for once more. Asking again
 * cancels what was on its way, so with a request for each change none of them ended while changes
 * kept coming faster than the server answers, and the lists said nothing of an attack for as
 * long as it went on.
 */
import { CASE_CHANGE_TYPE, alertSchema } from '@centinela/shared';
import { useQueryClient } from '@tanstack/react-query';
import { useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ALERT_DEPENDENT_KEYS } from '../../api/hooks';
import { useToasts } from '../../components/ui/toast-context';
import { readShown } from '../../lib/hidden-characters';
import { useUploads } from '../ingest/uploads-context';
import { useTitles } from '../rules/titles';
import {
  FRESH_ALERT_MS,
  FreshAlertsContext,
  LiveSourceContext,
  LiveStatusContext,
  type LiveStatus,
} from './live-context';
import { backoffDelay } from './live-source';

/** From the end of one refresh to the beginning of the next, while changes keep coming. */
const REFRESH_GAP_MS = 400;
/** A refresh that takes longer than this is not waited for: the next change begins another. */
const REFRESH_PATIENCE_MS = 30_000;

export function LiveUpdates({ children }: { children: ReactNode }) {
  const source = useContext(LiveSourceContext);
  const queryClient = useQueryClient();
  const { push } = useToasts();
  const { t } = useTranslation();
  const [status, setStatus] = useState<LiveStatus>('connecting');
  const [fresh, setFresh] = useState<ReadonlySet<string>>(() => new Set());
  // Latest callbacks without reconnecting when they change identity.
  const titles = useTitles();
  // The alerts of a file that is being uploaded can be a hundred, and its result counts them (S72).
  const quiet = useUploads().phase !== 'idle';
  const latest = useRef({ push, t, titles, quiet });
  useEffect(() => {
    latest.current = { push, t, titles, quiet };
  });

  useEffect(() => {
    let connection: { close: () => void } | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let failures = 0;
    let everOpened = false;
    let stopped = false;
    const freshTimers = new Set<ReturnType<typeof setTimeout>>();

    const markFresh = (id: string) => {
      setFresh((current) => new Set(current).add(id));
      const timer = setTimeout(() => {
        freshTimers.delete(timer);
        setFresh((current) => {
          const next = new Set(current);
          next.delete(id);
          return next;
        });
      }, FRESH_ALERT_MS);
      freshTimers.add(timer);
    };

    /** When the refresh that is on its way began; undefined when none is. */
    let refreshing: number | undefined;
    /** Something changed since it began. */
    let again = false;
    let gap: ReturnType<typeof setTimeout> | undefined;

    const refresh = () => {
      if (refreshing !== undefined && Date.now() - refreshing < REFRESH_PATIENCE_MS) {
        again = true;
        return;
      }
      clearTimeout(gap);
      const began = Date.now();
      refreshing = began;
      again = false;
      void Promise.allSettled(
        ALERT_DEPENDENT_KEYS.map((queryKey) => queryClient.invalidateQueries({ queryKey })),
      ).then(() => {
        // One that took too long was given up, and another one is on its way.
        if (stopped || refreshing !== began) return;
        gap = setTimeout(() => {
          refreshing = undefined;
          if (again) refresh();
        }, REFRESH_GAP_MS);
      });
    };

    const connect = () => {
      connection = source({
        onOpen: () => {
          if (everOpened && failures > 0) refresh();
          everOpened = true;
          failures = 0;
          setStatus('live');
        },
        onMessage: (type, data) => {
          if (type === CASE_CHANGE_TYPE) {
            // Whoever is looking at a case sees what the others do in it.
            void queryClient.invalidateQueries({ queryKey: ['cases'] });
            return;
          }
          let parsed: unknown;
          try {
            parsed = readShown(data);
          } catch {
            return;
          }
          const alert = alertSchema.safeParse(parsed);
          if (!alert.success) return;
          refresh();
          if (type === 'alert.created') {
            markFresh(alert.data.id);
            if (latest.current.quiet) return;
            latest.current.push({
              title: latest.current.t('live.newAlert'),
              description: latest.current.titles.ofAlert(alert.data),
              level: alert.data.level,
              href: `/alerts/${alert.data.id}`,
              linkLabel: latest.current.t('live.openAlert'),
            });
          }
        },
        onError: () => {
          connection?.close();
          if (stopped) return;
          failures += 1;
          setStatus('reconnecting');
          timer = setTimeout(connect, backoffDelay(failures));
        },
      });
    };

    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      clearTimeout(gap);
      for (const freshTimer of freshTimers) clearTimeout(freshTimer);
      connection?.close();
    };
  }, [source, queryClient]);

  return (
    <LiveStatusContext.Provider value={status}>
      <FreshAlertsContext.Provider value={fresh}>{children}</FreshAlertsContext.Provider>
    </LiveStatusContext.Provider>
  );
}
