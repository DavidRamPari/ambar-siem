import type { Alert, Resolution } from '@centinela/shared';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useUpdateAlert } from '../../api/hooks';
import { useToasts } from '../../components/ui/toast-context';
import { describeError } from '../../lib/error-text';
import { useSingleFlight } from '../../lib/single-flight';

/** The triage state of one alert, shared by the panel and the page header's "Acknowledge". */
export interface Triage {
  alert: Alert;
  busy: boolean;
  failure: string | null;
  note: string;
  setNote: (note: string) => void;
  /** What the alert is, or what whoever works on it thinks. */
  resolution: Resolution | '';
  setResolution: (resolution: Resolution | '') => void;
  /** Whether the note or the resolution are not as the server has them. */
  unsaved: boolean;
  /** Each one takes the note and the resolution with it, so that nothing written is lost. */
  acknowledge: () => void;
  close: () => void;
  reopen: () => void;
  /** The note and the resolution, and the alert stays as it is. */
  save: () => void;
  /**
   * The same for what goes on from the alert, such as a case of it (S92), which ends somewhere
   * else: false when it could not be saved, and the page says why.
   */
  keep: () => Promise<boolean>;
}

/**
 * Lifecycle actions (ARCHITECTURE §7): acknowledge, close with a resolution, reopen.
 *
 * A change shows at once (S7b-17): the page switches to the new status while the request
 * runs, the actions wait, and if the server refuses, the alert goes back to its previous
 * status and the panel says why, keeping what was typed. One instance per alert page, so the
 * header's "Acknowledge" and the panel's are the same action (S50).
 */
export function useTriage(alert: Alert): Triage {
  const { t } = useTranslation();
  const { push } = useToasts();
  const update = useUpdateAlert(alert.id);
  const flight = useSingleFlight();
  const [resolution, setResolution] = useState<Resolution | ''>(alert.resolution ?? '');
  const [note, setNote] = useState(alert.note ?? '');
  // What the server saved (this panel or someone else) replaces the draft.
  const [saved, setSaved] = useState({ note: alert.note, resolution: alert.resolution });
  const [failure, setFailure] = useState<string | null>(null);
  if (saved.note !== alert.note || saved.resolution !== alert.resolution) {
    setSaved({ note: alert.note, resolution: alert.resolution });
    if (saved.note !== alert.note) setNote(alert.note ?? '');
    if (saved.resolution !== alert.resolution) setResolution(alert.resolution ?? '');
  }
  const written = note.trim() === '' ? null : note;
  const chosen = resolution === '' ? null : resolution;

  /** The page is back to what the server has, and what was typed is still here. */
  function refused(error: Error): string {
    setNote(note);
    setResolution(resolution);
    const why = t('triage.rolledBack', {
      status: t(`statuses.${alert.status}`),
      action: describeError(t, error).action,
    });
    setFailure(why);
    return why;
  }

  function change(status: Alert['status'], as: Resolution | null, done: string) {
    setFailure(null);
    flight.run(() =>
      update.mutateAsync(
        { status, resolution: as, note: written },
        {
          onSuccess: () => push({ title: done }),
          onError: refused,
        },
      ),
    );
  }

  async function keep(): Promise<boolean> {
    if (written === alert.note && chosen === alert.resolution) return true;
    setFailure(null);
    // An alert that nobody has seen does not say what it is, and somebody works on this one.
    const status = alert.status === 'new' ? 'acknowledged' : alert.status;
    try {
      await update.mutateAsync({ status, resolution: chosen, note: written });
      return true;
    } catch (error) {
      if (!(error instanceof Error)) throw error;
      push({ tone: 'error', title: t('triage.failed'), description: refused(error) });
      return false;
    }
  }

  return {
    alert,
    busy: flight.busy,
    failure,
    note,
    setNote,
    resolution,
    setResolution,
    unsaved: written !== alert.note || (alert.status !== 'new' && chosen !== alert.resolution),
    acknowledge: () => change('acknowledged', chosen, t('triage.done.acknowledged')),
    close: () => change('closed', chosen, t('triage.done.closed')),
    reopen: () => change('new', null, t('triage.done.reopened')),
    save: () => change(alert.status, chosen, t('triage.done.saved')),
    keep,
  };
}
