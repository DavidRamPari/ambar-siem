import type { Alert, Resolution } from '@centinela/shared';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useUpdateAlert } from '../../api/hooks';
import { useToasts } from '../../components/ui/toast-context';
import { describeError } from '../../lib/error-text';
import { useSingleFlight } from '../../lib/single-flight';

export type StatusChange =
  { status: 'new' | 'acknowledged' } | { status: 'closed'; resolution: Resolution };

/** The triage state of one alert, shared by the panel and the page header's "Acknowledge". */
export interface Triage {
  alert: Alert;
  busy: boolean;
  failure: string | null;
  note: string;
  setNote: (note: string) => void;
  resolution: Resolution | '';
  setResolution: (resolution: Resolution | '') => void;
  change: (body: StatusChange) => void;
}

/**
 * Lifecycle actions (ARCHITECTURE §7): acknowledge, close with a resolution, reopen.
 *
 * A change shows at once (S7b-17): the page switches to the new status while the request
 * runs, the actions wait, and if the server refuses, the alert goes back to its previous
 * status and the panel says why, keeping the note that was typed. One instance per alert
 * page, so the header's "Acknowledge" and the panel's are the same action (S50).
 */
export function useTriage(alert: Alert): Triage {
  const { t } = useTranslation();
  const { push } = useToasts();
  const update = useUpdateAlert(alert.id);
  const flight = useSingleFlight();
  const [resolution, setResolution] = useState<Resolution | ''>('');
  const [note, setNote] = useState(alert.note ?? '');
  // A note saved by the server (this panel or someone else) replaces the draft.
  const [savedNote, setSavedNote] = useState(alert.note);
  const [failure, setFailure] = useState<string | null>(null);
  if (savedNote !== alert.note) {
    setSavedNote(alert.note);
    setNote(alert.note ?? '');
  }
  const noteValue = note.trim() === '' ? null : note;

  function change(body: StatusChange) {
    const previous = alert.status;
    setFailure(null);
    flight.run(() =>
      update.mutateAsync(
        { ...body, note: noteValue },
        {
          onSuccess: () => {
            if (body.status === 'closed') setResolution('');
            push({ title: t('triage.updated') });
          },
          onError: (error) =>
            setFailure(
              t('triage.rolledBack', {
                status: t(`statuses.${previous}`),
                action: describeError(t, error).action,
              }),
            ),
        },
      ),
    );
  }

  return {
    alert,
    busy: flight.busy,
    failure,
    note,
    setNote,
    resolution,
    setResolution,
    change,
  };
}
