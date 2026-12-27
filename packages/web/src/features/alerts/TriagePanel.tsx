import {
  ALERT_STATUSES,
  MAX_NOTE_LENGTH,
  RESOLUTIONS,
  type Alert,
  type Resolution,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { CheckCheck, CircleAlert, LoaderCircle, RotateCcw } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { SelectField, TextArea } from '../../components/ui/Fields';
import { Panel } from '../../components/ui/Panel';
import { usePhone } from '../../lib/media';
import { LookOnly } from '../auth/access';
import { useCan } from '../auth/hooks';
import type { Triage } from './use-triage';

/** "Acknowledge" for a new alert, for whoever can; nothing otherwise. */
export function AcknowledgeButton({ triage, className }: { triage: Triage; className?: string }) {
  const { t } = useTranslation();
  const can = useCan('analyst');
  if (triage.alert.status !== 'new' || !can) return null;
  return (
    <Button
      variant="primary"
      className={className}
      icon={CheckCheck}
      disabled={triage.busy}
      onClick={triage.acknowledge}
    >
      {t('triage.acknowledge')}
    </Button>
  );
}

/**
 * "What to do next" (direction D): where the alert stands as three steps, a sentence with
 * the next step, the note, the resolution and the buttons. On a phone the buttons stay
 * fixed at the bottom of the screen, above the bottom bar (DTelAlerta). Whatever is written or
 * chosen goes with the next button, and a line says so until then (S54).
 */
export function TriagePanel({ triage }: { triage: Triage }) {
  const { t } = useTranslation();
  const phone = usePhone();
  const can = useCan('analyst');
  const { alert, busy, failure, unsaved } = triage;

  const guidance =
    alert.status === 'new'
      ? t('triage.guidance.new')
      : alert.status === 'acknowledged'
        ? t('triage.guidance.acknowledged')
        : t('triage.guidance.closed', {
            resolution: alert.resolution ? t(`resolutions.${alert.resolution}`) : '',
          });

  if (!can) {
    return (
      <Panel title={t('alertDetail.next')}>
        <div className="flex flex-col gap-4">
          <StatusSteps alert={alert} />
          <LookOnly role="analyst" />
        </div>
      </Panel>
    );
  }
  return (
    <Panel title={t('alertDetail.next')}>
      <div aria-busy={busy || undefined} className="flex flex-col gap-4">
        <StatusSteps alert={alert} />
        <p className="text-fg">{guidance}</p>
        {failure ? (
          <div role="alert" className="flex items-start gap-2 border-l-2 border-danger py-1 pl-3">
            <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-danger" />
            <div className="flex min-w-0 flex-col gap-0.5">
              <p className="font-semibold text-fg">{t('triage.failed')}</p>
              <p className="text-muted">{failure}</p>
            </div>
          </div>
        ) : null}
        <TextArea
          id="triage-note"
          label={t('triage.note')}
          hint={t(`triage.noteHint.${alert.status}`)}
          rows={2}
          maxLength={MAX_NOTE_LENGTH}
          value={triage.note}
          readOnly={busy}
          onChange={(event) => triage.setNote(event.target.value)}
        />
        {alert.status === 'closed' ? null : (
          <SelectField
            label={t('triage.resolution')}
            value={triage.resolution}
            onChange={(event) => triage.setResolution(event.target.value as Resolution | '')}
            options={[
              { value: '', label: t('triage.chooseResolution') },
              ...RESOLUTIONS.map((value) => ({ value, label: t(`resolutionsExplained.${value}`) })),
            ]}
          />
        )}
        {phone ? (
          // Fixed at the foot of a phone, in the place of the bottom bar (see Layout).
          <div className="fixed inset-x-0 bottom-0 z-10 border-t border-line bg-bg px-4 pt-2.5 pb-[calc(0.625rem+env(safe-area-inset-bottom))]">
            <TriageActions triage={triage} tall />
          </div>
        ) : (
          <TriageActions triage={triage} />
        )}
        {/* The new status is already on the page; this line says it is still being saved. */}
        <p
          role="status"
          className="-mt-2 flex min-h-[1lh] items-center gap-2 text-small text-muted empty:-mt-4 empty:min-h-0"
        >
          {busy ? (
            <>
              <LoaderCircle aria-hidden="true" className="size-3.5 animate-spin" />
              {t('triage.saving')}
            </>
          ) : unsaved ? (
            t('triage.unsaved')
          ) : null}
        </p>
      </div>
    </Panel>
  );
}

function TriageActions({ triage, tall = false }: { triage: Triage; tall?: boolean }) {
  const { t } = useTranslation();
  const { alert, busy, resolution, unsaved } = triage;
  const height = tall ? 'h-12' : undefined;
  const save = (
    <Button
      variant={unsaved ? 'primary' : undefined}
      className={clsx('flex-1', height)}
      disabled={!unsaved || busy}
      onClick={triage.save}
    >
      {t('triage.save')}
    </Button>
  );
  if (alert.status === 'closed') {
    return (
      <div className="flex gap-2">
        {unsaved ? save : null}
        <Button
          className={clsx('flex-1', height)}
          icon={RotateCcw}
          disabled={busy}
          onClick={triage.reopen}
        >
          {t('triage.reopen')}
        </Button>
      </div>
    );
  }
  return (
    <div className="flex gap-2">
      {alert.status === 'new' ? (
        <AcknowledgeButton triage={triage} className={clsx('flex-1', height)} />
      ) : (
        save
      )}
      <Button
        className={clsx(alert.status === 'new' ? 'shrink-0' : 'flex-1', height)}
        disabled={resolution === '' || busy}
        onClick={triage.close}
      >
        {t('triage.close')}
      </Button>
    </div>
  );
}

/** New, acknowledged, closed: the current step in amber, as text too (never colour alone). */
function StatusSteps({ alert }: { alert: Alert }) {
  const { t } = useTranslation();
  return (
    <ol aria-label={t('triage.steps')} className="grid grid-cols-3 gap-1.5">
      {ALERT_STATUSES.map((status) => {
        const current = status === alert.status;
        return (
          <li
            key={status}
            aria-current={current ? 'step' : undefined}
            className={clsx(
              'border-t-[3px] pt-1.5 text-small',
              current ? 'border-accent-edge font-bold text-fg' : 'border-line text-muted',
            )}
          >
            {t(`statuses.${status}`)}
          </li>
        );
      })}
    </ol>
  );
}
