/** Deleting a rule that was written here (S30), which says first what goes with it. */
import { Trash2 } from 'lucide-react';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { Button } from '../../components/ui/Button';
import { useToasts } from '../../components/ui/toast-context';
import { useSingleFlight } from '../../lib/single-flight';
import { useDeleteRule } from './editor/hooks';
import { NotDone } from './editor/NotDone';

export function DeleteRule({ id }: { id: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { push } = useToasts();
  const remove = useDeleteRule(id);
  const flight = useSingleFlight();
  const [asking, setAsking] = useState(false);
  const boxId = useId();
  return (
    <div className="mt-4 flex flex-col gap-3 border-t border-line pt-4">
      <Button
        icon={Trash2}
        className="self-start"
        aria-expanded={asking}
        aria-controls={asking ? boxId : undefined}
        disabled={flight.busy}
        onClick={() => {
          remove.reset();
          setAsking(!asking);
        }}
      >
        {t('ruleDetail.delete')}
      </Button>
      {asking ? (
        <div id={boxId} className="flex flex-col gap-3 border-l-2 border-danger py-1 pl-3">
          <p className="text-fg">{t('ruleDetail.deleteHint')}</p>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="danger"
              loading={flight.busy}
              onClick={() =>
                flight.run(() =>
                  remove.mutateAsync(undefined, {
                    onSuccess: () => {
                      push({ title: t('ruleDetail.deleted') });
                      void navigate('/rules', { replace: true });
                    },
                  }),
                )
              }
            >
              {t('ruleDetail.deleteConfirm')}
            </Button>
            <Button variant="quiet" disabled={flight.busy} onClick={() => setAsking(false)}>
              {t('ruleEditor.cancel')}
            </Button>
          </div>
          {remove.isError ? (
            <NotDone title={t('ruleDetail.deleteFailed')} error={remove.error} />
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
