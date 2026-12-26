/** "Put in a case" (S54), from the list of alerts: a new one, or one that is open already. */
import type { Alert, Case } from '@centinela/shared';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Drawer } from '../../components/ui/Drawer';
import { Segmented } from '../../components/ui/Fields';
import { useToasts } from '../../components/ui/toast-context';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { useAddToCase, useCases } from './hooks';
import { OpenCaseForm } from './OpenCaseDrawer';
import { Owner } from './parts';
import { caseProblem } from './problem';

const INTO = ['new', 'open'] as const;
const OPEN_ONES = { state: 'open', owner: undefined, q: undefined } as const;

export function ToCaseDrawer({
  alerts,
  onClose,
  onDone,
}: {
  alerts: readonly Alert[];
  onClose: () => void;
  /** They are in a case that there was. */
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const open = useCases(OPEN_ONES);
  const cases = open.data?.pages.flatMap(({ items }) => items) ?? [];
  const [into, setInto] = useState<(typeof INTO)[number]>('new');
  return (
    <Drawer narrow eyebrow={t('cases.title')} title={t('cases.into.title')} onClose={onClose}>
      {cases.length === 0 ? null : (
        <Segmented
          label={t('cases.into.which')}
          className="mb-5"
          options={INTO.map((value) => ({ value, label: t(`cases.into.${value}`) }))}
          value={into}
          onChange={setInto}
        />
      )}
      {into === 'new' ? (
        <OpenCaseForm alerts={alerts} onClose={onClose} />
      ) : (
        <OpenCases
          alerts={alerts}
          cases={cases}
          onMore={open.hasNextPage ? () => void open.fetchNextPage() : undefined}
          onDone={onDone}
        />
      )}
    </Drawer>
  );
}

function OpenCases({
  alerts,
  cases,
  onMore,
  onDone,
}: {
  alerts: readonly Alert[];
  cases: readonly Case[];
  onMore: (() => void) | undefined;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const add = useAddToCase();
  const flight = useSingleFlight();
  const [chosen, setChosen] = useState<string>();
  const addTo = ({ id, number }: Case) => {
    setChosen(id);
    flight.run(async () => {
      await add.mutateAsync({ id, alertIds: alerts.map((alert) => alert.id) });
      push({ title: t('cases.into.done', { count: alerts.length, number }) });
      onDone();
    });
  };
  return (
    <div className="flex flex-col gap-3">
      <ul aria-label={t('cases.empty.openOnes')} className="flex flex-col">
        {cases.map((found) => (
          <li
            key={found.id}
            className="flex items-start justify-between gap-3 border-t border-line py-2.5"
          >
            <span className="flex min-w-0 flex-col">
              <span className="font-semibold break-words text-fg">
                {t('cases.numbered', { number: found.number, title: found.title })}
              </span>
              <span className="text-small">
                <Owner owner={found.owner} />
              </span>
            </span>
            <Button
              size="sm"
              loading={flight.busy && chosen === found.id}
              disabled={flight.busy}
              aria-label={t('cases.into.addTo', { number: found.number })}
              onClick={() => addTo(found)}
            >
              {t('cases.into.add')}
            </Button>
          </li>
        ))}
      </ul>
      {onMore ? (
        <Button size="sm" variant="quiet" className="-ml-2.5 w-fit" onClick={onMore}>
          {t('cases.into.more')}
        </Button>
      ) : null}
      {add.isError ? <FormError>{caseProblem(t, add.error)}</FormError> : null}
    </div>
  );
}
