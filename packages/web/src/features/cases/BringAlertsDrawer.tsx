/**
 * "Bring alerts" to a case (S54): the open ones that are in no case, the most severe first, or
 * those that name a host, a user or an address. What is near its alerts is offered without it.
 */
import { FolderPlus, Search } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { TextField } from '../../components/ui/Fields';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { AlertPicker } from './AlertPicker';
import { useAddToCase, useLooseAlerts } from './hooks';
import { caseProblem } from './problem';

export function BringAlertsDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const [text, setText] = useState('');
  const [about, setAbout] = useState('');
  const found = useLooseAlerts(about);
  const add = useAddToCase();
  const flight = useSingleFlight();
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const alerts = found.data?.alerts ?? [];
  // Only what is on the screen is brought.
  const ids = alerts.map((alert) => alert.id).filter((alertId) => chosen.has(alertId));

  function search(event: FormEvent) {
    event.preventDefault();
    setAbout(text.trim());
  }
  const bring = () =>
    flight.run(async () => {
      await add.mutateAsync({ id, alertIds: ids });
      push({ title: t('cases.bring.done', { count: ids.length }) });
      onClose();
    });

  return (
    <Drawer narrow eyebrow={t('cases.title')} title={t('cases.bring.title')} onClose={onClose}>
      <div className="flex flex-1 flex-col gap-5">
        <form role="search" onSubmit={search} className="flex items-end gap-2">
          <span className="min-w-0 flex-1">
            <TextField
              type="search"
              label={t('cases.bring.about')}
              value={text}
              maxLength={200}
              onChange={(event) => {
                setText(event.target.value);
                if (event.target.value === '') setAbout('');
              }}
            />
          </span>
          <Button type="submit" icon={Search}>
            {t('common.search')}
          </Button>
        </form>
        {found.data === undefined ? (
          found.isError ? (
            <ErrorState error={found.error} onRetry={() => found.refetch()} />
          ) : (
            <SkeletonLines lines={6} />
          )
        ) : alerts.length === 0 ? (
          <p className="text-fg" role="status">
            {about === '' ? t('cases.bring.none') : t('cases.bring.notFound', { about })}
          </p>
        ) : (
          <section className="flex flex-col gap-2.5">
            <p className="text-small text-muted">{t('cases.bring.hint')}</p>
            <AlertPicker
              // Another search is another list: it begins with its first ones.
              key={about}
              alerts={alerts}
              chosen={chosen}
              onChange={setChosen}
              label={t('cases.bring.title')}
            />
          </section>
        )}
        {add.isError ? <FormError>{caseProblem(t, add.error)}</FormError> : null}
        <DrawerFooter>
          <div className="flex flex-wrap justify-between gap-2">
            <Button onClick={onClose}>{t('cases.cancel')}</Button>
            <Button
              variant="primary"
              icon={FolderPlus}
              loading={flight.busy}
              disabled={ids.length === 0}
              onClick={bring}
            >
              {ids.length === 0
                ? t('cases.near.add')
                : t('cases.near.addSome', { count: ids.length })}
            </Button>
          </div>
        </DrawerFooter>
      </div>
    </Drawer>
  );
}
