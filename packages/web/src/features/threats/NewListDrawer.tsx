/** A list of threat indicators begins with its name and where it comes from (S27). */
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { ErrorState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { useCreateList } from './hooks';
import { bodyOf, EMPTY_DRAFT } from './drafts';
import { ListFields } from './ListFields';

export function NewListDrawer({
  onClose,
  onMade,
}: {
  onClose: () => void;
  onMade: (id: string) => void;
}) {
  const { t } = useTranslation();
  const create = useCreateList();
  const flight = useSingleFlight();
  const [draft, setDraft] = useState(EMPTY_DRAFT);
  const body = bodyOf(draft);
  const taken = create.error instanceof ApiError && create.error.status === 409;

  function submit(event: FormEvent) {
    event.preventDefault();
    if (body === null) return;
    void flight.run(async () => onMade((await create.mutateAsync(body)).id));
  }

  return (
    <Drawer
      narrow
      eyebrow={t('pages.threats.title')}
      title={t('threats.new.title')}
      onClose={onClose}
    >
      <form onSubmit={submit} className="flex flex-1 flex-col gap-5">
        <p className="text-muted">{t('threats.new.about')}</p>
        <ListFields
          draft={draft}
          onChange={(next) => {
            setDraft(next);
            create.reset();
          }}
        />
        {taken ? (
          <p role="alert" className="font-semibold text-danger">
            {t('threats.taken')}
          </p>
        ) : create.isError ? (
          <ErrorState error={create.error} />
        ) : null}
        <DrawerFooter>
          <div className="flex flex-wrap justify-between gap-2">
            <Button onClick={onClose}>{t('threats.cancel')}</Button>
            <Button type="submit" variant="primary" loading={flight.busy} disabled={body === null}>
              {t('threats.new.next')}
            </Button>
          </div>
        </DrawerFooter>
      </form>
    </Drawer>
  );
}
