/**
 * "Open a case" (S33), from an alert, from some of the list or without any: what it is called,
 * who has it, and what else could go with it.
 */
import { MAX_CASE_TITLE_LENGTH, caseCreateBodySchema, type Alert } from '@centinela/shared';
import { FolderPlus } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { SelectField, TextField } from '../../components/ui/Fields';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { useToasts } from '../../components/ui/toast-context';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { useSession } from '../auth/hooks';
import { AlertPicker } from './AlertPicker';
import { useCasePeople, useNear, useOpenCase } from './hooks';
import { useTitles } from '../rules/titles';
import { casePath, personName, titleFor } from './links';
import { AlertLine } from './parts';
import { caseProblem } from './problem';

/** How many of the alerts that it begins with are named. */
const NAMED = 5;

interface OpenCaseProps {
  /** Those that it begins with. */
  alerts: readonly Alert[];
  /** What is saved before, as the page that is left had it; false when it could not be. */
  before?: () => Promise<boolean>;
  onClose: () => void;
}

export function OpenCaseDrawer(props: OpenCaseProps) {
  const { t } = useTranslation();
  return (
    <Drawer narrow eyebrow={t('cases.title')} title={t('cases.open.title')} onClose={props.onClose}>
      <OpenCaseForm {...props} />
    </Drawer>
  );
}

export function OpenCaseForm({ alerts, before, onClose }: OpenCaseProps) {
  const { t } = useTranslation();
  const titles = useTitles();
  const navigate = useNavigate();
  const { push } = useToasts();
  const own = useSession().data?.id ?? '';
  const people = useCasePeople().data?.items ?? [];
  // What is near is looked for from one alert; whoever chose several has chosen already.
  const near = useNear(alerts.length === 1 ? alerts[0]?.id : undefined);
  const open = useOpenCase();
  const flight = useSingleFlight();
  const [title, setTitle] = useState(() => titleFor(alerts, titles.ofAlert));
  const [owner, setOwner] = useState(own);
  const [also, setAlso] = useState<ReadonlySet<string>>(new Set());
  const [invalid, setInvalid] = useState(false);
  const total = alerts.length + also.size;

  function submit(event: FormEvent) {
    event.preventDefault();
    const body = caseCreateBodySchema.safeParse({
      title,
      ownerId: owner === '' ? null : owner,
      alertIds: [...alerts.map(({ id }) => id), ...also],
    });
    setInvalid(!body.success);
    if (!body.success) return;
    flight.run(async () => {
      if (before && !(await before())) return;
      // Written after the answer and not in a callback: the page of an alert that has a case
      // now takes this drawer away, and a callback goes with its component.
      const { case: opened } = await open.mutateAsync(body.data);
      push({ title: t('cases.open.done', { number: opened.number }) });
      onClose();
      void navigate(casePath(opened.id));
    });
  }

  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-5" noValidate>
      <TextField
        label={t('cases.open.name')}
        hint={t('cases.open.nameHint')}
        value={title}
        onChange={(event) => setTitle(event.target.value)}
        maxLength={MAX_CASE_TITLE_LENGTH}
        aria-invalid={invalid || undefined}
        required
      />
      <SelectField
        label={t('cases.owner')}
        value={owner}
        onChange={(event) => setOwner(event.target.value)}
        options={[
          // Until the others are known there is whoever opens it.
          ...(people.length === 0 ? [{ value: own, label: t('cases.me') }] : []),
          ...people.map((person) => ({
            value: person.id,
            label:
              person.id === own
                ? t('cases.personMe', { name: personName(person) })
                : personName(person),
          })),
          { value: '', label: t('cases.nobody') },
        ]}
      />
      {alerts.length > 0 ? (
        <section className="flex flex-col gap-2">
          <h3 className="text-small font-semibold text-fg">
            {t('cases.open.with', { count: alerts.length })}
          </h3>
          <ul className="flex flex-col gap-2">
            {alerts.slice(0, NAMED).map((alert) => (
              <li key={alert.id}>
                <AlertLine alert={alert} />
              </li>
            ))}
          </ul>
          {alerts.length > NAMED ? (
            <p className="text-small text-muted">
              {t('cases.more', { count: alerts.length - NAMED })}
            </p>
          ) : null}
        </section>
      ) : null}
      {alerts.length === 1 && near.data === undefined && near.isPending ? (
        <SkeletonLines lines={3} />
      ) : near.data && near.data.alerts.length > 0 ? (
        <section className="flex flex-col gap-2.5 border-t border-line pt-4">
          <div>
            <h3 className="text-small font-semibold text-fg">{t('cases.near.title')}</h3>
            <p className="text-small text-muted">{t('cases.near.hint')}</p>
          </div>
          <AlertPicker
            alerts={near.data.alerts}
            chosen={also}
            onChange={setAlso}
            label={t('cases.near.title')}
          />
        </section>
      ) : null}
      {invalid ? (
        <FormError>{t('cases.open.invalid')}</FormError>
      ) : open.isError ? (
        <FormError>{caseProblem(t, open.error)}</FormError>
      ) : null}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Button onClick={onClose}>{t('cases.cancel')}</Button>
          <Button type="submit" variant="primary" icon={FolderPlus} loading={flight.busy}>
            {total === 0 ? t('cases.open.submit') : t('cases.open.submitWith', { count: total })}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}
