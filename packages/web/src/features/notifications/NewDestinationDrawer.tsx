/**
 * "Add a destination" (S34): first where, which takes a click, and then what its service needs
 * and what it is told. The page opens it when it is made, to send a test.
 */
import {
  DESTINATION_KINDS,
  MAX_DESTINATION_NAME_LENGTH,
  type DestinationCreated,
  type DestinationKind,
} from '@centinela/shared';
import { ChevronRight, Plus } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { TextField } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { emptyDraft, newBodyOf, type Field } from './drafts';
import { useAddDestination } from './hooks';
import { KIND_ICONS } from './kinds';
import { conflictText } from './problem';
import { RulesFields } from './RulesFields';
import { ServiceFields } from './ServiceFields';

export function NewDestinationDrawer({
  onClose,
  onMade,
}: {
  onClose: () => void;
  onMade: (made: DestinationCreated) => void;
}) {
  const { t } = useTranslation();
  const [kind, setKind] = useState<DestinationKind | null>(null);
  return (
    <Drawer
      narrow
      eyebrow={t('notifications.new.eyebrow')}
      title={kind === null ? t('notifications.new.where') : t(`notifications.kinds.${kind}.name`)}
      onClose={onClose}
    >
      {kind === null ? (
        <Kinds onChoose={setKind} />
      ) : (
        <NewDestination kind={kind} onBack={() => setKind(null)} onMade={onMade} />
      )}
    </Drawer>
  );
}

function Kinds({ onChoose }: { onChoose: (kind: DestinationKind) => void }) {
  const { t } = useTranslation();
  return (
    <ul className="flex flex-col gap-2">
      {DESTINATION_KINDS.map((kind) => {
        const Icon = KIND_ICONS[kind];
        return (
          <li key={kind}>
            <button
              type="button"
              onClick={() => onChoose(kind)}
              className="flex w-full items-center gap-3 rounded-control border border-line-strong px-3.5 py-2.5 text-left transition-colors duration-100 hover:border-line-hover hover:bg-hover active:translate-y-px active:bg-pressed"
            >
              <Icon aria-hidden="true" strokeWidth={1.75} className="size-5 shrink-0 text-muted" />
              <span className="min-w-0 flex-1">
                <span className="block font-bold text-fg">
                  {t(`notifications.kinds.${kind}.name`)}
                </span>
                <span className="block text-small text-muted">
                  {t(`notifications.kinds.${kind}.does`)}
                </span>
              </span>
              <ChevronRight
                aria-hidden="true"
                strokeWidth={1.75}
                className="size-4 shrink-0 text-muted"
              />
            </button>
          </li>
        );
      })}
    </ul>
  );
}

function NewDestination({
  kind,
  onBack,
  onMade,
}: {
  kind: DestinationKind;
  onBack: () => void;
  onMade: (made: DestinationCreated) => void;
}) {
  const { t, i18n } = useTranslation();
  const add = useAddDestination();
  const flight = useSingleFlight();
  const [draft, setDraft] = useState(() =>
    emptyDraft(i18n.resolvedLanguage === 'es' ? 'es' : 'en'),
  );
  const [invalid, setInvalid] = useState<Field>();
  const fields = {
    draft,
    invalid,
    onChange: (changes: Partial<typeof draft>) => setDraft((before) => ({ ...before, ...changes })),
  };

  function submit(event: FormEvent) {
    event.preventDefault();
    const read = newBodyOf(kind, draft);
    setInvalid(read.invalid);
    const { body } = read;
    if (body === undefined) return;
    flight.run(async () => {
      onMade(await add.mutateAsync(body));
    });
  }

  const conflict = conflictText(t, add.error);
  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-4" noValidate>
      <TextField
        autoFocus
        label={t('notifications.fields.name')}
        hint={t('notifications.fields.nameHint')}
        value={draft.name}
        maxLength={MAX_DESTINATION_NAME_LENGTH}
        autoComplete="off"
        aria-invalid={invalid === 'name' || undefined}
        onChange={(event) => fields.onChange({ name: event.target.value })}
      />
      <ServiceFields kind={kind} known={false} {...fields} />
      <RulesFields {...fields} />
      {invalid !== undefined ? (
        <FormError>{t(`notifications.invalid.${invalid}`)}</FormError>
      ) : conflict !== undefined ? (
        <FormError>{conflict}</FormError>
      ) : add.isError ? (
        <ErrorState error={add.error} />
      ) : null}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Button onClick={onBack}>{t('notifications.new.back')}</Button>
          <Button type="submit" variant="primary" icon={Plus} loading={flight.busy}>
            {t('notifications.new.add')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}
