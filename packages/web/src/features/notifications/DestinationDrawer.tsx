/**
 * One destination (S34): whether what is told there arrives, and why not; a test, the last
 * messages, and, for administrators, everything that was written of it but its secrets.
 */
import {
  MAX_DESTINATION_NAME_LENGTH,
  type Destination,
  type DestinationTest,
} from '@centinela/shared';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { TextField } from '../../components/ui/Fields';
import { ShownOnce } from '../../components/ui/ShownOnce';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { useCan } from '../auth/hooks';
import { changesOf, draftOf, type Field } from './drafts';
import {
  useChangeDestination,
  useDeleteDestination,
  useLastMessages,
  useTestDestination,
} from './hooks';
import { whereOf } from './kinds';
import { DestinationState, WhyNot } from './parts';
import { conflictText } from './problem';
import { RulesFields } from './RulesFields';
import { ServiceFields } from './ServiceFields';
import { useRulesInWords } from './words';

export function DestinationDrawer({
  destination,
  signingSecret,
  onSecretSeen,
  onSecret,
  onClose,
}: {
  destination: Destination;
  /** The key of its signatures, when it was made now. */
  signingSecret: string | null;
  onSecretSeen: () => void;
  /** Writing its address again made another key. */
  onSecret: (secret: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const can = useCan('admin');
  return (
    <Drawer
      narrow
      eyebrow={t(`notifications.kinds.${destination.kind}.name`)}
      title={destination.name}
      onClose={onClose}
    >
      <div className="flex flex-1 flex-col gap-6">
        {signingSecret === null ? null : (
          <ShownOnce
            title={t('notifications.secret.title')}
            explain={t('notifications.secret.explain')}
            value={signingSecret}
            label={t('notifications.secret.title')}
            copy={t('notifications.secret.copy')}
            done={t('notifications.secret.done')}
            onDone={onSecretSeen}
          />
        )}
        <HowItGoes destination={destination} />
        {can ? null : <InWords destination={destination} />}
        <LastMessages destination={destination} />
        {can ? (
          <Change
            // What another person saved in the meantime takes the place of what was read here.
            key={JSON.stringify(draftOf(destination))}
            destination={destination}
            onSecret={onSecret}
            onClose={onClose}
          />
        ) : (
          <DrawerFooter>
            <Button onClick={onClose}>{t('common.close')}</Button>
          </DrawerFooter>
        )}
      </div>
    </Drawer>
  );
}

function HowItGoes({ destination }: { destination: Destination }) {
  const { t } = useTranslation();
  const format = useFormat();
  const can = useCan('admin');
  const change = useChangeDestination(destination.id);
  const test = useTestDestination(destination.id);
  const flight = useSingleFlight();
  const { kind, enabled, proven, failingSince, error, nextAttemptAt, lastSentAt, waiting } =
    destination;

  const sentences = [
    lastSentAt !== null
      ? t('notifications.now.last', { when: format.relative(lastSentAt) })
      : waiting > 0
        ? t('notifications.now.none')
        : t('notifications.now.nothing'),
    ...(waiting > 0
      ? [t('notifications.now.waiting', { count: waiting, value: format.number(waiting) })]
      : []),
    ...(!proven && can && test.data === undefined ? [t('notifications.now.try')] : []),
  ];
  return (
    <section className="flex flex-col gap-3">
      <p className="font-bold">
        <DestinationState destination={destination} />
      </p>
      {enabled && failingSince !== null && error !== null ? (
        <div className="flex flex-col gap-1 border-l-2 border-warn py-1 pl-3">
          {/* A test that did not go out says why below, and it is the last thing that is known. */}
          {test.data?.error ? null : (
            <p className="text-fg">
              <WhyNot destination={destination} error={error} />
            </p>
          )}
          <p className="text-small text-muted">
            {t('notifications.now.failing', { since: format.shortDateTime(failingSince) })}{' '}
            {nextAttemptAt === null
              ? null
              : t('notifications.now.again', { time: format.time(nextAttemptAt) })}
          </p>
        </div>
      ) : null}
      <p className="text-muted">{enabled ? sentences.join(' ') : t('notifications.now.paused')}</p>
      {can ? (
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            // What there is to do with one that nobody knows whether it works.
            variant={enabled && !proven ? 'primary' : undefined}
            loading={test.isPending}
            disabled={flight.busy}
            onClick={() => flight.run(() => test.mutateAsync())}
          >
            {t('notifications.test.send')}
          </Button>
          <Button
            size="sm"
            loading={change.isPending}
            disabled={flight.busy}
            onClick={() => flight.run(() => change.mutateAsync({ kind, enabled: !enabled }))}
          >
            {enabled ? t('notifications.pause') : t('notifications.resume')}
          </Button>
        </div>
      ) : null}
      {test.data ? <TestResult destination={destination} result={test.data} /> : null}
      {test.isError ? <ErrorState error={test.error} /> : null}
      {change.isError ? <ErrorState error={change.error} /> : null}
    </section>
  );
}

function TestResult({
  destination,
  result: { error },
}: {
  destination: Destination;
  result: DestinationTest;
}) {
  const { t } = useTranslation();
  return error === null ? (
    <p role="status" className="border-l-2 border-ok py-1 pl-3 text-fg">
      {t('notifications.test.sent')}
    </p>
  ) : (
    <div role="alert" className="border-l-2 border-danger py-1 pl-3">
      <p className="font-semibold text-fg">{t('notifications.test.failed')}</p>
      <p className="text-fg">
        <WhyNot destination={destination} error={error} />
      </p>
    </div>
  );
}

/** The same that the form says, for whoever cannot change it. */
function InWords({ destination }: { destination: Destination }) {
  const { t } = useTranslation();
  const words = useRulesInWords()(destination.rules);
  const where = whereOf(destination);
  return (
    <DescriptionList
      items={[
        ...(where === null ? [] : [{ term: t('notifications.table.where'), value: where }]),
        { term: t('notifications.table.told'), value: words.told },
        { term: t('notifications.table.when'), value: words.when },
      ]}
    />
  );
}

function LastMessages({ destination: { id, language } }: { destination: Destination }) {
  const { t } = useTranslation();
  const format = useFormat();
  const titleId = useId();
  const messages = useLastMessages(id);
  const items = messages.data?.items;
  // What the page says of it is that there has been nothing to tell.
  if (items?.length === 0) return null;
  return (
    <section aria-labelledby={titleId} className="flex flex-col gap-2">
      <h3 id={titleId} className="font-bold text-fg">
        {t('notifications.messages.title')}
      </h3>
      {items === undefined ? (
        messages.isError ? (
          <ErrorState error={messages.error} onRetry={() => messages.refetch()} />
        ) : (
          <SkeletonLines lines={3} />
        )
      ) : (
        <ul className="relative flex max-h-56 flex-col overflow-y-auto" tabIndex={0}>
          {items.map(({ id: messageId, title, createdAt, sentAt }) => (
            <li
              key={messageId}
              className="flex items-baseline justify-between gap-3 border-t border-line py-1.5"
            >
              <span lang={language} className="min-w-0 text-fg [overflow-wrap:anywhere]">
                {title}
              </span>
              {sentAt === null ? (
                <span className="shrink-0 text-small text-warn">
                  {t('notifications.messages.waiting')}
                </span>
              ) : (
                <time
                  dateTime={sentAt}
                  title={format.dateTime(createdAt)}
                  className="shrink-0 text-small text-muted"
                >
                  {format.shortDateTime(sentAt)}
                </time>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Change({
  destination,
  onSecret,
  onClose,
}: {
  destination: Destination;
  onSecret: (secret: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const toasts = useToasts();
  const { id, kind } = destination;
  const change = useChangeDestination(id);
  const flight = useSingleFlight();
  const [draft, setDraft] = useState(() => draftOf(destination));
  const [invalid, setInvalid] = useState<Field>();
  const same = JSON.stringify(draft) === JSON.stringify(draftOf(destination));
  const fields = {
    draft,
    invalid,
    onChange: (changes: Partial<typeof draft>) => setDraft((before) => ({ ...before, ...changes })),
  };

  function submit(event: FormEvent) {
    event.preventDefault();
    const read = changesOf(kind, draft, destination);
    setInvalid(read.invalid);
    const { body } = read;
    if (body === undefined) return;
    flight.run(async () => {
      const { signingSecret } = await change.mutateAsync(body);
      if (signingSecret !== null) onSecret(signingSecret);
      toasts.push({ title: t('notifications.saved') });
    });
  }

  const conflict = conflictText(t, change.error);
  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-4" noValidate>
      <section className="flex flex-col gap-4 border-t border-line pt-4">
        <h3 className="font-bold text-fg">{t('notifications.about')}</h3>
        <TextField
          label={t('notifications.fields.name')}
          hint={t('notifications.fields.nameHint')}
          value={draft.name}
          maxLength={MAX_DESTINATION_NAME_LENGTH}
          autoComplete="off"
          aria-invalid={invalid === 'name' || undefined}
          onChange={(event) => fields.onChange({ name: event.target.value })}
        />
        <ServiceFields kind={kind} known {...fields} />
      </section>
      <RulesFields {...fields} />
      {invalid !== undefined ? (
        <FormError>{t(`notifications.invalid.${invalid}`)}</FormError>
      ) : conflict !== undefined ? (
        <FormError>{conflict}</FormError>
      ) : change.isError ? (
        <ErrorState error={change.error} />
      ) : null}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Delete destination={destination} onDone={onClose} />
          <Button type="submit" variant="primary" loading={flight.busy} disabled={same}>
            {t('notifications.save')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}

function Delete({ destination, onDone }: { destination: Destination; onDone: () => void }) {
  const { t } = useTranslation();
  const toasts = useToasts();
  const remove = useDeleteDestination(destination.id);
  const flight = useSingleFlight();
  const [sure, setSure] = useState(false);
  if (!sure) {
    return (
      <Button variant="danger" onClick={() => setSure(true)}>
        {t('notifications.delete.ask')}
      </Button>
    );
  }
  return (
    <span className="flex flex-wrap items-center gap-2">
      <span role="alert" className="w-full text-small text-fg">
        {remove.isError ? t('notifications.delete.failed') : t('notifications.delete.sure')}
      </span>
      <Button
        variant="danger"
        loading={flight.busy}
        onClick={() =>
          flight.run(async () => {
            await remove.mutateAsync();
            toasts.push({ title: t('notifications.delete.done', { name: destination.name }) });
            onDone();
          })
        }
      >
        {t('notifications.delete.yes')}
      </Button>
      <Button onClick={() => setSure(false)}>{t('notifications.delete.no')}</Button>
    </span>
  );
}
