/**
 * One action (S36), new or already there: what it does, to what, who approves it, and what the
 * program that does it gets. Administrators change it, and the others read it.
 */
import {
  ACTION_APPROVERS,
  ENTITY_KINDS,
  MAX_ACTION_DESCRIPTION_LENGTH,
  MAX_ACTION_NAME_LENGTH,
  type Action,
  type ActionCreated,
} from '@centinela/shared';
import { Plus } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { SelectField, TextArea, TextField } from '../../components/ui/Fields';
import { ShownOnce } from '../../components/ui/ShownOnce';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { useCan } from '../auth/hooks';
import { conflictText } from './conflicts';
import {
  actionDraftOf,
  approversOf,
  changesOfAction,
  emptyAction,
  newActionOf,
  targetOf,
  type ActionDraft,
  type ActionField,
} from './drafts';
import { useAddAction, useChangeAction, useDeleteAction, useTestAction } from './hooks';
import { WhyNotDone } from './parts';

/** Where the example of a program that does an action is. */
const EXAMPLE_URL =
  'https://github.com/DavidRamPari/ambar-siem/blob/main/examples/actions/block_address.py';

export function NewActionDrawer({
  onClose,
  onMade,
}: {
  onClose: () => void;
  onMade: (made: ActionCreated) => void;
}) {
  const { t } = useTranslation();
  const add = useAddAction();
  const flight = useSingleFlight();
  const [draft, setDraft] = useState(emptyAction);
  const [invalid, setInvalid] = useState<ActionField>();
  function submit(event: FormEvent) {
    event.preventDefault();
    const { body, invalid: wrong } = newActionOf(draft);
    setInvalid(wrong);
    if (body === undefined) return;
    flight.run(async () => {
      onMade(await add.mutateAsync(body));
    });
  }
  return (
    <Drawer
      narrow
      eyebrow={t('actions.new.eyebrow')}
      title={t('actions.new.title')}
      onClose={onClose}
    >
      <form onSubmit={submit} className="flex flex-1 flex-col gap-4" noValidate>
        <Fields draft={draft} invalid={invalid} onChange={setDraft} known={false} autoFocus />
        <Problem invalid={invalid} error={add.error} />
        <DrawerFooter>
          <div className="flex flex-wrap justify-between gap-2">
            <Button onClick={onClose}>{t('cases.cancel')}</Button>
            <Button type="submit" variant="primary" icon={Plus} loading={flight.busy}>
              {t('actions.new.add')}
            </Button>
          </div>
        </DrawerFooter>
      </form>
    </Drawer>
  );
}

export function ActionDrawer({
  action,
  signingSecret,
  onSecret,
  onSecretSeen,
  onClose,
}: {
  action: Action;
  /** The key of its signatures, when it was made now. */
  signingSecret: string | null;
  /** Writing its address again made another key. */
  onSecret: (secret: string) => void;
  onSecretSeen: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const can = useCan('admin');
  return (
    <Drawer
      narrow
      eyebrow={t(`actions.targets.${action.target}`)}
      title={action.name}
      onClose={onClose}
    >
      <div className="flex flex-1 flex-col gap-6">
        {signingSecret === null ? null : (
          <ShownOnce
            title={t('actions.secret.title')}
            explain={t('actions.secret.explain')}
            value={signingSecret}
            label={t('actions.secret.title')}
            copy={t('actions.secret.copy')}
            done={t('actions.secret.done')}
            onDone={onSecretSeen}
          />
        )}
        {can ? <Now action={action} /> : <InWords action={action} />}
        {can ? <WhatItGets action={action} /> : null}
        {can ? (
          <Change
            // What another person saved in the meantime takes the place of what was read here.
            key={JSON.stringify(actionDraftOf(action))}
            action={action}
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

/** A test, and turning it off. */
function Now({ action: { id, enabled, host } }: { action: Action }) {
  const { t } = useTranslation();
  const test = useTestAction(id);
  const change = useChangeAction(id);
  const flight = useSingleFlight();
  return (
    <section className="flex flex-col gap-3">
      {enabled ? null : <p className="text-fg">{t('actions.off')}</p>}
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          loading={test.isPending}
          disabled={flight.busy}
          onClick={() => flight.run(() => test.mutateAsync())}
        >
          {t('actions.test.send')}
        </Button>
        <Button
          size="sm"
          loading={change.isPending}
          disabled={flight.busy}
          onClick={() => flight.run(() => change.mutateAsync({ enabled: !enabled }))}
        >
          {enabled ? t('actions.turnOff') : t('actions.turnOn')}
        </Button>
      </div>
      {test.data === undefined ? null : test.data.error === null ? (
        <p role="status" className="border-l-2 border-ok py-1 pl-3 text-fg">
          {t('actions.test.sent')}
        </p>
      ) : (
        <div role="alert" className="border-l-2 border-danger py-1 pl-3">
          <p className="font-semibold text-fg">{t('actions.test.failed')}</p>
          <p className="text-fg">
            <WhyNotDone host={host} error={test.data.error} />
          </p>
        </div>
      )}
      {test.isError ? <ErrorState error={test.error} /> : null}
      {change.isError ? <ErrorState error={change.error} /> : null}
    </section>
  );
}

function InWords({ action }: { action: Action }) {
  const { t } = useTranslation();
  return (
    <DescriptionList
      items={[
        ...(action.description === ''
          ? []
          : [{ term: t('actions.fields.description'), value: action.description }]),
        { term: t('actions.table.target'), value: t(`actions.targets.${action.target}`) },
        { term: t('actions.table.approvers'), value: t(`actions.approvers.${action.approvers}`) },
        {
          term: t('actions.table.state'),
          value: t(action.enabled ? 'actions.state.on' : 'actions.state.off'),
        },
      ]}
    />
  );
}

/** For whoever writes the program: an example is worth more than its description. */
function WhatItGets({ action: { name, target } }: { action: Action }) {
  const { t } = useTranslation();
  const examples = { address: '203.0.113.77', host: 'ws-0142', user: 'deploy' };
  const body = {
    type: 'action.run',
    timestamp: '2026-12-24T21:40:00.000Z',
    data: {
      action: name,
      target: { kind: target, name: examples[target] },
      reason: '…',
      case: { number: 14, title: '…' },
      askedBy: 'maria',
      approvedBy: 'admin',
    },
  };
  return (
    <details className="group border-t border-line pt-4">
      <summary className="cursor-pointer font-bold text-fg">{t('actions.gets.title')}</summary>
      <div className="mt-2 flex flex-col gap-3">
        <p className="text-fg">{t('actions.gets.explain')}</p>
        <CodeBlock text={JSON.stringify(body, null, 2)} label={t('actions.gets.body')} />
        <p>
          <ExternalLink href={EXAMPLE_URL}>{t('actions.gets.example')}</ExternalLink>
        </p>
      </div>
    </details>
  );
}

function Change({
  action,
  onSecret,
  onClose,
}: {
  action: Action;
  onSecret: (secret: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const change = useChangeAction(action.id);
  const flight = useSingleFlight();
  const [draft, setDraft] = useState(() => actionDraftOf(action));
  const [invalid, setInvalid] = useState<ActionField>();
  const same = JSON.stringify(draft) === JSON.stringify(actionDraftOf(action));
  function submit(event: FormEvent) {
    event.preventDefault();
    const { body, invalid: wrong } = changesOfAction(draft);
    setInvalid(wrong);
    if (body === undefined) return;
    flight.run(async () => {
      const { signingSecret } = await change.mutateAsync(body);
      if (signingSecret !== null) onSecret(signingSecret);
      push({ title: t('actions.saved') });
    });
  }
  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-4" noValidate>
      <section className="flex flex-col gap-4 border-t border-line pt-4">
        <h3 className="font-bold text-fg">{t('actions.about')}</h3>
        <Fields draft={draft} invalid={invalid} onChange={setDraft} known />
        <p className="text-small text-muted">{t('actions.changes')}</p>
      </section>
      <Problem invalid={invalid} error={change.error} />
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Delete action={action} onDone={onClose} />
          <Button type="submit" variant="primary" loading={flight.busy} disabled={same}>
            {t('actions.save')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}

function Fields({
  draft,
  invalid,
  onChange,
  known,
  autoFocus = false,
}: {
  draft: ActionDraft;
  invalid: ActionField | undefined;
  onChange: (draft: ActionDraft) => void;
  /** It has an address already. */
  known: boolean;
  autoFocus?: boolean;
}) {
  const { t } = useTranslation();
  return (
    <>
      <TextField
        autoFocus={autoFocus}
        label={t('actions.fields.name')}
        hint={t('actions.fields.nameHint')}
        value={draft.name}
        maxLength={MAX_ACTION_NAME_LENGTH}
        autoComplete="off"
        aria-invalid={invalid === 'name' || undefined}
        onChange={(event) => onChange({ ...draft, name: event.target.value })}
      />
      <TextArea
        label={t('actions.fields.description')}
        hint={t('actions.fields.descriptionHint')}
        rows={3}
        value={draft.description}
        maxLength={MAX_ACTION_DESCRIPTION_LENGTH}
        onChange={(event) => onChange({ ...draft, description: event.target.value })}
      />
      <SelectField
        label={t('actions.fields.target')}
        value={draft.target}
        onChange={(event) => onChange({ ...draft, target: targetOf(event.target.value) })}
        options={ENTITY_KINDS.toReversed().map((kind) => ({
          value: kind,
          label: t(`actions.targets.${kind}`),
        }))}
      />
      <div className="flex flex-col gap-1.5">
        <SelectField
          label={t('actions.fields.approvers')}
          value={draft.approvers}
          onChange={(event) => onChange({ ...draft, approvers: approversOf(event.target.value) })}
          options={ACTION_APPROVERS.map((who) => ({
            value: who,
            label: t(`actions.approvers.${who}`),
          }))}
        />
        <p className="text-small text-muted">{t('actions.fields.approversHint')}</p>
      </div>
      <TextField
        mono
        type="url"
        label={t('actions.fields.url')}
        hint={known ? t('actions.fields.known') : t('actions.fields.urlHint')}
        value={draft.url}
        autoComplete="off"
        spellCheck={false}
        aria-invalid={invalid === 'url' || undefined}
        onChange={(event) => onChange({ ...draft, url: event.target.value })}
      />
    </>
  );
}

function Problem({ invalid, error }: { invalid: ActionField | undefined; error: unknown }) {
  const { t } = useTranslation();
  if (invalid !== undefined) return <FormError>{t(`actions.invalid.${invalid}`)}</FormError>;
  if (error === null) return null;
  const conflict = conflictText(t, error);
  return conflict === undefined ? <ErrorState error={error} /> : <FormError>{conflict}</FormError>;
}

function Delete({ action, onDone }: { action: Action; onDone: () => void }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const remove = useDeleteAction(action.id);
  const flight = useSingleFlight();
  const [sure, setSure] = useState(false);
  if (!sure) {
    return (
      <Button variant="danger" onClick={() => setSure(true)}>
        {t('actions.delete.ask')}
      </Button>
    );
  }
  return (
    <span className="flex flex-wrap items-center gap-2">
      <span role="alert" className="w-full text-small text-fg">
        {remove.isError ? t('actions.delete.failed') : t('actions.delete.sure')}
      </span>
      <Button
        variant="danger"
        loading={flight.busy}
        onClick={() =>
          flight.run(async () => {
            await remove.mutateAsync();
            push({ title: t('actions.delete.done', { name: action.name }) });
            onDone();
          })
        }
      >
        {t('actions.delete.yes')}
      </Button>
      <Button onClick={() => setSure(false)}>{t('actions.delete.no')}</Button>
    </span>
  );
}
