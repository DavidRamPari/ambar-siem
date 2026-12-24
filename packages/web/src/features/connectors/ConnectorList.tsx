/**
 * The connectors (S17), one article each: its state, when it last ran and will run again,
 * what it reads and how far, the events it stored and its last error; and what an
 * analyst can do: test it, turn it off or on, replace its secret, remove it. Error text
 * comes from the server and is rendered as text. A secret typed here leaves the page with
 * the request and is cleared from it at once; nothing ever shows one.
 *
 * A stored connector this version of Centinela cannot read comes after them, with what
 * names it and one thing to do: remove it (S17-R16).
 */
import {
  connectorKindSchema,
  type ConnectorError,
  type ConnectorStatus,
  type ConnectorSummary,
  type ConnectorTestResult,
  type UnreadableConnector,
} from '@centinela/shared';
import { Trash2 } from 'lucide-react';
import { useId, useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '../../components/ui/Badges';
import { Button } from '../../components/ui/Button';
import { TextField } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { StatusLine } from '../../components/ui/StatusLine';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { Can } from '../auth/access';
import { oneTimeSecret, useRemoveConnector, useTestConnector, useUpdateConnector } from './hooks';

export function ConnectorStatusLine({ status }: { status: ConnectorStatus }) {
  const { t } = useTranslation();
  const text = t(`connectors.status.${status}`);
  if (status === 'disabled') return <span className="text-small text-muted">{text}</span>;
  const tone = status === 'ok' ? 'ok' : status === 'waiting' ? 'pending' : 'warn';
  return <StatusLine tone={tone}>{text}</StatusLine>;
}

/** Why it failed, in the analyst's language, and the server's own words below. */
function ErrorExplained({ error, title }: { error: ConnectorError; title: string }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <div className="flex flex-col gap-1 border-l-2 border-warn py-1 pl-3">
      <p className="font-semibold text-fg">{title}</p>
      <p className="max-w-prose text-fg">{t(`connectors.errors.${error.code}`)}</p>
      <p className="break-all font-mono text-small text-muted">{error.message}</p>
      <p className="text-small text-muted">
        <time dateTime={error.at} title={format.dateTime(error.at)}>
          {format.relative(error.at)}
        </time>
      </p>
    </div>
  );
}

function TestResultView({ result }: { result: ConnectorTestResult }) {
  const { t } = useTranslation();
  if (!result.ok && result.error) {
    return <ErrorExplained error={result.error} title={t('connectors.test.failed')} />;
  }
  const subscriptions = result.subscriptions.map((type) =>
    t(`connectors.contentTypes.${type}`, type),
  );
  return (
    <div role="status" className="flex flex-col gap-1 border-l-2 border-ok py-1 pl-3">
      <p className="font-semibold text-fg">{t('connectors.test.ok')}</p>
      <p className="text-muted">
        {subscriptions.length === 0
          ? t('connectors.test.noSubscriptions')
          : t('connectors.test.subscriptions', { list: subscriptions.join(', ') })}
      </p>
    </div>
  );
}

function ReplaceSecret({ connector, onDone }: { connector: ConnectorSummary; onDone: () => void }) {
  const { t } = useTranslation();
  const update = useUpdateConnector();
  const flight = useSingleFlight();
  const [secret, setSecret] = useState('');
  const [invalid, setInvalid] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    const clientSecret = secret;
    // The secret leaves the page's state now, whatever the answer.
    setSecret('');
    if (!/^[\x21-\x7e]{1,1024}$/.test(clientSecret)) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    flight.run(() =>
      update.mutateAsync(
        { id: connector.id, body: {}, secret: oneTimeSecret(clientSecret) },
        { onSuccess: onDone },
      ),
    );
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-3" noValidate>
      <TextField
        label={t('connectors.secret.label')}
        hint={t('connectors.secret.hint')}
        type="password"
        value={secret}
        onChange={(event) => setSecret(event.target.value)}
        autoComplete="new-password"
        spellCheck={false}
        className="max-w-xl"
        aria-invalid={invalid || undefined}
      />
      {invalid ? (
        <p role="alert" className="font-semibold text-danger">
          {t('connectors.secret.invalid')}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" loading={flight.busy}>
          {t('connectors.secret.save')}
        </Button>
        <Button variant="quiet" onClick={onDone}>
          {t('connectors.cancel')}
        </Button>
      </div>
      {update.error ? <ErrorState error={update.error} /> : null}
    </form>
  );
}

function ConfirmRemove({
  connector,
  onDone,
}: {
  connector: { id: string; name: string };
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const remove = useRemoveConnector();
  const flight = useSingleFlight();
  return (
    <div className="flex flex-col gap-3 border-l-2 border-danger py-1 pl-3">
      <p className="max-w-prose text-fg">
        {t('connectors.remove.confirm', { name: connector.name })}
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          variant="danger"
          icon={Trash2}
          loading={flight.busy}
          onClick={() => flight.run(() => remove.mutateAsync(connector.id))}
        >
          {t('connectors.remove.yes', { name: connector.name })}
        </Button>
        <Button variant="quiet" onClick={onDone}>
          {t('connectors.cancel')}
        </Button>
      </div>
      {remove.error ? <ErrorState error={remove.error} /> : null}
    </div>
  );
}

type Panel = 'none' | 'secret' | 'remove';

/** The connector's facts: the term on the left and its value, two columns on a phone too. */
function Facts({ items }: { items: ReadonlyArray<{ term: string; value: ReactNode }> }) {
  return (
    <dl className="grid grid-cols-[8.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 sm:grid-cols-[minmax(11rem,max-content)_minmax(0,1fr)]">
      {items.map((item) => (
        <div key={item.term} className="contents">
          <dt className="text-muted">{item.term}</dt>
          <dd className="min-w-0 break-words text-fg">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

const CARD = 'flex flex-col gap-4 rounded-panel border border-line bg-raised px-4 py-4';

/** The connector's name and kind on the left, its state on the right. */
function CardHead({
  id,
  name,
  kind,
  status,
}: {
  id: string;
  name: string;
  kind: ReactNode;
  status: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
        <h2 id={id} className="break-all font-mono text-lead font-bold text-fg">
          {name}
        </h2>
        {kind}
      </div>
      <span className="font-bold">{status}</span>
    </div>
  );
}

function ConnectorCard({
  connector,
  available,
}: {
  connector: ConnectorSummary;
  available: boolean;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const headingId = useId();
  const [panel, setPanel] = useState<Panel>('none');
  const test = useTestConnector();
  const update = useUpdateConnector();
  const flight = useSingleFlight();
  const name = connector.name;

  const when = (iso: string | null, empty: string) =>
    iso === null ? (
      <span className="text-muted">{empty}</span>
    ) : (
      <time dateTime={iso} title={format.dateTime(iso)}>
        {format.relative(iso)}
      </time>
    );
  const typeName = (type: string) => t(`connectors.contentTypes.${type}`, type);
  const facts = [
    {
      term: t('connectors.facts.lastRun'),
      value: when(connector.lastRunAt, t('connectors.never')),
    },
    {
      term: t('connectors.facts.lastSuccess'),
      value: when(connector.lastSuccessAt, t('connectors.never')),
    },
    {
      term: t('connectors.facts.nextRun'),
      value: connector.enabled
        ? when(connector.nextRunAt, t('connectors.soon'))
        : t('connectors.noRunWhileOff'),
    },
    { term: t('connectors.facts.events'), value: format.number(connector.eventsStored) },
    {
      term: t('connectors.facts.readThrough'),
      value: (
        <ul className="flex flex-col gap-0.5">
          {connector.progress.map((progress) => (
            <li key={progress.contentType}>
              {typeName(progress.contentType)}: {when(progress.readThrough, t('connectors.notYet'))}
            </li>
          ))}
        </ul>
      ),
    },
    ...(connector.contentLost > 0
      ? [
          {
            term: t('connectors.facts.lost'),
            value: t('connectors.lost', { count: connector.contentLost }),
          },
        ]
      : []),
    { term: t('connectors.facts.domains'), value: connector.settings.domains.join(', ') },
    { term: t('connectors.facts.poll'), value: format.span(connector.settings.pollSeconds * 1000) },
    {
      term: t('connectors.facts.application'),
      value: (
        <span className="break-all font-mono text-small">
          {t('connectors.facts.applicationValue', {
            tenant: connector.settings.tenantId,
            client: connector.settings.clientId,
          })}
        </span>
      ),
    },
  ];

  return (
    <article aria-labelledby={headingId} className={CARD}>
      <CardHead
        id={headingId}
        name={name}
        kind={<Badge>{t(`connectors.kinds.${connector.kind}`)}</Badge>}
        status={<ConnectorStatusLine status={connector.status} />}
      />
      {connector.lastError ? (
        <ErrorExplained
          error={connector.lastError}
          title={t('connectors.lastError', { count: connector.failures })}
        />
      ) : null}
      {test.data ? <TestResultView result={test.data} /> : null}
      {test.error ? <ErrorState error={test.error} /> : null}
      {update.error ? <ErrorState error={update.error} /> : null}
      <Facts items={facts} />
      <Can role="admin">
        <div className="flex flex-wrap items-center gap-2 border-t border-line pt-3">
          <Button
            size="sm"
            loading={test.isPending}
            disabled={!available}
            aria-label={t('connectors.actions.testName', { name })}
            onClick={() => test.mutate(connector.id)}
          >
            {t('connectors.actions.test')}
          </Button>
          <Button
            size="sm"
            loading={flight.busy}
            aria-label={t(
              connector.enabled
                ? 'connectors.actions.turnOffName'
                : 'connectors.actions.turnOnName',
              { name },
            )}
            onClick={() =>
              flight.run(() =>
                update.mutateAsync({ id: connector.id, body: { enabled: !connector.enabled } }),
              )
            }
          >
            {t(connector.enabled ? 'connectors.actions.turnOff' : 'connectors.actions.turnOn')}
          </Button>
          <Button
            size="sm"
            disabled={!available}
            aria-label={t('connectors.actions.secretName', { name })}
            aria-expanded={panel === 'secret'}
            onClick={() => setPanel(panel === 'secret' ? 'none' : 'secret')}
          >
            {t('connectors.actions.secret')}
          </Button>
          <Button
            size="sm"
            variant="danger"
            className="ml-auto"
            aria-label={t('connectors.actions.removeName', { name })}
            aria-expanded={panel === 'remove'}
            onClick={() => setPanel(panel === 'remove' ? 'none' : 'remove')}
          >
            {t('connectors.actions.remove')}
          </Button>
        </div>
      </Can>
      {panel === 'secret' ? (
        <ReplaceSecret connector={connector} onDone={() => setPanel('none')} />
      ) : null}
      {panel === 'remove' ? (
        <ConfirmRemove connector={connector} onDone={() => setPanel('none')} />
      ) : null}
    </article>
  );
}

/** A connector as stored that this version cannot read: its name, and how to be rid of it. */
function UnreadableCard({ connector }: { connector: UnreadableConnector }) {
  const { t } = useTranslation();
  const headingId = useId();
  const [removing, setRemoving] = useState(false);
  const name = connector.name;
  // The kind as stored: a name this version has a word for, or the stored text itself.
  const kind = connectorKindSchema.safeParse(connector.kind);
  return (
    <article aria-labelledby={headingId} className={CARD}>
      <CardHead
        id={headingId}
        name={name}
        kind={<Badge>{kind.success ? t(`connectors.kinds.${kind.data}`) : connector.kind}</Badge>}
        status={<StatusLine tone="warn">{t('connectors.unreadable.status')}</StatusLine>}
      />
      <p className="max-w-prose text-fg">{t('connectors.unreadable.explain')}</p>
      <Can role="admin">
        <div className="flex border-t border-line pt-3">
          <Button
            size="sm"
            variant="danger"
            className="ml-auto"
            aria-label={t('connectors.actions.removeName', { name })}
            aria-expanded={removing}
            onClick={() => setRemoving(!removing)}
          >
            {t('connectors.actions.remove')}
          </Button>
        </div>
      </Can>
      {removing ? <ConfirmRemove connector={connector} onDone={() => setRemoving(false)} /> : null}
    </article>
  );
}

export function ConnectorList({
  connectors,
  unreadable,
  available,
}: {
  connectors: readonly ConnectorSummary[];
  unreadable: readonly UnreadableConnector[];
  available: boolean;
}) {
  return (
    <div className="flex flex-col gap-4">
      {connectors.map((connector) => (
        <ConnectorCard key={connector.id} connector={connector} available={available} />
      ))}
      {unreadable.map((connector) => (
        <UnreadableCard key={connector.id} connector={connector} />
      ))}
    </div>
  );
}
