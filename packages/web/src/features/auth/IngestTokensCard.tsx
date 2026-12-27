/**
 * Ingest tokens: create one (its secret is shown once, with a copy button), list them and
 * revoke them. Revoking asks for a second click instead of a browser dialog. A token may
 * be limited to some sources and hosts (S11); left empty, it may send anything.
 *
 * Direction D (S50): the form opens in a side panel from the page's "Create token"; the
 * new secret is shown once in the tokens' panel, where it stays until dismissed.
 */
import {
  MAX_TOKEN_LABEL_LENGTH,
  SOURCE_TYPES,
  ingestTokenCreateBodySchema,
  type IngestToken,
  type IngestTokenCreated,
  type SourceType,
} from '@centinela/shared';
import { KeyRound, Plus } from 'lucide-react';
import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CopyTextButton } from '../../components/ui/CopyButton';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { FindInList } from '../../components/ui/FindInList';
import { Panel } from '../../components/ui/Panel';
import { Checkbox, TextField } from '../../components/ui/Fields';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { usePhone } from '../../lib/media';
import { useSingleFlight } from '../../lib/single-flight';
import { useCreateToken, useRevokeToken, useTokens } from './hooks';

export function IngestTokensCard({
  creating,
  onCloseCreate,
}: {
  creating: boolean;
  onCloseCreate: () => void;
}) {
  const { t } = useTranslation();
  const tokens = useTokens();
  const [created, setCreated] = useState<IngestTokenCreated | null>(null);

  return (
    <Panel title={t('auth.tokens.title')}>
      <div className="flex flex-col gap-4">
        <p className="-mt-1 text-small text-muted">{t('auth.tokens.description')}</p>
        {created ? <NewSecret created={created} onDismiss={() => setCreated(null)} /> : null}
        <div className="-mx-4 -mb-4 max-sm:mx-0 max-sm:mb-0 [&_th]:bg-raised [&_tr:last-child>td]:border-b-0">
          {tokens.data === undefined ? (
            tokens.isError ? (
              <ErrorState error={tokens.error} onRetry={() => tokens.refetch()} />
            ) : (
              <TokensTable tokens={undefined} />
            )
          ) : (
            <>
              {tokens.isRefetchError ? (
                <RefreshFailed error={tokens.error} onRetry={() => tokens.refetch()} />
              ) : null}
              {tokens.data.items.length === 0 ? (
                <div className="px-4 pb-4">
                  <EmptyState
                    compact
                    icon={KeyRound}
                    title={t('auth.tokens.empty')}
                    description={t('auth.tokens.emptyHint')}
                  />
                </div>
              ) : (
                <FindInList
                  rows={tokens.data.items}
                  textOf={({ label, prefix, hosts }) => [label, prefix, ...hosts].join(' ')}
                  label={t('auth.tokens.find')}
                  className="px-4 pb-1 max-sm:px-0"
                >
                  {(found) => <TokensTable tokens={found} />}
                </FindInList>
              )}
            </>
          )}
        </div>
      </div>
      {creating ? (
        <Drawer
          narrow
          eyebrow={t('auth.tokens.title')}
          title={t('auth.tokens.createTitle')}
          onClose={onCloseCreate}
        >
          <CreateTokenForm
            onCancel={onCloseCreate}
            onCreated={(result) => {
              setCreated(result);
              onCloseCreate();
            }}
          />
        </Drawer>
      ) : null}
    </Panel>
  );
}

function CreateTokenForm({
  onCreated,
  onCancel,
}: {
  onCreated: (created: IngestTokenCreated) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const create = useCreateToken();
  const flight = useSingleFlight();
  const [label, setLabel] = useState('');
  const [sources, setSources] = useState<SourceType[]>([]);
  const [hosts, setHosts] = useState('');
  const [invalid, setInvalid] = useState<'label' | 'hosts' | null>(null);
  const hintId = useId();
  const sourcesHintId = useId();
  const hostsHintId = useId();

  function toggleSource(source: SourceType, checked: boolean) {
    setSources((current) =>
      checked ? [...current, source] : current.filter((value) => value !== source),
    );
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const hostList = hosts.split(/[\s,]+/).filter((host) => host !== '');
    const body = ingestTokenCreateBodySchema.safeParse({ label, sources, hosts: hostList });
    if (!body.success) {
      const onLabel = body.error.issues.some((issue) => issue.path[0] === 'label');
      setInvalid(onLabel ? 'label' : 'hosts');
      return;
    }
    setInvalid(null);
    const value = body.data;
    flight.run(() =>
      create.mutateAsync(value, {
        onSuccess: (result) => {
          setLabel('');
          setSources([]);
          setHosts('');
          onCreated(result);
        },
      }),
    );
  }

  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-2" noValidate>
      <TextField
        label={t('auth.tokens.label')}
        value={label}
        onChange={(event) => setLabel(event.target.value)}
        maxLength={MAX_TOKEN_LABEL_LENGTH}
        spellCheck={false}
        aria-describedby={hintId}
        aria-invalid={invalid === 'label' || undefined}
      />
      <p id={hintId} className="text-small text-muted">
        {t('auth.tokens.labelHint')}
      </p>
      <fieldset className="mt-2 flex flex-col gap-2" aria-describedby={sourcesHintId}>
        <legend className="mb-1 font-semibold text-fg">{t('auth.tokens.sources')}</legend>
        <div className="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
          {SOURCE_TYPES.map((source) => (
            <Checkbox
              key={source}
              label={t(`sources.${source}`)}
              checked={sources.includes(source)}
              onChange={(event) => toggleSource(source, event.target.checked)}
            />
          ))}
        </div>
        <p id={sourcesHintId} className="text-small text-muted">
          {t('auth.tokens.sourcesHint')}
        </p>
      </fieldset>
      <TextField
        label={t('auth.tokens.hosts')}
        value={hosts}
        onChange={(event) => setHosts(event.target.value)}
        spellCheck={false}
        autoCapitalize="none"
        className="mt-2"
        aria-describedby={hostsHintId}
        aria-invalid={invalid === 'hosts' || undefined}
      />
      <p id={hostsHintId} className="text-small text-muted">
        {t('auth.tokens.hostsHint')}
      </p>
      {invalid === null ? null : (
        <p role="alert" className="font-semibold text-danger">
          {invalid === 'label' ? t('auth.tokens.labelInvalid') : t('auth.tokens.hostsInvalid')}
        </p>
      )}
      {create.isError ? <ErrorState error={create.error} /> : null}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Button onClick={onCancel}>{t('auth.tokens.cancel')}</Button>
          <Button type="submit" variant="primary" icon={Plus} loading={flight.busy}>
            {flight.busy ? t('auth.tokens.creating') : t('auth.tokens.create')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}

function NewSecret({ created, onDismiss }: { created: IngestTokenCreated; onDismiss: () => void }) {
  const { t } = useTranslation();
  const box = useRef<HTMLDivElement>(null);
  // The form that made it closed with its panel: focus comes to the secret.
  useEffect(() => box.current?.focus(), []);

  return (
    <div
      ref={box}
      tabIndex={-1}
      role="status"
      className="flex flex-col gap-3 rounded-control border border-accent-edge bg-selected px-3.5 py-3"
    >
      <p className="flex items-center gap-2 font-semibold text-fg">
        <KeyRound aria-hidden="true" strokeWidth={1.75} className="size-5 text-accent-text" />
        {t('auth.tokens.createdTitle', { label: created.token.label })}
      </p>
      <p className="text-muted">{t('auth.tokens.createdWarning')}</p>
      <CodeBlock text={created.secret} label={t('auth.tokens.secret')} className="bg-code!" />
      <div className="flex gap-2">
        <CopyTextButton
          size="sm"
          variant="primary"
          value={created.secret}
          label={t('auth.tokens.copy')}
        />
        <Button size="sm" variant="quiet" onClick={onDismiss}>
          {t('auth.tokens.dismiss')}
        </Button>
      </div>
    </div>
  );
}

/** Active is a teal dot and the word; revoked steps back to muted text. */
function TokenStatus({ token }: { token: IngestToken }) {
  const { t } = useTranslation();
  const format = useFormat();
  return token.revokedAt ? (
    <span className="text-muted" title={format.dateTime(token.revokedAt)}>
      {t('auth.tokens.revokedOn', { date: format.shortDateTime(token.revokedAt) })}
    </span>
  ) : (
    <span className="inline-flex items-center gap-2 text-fg">
      <span aria-hidden="true" className="size-[9px] shrink-0 rounded-full bg-ok" />
      {t('auth.tokens.active')}
    </span>
  );
}

/** The tokens, or (while they load) the same table with placeholder rows. */
function TokensTable({ tokens }: { tokens: IngestToken[] | undefined }) {
  const { t } = useTranslation();
  const format = useFormat();
  const phone = usePhone();
  const lastUsed = (token: IngestToken) =>
    token.lastUsedAt ? (
      <time dateTime={token.lastUsedAt} title={format.dateTime(token.lastUsedAt)}>
        {format.shortDateTime(token.lastUsedAt)}
      </time>
    ) : (
      <span className="text-muted">{t('auth.tokens.never')}</span>
    );
  const columns: Array<Column<IngestToken>> = [
    {
      id: 'label',
      header: t('auth.tokens.label'),
      cell: (token) => (
        <span className="block min-w-[10rem] font-bold break-words text-fg">{token.label}</span>
      ),
    },
    {
      id: 'prefix',
      header: t('auth.tokens.prefix'),
      cell: (token) => <span className="font-mono text-small text-muted">{token.prefix}…</span>,
      className: 'whitespace-nowrap',
    },
    {
      id: 'scope',
      header: t('auth.tokens.scope'),
      cell: (token) => (
        <span className="flex flex-col text-small">
          <span>
            {token.sources.length === 0
              ? t('auth.tokens.anySource')
              : token.sources.map((source) => t(`sources.${source}`)).join(', ')}
          </span>
          {token.hosts.length === 0 ? (
            <span className="text-muted">{t('auth.tokens.anyHost')}</span>
          ) : (
            <span className="font-mono text-muted">{token.hosts.join(', ')}</span>
          )}
        </span>
      ),
    },
    {
      id: 'created',
      header: t('auth.tokens.createdAt'),
      cell: (token) => (
        <time dateTime={token.createdAt} title={format.dateTime(token.createdAt)}>
          {format.shortDateTime(token.createdAt)}
        </time>
      ),
      className: 'hidden @4xl:table-cell whitespace-nowrap',
    },
    {
      id: 'used',
      header: t('auth.tokens.lastUsed'),
      cell: lastUsed,
      className: 'hidden @3xl:table-cell whitespace-nowrap',
    },
    {
      id: 'status',
      header: t('auth.tokens.status'),
      cell: (token) => <TokenStatus token={token} />,
    },
    {
      id: 'actions',
      header: <span className="sr-only">{t('auth.tokens.actions')}</span>,
      cell: (token) => (token.revokedAt ? null : <RevokeButton token={token} />),
      className: 'w-px whitespace-nowrap text-right',
    },
  ];
  if (tokens === undefined) {
    return <TableSkeleton columns={columns} rows={3} label={t('auth.tokens.loading')} />;
  }
  return (
    <DataTable
      caption={t('auth.tokens.title')}
      columns={columns}
      rows={tokens}
      getRowId={(token) => token.id}
      rowLabel={(token) => token.label}
      className={
        phone
          ? 'gap-0! divide-y divide-line [&>li>div]:rounded-none [&>li>div]:border-0 [&>li>div]:bg-transparent [&>li>div]:px-0'
          : undefined
      }
      renderCard={(token) => (
        <span className="flex items-center justify-between gap-3">
          <span className="flex min-w-0 flex-col gap-0.5">
            <span className="font-bold break-words text-fg">{token.label}</span>
            <span className="text-small text-muted">
              {t('auth.tokens.lastUsedOn')} {lastUsed(token)}
            </span>
          </span>
          {token.revokedAt ? (
            <span className="shrink-0 text-small text-muted">{t('auth.tokens.revoked')}</span>
          ) : (
            <span className="shrink-0">
              <RevokeButton token={token} />
            </span>
          )}
        </span>
      )}
    />
  );
}

function RevokeButton({ token }: { token: IngestToken }) {
  const { t } = useTranslation();
  const revoke = useRevokeToken();
  const flight = useSingleFlight();
  const [confirming, setConfirming] = useState(false);
  if (!confirming) {
    return (
      <Button size="sm" onClick={() => setConfirming(true)}>
        {t('auth.tokens.revoke')}
      </Button>
    );
  }
  return (
    <span className="flex gap-1">
      <Button
        size="sm"
        variant="danger"
        loading={flight.busy}
        aria-label={t('auth.tokens.confirmRevokeLabel', { label: token.label })}
        onClick={() =>
          flight.run(() => revoke.mutateAsync(token.id, { onSettled: () => setConfirming(false) }))
        }
      >
        {t('auth.tokens.confirmRevoke')}
      </Button>
      <Button size="sm" variant="quiet" disabled={flight.busy} onClick={() => setConfirming(false)}>
        {t('auth.tokens.cancel')}
      </Button>
    </span>
  );
}
