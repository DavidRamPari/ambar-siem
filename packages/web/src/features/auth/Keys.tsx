/**
 * Keys with which a program asks Ámbar in the name of an account (S41): each person makes and
 * ends their own in their account, and an administrator sees everybody's in Security. The form
 * opens in a side panel; the key is shown once in the panel of the keys, with how to use it.
 */
import {
  KEY_DAYS,
  KEY_ROLES,
  MAX_KEY_NAME_LENGTH,
  MAX_PASSWORD_LENGTH,
  apiKeyCreateBodySchema,
  hasRole,
  type ApiKey,
  type ApiKeyCreated,
  type KeyRole,
  type SessionInfo,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { KeyRound, Plus } from 'lucide-react';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { SelectField, TextField } from '../../components/ui/Fields';
import { Panel } from '../../components/ui/Panel';
import { PasswordField } from '../../components/ui/PasswordField';
import { ShownOnce } from '../../components/ui/ShownOnce';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { usePhone } from '../../lib/media';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from './FormError';
import { useCreateKey, useKeys, useRevokeKey } from './hooks';
import { RequestProblem } from './PasswordForm';
import { CodeField } from './SecondFactorSetup';

type Whose = 'own' | 'everybody';

const DEFAULT_DAYS = 90;

/** Those of one's own programs, in one's account. */
export function OwnKeys({ session }: { session: SessionInfo }) {
  const { t } = useTranslation();
  const [making, setMaking] = useState(false);
  const [made, setMade] = useState<ApiKeyCreated | null>(null);
  return (
    <Panel
      title={t('auth.keys.title')}
      aside={
        <Button size="sm" icon={Plus} onClick={() => setMaking(true)}>
          {t('auth.keys.new')}
        </Button>
      }
    >
      <div className="flex flex-col gap-4">
        <p className="-mt-1 text-muted">{t('auth.keys.description')}</p>
        {made ? <MadeKey made={made} onDone={() => setMade(null)} /> : null}
        <KeyList whose="own" />
      </div>
      {making ? (
        <Drawer
          narrow
          eyebrow={t('auth.keys.title')}
          title={t('auth.keys.newTitle')}
          onClose={() => setMaking(false)}
        >
          <NewKeyForm
            session={session}
            onCancel={() => setMaking(false)}
            onMade={(result) => {
              setMade(result);
              setMaking(false);
            }}
          />
        </Drawer>
      ) : null}
    </Panel>
  );
}

/** Those of everybody, for an administrator. */
export function EverybodysKeys() {
  const { t } = useTranslation();
  return (
    <Panel title={t('auth.keys.title')}>
      <div className="flex flex-col gap-4">
        <p className="-mt-1 text-small text-muted">{t('auth.keys.everybody')}</p>
        <KeyList whose="everybody" />
      </div>
    </Panel>
  );
}

function MadeKey({ made: { key, secret }, onDone }: { made: ApiKeyCreated; onDone: () => void }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-3">
      <ShownOnce
        title={t('auth.keys.madeTitle', { name: key.name })}
        explain={t('auth.keys.madeOnce')}
        value={secret}
        label={t('auth.keys.secret')}
        copy={t('auth.keys.copy')}
        done={t('auth.keys.copied')}
        onDone={onDone}
      />
      <div className="flex flex-col gap-1.5">
        <p className="text-small text-muted">{t('auth.keys.example')}</p>
        <CodeBlock
          text={`curl -H "Authorization: Bearer $AMBAR_KEY" ${window.location.origin}/api/alerts`}
          label={t('auth.keys.example')}
        />
      </div>
    </div>
  );
}

function NewKeyForm({
  session,
  onMade,
  onCancel,
}: {
  session: SessionInfo;
  onMade: (made: ApiKeyCreated) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const create = useCreateKey();
  const flight = useSingleFlight();
  const [name, setName] = useState('');
  const [role, setRole] = useState<KeyRole>('viewer');
  const [days, setDays] = useState<number>(DEFAULT_DAYS);
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [missing, setMissing] = useState(false);
  const hintId = useId();

  function submit(event: FormEvent) {
    event.preventDefault();
    const body = apiKeyCreateBodySchema.safeParse({
      name,
      role,
      days,
      password,
      ...(session.secondFactor ? { code } : {}),
    });
    setMissing(!body.success);
    if (!body.success) return;
    flight.run(() => create.mutateAsync(body.data, { onSuccess: onMade }));
  }

  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-5" noValidate>
      <div className="flex flex-col gap-2">
        <TextField
          label={t('auth.keys.name')}
          value={name}
          onChange={(event) => setName(event.target.value)}
          maxLength={MAX_KEY_NAME_LENGTH}
          aria-describedby={hintId}
          aria-invalid={(missing && name.trim() === '') || undefined}
          required
        />
        <p id={hintId} className="text-small text-muted">
          {t('auth.keys.nameHint')}
        </p>
      </div>
      <Can value={role} onChange={setRole} most={session.role} />
      <SelectField
        label={t('auth.keys.days')}
        value={String(days)}
        onChange={(event) => setDays(Number(event.target.value))}
        options={KEY_DAYS.map((value) => ({
          value: String(value),
          label: t('auth.keys.lasts', { count: value }),
        }))}
      />
      <PasswordField
        label={t('auth.account.secondFactor.yourPassword')}
        hint={t('auth.keys.passwordHint')}
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        autoComplete="current-password"
        maxLength={MAX_PASSWORD_LENGTH}
        aria-invalid={(missing && password === '') || undefined}
        required
      />
      {session.secondFactor ? (
        <CodeField
          label={t('auth.account.secondFactor.offCode')}
          value={code}
          onChange={setCode}
          invalid={missing && code.trim() === ''}
          recovery
        />
      ) : null}
      {missing ? (
        <FormError>{t('auth.keys.missing')}</FormError>
      ) : create.isError ? (
        <RequestProblem error={create.error} />
      ) : null}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Button onClick={onCancel}>{t('auth.accounts.new.cancel')}</Button>
          <Button type="submit" variant="primary" icon={KeyRound} loading={flight.busy}>
            {t('auth.keys.make')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}

/** What a key can do: never more than `most`, the role of its account. */
function Can({
  value,
  onChange,
  most,
}: {
  value: KeyRole;
  onChange: (role: KeyRole) => void;
  most: SessionInfo['role'];
}) {
  const { t } = useTranslation();
  const name = useId();
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-2 text-small font-semibold text-fg">{t('auth.keys.can')}</legend>
      {KEY_ROLES.filter((role) => hasRole(most, role)).map((role) => (
        <label
          key={role}
          className={clsx(
            'flex cursor-pointer items-start gap-3 rounded-control border px-3.5 py-2.5 transition-colors duration-100 has-focus-visible:border-focus hover:bg-hover',
            role === value ? 'border-accent-edge bg-selected' : 'border-line-strong',
          )}
        >
          <input
            type="radio"
            name={name}
            checked={role === value}
            onChange={() => onChange(role)}
            aria-labelledby={`${name}-${role}`}
            aria-describedby={`${name}-${role}-does`}
            className="mt-[3px] size-4 shrink-0 accent-(--color-accent)"
          />
          <span className="min-w-0">
            <span id={`${name}-${role}`} className="block font-bold text-fg">
              {t(`auth.keys.roles.${role}.name`)}
            </span>
            <span id={`${name}-${role}-does`} className="block text-small text-muted">
              {t(`auth.keys.roles.${role}.does`)}
            </span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

function KeyList({ whose }: { whose: Whose }) {
  const { t } = useTranslation();
  const keys = useKeys(whose);
  if (keys.data === undefined) {
    return keys.isError ? (
      <ErrorState error={keys.error} onRetry={() => keys.refetch()} />
    ) : (
      <KeysTable whose={whose} keys={undefined} />
    );
  }
  return (
    <>
      {keys.isRefetchError ? (
        <RefreshFailed error={keys.error} onRetry={() => keys.refetch()} />
      ) : null}
      {keys.data.items.length === 0 ? (
        <EmptyState
          compact
          icon={KeyRound}
          title={t(`auth.keys.empty.${whose}`)}
          description={t(`auth.keys.emptyHint.${whose}`)}
        />
      ) : (
        <KeysTable whose={whose} keys={keys.data.items} />
      )}
    </>
  );
}

/** Until when it works, or why it does not any more. */
function KeyState({ value }: { value: ApiKey }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (value.ended !== null) {
    return <span className="text-muted">{t(`auth.keys.ended.${value.ended}`)}</span>;
  }
  return (
    <span className="inline-flex items-center gap-2 text-fg">
      <span aria-hidden="true" className="size-[9px] shrink-0 rounded-full bg-ok" />
      <time dateTime={value.expiresAt} title={format.dateTime(value.expiresAt)}>
        {t('auth.keys.until', { date: format.date(value.expiresAt) })}
      </time>
    </span>
  );
}

function KeysTable({ whose, keys }: { whose: Whose; keys: ApiKey[] | undefined }) {
  const { t } = useTranslation();
  const format = useFormat();
  const phone = usePhone();
  const lastUsed = (key: ApiKey) =>
    key.lastUsedAt === null ? (
      <span className="text-muted">{t('auth.keys.never')}</span>
    ) : (
      <time dateTime={key.lastUsedAt} title={format.dateTime(key.lastUsedAt)}>
        {format.shortDateTime(key.lastUsedAt)}
      </time>
    );
  const columns: Array<Column<ApiKey>> = [
    {
      id: 'name',
      header: t('auth.keys.name'),
      cell: (key) => (
        <span className="block min-w-[9rem] font-bold break-words text-fg">{key.name}</span>
      ),
    },
    ...(whose === 'everybody'
      ? [
          {
            id: 'owner',
            header: t('auth.keys.owner'),
            cell: (key: ApiKey) => <span className="font-mono text-small">{key.username}</span>,
          },
        ]
      : []),
    {
      id: 'prefix',
      header: t('auth.tokens.prefix'),
      cell: (key) => <span className="font-mono text-small text-muted">{key.prefix}…</span>,
      className: 'hidden @4xl:table-cell whitespace-nowrap',
    },
    {
      id: 'role',
      header: t('auth.keys.can'),
      cell: (key) => t(`auth.keys.roles.${key.role}.name`),
      className: 'whitespace-nowrap',
    },
    {
      id: 'used',
      header: t('auth.tokens.lastUsed'),
      cell: lastUsed,
      className: 'hidden @3xl:table-cell whitespace-nowrap',
    },
    {
      id: 'state',
      header: t('auth.tokens.status'),
      cell: (key) => <KeyState value={key} />,
    },
    {
      id: 'actions',
      header: <span className="sr-only">{t('auth.tokens.actions')}</span>,
      cell: (key) => (key.ended === null ? <EndKey whose={whose} value={key} /> : null),
      className: 'w-px whitespace-nowrap text-right',
    },
  ];
  if (keys === undefined) {
    return <TableSkeleton columns={columns} rows={2} label={t('auth.keys.loading')} />;
  }
  return (
    <div className="-mx-4 -mb-4 max-sm:mx-0 max-sm:mb-0 [&_th]:bg-raised [&_tr:last-child>td]:border-b-0">
      <DataTable
        caption={t('auth.keys.title')}
        columns={columns}
        rows={keys}
        getRowId={(key) => key.id}
        rowLabel={(key) => key.name}
        className={
          phone
            ? 'gap-0! divide-y divide-line [&>li>div]:rounded-none [&>li>div]:border-0 [&>li>div]:bg-transparent [&>li>div]:px-0'
            : undefined
        }
        renderCard={(key) => (
          <span className="flex items-center justify-between gap-3">
            <span className="flex min-w-0 flex-col gap-0.5">
              <span className="font-bold break-words text-fg">{key.name}</span>
              {whose === 'everybody' ? (
                <span className="font-mono text-small text-muted">{key.username}</span>
              ) : null}
              <span className="text-small text-muted">{t(`auth.keys.roles.${key.role}.name`)}</span>
              <span className="text-small">
                <KeyState value={key} />
              </span>
            </span>
            {key.ended === null ? (
              <span className="shrink-0">
                <EndKey whose={whose} value={key} />
              </span>
            ) : null}
          </span>
        )}
      />
    </div>
  );
}

function EndKey({ whose, value }: { whose: Whose; value: ApiKey }) {
  const { t } = useTranslation();
  const revoke = useRevokeKey(whose);
  const flight = useSingleFlight();
  const [confirming, setConfirming] = useState(false);
  if (!confirming) {
    return (
      <Button
        size="sm"
        aria-label={t('auth.keys.endLabel', { name: value.name })}
        onClick={() => setConfirming(true)}
      >
        {t('auth.keys.end')}
      </Button>
    );
  }
  return (
    <span className="flex gap-1">
      <Button
        size="sm"
        variant="danger"
        loading={flight.busy}
        aria-label={t('auth.keys.confirmEndLabel', { name: value.name })}
        onClick={() =>
          flight.run(() => revoke.mutateAsync(value.id, { onSettled: () => setConfirming(false) }))
        }
      >
        {t('auth.keys.confirmEnd')}
      </Button>
      <Button size="sm" variant="quiet" disabled={flight.busy} onClick={() => setConfirming(false)}>
        {t('auth.accounts.new.cancel')}
      </Button>
    </span>
  );
}
