/**
 * The passkeys of one's own account (S40): with one of them whoever has the device, and the
 * finger, the face or the PIN that it asks for, signs in without a password nor a code. Each one
 * is made here, for the address with which this page is open.
 */
import {
  MAX_PASSKEY_NAME_LENGTH,
  MAX_PASSWORD_LENGTH,
  type Passkey,
  type SessionInfo,
} from '@centinela/shared';
import { FingerprintPattern } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { TextField } from '../../components/ui/Fields';
import { Panel } from '../../components/ui/Panel';
import { PasswordField } from '../../components/ui/PasswordField';
import { Skeleton } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { IS_DEMO } from '../../demo/is-demo';
import { useFormat } from '../../lib/format';
import { PasskeyError, whyNoPasskeys } from '../../lib/passkeys';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from './FormError';
import { useAddPasskey, usePasskeys, useRemovePasskey } from './hooks';
import { RequestProblem } from './PasswordForm';
import { CodeField } from './SecondFactorSetup';
import { useBrowserName } from './use-browser-name';
import { useFailure } from './use-failure';

export function OwnPasskeys({ session }: { session: SessionInfo }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const passkeys = usePasskeys();
  const [adding, setAdding] = useState(false);
  const obstacle = IS_DEMO ? null : whyNoPasskeys();
  return (
    <Panel title={t('auth.passkeys.title')}>
      <div className="flex flex-col gap-4">
        <p className="-mt-1 text-fg">{t('auth.passkeys.description')}</p>
        {passkeys.data === undefined ? (
          passkeys.isError ? (
            <ErrorState error={passkeys.error} onRetry={() => passkeys.refetch()} />
          ) : (
            <Skeleton className="h-10" />
          )
        ) : passkeys.data.items.length === 0 ? null : (
          <ul className="divide-y divide-line border-y border-line">
            {passkeys.data.items.map((passkey) => (
              <PasskeyRow key={passkey.id} passkey={passkey} />
            ))}
          </ul>
        )}
        {adding ? (
          <AddPasskey
            session={session}
            onCancel={() => setAdding(false)}
            onDone={() => {
              setAdding(false);
              push({ title: t('auth.passkeys.added') });
            }}
          />
        ) : obstacle === null ? (
          <Button icon={FingerprintPattern} className="w-fit" onClick={() => setAdding(true)}>
            {t('auth.passkeys.add')}
          </Button>
        ) : (
          <p className="text-small text-muted">{t(`auth.passkeys.cannot.${obstacle}`)}</p>
        )}
      </div>
    </Panel>
  );
}

function PasskeyRow({ passkey }: { passkey: Passkey }) {
  const { t } = useTranslation();
  const format = useFormat();
  const remove = useRemovePasskey();
  const failed = useFailure();
  const flight = useSingleFlight();
  const [confirming, setConfirming] = useState(false);
  const { name, origin, synced, createdAt, lastUsedAt } = passkey;
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 py-3">
      <span className="flex min-w-0 flex-col gap-0.5">
        <span className="font-bold break-words text-fg">{name}</span>
        <span className="text-small text-muted">
          {t('auth.passkeys.since', { date: format.date(createdAt) })}{' '}
          {lastUsedAt === null
            ? t('auth.passkeys.neverUsed')
            : t('auth.passkeys.used', { when: format.relative(lastUsedAt) })}
        </span>
        <span className="text-small text-muted">
          {t(synced ? 'auth.passkeys.synced' : 'auth.passkeys.single')}
        </span>
        {origin === window.location.origin ? null : (
          <span className="text-small break-words text-warn">
            {t('auth.passkeys.elsewhere', { address: origin })}
          </span>
        )}
      </span>
      {confirming ? (
        <span className="flex gap-1">
          <Button
            size="sm"
            variant="danger"
            loading={flight.busy}
            aria-label={t('auth.passkeys.confirmRemoveLabel', { name })}
            onClick={() =>
              flight.run(() =>
                remove.mutateAsync(passkey.id, {
                  onError: failed,
                  onSettled: () => setConfirming(false),
                }),
              )
            }
          >
            {t('auth.passkeys.confirmRemove')}
          </Button>
          <Button
            size="sm"
            variant="quiet"
            disabled={flight.busy}
            onClick={() => setConfirming(false)}
          >
            {t('auth.accounts.new.cancel')}
          </Button>
        </span>
      ) : (
        <Button
          size="sm"
          aria-label={t('auth.passkeys.removeLabel', { name })}
          onClick={() => setConfirming(true)}
        >
          {t('auth.passkeys.remove')}
        </Button>
      )}
    </li>
  );
}

function AddPasskey({
  session,
  onDone,
  onCancel,
}: {
  session: SessionInfo;
  onDone: () => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const add = useAddPasskey();
  const flight = useSingleFlight();
  const nameOf = useBrowserName();
  const [name, setName] = useState(() => nameOf(navigator.userAgent));
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [missing, setMissing] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    const empty =
      name.trim() === '' || password === '' || (session.secondFactor && code.trim() === '');
    setMissing(empty);
    if (empty) return;
    flight.run(() =>
      add.mutateAsync(
        { name: name.trim(), password, ...(session.secondFactor ? { code } : {}) },
        { onSuccess: onDone, onError: () => setCode('') },
      ),
    );
  }

  return (
    <form onSubmit={submit} className="flex max-w-md flex-col gap-4" noValidate>
      <TextField
        label={t('auth.passkeys.name')}
        value={name}
        onChange={(event) => setName(event.target.value)}
        maxLength={MAX_PASSKEY_NAME_LENGTH}
        aria-invalid={(missing && name.trim() === '') || undefined}
        required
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
      ) : add.error instanceof PasskeyError ? (
        <FormError>{t(`auth.passkeys.problems.${add.error.problem}`)}</FormError>
      ) : add.isError ? (
        <RequestProblem error={add.error} />
      ) : null}
      <div className="flex gap-2">
        <Button
          type="submit"
          variant="primary"
          icon={FingerprintPattern}
          loading={flight.busy}
          aria-describedby="passkey-next"
        >
          {t('auth.passkeys.make')}
        </Button>
        <Button variant="quiet" disabled={flight.busy} onClick={onCancel}>
          {t('auth.accounts.new.cancel')}
        </Button>
      </div>
      <p id="passkey-next" className="text-small text-muted">
        {t('auth.passkeys.next')}
      </p>
    </form>
  );
}
