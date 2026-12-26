/**
 * One account, for an administrator (S32): its role, which changes as soon as it is chosen, and
 * what is done once in a while: another password, a second factor that was lost, and closing the
 * door. Each of these says what it does, and is asked about before it happens.
 */
import type { Account, AccountWithPassword } from '@centinela/shared';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, type ButtonVariant } from '../../components/ui/Button';
import { Drawer } from '../../components/ui/Drawer';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useAccountChanges } from './hooks';
import { RequestProblem } from './PasswordForm';
import { RolePicker } from './RolePicker';
import { TemporaryPassword } from './TemporaryPassword';

export function AccountDrawer({
  account,
  own,
  onClose,
}: {
  account: Account;
  /** It is the one that is signed in. */
  own: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const { push } = useToasts();
  const { update, resetPassword, turnOffSecondFactor } = useAccountChanges();
  const flight = useSingleFlight();
  const [given, setGiven] = useState<AccountWithPassword | null>(null);
  const { id, username } = account;
  const fixed = own || account.origin === 'configuration';
  const disabled = account.disabledAt !== null;
  const saved = () => push({ title: t('auth.accounts.edit.saved') });
  const failed = [update, resetPassword, turnOffSecondFactor].find((change) => change.isError);

  /** One change at a time; what the one before could not do is no longer said. */
  function run(work: () => Promise<unknown>) {
    for (const change of [update, resetPassword, turnOffSecondFactor]) change.reset();
    flight.run(work);
  }

  const date = format.shortDateTime(account.createdAt);
  return (
    <Drawer
      narrow
      eyebrow={t('auth.accounts.edit.eyebrow')}
      title={account.name === '' ? username : `${account.name} (${username})`}
      onClose={onClose}
    >
      <div className="flex flex-col gap-6">
        {given ? (
          <TemporaryPassword
            given={given}
            title={t('auth.accounts.password.reset', { username })}
            onDone={() => setGiven(null)}
          />
        ) : null}
        <RolePicker
          legend={t('auth.accounts.edit.role', { username })}
          value={account.role}
          disabled={fixed || disabled || flight.busy}
          onChange={(role) => run(() => update.mutateAsync({ id, role }, { onSuccess: saved }))}
        />
        {fixed ? (
          <p className="text-muted">
            {account.origin === 'configuration'
              ? t('auth.accounts.edit.configuration')
              : t('auth.accounts.edit.own')}
          </p>
        ) : null}
        {failed ? <RequestProblem error={failed.error} /> : null}
        {account.origin === 'dashboard' && !own && !disabled ? (
          <Action
            label={t('auth.accounts.edit.reset')}
            hint={t('auth.accounts.edit.resetHint')}
            busy={flight.busy}
            onConfirm={() => run(() => resetPassword.mutateAsync(id, { onSuccess: setGiven }))}
          />
        ) : null}
        {account.secondFactor && !own ? (
          <Action
            label={t('auth.accounts.edit.secondFactorOff')}
            hint={t('auth.accounts.edit.secondFactorHint')}
            busy={flight.busy}
            onConfirm={() => run(() => turnOffSecondFactor.mutateAsync(id, { onSuccess: saved }))}
          />
        ) : null}
        {fixed ? null : (
          <Action
            label={disabled ? t('auth.accounts.edit.enable') : t('auth.accounts.edit.disable')}
            hint={
              disabled
                ? t('auth.accounts.edit.enableHint', { username })
                : t('auth.accounts.edit.disableHint', { username })
            }
            variant={disabled ? 'secondary' : 'danger'}
            busy={flight.busy}
            onConfirm={() =>
              run(() => update.mutateAsync({ id, disabled: !disabled }, { onSuccess: saved }))
            }
          />
        )}
        <p className="border-t border-line pt-4 text-small text-muted">
          {account.createdBy === null
            ? t('auth.accounts.edit.createdOn', { date })
            : t('auth.accounts.edit.createdOnBy', { date, by: account.createdBy })}
        </p>
      </div>
    </Drawer>
  );
}

/** A button that says what it does and asks once more, in the same place. */
function Action({
  label,
  hint,
  variant = 'secondary',
  busy,
  onConfirm,
}: {
  label: string;
  hint: string;
  variant?: ButtonVariant;
  busy: boolean;
  onConfirm: () => void;
}) {
  const { t } = useTranslation();
  const [asking, setAsking] = useState(false);
  return (
    <section className="flex flex-col items-start gap-2 border-t border-line pt-4">
      <h3 className="font-bold text-fg">{label}</h3>
      <p className="text-small text-muted">{hint}</p>
      {asking ? (
        <div className="flex gap-2">
          <Button
            size="sm"
            variant={variant === 'danger' ? 'danger' : 'primary'}
            aria-label={`${t('auth.accounts.edit.confirm')}: ${label}`}
            disabled={busy}
            autoFocus
            onClick={() => {
              setAsking(false);
              onConfirm();
            }}
          >
            {t('auth.accounts.edit.confirm')}
          </Button>
          <Button size="sm" variant="quiet" onClick={() => setAsking(false)}>
            {t('auth.accounts.edit.cancel')}
          </Button>
        </div>
      ) : (
        <Button size="sm" variant={variant} disabled={busy} onClick={() => setAsking(true)}>
          {label}
        </Button>
      )}
    </section>
  );
}
