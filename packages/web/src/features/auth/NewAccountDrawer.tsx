/** "Add account" (S32): who it is for and what they can do, and then the password to give. */
import {
  MAX_ACCOUNT_NAME_LENGTH,
  MAX_ACCOUNT_USERNAME_LENGTH,
  accountCreateBodySchema,
  type Role,
} from '@centinela/shared';
import { UserPlus } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { TextField } from '../../components/ui/Fields';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from './FormError';
import { useAccountChanges } from './hooks';
import { RequestProblem } from './PasswordForm';
import { reasonOf } from './reasons';
import { RolePicker } from './RolePicker';
import { TemporaryPassword } from './TemporaryPassword';

export function NewAccountDrawer({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const { create } = useAccountChanges();
  const flight = useSingleFlight();
  const [username, setUsername] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState<Role>('analyst');
  const [invalid, setInvalid] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    const body = accountCreateBodySchema.safeParse({ username, name, role });
    setInvalid(!body.success);
    if (body.success) flight.run(() => create.mutateAsync(body.data));
  }

  return (
    <Drawer
      narrow
      eyebrow={t('auth.accounts.title')}
      title={t('auth.accounts.new.title')}
      onClose={onClose}
    >
      {create.data ? (
        <TemporaryPassword
          given={create.data}
          title={t('auth.accounts.password.created', { username: create.data.account.username })}
          onDone={onClose}
        />
      ) : (
        <form onSubmit={submit} className="flex flex-1 flex-col gap-5" noValidate>
          <TextField
            label={t('auth.accounts.new.username')}
            hint={t('auth.accounts.new.usernameHint')}
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            maxLength={MAX_ACCOUNT_USERNAME_LENGTH}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={invalid || reasonOf(create.error) === 'username-taken' || undefined}
            required
          />
          <TextField
            label={t('auth.accounts.new.name')}
            hint={t('auth.accounts.new.nameHint')}
            value={name}
            onChange={(event) => setName(event.target.value)}
            maxLength={MAX_ACCOUNT_NAME_LENGTH}
            autoComplete="off"
          />
          <RolePicker legend={t('auth.accounts.new.role')} value={role} onChange={setRole} />
          {invalid ? (
            <FormError>{t('auth.accounts.new.usernameInvalid')}</FormError>
          ) : create.isError ? (
            <RequestProblem error={create.error} />
          ) : null}
          <DrawerFooter>
            <div className="flex flex-wrap justify-between gap-2">
              <Button onClick={onClose}>{t('auth.accounts.new.cancel')}</Button>
              <Button type="submit" variant="primary" icon={UserPlus} loading={flight.busy}>
                {t('auth.accounts.new.submit')}
              </Button>
            </div>
          </DrawerFooter>
        </form>
      )}
    </Drawer>
  );
}
