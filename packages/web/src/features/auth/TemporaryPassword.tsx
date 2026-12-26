/** A temporary password, the only time that it is shown, and how to give it (S32). */
import type { AccountWithPassword } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { ShownOnce } from '../../components/ui/ShownOnce';

export function TemporaryPassword({
  given: { account, temporaryPassword },
  title,
  onDone,
}: {
  given: AccountWithPassword;
  title: string;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  return (
    <ShownOnce
      title={title}
      explain={t('auth.accounts.password.give', { username: account.username })}
      value={temporaryPassword}
      label={t('auth.accounts.password.label')}
      copy={t('auth.accounts.password.copy')}
      done={t('auth.accounts.password.done')}
      onDone={onDone}
    />
  );
}
