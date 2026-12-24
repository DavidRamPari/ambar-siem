/** A temporary password, the only time that it is shown, and how to give it (S32). */
import type { AccountWithPassword } from '@centinela/shared';
import { KeyRound } from 'lucide-react';
import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyTextButton } from '../../components/ui/CopyButton';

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
  const box = useRef<HTMLDivElement>(null);
  // What was in its place is gone: the focus comes to the password.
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
        {title}
      </p>
      <p className="text-fg">{t('auth.accounts.password.give', { username: account.username })}</p>
      <CodeBlock
        text={temporaryPassword}
        label={t('auth.accounts.password.label')}
        className="bg-code!"
      />
      <div className="flex gap-2">
        <CopyTextButton
          size="sm"
          variant="primary"
          value={temporaryPassword}
          label={t('auth.accounts.password.copy')}
        />
        <Button size="sm" variant="quiet" onClick={onDone}>
          {t('auth.accounts.password.done')}
        </Button>
      </div>
    </div>
  );
}
