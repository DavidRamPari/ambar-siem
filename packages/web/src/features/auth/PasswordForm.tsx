/**
 * Another password for one's own account, also the first one of one's own (S32). What is wrong
 * with it is said by the server, but for what can be seen here: that a field is empty, or that
 * the two are not the same.
 */
import { MAX_PASSWORD_LENGTH, PASSWORD_PROBLEMS, type SessionInfo } from '@centinela/shared';
import { KeyRound } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { PasswordField } from '../../components/ui/PasswordField';
import { ErrorState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from './FormError';
import { useChangePassword } from './hooks';
import { confirmProblem, reasonOf } from './reasons';

type Problem = 'missing' | 'different' | (typeof PASSWORD_PROBLEMS)[number];

export function PasswordForm({
  session,
  onDone,
}: {
  session: SessionInfo;
  onDone: (session: SessionInfo) => void;
}) {
  const { t } = useTranslation();
  const change = useChangePassword();
  const flight = useSingleFlight();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [seen, setSeen] = useState<'missing' | 'different' | null>(null);

  function submit(event: FormEvent) {
    event.preventDefault();
    const problem =
      current === '' || next === '' || again === ''
        ? 'missing'
        : next !== again
          ? 'different'
          : null;
    setSeen(problem);
    if (problem !== null) return;
    flight.run(() =>
      change.mutateAsync(
        { current, password: next },
        {
          onSuccess: (session) => {
            setCurrent('');
            setNext('');
            setAgain('');
            onDone(session);
          },
        },
      ),
    );
  }

  const refused = PASSWORD_PROBLEMS.find((problem) => problem === reasonOf(change.error));
  const problem: Problem | undefined = seen ?? refused;
  const onNext = problem !== undefined && problem !== 'missing';
  return (
    <form onSubmit={submit} className="flex max-w-md flex-col gap-4" noValidate>
      {/* For password managers: which account the new password is of. */}
      <input
        type="text"
        name="username"
        autoComplete="username"
        value={session.username}
        readOnly
        hidden
      />
      <PasswordField
        label={
          session.pending === 'password'
            ? t('auth.account.password.temporary')
            : t('auth.account.password.current')
        }
        value={current}
        onChange={(event) => setCurrent(event.target.value)}
        autoComplete="current-password"
        maxLength={MAX_PASSWORD_LENGTH}
        aria-invalid={(seen === 'missing' && current === '') || undefined}
        required
      />
      <PasswordField
        label={t('auth.account.password.next')}
        hint={t('auth.account.password.nextHint')}
        value={next}
        onChange={(event) => setNext(event.target.value)}
        autoComplete="new-password"
        maxLength={MAX_PASSWORD_LENGTH}
        aria-invalid={onNext || (seen === 'missing' && next === '') || undefined}
        required
      />
      <PasswordField
        label={t('auth.account.password.again')}
        value={again}
        onChange={(event) => setAgain(event.target.value)}
        autoComplete="new-password"
        maxLength={MAX_PASSWORD_LENGTH}
        aria-invalid={seen === 'different' || (seen === 'missing' && again === '') || undefined}
        required
      />
      {problem !== undefined ? (
        <FormError>{t(`auth.account.password.problems.${problem}`)}</FormError>
      ) : change.isError ? (
        <RequestProblem error={change.error} />
      ) : null}
      <Button
        type="submit"
        variant="primary"
        icon={KeyRound}
        loading={flight.busy}
        className="w-fit"
      >
        {t('auth.account.password.submit')}
      </Button>
    </form>
  );
}

/** A wrong password or code in words; any other error as everywhere else. */
export function RequestProblem({ error }: { error: unknown }) {
  const { t } = useTranslation();
  const text = confirmProblem(t, error);
  return text === undefined ? <ErrorState error={error} /> : <FormError>{text}</FormError>;
}
