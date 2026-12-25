/**
 * The first account of an installation (S43), outside the dashboard: the installer gives the
 * link, with its code after the `#`, which the browser sends to nobody. Once there is an
 * administrator this page is the sign-in page.
 */
import {
  MAX_ACCOUNT_NAME_LENGTH,
  MAX_ACCOUNT_USERNAME_LENGTH,
  MAX_PASSWORD_LENGTH,
  PASSWORD_PROBLEMS,
  accountUsernameSchema,
} from '@centinela/shared';
import { UserPlus } from 'lucide-react';
import { useEffect, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Navigate, useLocation, useNavigate } from 'react-router';
import { Button } from '../../components/ui/Button';
import { TextField } from '../../components/ui/Fields';
import { PasswordField } from '../../components/ui/PasswordField';
import { ErrorState, LoadingState } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from './FormError';
import { useSession, useSetUp, useSetupState } from './hooks';
import { RequestProblem } from './PasswordForm';
import { reasonOf } from './reasons';
import { SignInFrame } from './SignInFrame';

export default function SetupPage() {
  const { t } = useTranslation();
  const { hash } = useLocation();
  const navigate = useNavigate();
  const session = useSession();
  const setup = useSetupState();
  const [linked] = useState(() => new URLSearchParams(hash.slice(1)).get('code') ?? '');
  useDocumentTitle(t('auth.setup.title'));
  const elsewhere = session.data ? '/' : setup.data?.needed === false ? '/login' : null;
  // Read once, the code leaves the address bar and the history.
  useEffect(() => {
    if (hash !== '' && elsewhere === null) void navigate('/setup', { replace: true });
  }, [hash, elsewhere, navigate]);

  if (elsewhere !== null) return <Navigate to={elsewhere} replace />;
  return (
    <SignInFrame title={t('auth.setup.title')} hint={t('auth.setup.hint')}>
      {setup.isError ? (
        <ErrorState error={setup.error} onRetry={() => void setup.refetch()} />
      ) : setup.isPending ? (
        <LoadingState />
      ) : (
        <SetupForm linked={linked} />
      )}
    </SignInFrame>
  );
}

type Seen = 'missing' | 'username' | 'different';

function SetupForm({ linked }: { linked: string }) {
  const { t } = useTranslation();
  const setUp = useSetUp();
  const flight = useSingleFlight();
  const [code, setCode] = useState(linked);
  const [username, setUsername] = useState('');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [again, setAgain] = useState('');
  const [seen, setSeen] = useState<Seen | null>(null);

  function submit(event: FormEvent) {
    event.preventDefault();
    const problem =
      username === '' || password === '' || again === '' || code === ''
        ? 'missing'
        : !accountUsernameSchema.safeParse(username).success
          ? 'username'
          : password !== again
            ? 'different'
            : null;
    setSeen(problem);
    if (problem === null) {
      flight.run(() => setUp.mutateAsync({ code, username, name, password }));
    }
  }

  const reason = seen === null ? reasonOf(setUp.error) : undefined;
  const refused = PASSWORD_PROBLEMS.find((problem) => problem === reason);
  const wrongCode = reason === 'setup-code';
  const empty = (value: string) => seen === 'missing' && value === '';
  return (
    <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
      {/* The one of the link is not shown, unless it is not the right one. */}
      {linked !== '' && !wrongCode ? null : (
        <TextField
          label={t('auth.setup.code')}
          hint={t('auth.setup.codeHint')}
          value={code}
          onChange={(event) => setCode(event.target.value)}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          aria-invalid={wrongCode || empty(code) || undefined}
          required
        />
      )}
      <TextField
        name="username"
        label={t('auth.login.username')}
        hint={t('auth.setup.usernameHint')}
        value={username}
        onChange={(event) => setUsername(event.target.value)}
        maxLength={MAX_ACCOUNT_USERNAME_LENGTH}
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        aria-invalid={
          seen === 'username' || reason === 'username-taken' || empty(username) || undefined
        }
        required
      />
      <TextField
        name="name"
        label={t('auth.setup.name')}
        hint={t('auth.setup.nameHint')}
        value={name}
        onChange={(event) => setName(event.target.value)}
        maxLength={MAX_ACCOUNT_NAME_LENGTH}
        autoComplete="name"
      />
      <PasswordField
        label={t('auth.login.password')}
        hint={t('auth.account.password.nextHint')}
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        autoComplete="new-password"
        maxLength={MAX_PASSWORD_LENGTH}
        aria-invalid={refused !== undefined || empty(password) || undefined}
        required
      />
      <PasswordField
        label={t('auth.setup.again')}
        value={again}
        onChange={(event) => setAgain(event.target.value)}
        autoComplete="new-password"
        maxLength={MAX_PASSWORD_LENGTH}
        aria-invalid={seen === 'different' || empty(again) || undefined}
        required
      />
      {seen === 'username' ? (
        <FormError>{t('auth.accounts.new.usernameInvalid')}</FormError>
      ) : seen !== null ? (
        <FormError>{t(`auth.setup.problems.${seen}`)}</FormError>
      ) : refused !== undefined ? (
        <FormError>{t(`auth.setup.problems.${refused}`)}</FormError>
      ) : wrongCode ? (
        <FormError>{t('auth.setup.wrongCode')}</FormError>
      ) : setUp.isError ? (
        <RequestProblem error={setUp.error} />
      ) : null}
      <Button type="submit" variant="primary" icon={UserPlus} loading={flight.busy}>
        {flight.busy ? t('auth.setup.creating') : t('auth.setup.submit')}
      </Button>
    </form>
  );
}
