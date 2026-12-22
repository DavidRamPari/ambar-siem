/**
 * Sign-in page (outside the dashboard layout), option C of direction D (S50-05): the logo
 * centred and larger above the form, the form in a raised panel, Show password on the field. After signing in the analyst returns to the
 * page they asked for (`?next=`, restricted to dashboard paths).
 */
import { MAX_PASSWORD_LENGTH, MAX_USERNAME_LENGTH } from '@centinela/shared';
import { CircleAlert, LogIn } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Navigate, useNavigate, useSearchParams } from 'react-router';
import { ApiError } from '../../api/client';
import { Lockup } from '../../components/brand/Wordmark';
import { Button } from '../../components/ui/Button';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { TextField } from '../../components/ui/Fields';
import { PasswordField } from '../../components/ui/PasswordField';
import { LanguageToggle } from '../../components/ui/LanguageToggle';
import { ErrorState, LoadingState } from '../../components/ui/States';
import { ThemeToggle } from '../../components/ui/ThemeToggle';
import { useLogin, useSession } from './hooks';
import { useSingleFlight } from '../../lib/single-flight';
import { safeNextPath } from './next-path';
import { useDocumentTitle } from '../../lib/document-title';
import { SOURCE_URL } from '../../lib/links';

export default function LoginPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('auth.login.title'));
  const [params] = useSearchParams();
  const next = safeNextPath(params.get('next'));
  const session = useSession();
  const login = useLogin();
  const flight = useSingleFlight();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [missing, setMissing] = useState(false);

  if (session.data) return <Navigate to={next} replace />;

  function submit(event: FormEvent) {
    event.preventDefault();
    if (username === '' || password === '') {
      setMissing(true);
      return;
    }
    setMissing(false);
    flight.run(() =>
      login.mutateAsync(
        { username, password },
        { onSuccess: () => void navigate(next, { replace: true }) },
      ),
    );
  }

  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex flex-wrap justify-end gap-3 px-4 py-4 md:px-8">
        <LanguageToggle showLabel={false} compact />
        <ThemeToggle showLabel={false} compact />
      </header>
      <main id="main" className="flex flex-1 justify-center px-4 pt-[3vh] pb-16">
        <div className="flex w-full max-w-[420px] flex-col gap-7">
          <div className="flex flex-col items-center gap-4 text-center">
            <Lockup size="xl" />
            <p className="max-w-[28rem] text-lead text-muted">{t('auth.login.pitch')}</p>
          </div>
          <section
            aria-labelledby="sign-in-title"
            className="rounded-frame border border-frame bg-raised px-5 py-6 sm:px-[30px] sm:py-7"
          >
            <h1 id="sign-in-title" className="text-title font-bold text-fg">
              {t('auth.login.title')}
            </h1>
            <p className="mt-1 mb-6 text-muted">{t('auth.login.hint')}</p>
            {session.isPending ? (
              <LoadingState />
            ) : (
              <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
                <TextField
                  id="username"
                  name="username"
                  label={t('auth.login.username')}
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  maxLength={MAX_USERNAME_LENGTH}
                  aria-invalid={(missing && username === '') || undefined}
                  required
                />
                <PasswordField
                  id="password"
                  name="password"
                  label={t('auth.login.password')}
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  autoComplete="current-password"
                  maxLength={MAX_PASSWORD_LENGTH}
                  aria-invalid={(missing && password === '') || undefined}
                  required
                />
                <Button
                  type="submit"
                  variant="primary"
                  icon={LogIn}
                  className="mt-1 h-11 w-full font-bold"
                  loading={flight.busy}
                >
                  {flight.busy ? t('auth.login.signingIn') : t('auth.login.submit')}
                </Button>
                {missing ? (
                  <p role="alert" className="flex items-start gap-2 font-semibold text-danger">
                    <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
                    {t('auth.login.missing')}
                  </p>
                ) : login.isError ? (
                  <LoginError error={login.error} />
                ) : null}
              </form>
            )}
          </section>
          {/* AGPL-3.0 section 13: whoever runs a modified version offers its users the source;
              this link is where a fork points to its own (docs/decisions/S49.md). */}
          <p className="text-small text-muted">
            {t('auth.login.footer')}{' '}
            <ExternalLink href={SOURCE_URL}>{t('auth.login.source')}</ExternalLink>
          </p>
        </div>
      </main>
    </div>
  );
}

function LoginError({ error }: { error: unknown }) {
  const { t } = useTranslation();
  if (!(error instanceof ApiError) || ![401, 429, 503].includes(error.status)) {
    return <ErrorState error={error} />;
  }
  const message =
    error.status === 401
      ? t('auth.login.invalid')
      : error.status === 503
        ? t('auth.login.busy')
        : t('auth.login.locked', { minutes: Math.ceil((error.retryAfterSeconds ?? 60) / 60) });
  return (
    <p role="alert" className="flex items-start gap-2 font-semibold text-danger">
      <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
      {message}
    </p>
  );
}
