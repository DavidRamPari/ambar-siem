/**
 * Sign-in page (outside the dashboard layout), option C of direction D (S50-05): the logo
 * centred and larger above the form, the form in a raised panel, Show password on the field.
 * An account with a second factor writes its code in a second step (S32). With a passkey nothing
 * is written, and with the provider of the organization the browser goes there and comes back,
 * with the reason in `?problem=` when it did not help (S40). After signing in the analyst returns to the page they asked for
 * (`?next=`, restricted to dashboard paths).
 */
import {
  MAX_PASSWORD_LENGTH,
  MAX_USERNAME_LENGTH,
  providerProblemSchema,
  type SignInReason,
} from '@centinela/shared';
import { ExternalLink, FingerprintPattern, LogIn } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Navigate, useNavigate, useSearchParams } from 'react-router';
import { ApiError } from '../../api/client';
import { Button, ButtonAway } from '../../components/ui/Button';
import { TextField } from '../../components/ui/Fields';
import { PasswordField } from '../../components/ui/PasswordField';
import { ErrorState, LoadingState } from '../../components/ui/States';
import { IS_DEMO } from '../../demo/is-demo';
import { useDocumentTitle } from '../../lib/document-title';
import { databaseIsAway } from '../../lib/error-text';
import { PasskeyError, whyNoPasskeys } from '../../lib/passkeys';
import { useSingleFlight } from '../../lib/single-flight';
import { providerPath } from './api';
import { FormError } from './FormError';
import { useLogin, useLoginCode, usePasskeyLogin, useSession, useSetupState } from './hooks';
import { loginPath, safeNextPath } from './next-path';
import { minutesOf, reasonOf } from './reasons';
import { CodeField } from './SecondFactorSetup';
import { SignInFrame } from './SignInFrame';

const PASSKEY_REASONS = [
  'passkey-unknown',
  'passkey-late',
  'passkey-wrong',
  'passkey-copied',
] as const satisfies readonly SignInReason[];

/** What waits for its code: a user name with its password, or whoever the provider said (S40). */
type Entered = { username: string; password: string } | 'provider';

export default function LoginPage() {
  const { t } = useTranslation();
  const [params] = useSearchParams();
  const next = safeNextPath(params.get('next'));
  const session = useSession();
  const setup = useSetupState();
  const navigate = useNavigate();
  // The password waits here for its code, and nowhere else: the server remembers nothing of
  // an account until everything was right.
  const [entered, setEntered] = useState<Entered | null>(
    params.get('step') === 'code' ? 'provider' : null,
  );
  const [recovery, setRecovery] = useState(false);
  const title = entered === null ? t('auth.login.title') : t('auth.login.code.title');
  useDocumentTitle(title);

  if (session.data) return <Navigate to={next} replace />;
  if (setup.data?.needed) return <Navigate to="/setup" replace />;

  const onSignedIn = () => void navigate(next, { replace: true });
  return (
    <SignInFrame
      title={title}
      hint={
        entered === null
          ? t(IS_DEMO ? 'demo.signIn' : 'auth.login.hint')
          : recovery
            ? t('auth.login.code.recoveryHint')
            : t('auth.login.code.hint')
      }
      pitch={t('auth.login.pitch')}
    >
      {session.isPending ? (
        <LoadingState />
      ) : entered === null ? (
        <>
          <PasswordStep onSignedIn={onSignedIn} onCodeNeeded={setEntered} />
          <OtherWays
            passkeys={setup.data?.passkeys === true && whyNoPasskeys() === null}
            provider={setup.data?.provider ?? null}
            next={next}
            onSignedIn={onSignedIn}
          />
        </>
      ) : (
        <CodeStep
          entered={entered}
          recovery={recovery}
          onRecovery={setRecovery}
          onSignedIn={onSignedIn}
          onBack={() => {
            setEntered(null);
            setRecovery(false);
            if (params.has('step')) void navigate(loginPath(next), { replace: true });
          }}
        />
      )}
    </SignInFrame>
  );
}

function PasswordStep({
  onSignedIn,
  onCodeNeeded,
}: {
  onSignedIn: () => void;
  onCodeNeeded: (entered: { username: string; password: string }) => void;
}) {
  const { t } = useTranslation();
  const login = useLogin();
  const flight = useSingleFlight();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [missing, setMissing] = useState(false);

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
        {
          onSuccess: onSignedIn,
          onError: (error) => {
            if (reasonOf(error) === 'code-needed') onCodeNeeded({ username, password });
          },
        },
      ),
    );
  }

  return (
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
        <FormError>{t('auth.login.missing')}</FormError>
      ) : login.isError && reasonOf(login.error) !== 'code-needed' ? (
        <LoginError error={login.error} />
      ) : null}
    </form>
  );
}

/** Without the password of here, for an installation where somebody can. */
function OtherWays({
  passkeys,
  provider,
  next,
  onSignedIn,
}: {
  passkeys: boolean;
  /** The name of the one of the organization. */
  provider: string | null;
  next: string;
  onSignedIn: () => void;
}) {
  const { t } = useTranslation();
  const [params] = useSearchParams();
  const { data: problem } = providerProblemSchema.safeParse(params.get('problem'));
  if (!passkeys && provider === null) return null;
  return (
    <div className="mt-4 flex flex-col gap-3 border-t border-line pt-5">
      {passkeys ? <WithPasskey onSignedIn={onSignedIn} /> : null}
      {provider === null ? null : (
        <>
          <ButtonAway href={providerPath(next)} icon={ExternalLink} className="h-11 w-full">
            {t('auth.login.provider.submit', { name: provider })}
          </ButtonAway>
          {problem === undefined ? null : (
            <FormError>{t(`auth.login.provider.${problem}`, { name: provider })}</FormError>
          )}
        </>
      )}
    </div>
  );
}

/** For whoever has a passkey here: the browser asks which one, and for the finger or the PIN. */
function WithPasskey({ onSignedIn }: { onSignedIn: () => void }) {
  const { t } = useTranslation();
  const login = usePasskeyLogin();
  const flight = useSingleFlight();
  const { error } = login;
  const reason = PASSKEY_REASONS.find((known) => known === reasonOf(error));
  return (
    <>
      <Button
        icon={FingerprintPattern}
        className="h-11 w-full"
        loading={flight.busy}
        onClick={() => flight.run(() => login.mutateAsync(undefined, { onSuccess: onSignedIn }))}
      >
        {t('auth.login.passkey.submit')}
      </Button>
      {error instanceof PasskeyError ? (
        <FormError>
          {t(`auth.login.passkey.${error.problem === 'cancelled' ? 'cancelled' : 'unusable'}`)}
        </FormError>
      ) : reason !== undefined ? (
        <FormError>{t(`auth.login.passkey.${reason}`)}</FormError>
      ) : error !== null ? (
        <LoginError error={error} />
      ) : null}
    </>
  );
}

/** The second step: the six digits of the app or, without the phone, a recovery code. */
function CodeStep({
  entered,
  recovery,
  onRecovery,
  onSignedIn,
  onBack,
}: {
  entered: Entered;
  recovery: boolean;
  onRecovery: (recovery: boolean) => void;
  onSignedIn: () => void;
  onBack: () => void;
}) {
  const { t } = useTranslation();
  const login = useLoginCode(entered);
  const flight = useSingleFlight();
  const form = useRef<HTMLFormElement>(null);
  const [code, setCode] = useState('');
  const [missing, setMissing] = useState(false);

  // The field of the step, or the other kind of code: that is where one writes next.
  useEffect(() => form.current?.querySelector('input')?.focus(), [recovery]);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (code.trim() === '') {
      setMissing(true);
      return;
    }
    setMissing(false);
    flight.run(() =>
      login.mutateAsync(code, { onSuccess: onSignedIn, onError: () => setCode('') }),
    );
  }

  const reason = reasonOf(login.error);
  const problem = missing
    ? t('auth.login.code.missing')
    : reason === 'code-wrong'
      ? recovery
        ? t('auth.login.code.wrongRecovery')
        : t('auth.login.code.wrong')
      : reason === 'code-locked'
        ? t('auth.login.code.locked', { minutes: minutesOf(login.error) })
        : reason === 'code-unreadable'
          ? t('auth.login.code.unreadable')
          : reason === 'provider-late'
            ? t('auth.login.code.late')
            : undefined;
  return (
    <form ref={form} onSubmit={submit} className="flex flex-col gap-4" noValidate>
      <CodeField
        label={recovery ? t('auth.login.code.recoveryLabel') : t('auth.login.code.label')}
        value={code}
        onChange={setCode}
        invalid={problem !== undefined}
        recovery={recovery}
      />
      <Button
        type="submit"
        variant="primary"
        icon={LogIn}
        className="mt-1 h-11 w-full font-bold"
        loading={flight.busy}
      >
        {flight.busy ? t('auth.login.signingIn') : t('auth.login.code.submit')}
      </Button>
      {problem !== undefined ? (
        <FormError>{problem}</FormError>
      ) : login.isError ? (
        <LoginError error={login.error} />
      ) : null}
      <div className="-mx-2.5 flex flex-wrap justify-between gap-x-2">
        <Button
          variant="quiet"
          size="sm"
          onClick={() => {
            onRecovery(!recovery);
            setCode('');
            setMissing(false);
            login.reset();
          }}
        >
          {recovery ? t('auth.login.code.withPhone') : t('auth.login.code.noPhone')}
        </Button>
        <Button variant="quiet" size="sm" onClick={onBack}>
          {t('auth.login.code.back')}
        </Button>
      </div>
    </form>
  );
}

function LoginError({ error }: { error: unknown }) {
  const { t } = useTranslation();
  if (
    !(error instanceof ApiError) ||
    ![401, 429, 503].includes(error.status) ||
    databaseIsAway(error)
  ) {
    return <ErrorState error={error} />;
  }
  if (reasonOf(error) === 'temporary-expired') {
    return <FormError>{t('auth.login.temporaryExpired')}</FormError>;
  }
  return (
    <FormError>
      {error.status === 401
        ? t('auth.login.invalid')
        : error.status === 503
          ? t('auth.login.busy')
          : t('auth.login.locked', { minutes: minutesOf(error) })}
    </FormError>
  );
}
