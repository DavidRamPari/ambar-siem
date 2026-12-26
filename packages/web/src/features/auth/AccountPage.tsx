/**
 * One's own account (S32): who one is here, the password, the second factor, the passkeys and
 * where it is open (S40), and the keys of one's programs (S41). It opens from the name at the foot
 * of the menu, for every role.
 */
import { MAX_PASSWORD_LENGTH, type SessionInfo } from '@centinela/shared';
import { ShieldCheck, ShieldOff } from 'lucide-react';
import { useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { PageHeader } from '../../components/ui/PageHeader';
import { Panel } from '../../components/ui/Panel';
import { PasswordField } from '../../components/ui/PasswordField';
import { useToasts } from '../../components/ui/toast-context';
import { useDocumentTitle } from '../../lib/document-title';
import { useSingleFlight } from '../../lib/single-flight';
import { useKeys, usePasskeys, useSecondFactor, useSession } from './hooks';
import { OwnKeys } from './Keys';
import { OwnProvider } from './OwnProvider';
import { OwnSessions } from './OwnSessions';
import { OwnPasskeys } from './Passkeys';
import { PasswordForm, RequestProblem } from './PasswordForm';
import { RecoveryCodes } from './RecoveryCodes';
import { CodeField, SecondFactorSetup } from './SecondFactorSetup';

export default function AccountPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('auth.account.title'));
  const session = useSession();
  const { push } = useToasts();
  if (!session.data) return null;
  return (
    <section>
      <PageHeader title={t('auth.account.title')} description={t('auth.account.description')} />
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-4">
          <Who session={session.data} />
          <SecondFactorPanel session={session.data} />
          <OwnPasskeys session={session.data} />
          <OwnProvider session={session.data} />
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <Panel title={t('auth.account.password.title')}>
            {session.data.origin === 'configuration' ? (
              <p className="text-fg">{t('auth.account.password.inConfiguration')}</p>
            ) : (
              <div className="flex flex-col gap-4">
                <AlsoEnds passkeys={t('auth.passkeys.passwordEnds')}>
                  {t('auth.keys.passwordEnds')}
                </AlsoEnds>
                <PasswordForm
                  session={session.data}
                  onDone={() => push({ title: t('auth.account.password.done') })}
                />
              </div>
            )}
          </Panel>
          <OwnSessions />
        </div>
      </div>
      <div className="mt-4">
        <OwnKeys session={session.data} />
      </div>
    </section>
  );
}

/** What is said before something that ends one's passkeys and one's keys, if there are any. */
function AlsoEnds({ passkeys, children }: { passkeys: string; children: ReactNode }) {
  const own = usePasskeys();
  const keys = useKeys('own');
  return (
    <>
      {own.data && own.data.items.length > 0 ? <p className="text-fg">{passkeys}</p> : null}
      {keys.data?.items.some((key) => key.ended === null) ? (
        <p className="text-fg">{children}</p>
      ) : null}
    </>
  );
}

function Who({ session }: { session: SessionInfo }) {
  const { t } = useTranslation();
  return (
    <Panel title={t('auth.account.who')}>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2">
        <Fact term={t('auth.accounts.new.username')}>
          <span className="font-mono break-all">{session.username}</span>
        </Fact>
        {session.name === '' ? null : <Fact term={t('auth.account.name')}>{session.name}</Fact>}
        <Fact term={t('auth.accounts.role')}>
          <span className="font-bold">{t(`auth.roles.${session.role}.name`)}</span>
        </Fact>
        <Fact term={t('auth.account.role')}>{t(`auth.account.can.${session.role}`)}</Fact>
      </dl>
      {session.origin === 'configuration' ? (
        <p className="mt-3 text-muted">{t('auth.account.fromConfiguration')}</p>
      ) : null}
    </Panel>
  );
}

function Fact({ term, children }: { term: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted">{term}</dt>
      <dd className="min-w-0 text-fg">{children}</dd>
    </>
  );
}

type Doing = 'nothing' | 'setup' | 'codes' | 'off';

function SecondFactorPanel({ session }: { session: SessionInfo }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const [doing, setDoing] = useState<Doing>('nothing');
  const { secondFactor } = session;
  const stop = () => setDoing('nothing');
  return (
    <Panel
      title={t('auth.account.secondFactor.title')}
      aside={
        <span className="inline-flex items-center gap-2 text-fg">
          <span
            aria-hidden="true"
            className={`size-[9px] shrink-0 rounded-full ${secondFactor ? 'bg-ok' : 'bg-line-strong'}`}
          />
          {t(`auth.account.secondFactor.state.${secondFactor ? 'on' : 'off'}`)}
        </span>
      }
    >
      {doing === 'setup' ? (
        <SecondFactorSetup
          session={session}
          onDone={() => {
            stop();
            push({ title: t('auth.account.secondFactor.turnedOn') });
          }}
        />
      ) : doing === 'codes' ? (
        <NewCodes session={session} onDone={stop} />
      ) : doing === 'off' ? (
        <TurnOff
          onCancel={stop}
          onDone={() => {
            stop();
            push({ title: t('auth.account.secondFactor.turnedOff') });
          }}
        />
      ) : secondFactor ? (
        <div className="flex flex-col gap-3">
          <p className="text-fg">
            {t('auth.account.secondFactor.on')}{' '}
            {t('auth.account.secondFactor.codesLeft', { count: session.recoveryCodes })}
          </p>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => setDoing('codes')}>
              {t('auth.account.secondFactor.newCodes')}
            </Button>
            <Button onClick={() => setDoing('setup')}>
              {t('auth.account.secondFactor.otherPhone')}
            </Button>
            {session.secondFactorRequired ? null : (
              <Button variant="quiet" onClick={() => setDoing('off')}>
                {t('auth.account.secondFactor.turnOff')}
              </Button>
            )}
          </div>
          {session.secondFactorRequired ? (
            <p className="text-small text-muted">{t('auth.account.secondFactor.required')}</p>
          ) : null}
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          <p className="text-fg">{t('auth.account.secondFactor.off')}</p>
          <AlsoEnds passkeys={t('auth.passkeys.secondFactorEnds')}>
            {t('auth.keys.secondFactorEnds')}
          </AlsoEnds>
          <Button
            variant="primary"
            icon={ShieldCheck}
            className="w-fit"
            onClick={() => setDoing('setup')}
          >
            {t('auth.account.secondFactor.turnOn')}
          </Button>
        </div>
      )}
    </Panel>
  );
}

/** Other recovery codes, with the password again and a code; those of before stop working. */
function NewCodes({ session, onDone }: { session: SessionInfo; onDone: () => void }) {
  const { t } = useTranslation();
  const { newCodes } = useSecondFactor();
  const flight = useSingleFlight();
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const ready = password !== '' && code.trim() !== '';
  if (newCodes.data) {
    return (
      <div className="flex flex-col gap-4">
        <RecoveryCodes codes={newCodes.data.codes} username={session.username} />
        <Button variant="primary" className="w-fit" onClick={onDone}>
          {t('auth.account.secondFactor.kept')}
        </Button>
      </div>
    );
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!ready) return;
    flight.run(() => newCodes.mutateAsync({ password, code }, { onError: () => setCode('') }));
  }
  return (
    <form onSubmit={submit} className="flex max-w-md flex-col gap-4" noValidate>
      <p className="text-fg">{t('auth.account.secondFactor.confirmBoth')}</p>
      <PasswordField
        label={t('auth.account.secondFactor.yourPassword')}
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        autoComplete="current-password"
        maxLength={MAX_PASSWORD_LENGTH}
        required
      />
      <CodeField
        label={t('auth.account.secondFactor.offCode')}
        value={code}
        onChange={setCode}
        recovery
      />
      {newCodes.isError ? <RequestProblem error={newCodes.error} /> : null}
      <div className="flex gap-2">
        <Button type="submit" variant="primary" loading={flight.busy} disabled={!ready}>
          {t('auth.account.secondFactor.newCodes')}
        </Button>
        <Button variant="quiet" onClick={onDone}>
          {t('auth.accounts.new.cancel')}
        </Button>
      </div>
    </form>
  );
}

function TurnOff({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const { t } = useTranslation();
  const { turnOff } = useSecondFactor();
  const flight = useSingleFlight();
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  function submit(event: FormEvent) {
    event.preventDefault();
    if (password === '' || code.trim() === '') return;
    flight.run(() => turnOff.mutateAsync({ password, code }, { onSuccess: onDone }));
  }
  return (
    <form onSubmit={submit} className="flex max-w-md flex-col gap-4" noValidate>
      <p className="text-fg">{t('auth.account.secondFactor.offHint')}</p>
      <PasswordField
        label={t('auth.account.secondFactor.yourPassword')}
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        autoComplete="current-password"
        maxLength={MAX_PASSWORD_LENGTH}
        required
      />
      <CodeField
        label={t('auth.account.secondFactor.offCode')}
        value={code}
        onChange={setCode}
        recovery
      />
      {turnOff.isError ? <RequestProblem error={turnOff.error} /> : null}
      <div className="flex gap-2">
        <Button
          type="submit"
          variant="danger"
          icon={ShieldOff}
          loading={flight.busy}
          disabled={password === '' || code.trim() === ''}
        >
          {t('auth.account.secondFactor.turnOff')}
        </Button>
        <Button variant="quiet" onClick={onCancel}>
          {t('auth.accounts.new.cancel')}
        </Button>
      </div>
    </form>
  );
}
