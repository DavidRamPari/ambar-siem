/**
 * One's own account and the provider of the organization, such as Google or Microsoft (S40): with
 * which account there it opens. It is only here where the configuration has one.
 */
import { MAX_PASSWORD_LENGTH, providerProblemSchema, type SessionInfo } from '@centinela/shared';
import { ExternalLink } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router';
import { Button } from '../../components/ui/Button';
import { Panel } from '../../components/ui/Panel';
import { PasswordField } from '../../components/ui/PasswordField';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from './FormError';
import { useLinkProvider, useOwnProvider, useUnlinkProvider } from './hooks';
import { RequestProblem } from './PasswordForm';
import { CodeField } from './SecondFactorSetup';
import { useFailure } from './use-failure';

export function OwnProvider({ session }: { session: SessionInfo }) {
  const { t } = useTranslation();
  const format = useFormat();
  const [params] = useSearchParams();
  const own = useOwnProvider();
  const unlink = useUnlinkProvider();
  const failed = useFailure();
  const flight = useSingleFlight();
  const [doing, setDoing] = useState<'nothing' | 'connecting' | 'ending'>('nothing');
  const provider = own.data?.provider;
  if (!provider) return null;
  const { name, linked } = provider;
  const { data: problem } = providerProblemSchema.safeParse(params.get('problem'));
  return (
    <Panel title={t('auth.provider.title', { name })}>
      <div className="flex flex-col gap-4">
        {linked === null ? (
          <p className="-mt-1 text-fg">{t('auth.provider.description', { name })}</p>
        ) : (
          <p className="-mt-1 text-fg">
            {t('auth.provider.linked', { who: linked.shownAs })}{' '}
            <span className="text-muted">
              {t('auth.provider.since', { date: format.date(linked.since) })}{' '}
              {linked.lastUsedAt === null
                ? null
                : t('auth.passkeys.used', { when: format.relative(linked.lastUsedAt) })}
            </span>
          </p>
        )}
        {problem === undefined ? null : (
          <FormError>{t(`auth.login.provider.${problem}`, { name })}</FormError>
        )}
        {doing === 'connecting' ? (
          <Connect session={session} name={name} onCancel={() => setDoing('nothing')} />
        ) : (
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => setDoing('connecting')}>
              {linked === null ? t('auth.provider.connect') : t('auth.provider.another')}
            </Button>
            {linked === null ? null : doing === 'ending' ? (
              <>
                <Button
                  variant="danger"
                  loading={flight.busy}
                  onClick={() =>
                    flight.run(() =>
                      unlink.mutateAsync(undefined, {
                        onError: failed,
                        onSettled: () => setDoing('nothing'),
                      }),
                    )
                  }
                >
                  {t('auth.provider.confirmEnd')}
                </Button>
                <Button variant="quiet" disabled={flight.busy} onClick={() => setDoing('nothing')}>
                  {t('auth.accounts.new.cancel')}
                </Button>
              </>
            ) : (
              <Button variant="quiet" onClick={() => setDoing('ending')}>
                {t('auth.provider.end')}
              </Button>
            )}
          </div>
        )}
      </div>
    </Panel>
  );
}

/** The password again, and then the browser leaves for the provider. */
function Connect({
  session,
  name,
  onCancel,
}: {
  session: SessionInfo;
  name: string;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const link = useLinkProvider();
  const flight = useSingleFlight();
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const ready = password !== '' && (!session.secondFactor || code.trim() !== '');
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!ready) return;
    const body = { password, ...(session.secondFactor ? { code } : {}) };
    flight.run(() => link.mutateAsync(body, { onError: () => setCode('') }));
  }
  return (
    <form onSubmit={submit} className="flex max-w-md flex-col gap-4" noValidate>
      <PasswordField
        label={t('auth.account.secondFactor.yourPassword')}
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        autoComplete="current-password"
        maxLength={MAX_PASSWORD_LENGTH}
        required
      />
      {session.secondFactor ? (
        <CodeField
          label={t('auth.account.secondFactor.offCode')}
          value={code}
          onChange={setCode}
          recovery
        />
      ) : null}
      {link.isError ? <RequestProblem error={link.error} /> : null}
      <div className="flex gap-2">
        <Button
          type="submit"
          variant="primary"
          icon={ExternalLink}
          loading={flight.busy}
          disabled={!ready}
        >
          {t('auth.provider.go', { name })}
        </Button>
        <Button variant="quiet" disabled={flight.busy} onClick={onCancel}>
          {t('auth.accounts.new.cancel')}
        </Button>
      </div>
    </form>
  );
}
