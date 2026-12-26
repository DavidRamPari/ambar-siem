/**
 * Turning on the second factor, or moving it to another phone, in three steps (S32): the
 * password again, the picture for the app with its first code, and the recovery codes. Until
 * the server takes the first code nothing has changed. Moving it asks for a code of the one that
 * there is too, with the password: of the app, or one of recovery.
 */
import { MAX_PASSWORD_LENGTH, type SecondFactorDraft, type SessionInfo } from '@centinela/shared';
import { ArrowRight, Check, ShieldCheck } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CopyButton } from '../../components/ui/CopyButton';
import { TextField } from '../../components/ui/Fields';
import { PasswordField } from '../../components/ui/PasswordField';
import { useSingleFlight } from '../../lib/single-flight';
import { useSecondFactor } from './hooks';
import { RequestProblem } from './PasswordForm';
import { QrPicture } from './QrPicture';
import { RecoveryCodes } from './RecoveryCodes';

type Step = { at: 1 } | { at: 2; draft: SecondFactorDraft } | { at: 3; codes: string[] };

export function SecondFactorSetup({
  session,
  onDone,
}: {
  session: SessionInfo;
  onDone: () => void;
}) {
  const [step, setStep] = useState<Step>({ at: 1 });
  const secondFactor = useSecondFactor();

  if (step.at === 1) {
    return (
      <Confirm
        replaces={session.secondFactor}
        onDraft={(draft) => setStep({ at: 2, draft })}
        secondFactor={secondFactor}
      />
    );
  }
  if (step.at === 2) {
    return (
      <Scan
        draft={step.draft}
        secondFactor={secondFactor}
        onCodes={(codes) => setStep({ at: 3, codes })}
      />
    );
  }
  return <Keep codes={step.codes} username={session.username} onKept={onDone} />;
}

type SecondFactorActions = ReturnType<typeof useSecondFactor>;

/** The number and the title of a step, where the focus goes when it opens. */
function StepTitle({ step, children }: { step: number; children: ReactNode }) {
  const { t } = useTranslation();
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (step > 1) title.current?.focus();
  }, [step]);
  return (
    <div>
      <p className="text-small text-muted">{t('auth.account.secondFactor.step', { step })}</p>
      <h3 ref={title} tabIndex={-1} className="text-lead font-bold text-fg outline-none">
        {children}
      </h3>
    </div>
  );
}

function Confirm({
  replaces,
  secondFactor,
  onDraft,
}: {
  /** There is a second factor already: another phone asks for a code of the one that there is. */
  replaces: boolean;
  secondFactor: SecondFactorActions;
  onDraft: (draft: SecondFactorDraft) => void;
}) {
  const { t } = useTranslation();
  const flight = useSingleFlight();
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const ready = password !== '' && (!replaces || code.trim() !== '');
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!ready) return;
    flight.run(() =>
      secondFactor.draft.mutateAsync(
        { password, ...(replaces ? { code } : {}) },
        { onSuccess: onDraft, onError: () => setCode('') },
      ),
    );
  }
  return (
    <form onSubmit={submit} className="flex max-w-md flex-col gap-4" noValidate>
      <StepTitle step={1}>
        {t(`auth.account.secondFactor.${replaces ? 'confirmBoth' : 'confirm'}`)}
      </StepTitle>
      <PasswordField
        label={t('auth.account.secondFactor.yourPassword')}
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        autoComplete="current-password"
        maxLength={MAX_PASSWORD_LENGTH}
        required
      />
      {replaces ? (
        <CodeField
          label={t('auth.account.secondFactor.offCode')}
          value={code}
          onChange={setCode}
          recovery
        />
      ) : null}
      {secondFactor.draft.isError ? <RequestProblem error={secondFactor.draft.error} /> : null}
      <Button
        type="submit"
        variant="primary"
        icon={ArrowRight}
        loading={flight.busy}
        disabled={!ready}
        className="w-fit"
      >
        {t('auth.account.secondFactor.next')}
      </Button>
    </form>
  );
}

function Scan({
  draft,
  secondFactor,
  onCodes,
}: {
  draft: SecondFactorDraft;
  secondFactor: SecondFactorActions;
  onCodes: (codes: string[]) => void;
}) {
  const { t } = useTranslation();
  const flight = useSingleFlight();
  const [code, setCode] = useState('');
  function submit(event: FormEvent) {
    event.preventDefault();
    if (code.trim() === '') return;
    flight.run(() =>
      secondFactor.turnOn.mutateAsync(
        { draft: draft.draft, code },
        { onSuccess: ({ codes }) => onCodes(codes) },
      ),
    );
  }
  return (
    <form onSubmit={submit} className="flex max-w-md flex-col gap-4" noValidate>
      <StepTitle step={2}>{t('auth.account.secondFactor.scan')}</StepTitle>
      <p className="text-fg">{t('auth.account.secondFactor.scanHint')}</p>
      <QrPicture text={draft.uri} label={t('auth.account.secondFactor.picture')} />
      <div>
        <p className="text-small text-muted">{t('auth.account.secondFactor.manual')}</p>
        <p className="mt-0.5 flex items-center gap-1.5">
          <code className="font-mono text-small break-words text-fg">{draft.secret}</code>
          <CopyButton
            value={draft.secret.replaceAll(' ', '')}
            label={t('auth.account.secondFactor.copyKey')}
          />
        </p>
      </div>
      <CodeField
        label={t('auth.account.secondFactor.code')}
        value={code}
        onChange={setCode}
        invalid={secondFactor.turnOn.isError}
      />
      {secondFactor.turnOn.isError ? <RequestProblem error={secondFactor.turnOn.error} /> : null}
      <Button
        type="submit"
        variant="primary"
        icon={ShieldCheck}
        loading={flight.busy}
        disabled={code.trim() === ''}
        className="w-fit"
      >
        {t('auth.account.secondFactor.turnOn')}
      </Button>
    </form>
  );
}

function Keep({
  codes,
  username,
  onKept,
}: {
  codes: string[];
  username: string;
  onKept: () => void;
}) {
  const { t } = useTranslation();
  return (
    <div className="flex max-w-md flex-col gap-4">
      <StepTitle step={3}>{t('auth.account.secondFactor.keep')}</StepTitle>
      <RecoveryCodes codes={codes} username={username} />
      <Button variant="primary" icon={Check} className="w-fit" onClick={onKept}>
        {t('auth.account.secondFactor.kept')}
      </Button>
    </div>
  );
}

/** The six digits of the app; phones offer their number pad and what arrives in a message. */
export function CodeField({
  label,
  value,
  onChange,
  invalid = false,
  recovery = false,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  invalid?: boolean;
  /** Letters too: a recovery code, or either of the two. */
  recovery?: boolean;
}) {
  return (
    <TextField
      label={label}
      value={value}
      onChange={(event) => onChange(event.target.value)}
      autoComplete="one-time-code"
      inputMode={recovery ? 'text' : 'numeric'}
      autoCapitalize="none"
      spellCheck={false}
      maxLength={40}
      mono
      aria-invalid={invalid || undefined}
      required
    />
  );
}
