/**
 * What an account has to do before anything else (S32), in the frame of the sign-in page: to
 * choose a password in the place of the temporary one, and to turn on the second factor where
 * the server asks for it. The server refuses everything else until then.
 */
import type { SessionInfo } from '@centinela/shared';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useDocumentTitle } from '../../lib/document-title';
import { PasswordForm } from './PasswordForm';
import { SecondFactorSetup } from './SecondFactorSetup';
import { SignInFrame } from './SignInFrame';

type Pending = NonNullable<SessionInfo['pending']>;

export function FirstThing({ session, onDone }: { session: SessionInfo; onDone: () => void }) {
  const { t } = useTranslation();
  // What was asked when it opened. The session says that the second factor is on while its
  // recovery codes are still on the screen, and they are shown only once.
  const [asked, setAsked] = useState<Pending>(session.pending ?? 'password');
  const title = asked === 'password' ? t('auth.first.password') : t('auth.first.secondFactor');
  useDocumentTitle(title);
  // The page that was there is gone: one goes on in the first field of this one.
  const content = useRef<HTMLDivElement>(null);
  useEffect(
    () => content.current?.querySelector<HTMLElement>('input:not([hidden])')?.focus(),
    [asked],
  );
  return (
    <SignInFrame
      title={title}
      hint={asked === 'password' ? t('auth.first.passwordHint') : t('auth.first.secondFactorHint')}
    >
      <div ref={content}>
        {asked === 'password' ? (
          <PasswordForm
            session={session}
            onDone={({ pending }) => (pending === null ? onDone() : setAsked(pending))}
          />
        ) : (
          <SecondFactorSetup session={session} onDone={onDone} />
        )}
      </div>
    </SignInFrame>
  );
}
