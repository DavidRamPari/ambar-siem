/** Where a destination is (S34): what its service needs, and how to get it. */
import type { DestinationKind } from '@centinela/shared';
import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { Segmented, TextArea, TextField } from '../../components/ui/Fields';
import type { Draft, Field } from './drafts';

export interface FieldsProps {
  draft: Draft;
  onChange: (changes: Partial<Draft>) => void;
  invalid: Field | undefined;
}

/** For what is copied from another place: no corrections, no capitals, no suggestions. */
const COPIED = { spellCheck: false, autoCapitalize: 'none', autoComplete: 'off' } as const;
/** The same, for what nobody should read over a shoulder. */
const SECRET = { ...COPIED, type: 'password', autoComplete: 'new-password' } as const;

const PORT_OF = { tls: '465', starttls: '587' } as const;

export function ServiceFields({
  kind,
  known,
  draft,
  onChange,
  invalid,
}: FieldsProps & {
  kind: DestinationKind;
  /** It is there already, with a secret that is not shown. */
  known: boolean;
}) {
  const { t } = useTranslation();
  const text = (field: 'host' | 'port' | 'username' | 'from' | 'chatId') => ({
    ...COPIED,
    label: t(`notifications.fields.${field}`),
    value: draft[field],
    'aria-invalid': invalid === field || undefined,
    onChange: (event: { target: { value: string } }) => onChange({ [field]: event.target.value }),
  });
  const secret = (field: 'password' | 'token' | 'url', hint?: string) => ({
    ...SECRET,
    label: t(`notifications.fields.${field}`),
    hint: known ? t('notifications.fields.known') : hint,
    value: draft[field],
    'aria-invalid': invalid === field || undefined,
    onChange: (event: { target: { value: string } }) => onChange({ [field]: event.target.value }),
  });

  if (kind === 'email') {
    return (
      <>
        <TextField {...text('host')} placeholder="smtp.example.org" maxLength={253} />
        <div className="flex flex-wrap gap-4">
          <Segmented
            label={t('notifications.fields.security')}
            value={draft.security}
            options={(['starttls', 'tls'] as const).map((value) => ({
              value,
              label: t(`notifications.fields.securities.${value}`),
            }))}
            onChange={(security) =>
              // The port follows, unless somebody wrote another one.
              onChange({
                security,
                ...(draft.port === PORT_OF[draft.security] && { port: PORT_OF[security] }),
              })
            }
          />
          <TextField {...text('port')} inputMode="numeric" maxLength={5} className="w-24" />
        </div>
        <TextField
          {...text('username')}
          hint={t('notifications.fields.usernameHint')}
          maxLength={254}
        />
        <TextField
          {...secret('password', t('notifications.fields.passwordHint'))}
          maxLength={1024}
        />
        <TextField {...text('from')} hint={t('notifications.fields.fromHint')} maxLength={254} />
        <TextArea
          {...COPIED}
          label={t('notifications.fields.to')}
          hint={t('notifications.fields.toHint')}
          rows={3}
          value={draft.to}
          aria-invalid={invalid === 'to' || undefined}
          onChange={(event) => onChange({ to: event.target.value })}
        />
      </>
    );
  }
  if (kind === 'telegram') {
    return (
      <>
        <Steps folded={known}>
          <li>{t('notifications.steps.telegram.bot')}</li>
          <li>{t('notifications.steps.telegram.join')}</li>
          <li>
            {t('notifications.steps.telegram.number')}{' '}
            <ExternalLink href="https://web.telegram.org/a/">web.telegram.org/a</ExternalLink>
          </li>
        </Steps>
        <TextField {...secret('token')} maxLength={120} />
        <TextField {...text('chatId')} hint={t('notifications.fields.chatIdHint')} maxLength={33} />
      </>
    );
  }
  return (
    <>
      {kind === 'slack' ? (
        <Steps folded={known}>
          <li>
            {t('notifications.steps.slack.app')}{' '}
            <ExternalLink href="https://api.slack.com/apps">api.slack.com/apps</ExternalLink>
          </li>
          <li>{t('notifications.steps.slack.hook')}</li>
          <li>{t('notifications.steps.paste')}</li>
        </Steps>
      ) : null}
      {kind === 'teams' ? (
        <Steps folded={known}>
          <li>{t('notifications.steps.teams.open')}</li>
          <li>{t('notifications.steps.teams.template')}</li>
          <li>{t('notifications.steps.paste')}</li>
        </Steps>
      ) : null}
      {kind === 'webhook' && !known ? (
        <p className="text-small text-muted">
          {t('notifications.steps.webhook')}{' '}
          <ExternalLink href="https://www.standardwebhooks.com/">Standard Webhooks</ExternalLink>.
        </p>
      ) : null}
      <TextField {...secret('url', t('notifications.fields.urlHint'))} maxLength={2048} />
    </>
  );
}

/** How to get what the fields ask for: at hand, but out of the way, for one that is there. */
function Steps({ folded, children }: { folded: boolean; children: ReactNode }) {
  const { t } = useTranslation();
  const steps = (
    <ol className="flex list-decimal flex-col gap-1.5 pl-5 text-small text-muted marker:text-muted">
      {children}
    </ol>
  );
  return folded ? (
    <details className="group">
      <summary className="flex w-fit cursor-pointer list-none items-center gap-1.5 rounded-control py-1.5 pr-2 text-small font-semibold text-fg hover:bg-hover [&::-webkit-details-marker]:hidden">
        <ChevronRight
          aria-hidden="true"
          strokeWidth={2}
          className="size-4 transition-transform duration-100 group-open:rotate-90"
        />
        {t('notifications.steps.again')}
      </summary>
      <div className="pt-2">{steps}</div>
    </details>
  ) : (
    steps
  );
}
